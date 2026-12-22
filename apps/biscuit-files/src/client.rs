//! Browser-facing client; private keys, GNAP tokens and session objects stay here.
use crate::{
    MAX_KEY_ATTEMPTS, MAX_RECORDS, MAX_RESTRICTIONS, TTL,
    authorization::rights,
    config::Config,
    http::{self, Network, Origin},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use biscuit_auth::PublicKey;
use gnap_biscuit::VerifiedToken;
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session};
use gnap_crypto::{Ps256Signer, Signer, httpsig::fresh_nonce};
use gnap_types::{message::GrantRequest, token::TokenValue};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Arc,
    sync::mpsc::{self, SyncSender},
    time::{Duration, Instant},
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub file: Option<String>,
    pub seconds: Option<u64>,
}
/// Actions after a browser session starts, including status and failed attempts.
const MAX_SESSION_ACTIONS: u32 = 80;

struct Command {
    id: String,
    action: String,
    args: Action,
    reply: tokio::sync::oneshot::Sender<HttpResponse>,
}
enum ActionError {
    MissingSession,
    SessionLimit,
    Failed(String),
}
impl From<&str> for ActionError {
    fn from(message: &str) -> Self {
        Self::Failed(message.into())
    }
}
struct Browser<'a> {
    session: Session<&'a Network, &'a Ps256Signer>,
    selected: Option<TokenValue>,
    /// The restrictive blocks of `selected`, in order: each file and the
    /// instant written in its block.
    restrictions: Vec<(&'static str, u64)>,
    retired: Option<TokenValue>,
    current_key: Option<Arc<Ps256Signer>>,
    retired_key: Option<Arc<Ps256Signer>>,
    previous_key: Option<Arc<Ps256Signer>>,
    key_rotations: u32,
    key_attempts: u32,
    born: Instant,
    operations: u32,
}

#[derive(Default)]
struct KeyGenerationBudget(VecDeque<Instant>);
impl KeyGenerationBudget {
    fn reserve(&mut self, now: Instant) -> bool {
        self.0
            .retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        if self.0.len() >= 4 {
            return false;
        }
        self.0.push_back(now);
        true
    }
}
pub fn grant(signer: &Ps256Signer, rs: &str) -> Result<GrantRequest, String> {
    let key = signer
        .public_jwk()
        .map_err(|_| "client public key unavailable")?;
    let access: Vec<_> = rights(rs)
        .iter()
        .map(gnap_types::access::AccessItem::from)
        .collect();
    serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": key}},
        "access_token": {"access": access}
    }))
    .map_err(|_| "grant encoding failed".into())
}
/// What the page may know of a session the client holds: closed values only,
/// never a token, a key or an identifier. It describes what the client will
/// present next, not whether the file server will accept it.
fn view(s: &Browser<'_>, now: u64) -> Value {
    let issued = s
        .session
        .usable_tokens(now)
        .is_some_and(|tokens| !tokens.is_empty());
    let token = s.selected.is_some() || issued;
    json!({
        "restrictions": s
            .restrictions
            .iter()
            .map(|(file, until)| json!({"file": file, "until": until}))
            .collect::<Vec<_>>(),
        "next_request_uses": if s.selected.is_some() {
            "restricted"
        } else if issued {
            "issued"
        } else {
            "none"
        },
        "key_rotations": s.key_rotations,
        "key_attempts_left": MAX_KEY_ATTEMPTS.saturating_sub(s.key_attempts),
        // check-old-key needs a rotation and a token to present.
        "previous_key_testable": s.key_rotations > 0 && token,
        "retired_token_testable": s.retired.is_some(),
    })
}

fn worker(
    config: Config,
    signer: Ps256Signer,
    roots: BTreeMap<u32, PublicKey>,
    commands: mpsc::Receiver<Command>,
) {
    let (Ok(as_network), Ok(rs_network)) = (
        Network::new(config.as_origin.clone()),
        Network::new(config.rs_origin.clone()),
    ) else {
        return;
    };
    let mut sessions: HashMap<String, Browser<'_>> = HashMap::new();
    let mut key_budget = KeyGenerationBudget::default();
    loop {
        sessions.retain(|_, s| s.born.elapsed() < Duration::from_secs(TTL));
        let command = match commands.recv_timeout(Duration::from_secs(10)) {
            Ok(c) => c,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        };
        // One instant for the action and for the view of its result.
        let clock = crate::now();
        let result = (|| -> Result<Value, ActionError> {
            let now = clock.ok_or("clock unavailable")?;
            if command.action == "start" {
                if sessions.len() >= MAX_RECORDS {
                    return Err("client busy; try later".into());
                }
                let mut session = Session::new(
                    &as_network,
                    &signer,
                    format!("{}/gnap", config.as_origin.value),
                );
                let request =
                    grant(&signer, &config.rs_origin.value).map_err(ActionError::Failed)?;
                session
                    .start(&request, now)
                    .map_err(|_| "AS refused or unavailable")?;
                sessions.insert(
                    command.id.clone(),
                    Browser {
                        session,
                        selected: None,
                        restrictions: Vec::new(),
                        retired: None,
                        current_key: None,
                        retired_key: None,
                        previous_key: None,
                        key_rotations: 0,
                        key_attempts: 0,
                        born: Instant::now(),
                        operations: 0,
                    },
                );
                return Ok(
                    json!({"event":"Biscuit issued with read notes and write draft, valid for 1200 seconds."}),
                );
            }
            let s = sessions
                .get_mut(&command.id)
                .ok_or(ActionError::MissingSession)?;
            if s.operations >= MAX_SESSION_ACTIONS {
                return Err(ActionError::SessionLimit);
            }
            s.operations += 1;
            if command.action == "status" {
                return Ok(
                    json!({"event":"Private session present.","attenuated":s.selected.is_some(),"retired_available":s.retired.is_some(),"key_rotations":s.key_rotations}),
                );
            }
            let current = || {
                s.session
                    .usable_tokens(now)
                    .and_then(|t| t.first().map(|t| t.value.clone()))
            };
            match command.action.as_str() {
                "attenuate" => {
                    let file = match command.args.file.as_deref() {
                        Some("notes") => "notes",
                        Some("draft") => "draft",
                        _ => return Err("choose the notes or the draft".into()),
                    };
                    let seconds = command
                        .args
                        .seconds
                        .filter(|seconds| (1..=600).contains(seconds))
                        .ok_or("attenuation must last 1 to 600 seconds")?;
                    if s.restrictions.len() >= MAX_RESTRICTIONS {
                        return Err("this example allows eight restrictive blocks per token".into());
                    }
                    let until = now.checked_add(seconds).ok_or("clock overflow")?;
                    let source = s
                        .selected
                        .clone()
                        .or_else(current)
                        .ok_or("no usable token")?;
                    let token = VerifiedToken::from_token(&source, &roots)
                        .map_err(|_| "token validation failed")?;
                    s.selected = Some(
                        token
                            .attenuate(
                                Some(&format!("{}/files/{file}", config.rs_origin.value)),
                                Some(until),
                            )
                            .map_err(|_| "attenuation refused")?,
                    );
                    s.restrictions.push((file, until));
                    Ok(
                        json!({"event":"Local restrictive block added; client key unchanged.","file":file,"seconds":seconds}),
                    )
                }
                action @ ("rotate" | "rotate-key") => {
                    let retiring = s.selected.clone().or_else(current);
                    let retiring_key = s.current_key.clone();
                    if action == "rotate-key" {
                        if s.key_attempts >= MAX_KEY_ATTEMPTS {
                            return Err(
                                "this example allows three key-generation attempts per session"
                                    .into(),
                            );
                        }
                        if !key_budget.reserve(Instant::now()) {
                            return Err("key generation is busy; this process allows four attempts per minute".into());
                        }
                        s.key_attempts += 1;
                        let id = fresh_nonce().map_err(|_| "key randomness unavailable")?;
                        let replacement = Arc::new(
                            Ps256Signer::generate(2048, format!("rotation-{id}"))
                                .map_err(|_| "key generation failed")?,
                        );
                        let key = serde_json::from_value(json!({
                            "proof": "httpsig",
                            "jwk": replacement.public_jwk().map_err(|_| "public key unavailable")?
                        }))
                        .map_err(|_| "public key encoding failed")?;
                        s.session
                            .rotate_key(None, replacement.clone(), &key, now)
                            .map_err(|_| "key rotation refused or AS unavailable")?;
                        s.previous_key = retiring_key.clone();
                        s.current_key = Some(replacement);
                        s.key_rotations += 1;
                    } else {
                        s.session
                            .rotate_token(None, now)
                            .map_err(|_| "rotation refused or AS unavailable")?;
                    }
                    s.retired = retiring;
                    s.retired_key = retiring_key;
                    s.selected = None;
                    s.restrictions.clear();
                    Ok(json!({"event": if action == "rotate-key" {
                        "Presentation key and authority replaced. Test the previous key and retired token."
                    } else { "Authority rotated. Old tokens and their descendants should now be denied." },
                    "key_rotations": s.key_rotations}))
                }
                "revoke" => {
                    let retiring = s.selected.clone().or_else(current);
                    s.session
                        .revoke_token(None, now)
                        .map_err(|_| "revocation refused or AS unavailable")?;
                    s.retired = retiring;
                    s.retired_key = s.current_key.take();
                    s.selected = None;
                    s.restrictions.clear();
                    Ok(
                        json!({"event":"Authority revoked. All its descendants should now be denied."}),
                    )
                }
                action @ ("read" | "write" | "read-draft" | "write-notes" | "check-retired"
                | "check-old-key") => {
                    if action == "check-old-key" && s.key_rotations == 0 {
                        return Err("no previous presentation key is available".into());
                    }
                    let value = if action == "check-retired" {
                        s.retired.clone()
                    } else {
                        s.selected.clone().or_else(current)
                    }
                    .ok_or("no token for this operation")?;
                    let writing = matches!(action, "write" | "write-notes");
                    let file = if matches!(action, "write" | "read-draft") {
                        "draft"
                    } else {
                        "notes"
                    };
                    let mut request = HttpRequest::new(
                        if writing { "PUT" } else { "GET" },
                        format!("{}/files/{file}", config.rs_origin.value),
                    );
                    if writing {
                        request = request.header("content-type", "text/plain");
                        request.body =
                            Some(b"A synthetic draft updated by a proof-bound request.\n".to_vec());
                    }
                    let presentation: &dyn Signer = match action {
                        "check-retired" => match s.retired_key.as_ref() {
                            Some(key) => key.as_ref(),
                            None => &signer,
                        },
                        "check-old-key" => match s.previous_key.as_ref() {
                            Some(key) => key.as_ref(),
                            None => &signer,
                        },
                        _ => s
                            .session
                            .signer_for(None)
                            .map_err(|_| "presentation key unavailable")?,
                    };
                    let request =
                        gnap_client::sign_request(request, presentation, Some(&value), now)
                            .map_err(|_| "resource signing failed")?;
                    let response = rs_network.send(request).map_err(|_| "RS unavailable")?;
                    let body = serde_json::from_slice::<Value>(&response.body)
                        .map_err(|_| "unexpected RS response")?;
                    Ok(
                        json!({"event":"A freshly signed request reached the RS.","status":response.status,"result":body}),
                    )
                }
                _ => Err("unknown action".into()),
            }
        })();
        // Every answer about a session the client holds carries its view,
        // at the instant the action used.
        let result = result.and_then(|mut value| {
            if let (Some(s), Some(object)) = (sessions.get(&command.id), value.as_object_mut()) {
                let now = clock.ok_or("clock unavailable")?;
                object.insert("session".into(), view(s, now));
            }
            Ok(value)
        });
        // A failed attempt can also spend the last action. Report the outcome
        // separately from the remaining capacity of this browser session.
        let exhausted = sessions
            .get(&command.id)
            .is_some_and(|s| s.operations >= MAX_SESSION_ACTIONS);
        let _ = command.reply.send(action_reply(result, exhausted));
    }
}

fn action_reply(result: Result<Value, ActionError>, exhausted: bool) -> HttpResponse {
    let (status, mut body) = match result {
        Ok(value) => (200, value),
        Err(ActionError::Failed(error)) => (400, json!({"error": error})),
        Err(ActionError::MissingSession) => {
            return http::answer(401, json!({"error": "session missing or expired"}));
        }
        Err(ActionError::SessionLimit) => {
            return http::answer(
                400,
                json!({"code": "session_action_limit", "error": "session action limit reached; start again"}),
            );
        }
    };
    if exhausted {
        body["actions_exhausted"] = Value::Bool(true);
    }
    http::answer(status, body)
}

#[derive(Clone)]
pub struct App {
    origin: Origin,
    commands: SyncSender<Command>,
}
pub fn app(config: Config) -> Result<App, String> {
    let signer = config
        .signer("client")
        .map_err(|_| "client key unavailable")?;
    let roots = config.roots().map_err(|_| "root trust unavailable")?;
    let origin = config.client_origin.clone();
    let (commands, receiver) = mpsc::sync_channel(8);
    std::thread::spawn(move || worker(config, signer, roots, receiver));
    Ok(App { origin, commands })
}
fn cookie(headers: &HeaderMap) -> Option<String> {
    let mut matches = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().strip_prefix("biscuit_session="))
        .filter(|id| {
            id.len() == 22
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    let id = matches.next()?.to_owned();
    if matches.next().is_some() {
        None
    } else {
        Some(id)
    }
}
async fn action(
    State(app): State<App>,
    Path(action): Path<String>,
    headers: HeaderMap,
    args: Result<Json<Action>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if headers.get_all("origin").iter().count() != 1
        || headers.get("origin").and_then(|v| v.to_str().ok()) != Some(&app.origin.value)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let args = match args {
        Ok(Json(args)) => args,
        Err(error) => return http::reply(http::denied(error.status().as_u16())),
    };
    let start = action == "start";
    // RSA generation is bounded in count, but can outlast an ordinary request.
    let response_wait = if action == "rotate-key" { 30 } else { 5 };
    let id = if start {
        match fresh_nonce() {
            Ok(n) => n,
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else {
        match cookie(&headers) {
            Some(id) => id,
            None => return StatusCode::UNAUTHORIZED.into_response(),
        }
    };
    let (reply, receive) = tokio::sync::oneshot::channel();
    if app
        .commands
        .try_send(Command {
            id: id.clone(),
            action,
            args,
            reply,
        })
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let response = match tokio::time::timeout(Duration::from_secs(response_wait), receive).await {
        Ok(Ok(reply)) => reply,
        _ => http::denied(503),
    };
    let success = response.status == 200;
    let mut response = http::reply(response);
    if start && success {
        response.headers_mut().insert(
            "set-cookie",
            format!(
                "biscuit_session={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL}{}",
                if app.origin.value.starts_with("https:") {
                    "; Secure"
                } else {
                    ""
                }
            )
            .parse()
            .unwrap(),
        );
    }
    response
}
pub fn router(app: App) -> Router {
    let origin = app.origin.clone();
    http::guarded(
        Router::new()
            .route("/health", get(|| async { "ok" }))
            .route("/", get(|| async { Html(include_str!("index.html")) }))
            .route(
                "/app.js",
                get(|| async {
                    (
                        [("content-type", "text/javascript")],
                        include_str!("app.js"),
                    )
                }),
            )
            // The suite's shared design.
            .route(
                "/assets/gnap.css",
                get(|| async {
                    (
                        [("content-type", "text/css")],
                        include_str!("../../ui/gnap.css"),
                    )
                }),
            )
            .route("/action/{action}", post(action))
            .layer(axum::extract::DefaultBodyLimit::max(512))
            .with_state(app),
        origin,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    #[test]
    fn key_generation_budget_is_shared_bounded_and_uses_a_sliding_window() {
        let mut budget = KeyGenerationBudget::default();
        let origin = Instant::now();
        for seconds in 0..4 {
            assert!(budget.reserve(origin + Duration::from_secs(seconds)));
        }
        assert!(!budget.reserve(origin + Duration::from_secs(59)));
        assert!(budget.reserve(origin + Duration::from_secs(60)));
        assert!(!budget.reserve(origin + Duration::from_secs(60)));
        assert!(budget.reserve(origin + Duration::from_secs(61)));
        assert_eq!(budget.0.len(), 4);
    }

    #[tokio::test]
    async fn malformed_json_never_reflects_field_names_or_values() {
        let (commands, _receiver) = mpsc::sync_channel(1);
        let app = App {
            origin: Origin::parse("https://client.example").unwrap(),
            commands,
        };
        let router = router(app);
        for body in [
            r#"{"secret-marker-field":"value"}"#,
            r#"{"seconds":"secret-marker-value"}"#,
            r#"{"file":{"secret-marker-nested":true}}"#,
            r#"{"secret-marker-syntax"#,
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/action/start")
                .header("host", "client.example")
                .header("origin", "https://client.example")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert!(response.status().is_client_error());
            assert!(response.headers().get("set-cookie").is_none());
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(body.as_ref(), b"{\"error\":\"request refused\"}");
            assert!(!String::from_utf8_lossy(&body).contains("secret-marker"));
        }
    }
}
