//! Local AS for tools/interop/identity/client.mjs. Only private pipes carry
//! the generated fixture messages. No sockets, browser or persistent state.

mod client;

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, EvaluationContext, Finish, GrantId, GrantSelector,
    GrantStore, KeyResolver, MemoryStorage, OsNonces, Policy, ReleasedSubject, SubjectGround,
};
use gnap_crypto::{Ps256Signer, Ps256Verifier, Verifier};
use gnap_registry::ErrorCode;
use gnap_subject::Issuance;
use gnap_types::{GrantRequest, client::Client, http::HttpRequest};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

const KEY_BITS: usize = 2048;
const START: u64 = 1000;
const DECIDE: u64 = 1005;
const CONTINUE: u64 = 1010;
const LIFETIME: u64 = 60;
const GRANT: &str = "https://as.example/gnap";
const NEXT: &str = "https://as.example/continue";
const INTERACTION: &str = "https://as.example/consent";
const OWNER: &str = "river";

struct Keys;

fn verifier(client: &Client) -> Option<Ps256Verifier> {
    let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
    Ps256Verifier::from_public_jwk(jwk).ok()
}

impl KeyResolver for Keys {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(Box::new(verifier(client)?))
    }
}

type Choices = RefCell<HashMap<GrantId, bool>>;
struct Consent<'a> {
    issuer: &'a Ps256Signer,
    choices: &'a Choices,
}

impl Policy for Consent<'_> {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn evaluate_context(&self, req: &GrantRequest, context: EvaluationContext<'_>) -> Decision {
        let EvaluationContext::AfterInteraction(snapshot) = context else {
            return self.evaluate(req);
        };
        match self.choices.borrow_mut().remove(&snapshot.id) {
            Some(true) => self
                .release(req)
                .unwrap_or(Decision::Deny(ErrorCode::RequestDenied)),
            Some(false) => Decision::Deny(ErrorCode::UserDenied),
            None => Decision::Deny(ErrorCode::RequestDenied),
        }
    }
}

impl Consent<'_> {
    fn release(&self, req: &GrantRequest) -> Option<Decision> {
        let assertion = gnap_subject::issue(
            self.issuer,
            &Issuance {
                issuer: "https://as.example",
                subject: OWNER,
                audience: &verifier(&req.client)?.thumbprint(),
                nonce: &req.interact.as_ref()?.finish.as_ref()?.nonce,
                authenticated_at: DECIDE,
                issued_at: CONTINUE,
                expires_at: CONTINUE + LIFETIME,
            },
        )
        .ok()?;
        let subject = serde_json::from_value(json!({
            "sub_ids": [{"format": "opaque", "id": OWNER}], "assertions": [assertion]
        }))
        .ok()?;
        Some(Decision::Approve {
            access: Vec::new(),
            subject: Some(ReleasedSubject {
                ground: SubjectGround::RoInteractedHere,
                subject: Box::new(subject),
            }),
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Message {
    Post {
        url: String,
        headers: Vec<(String, String)>,
        body: String,
    },
    Consent {
        start: Start,
        allow: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Start {
    Redirect(String),
    Code(String),
}

type Server<'a> = AuthorizationServer<Consent<'a>, Keys, MemoryStorage, OsNonces>;
type Result<T> = std::result::Result<T, &'static str>;

fn consent(server: &Server, choices: &Choices, start: Start, allow: bool) -> Result<Value> {
    let handle = match &start {
        Start::Redirect(uri) => uri
            .strip_prefix(INTERACTION)
            .and_then(|path| path.strip_prefix('/'))
            .ok_or("redirect")?
            .to_owned(),
        Start::Code(code) => server
            .resolve_user_code(code, DECIDE)
            .map_err(|_| "resolve")?,
    };
    let grant = server
        .storage()
        .lookup(GrantSelector::Interaction(&handle))
        .map_err(|_| "lookup")?
        .ok_or("handle")?;
    if let Start::Code(code) = start
        && grant.aggregate.record.user_code.as_ref() != Some(&code)
    {
        return Err("code");
    }
    let finish = server
        .complete_interaction(&handle, DECIDE)
        .map_err(|_| "finish")?;
    choices.borrow_mut().insert(grant.id, allow);
    match finish {
        Finish::Redirect { uri } => Ok(json!({"uri":uri})),
        Finish::Push { uri, body } => {
            Ok(json!({"uri":uri,"body":std::str::from_utf8(&body).map_err(|_| "push")?}))
        }
        Finish::SendTheUserBack => Err("expected callback"),
    }
}

fn post(server: &Server, request: &HttpRequest) -> Result<Value> {
    let store = server.storage();
    let by_token = |value| {
        store
            .lookup(GrantSelector::Continuation(value))
            .map_err(|_| "lookup")?
            .ok_or("continuation")
    };
    let previous = match request.url.as_str() {
        GRANT => None,
        NEXT => Some(
            by_token(
                request
                    .header_value("authorization")
                    .and_then(|s| s.strip_prefix("GNAP "))
                    .ok_or("credential")?,
            )?
            .id,
        ),
        _ => return Err("target"),
    };
    let response = server.handle(request, if previous.is_none() { START } else { CONTINUE });
    if !response.has_no_store() || !response.has_json_content_type() {
        return Err("headers");
    }
    let body = std::str::from_utf8(&response.body).map_err(|_| "body")?;
    // Observe the stored grant independently of the response the client sees.
    let saved = if let Some(id) = previous {
        store
            .lookup(GrantSelector::Id(id))
            .map_err(|_| "lookup")?
            .ok_or("missing grant")?
    } else {
        let reply: Value = serde_json::from_str(body).map_err(|_| "offer")?;
        by_token(
            reply["continue"]["access_token"]["value"]
                .as_str()
                .ok_or("offer token")?,
        )?
    };
    let record = saved.aggregate.record;
    if !saved.aggregate.tokens.is_empty()
        || record.interact_ref.is_some()
        || record.continuation_token.is_some() != previous.is_none()
        || record.interaction_completed != previous.is_some()
    {
        return Err("unexpected stored state");
    }
    Ok(
        json!({"status":response.status, "body":body, "state":record.grant.state().name(),
        "proofs":store.remembered_nonces().map_err(|_| "proofs")?}),
    )
}

fn main() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("client")) {
        return client::run();
    }
    let issuer = Ps256Signer::generate(KEY_BITS, "issuer").map_err(|_| "issuer key")?;
    let mut pipe = io::stdout().lock();
    let pin = issuer.public_jwk().map_err(|_| "public key")?;
    writeln!(pipe, "{}", Value::Object(pin)).map_err(|_| "provision")?;
    let choices = Choices::default();
    let server = AuthorizationServer::new(
        Consent {
            issuer: &issuer,
            choices: &choices,
        },
        Keys,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: NEXT.into(),
            interaction: INTERACTION.into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_user_code_uri("https://as.example/code")
    .map_err(|_| "entry")?;
    for line in io::stdin().lock().lines() {
        let msg = serde_json::from_str(&line.map_err(|_| "pipe")?).map_err(|_| "message")?;
        let reply = match msg {
            Message::Post { url, headers, body } => post(
                &server,
                &HttpRequest {
                    method: "POST".into(),
                    url,
                    headers,
                    body: Some(body.into_bytes()),
                },
            )?,
            Message::Consent { start, allow } => consent(&server, &choices, start, allow)?,
        };
        writeln!(pipe, "{reply}").map_err(|_| "reply")?;
    }
    Ok(())
}
