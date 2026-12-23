//! The exchange record of real sessions: what it keeps, what it never shows,
//! and that two browsers never see each other's exchanges.
use super::*;
use tower::ServiceExt;

/// Starts a session through the front door, as a browser would, and returns
/// the identity its cookie carries.
pub(super) async fn start(router: &Router, origin: &str) -> String {
    start_with(router, origin, "start").await
}

pub(super) async fn start_with(router: &Router, origin: &str, action: &str) -> String {
    start_proving(router, origin, action, "").await
}

/// Starts a session with `body`, which may choose the proof method.
pub(super) async fn start_proving(
    router: &Router,
    origin: &str,
    action: &str,
    body: &str,
) -> String {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/{action}"))
                .header("host", origin.strip_prefix("http://").unwrap())
                .header("origin", origin)
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    if response.status() != StatusCode::OK {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        panic!(
            "{action} answered {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    let cookie = response.headers()["set-cookie"].to_str().unwrap();
    cookie
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix("gnap_demo="))
        .unwrap()
        .to_owned()
}

/// The routes of a session's recorded attempts, in order.
pub(super) fn routes(view: &Value) -> Vec<String> {
    view["trace"]["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|attempt| attempt["request"]["route"].as_str().unwrap().to_owned())
        .collect()
}

/// A lab served on a loopback port, with its worker, whose sessions last
/// `lifetime`.
pub(super) async fn lab(lifetime: Duration) -> (App, Router, String) {
    let (app, router, origin, _) = observed_lab(lifetime, None).await;
    (app, router, origin)
}

/// The keys a lab's worker generated, each with its session.
pub(super) type GeneratedKeys = mpsc::Receiver<(String, Arc<gnap_crypto::Ed25519Signer>)>;

/// A lab whose worker reports the keys it generates, and whose client reaches
/// `reach` in place of the lab's own origin when one is given.
pub(super) async fn observed_lab(
    lifetime: Duration,
    reach: Option<String>,
) -> (App, Router, String, GeneratedKeys) {
    timed_lab(lifetime, reach, now).await
}

pub(super) async fn timed_lab(
    lifetime: Duration,
    reach: Option<String>,
    interaction_time: impl Fn() -> u64 + Send + 'static,
) -> (App, Router, String, GeneratedKeys) {
    served_lab(lifetime, reach, interaction_time, |router| router).await
}

pub(super) async fn served_lab(
    lifetime: Duration,
    reach: Option<String>,
    interaction_time: impl Fn() -> u64 + Send + 'static,
    serve: impl FnOnce(Router) -> Router,
) -> (App, Router, String, GeneratedKeys) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut app = tests::test_app_at(&origin);
    app.resource_client = Arc::new(introspection::ResourceClient {
        origin: origin.clone(),
        signer: app.resource_client.signer.clone(),
        transport: Arc::new(introspection::Http {
            origin: origin.clone(),
        }),
        nonces: Arc::new(MemoryStorage::default()),
        jose_replay: introspection::jose_replay(),
    });
    let (sender, receiver) = mpsc::sync_channel(8);
    app.commands = sender;
    let (generated, keys) = mpsc::channel();
    let (worker_origin, signer, server, storage, decisions) = (
        reach.unwrap_or_else(|| origin.clone()),
        app.signer.clone(),
        app.server.clone(),
        app.storage.clone(),
        app.decisions.clone(),
    );
    let references = app.bootstrap.get().unwrap().as_ref().unwrap().clone();
    std::thread::spawn(move || {
        run_worker(
            Worker {
                origin: worker_origin,
                signer,
                server,
                storage,
                decisions,
                references,
                lifetime,
                generated: Some(generated),
            },
            receiver,
            reqwest::Client::builder(),
            &interaction_time,
            &interaction_time,
        )
    });
    let router = application_router(app.clone(), CanonicalOrigin::parse(&origin).unwrap());
    let served = serve(router.clone());
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    (app, router, origin, keys)
}

/// The status a browser reads, with the cookie it holds, if any.
pub(super) async fn status(router: &Router, origin: &str, cookie: Option<&str>) -> Value {
    status_response(router, origin, cookie).await.1
}

async fn status_response(
    router: &Router,
    origin: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .uri("/api/status")
        .header("host", origin.strip_prefix("http://").unwrap());
    if let Some(cookie) = cookie {
        request = request.header("cookie", format!("gnap_demo={cookie}"));
    }
    let response = router
        .clone()
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let code = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (code, serde_json::from_slice(&body).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_distinguishes_a_missing_session_from_a_busy_or_stopped_worker() {
    let (mut app, router, origin) = lab(SESSION_LIFETIME).await;
    let (code, view) = status_response(&router, &origin, None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(view["state"], "new");

    // A valid cookie left behind after the server lost its sessions.
    let stale = Some("abcdefghijklmnopqrstuv");
    let (code, view) = status_response(&router, &origin, stale).await;
    assert_eq!(code, StatusCode::GONE);
    assert_eq!(view["error"], "Session missing or expired; start again");

    let session = start(&router, &origin).await;
    let live = Some(session.as_str());
    assert_eq!(
        status_response(&router, &origin, live).await.0,
        StatusCode::OK
    );
    // A zero-capacity queue without a waiting consumer is full until its
    // receiver is dropped. Disconnection must not ask the page to retry.
    let (sender, receiver) = mpsc::sync_channel(0);
    app.commands = sender;
    let busy = application_router(app, CanonicalOrigin::parse(&origin).unwrap());
    let (code, view) = status_response(&busy, &origin, live).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(view["error"], "The demo queue is full.");
    let (code, view) = post(&busy, &origin, &session, "approve").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(view, json!({"error":"The demo queue is full."}));
    drop(receiver);
    let (code, view) = status_response(&busy, &origin, live).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(view["error"], "Client worker unavailable");
}

/// The wait a session announces, in seconds.
async fn announced_wait(app: &App, id: &str) -> u64 {
    dispatch(app, id.to_owned(), "status".into()).await.unwrap()["continuation_wait_seconds"]
        .as_u64()
        .unwrap()
}

/// An action a browser posts with its cookie, and the status and body of the
/// answer.
pub(super) async fn post(
    router: &Router,
    origin: &str,
    cookie: &str,
    action: &str,
) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/{action}"))
                .header("host", origin.strip_prefix("http://").unwrap())
                .header("origin", origin)
                .header("cookie", format!("gnap_demo={cookie}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

fn only_grant(app: &App) -> GrantSnapshot {
    let grant = *app
        .storage
        .lock()
        .unwrap()
        .continuation_deadlines
        .keys()
        .next()
        .unwrap();
    app.storage
        .lookup(GrantSelector::Id(grant))
        .unwrap()
        .unwrap()
}

/// Make the AS keep waiting after the client's announced wait has elapsed.
fn extend_server_wait(app: &App) {
    let snapshot = only_grant(app);
    let mut aggregate = snapshot.aggregate;
    aggregate
        .record
        .grant
        .offer_continuation(now().saturating_add(60), Some(0));
    app.storage
        .compare_exchange(snapshot.id, snapshot.revision, aggregate)
        .unwrap();
}

async fn ready_session() -> (App, Router, String, String) {
    ready_at(now).await
}

async fn ready_at(clock: impl Fn() -> u64 + Send + 'static) -> (App, Router, String, String) {
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, clock).await;
    let id = start(&router, &origin).await;
    approve_and_callback(&app, &id).await;
    (app, router, origin, id)
}

async fn approve_and_callback(app: &App, id: &str) {
    let finish = dispatch(app, id.to_owned(), "approve".into())
        .await
        .unwrap();
    assert_eq!(finish["actions_exhausted"], false);
    let ready = dispatch(
        app,
        id.to_owned(),
        format!("callback:{}", finish["redirect"].as_str().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(ready["state"], "ready");
    assert_eq!(ready["continuation_open"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn last_action_keeps_the_read_and_grant_until_a_fresh_start() {
    let (app, router, origin, id) = ready_session().await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(approved["actions_exhausted"], false);
    // Approval, callback and continuation used three slots. Refusals
    // without an RS call let us exercise the exact boundary cheaply.
    for _ in 4..40 {
        let (code, reply) = post(&router, &origin, &id, "check-retired").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(reply, json!({"error":"No retired token is available."}));
    }
    assert_eq!(
        status(&router, &origin, Some(&id)).await["actions_exhausted"],
        false
    );
    let (code, last) = post(&router, &origin, &id, "read").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(last["actions_exhausted"], true);
    assert_eq!(last["last_resource_status"], 200);
    assert!(last["folder"].is_object());
    assert_eq!(routes(&last), ["grant", "continue", "folder"]);
    for action in ["read", "revoke-grant"] {
        let (code, reply) = post(&router, &origin, &id, action).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(reply["error"], "Demo limit: 40 actions per session");
        assert_eq!(reply["actions_exhausted"], true);
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view["state"], "approved");
        assert_eq!(view["token_present"], true);
        assert_eq!(view["continuation_open"], true);
        assert_eq!(view["actions_exhausted"], true);
        for field in [
            "folder",
            "last_resource_status",
            "rights",
            "trace",
            "events",
        ] {
            assert_eq!(view[field], last[field], "{field}");
        }
    }
    let fresh = start(&router, &origin).await;
    assert_ne!(fresh, id);
    let view = status(&router, &origin, Some(&fresh)).await;
    assert_eq!(view["actions_exhausted"], false);
    assert_eq!(view["state"], "pending");
    assert_eq!(routes(&view), ["grant"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_can_spend_the_last_action_before_its_callback() {
    let (_app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    for _ in 1..40 {
        let (code, reply) = post(&router, &origin, &id, "check-retired").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(reply["error"], "No retired token is available.");
    }
    let (code, decision) = post(&router, &origin, &id, "approve").await;
    assert_eq!(code, StatusCode::OK);
    assert!(decision["redirect"].is_string());
    assert_eq!(decision["actions_exhausted"], true);
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(view["state"], "awaiting_callback");
    assert_eq!(view["actions_exhausted"], true);
    assert_eq!(view["token_present"], false);
}

/// A refusal the grant survives, such as `too_fast`, reaches the browser as
/// an error: the session isn't approved, and once the new wait has passed,
/// the next continuation is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_too_fast_continuation_is_an_error_not_an_approval() {
    let (app, router, origin, id) = ready_session().await;
    let ready = status(&router, &origin, Some(&id)).await;
    assert!(
        ready["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "Client validated the interaction callback hash.")
    );
    extend_server_wait(&app);
    let wait =
        |view: Value| Duration::from_secs(view["continuation_wait_seconds"].as_u64().unwrap());
    tokio::time::sleep(wait(status(&router, &origin, Some(&id)).await)).await;
    let (code, refused) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    assert!(
        refused["error"].as_str().unwrap().contains("too_fast"),
        "{refused}"
    );
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(view["state"], "ready", "{view}");
    assert_eq!(view["token_present"], false, "{view}");
    assert_eq!(view["continuation_open"], true);
    assert!(view["continuation_wait_seconds"].as_u64().unwrap() > 0);

    tokio::time::sleep(wait(view)).await;
    let elapsed = status(&router, &origin, Some(&id)).await;
    assert_eq!(elapsed["continuation_wait_seconds"], 0);
    assert_eq!(elapsed["state"], "ready");
    assert_eq!(
        routes(&elapsed),
        ["grant", "continue"],
        "no automatic retry"
    );
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK, "{approved}");
    assert_eq!(approved["token_present"], true, "{approved}");
    assert_eq!(routes(&approved), ["grant", "continue", "continue"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_final_recoverable_refusal_reports_the_cause_without_suggesting_a_retry() {
    let (app, router, origin, id) = ready_session().await;
    // Approving and following the callback used the first two actions.
    for _ in 3..40 {
        let (code, reply) = post(&router, &origin, &id, "check-retired").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(reply, json!({"error":"No retired token is available."}));
    }
    extend_server_wait(&app);
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, refused) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(refused["actions_exhausted"], true);
    assert_eq!(
        refused["error"],
        "AS refused this continuation with too_fast."
    );
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(view["state"], "ready");
    assert_eq!(view["actions_exhausted"], true);
    assert_eq!(view["continuation_open"], true);
    assert_eq!(view["token_present"], false);
    assert_eq!(routes(&view), ["grant", "continue"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_refusal_does_not_restart_the_continuation_wait() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;

    // The missing callback still prevents polling after the wait expires.
    // This avoids racing the deadline to provoke a local refusal.
    let elapsed = status(&router, &origin, Some(&id)).await;
    assert_eq!(elapsed["continuation_wait_seconds"], 0);
    assert_eq!(elapsed["state"], "pending");
    assert_eq!(routes(&elapsed), ["grant"]);
    assert!(app.decisions.lock().unwrap().grants.is_empty());
    let (code, refused) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant"]);
    let error = refused["error"].as_str().unwrap();
    assert!(error.contains("callback"), "{error}");
    assert!(
        error.starts_with("Grant continuation refused locally. The client sent no request."),
        "{error}"
    );
    assert_eq!(view["continuation_open"], true);
    assert_eq!(view["continuation_wait_seconds"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_poll_reports_whether_continuation_remains_open() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Keep the first poll intact. On the second, model a final successful
    // reply with neither a new offer nor a new token.
    let close = Arc::new(AtomicBool::new(false));
    let final_reply = close.clone();
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        router.layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let last = request.uri().path() == "/continue"
                    && request.method() == Method::POST
                    && final_reply.load(Ordering::SeqCst);
                async move {
                    let response = next.run(request).await;
                    if last && response.status() == StatusCode::OK {
                        Json(json!({})).into_response()
                    } else {
                        response
                    }
                }
            },
        ))
    })
    .await;
    let id = start(&router, &origin).await;
    approve_and_callback(&app, &id).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(approved["token_present"], true);
    for (open, event) in [
        (
            true,
            "Signed POST poll renewed continuation without issuing or extending any access token.",
        ),
        (
            false,
            "Signed POST poll closed continuation without issuing or extending any access token.",
        ),
    ] {
        close.store(!open, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
        let (code, polled) = post(&router, &origin, &id, "continue").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(polled["state"], "approved");
        assert_eq!(polled["continuation_open"], open);
        assert_eq!(polled["tokens"], approved["tokens"]);
        assert_eq!(polled["events"].as_array().unwrap().last().unwrap(), event);
    }
}

#[test]
fn only_the_lab_label_alphabet_reaches_the_consent_page() {
    let plain = include_str!("../static/index.html");
    for marker in [None, Some(""), Some("a/"), Some("a\""), Some("é")] {
        assert_eq!(consent_page(marker).0, plain);
    }
    let page = consent_page(Some("Az1-_")).0;
    assert_eq!(page.replace(" data-offer-marker=\"Az1-_\"", ""), plain);
    assert_eq!(page.matches("data-offer-marker").count(), 1);
}

async fn consent_visit(router: &Router, origin: &str, id: Option<&str>, uri: &str) -> Response {
    let mut request = Request::builder()
        .uri(uri.strip_prefix(origin).unwrap())
        .header("host", origin.strip_prefix("http://").unwrap());
    if let Some(id) = id {
        request = request.header("cookie", format!("gnap_demo={id}"));
    }
    router
        .clone()
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_consent_keeps_the_refusal_and_shows_a_way_back() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    let view = status(&router, &origin, Some(&id)).await;
    let uri = view["interaction_uri"].as_str().unwrap();
    assert_eq!(
        consent_visit(&router, &origin, Some(&id), uri)
            .await
            .status(),
        StatusCode::OK
    );
    approve_and_callback(&app, &id).await;
    let response = consent_visit(&router, &origin, Some(&id), uri).await;
    assert_unavailable(response, StatusCode::NOT_FOUND, &id, uri).await;
    assert_eq!(status(&router, &origin, Some(&id)).await["state"], "ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consent_without_a_session_offers_a_way_back() {
    let (_app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    let view = status(&router, &origin, Some(&id)).await;
    let uri = view["interaction_uri"].as_str().unwrap();
    for cookie in [None, Some("invalid")] {
        let response = consent_visit(&router, &origin, cookie, uri).await;
        assert_unavailable(response, StatusCode::UNAUTHORIZED, &id, uri).await;
    }
    assert_eq!(
        consent_visit(&router, &origin, Some(&id), uri)
            .await
            .status(),
        StatusCode::OK
    );
}

async fn assert_unavailable(response: Response, expected: StatusCode, id: &str, uri: &str) {
    assert_eq!(response.status(), expected);
    let (parts, body) = response.into_parts();
    let headers = parts.headers;
    for header in ["location", "set-cookie", "refresh"] {
        assert!(!headers.contains_key(header), "{header}");
    }
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let page = std::str::from_utf8(&body).unwrap();
    assert!(page.contains(r#"<a href="/">Return to the lab</a>"#));
    assert!(page == include_str!("../static/unavailable.html"));
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert!(!page.contains("<script") && !page.contains("<form") && !page.contains("http-equiv"));
    assert!(!page.contains(id) && !page.contains(uri.rsplit('/').next().unwrap()));
}

async fn check_consent_page<'a>(
    router: &Router,
    origin: &str,
    id: &str,
    view: &'a Value,
) -> (&'a str, &'a str) {
    let uri = view["interaction_uri"].as_str().unwrap();
    let marker = view["offer_marker"].as_str().expect("missing offer marker");
    assert!(!marker.is_empty() && !uri.contains(marker) && marker != id);
    let response = consent_visit(router, origin, Some(id), uri).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let page = std::str::from_utf8(&body).unwrap();
    assert!(page.contains(&format!("data-offer-marker=\"{marker}\"")));
    assert!(!page.contains(id) && !page.contains(uri.rsplit('/').next().unwrap()));
    let (code, reloaded) = status_response(router, origin, Some(id)).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        reloaded["interaction_uri"] == uri,
        "visiting the page changed the consent address"
    );
    assert!(
        reloaded["offer_marker"] == marker,
        "visiting the page changed the marker"
    );
    (uri, marker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_marks_only_the_current_consent_page() {
    let (_app, router, origin) = lab(SESSION_LIFETIME).await;
    let mut previous_session_marker = None;
    for action in ["start", "start", "start-push"] {
        let id = start_with(&router, &origin, action).await;
        let view = status(&router, &origin, Some(&id)).await;
        let (_, marker) = check_consent_page(&router, &origin, &id, &view).await;
        assert!(
            previous_session_marker.as_deref() != Some(marker),
            "two consecutive sessions shared an offer marker"
        );
        previous_session_marker = Some(marker.to_owned());
    }
    let id = start_with(&router, &origin, "start-code").await;
    let code = status(&router, &origin, Some(&id)).await;
    assert!(code["user_code_uri"].is_object());
    assert!(code["offer_marker"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewed_consent_reports_only_access_left_after_revocation() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    for (keep_reports, event) in [
        (
            true,
            "Signed PATCH requested additional rights. The new consent step left existing access in place.",
        ),
        (
            false,
            "Signed PATCH requested access again. No token was active when the new consent step began.",
        ),
    ] {
        let id = start_with(&router, &origin, "start-multiple").await;
        let initial = status(&router, &origin, Some(&id)).await;
        let (initial_uri, initial_marker) =
            check_consent_page(&router, &origin, &id, &initial).await;
        approve_and_callback(&app, &id).await;
        tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
        let (code, approved) = post(&router, &origin, &id, "continue").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(approved["tokens"].as_array().unwrap().len(), 2);
        assert!(approved["offer_marker"].is_null());
        let (code, partial) = post(&router, &origin, &id, "revoke").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(partial["state"], "approved");
        assert_eq!(partial["rights"], json!([multiple::REPORTS_READ]));
        if !keep_reports {
            let (code, revoked) = post(&router, &origin, &id, "revoke-reports").await;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(revoked["state"], "revoked");
            assert_eq!(revoked["continuation_open"], true);
            assert_eq!(revoked["token_present"], false);
        }
        tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
        let (code, pending) = post(&router, &origin, &id, "expand").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(pending["state"], "pending");
        let (uri, marker) = check_consent_page(&router, &origin, &id, &pending).await;
        assert!(uri != initial_uri, "renewed consent reused its address");
        assert!(
            marker != initial_marker,
            "renewed consent reused its marker"
        );
        assert_eq!(pending["token_present"], keep_reports);
        assert_eq!(pending["events"].as_array().unwrap().last().unwrap(), event);
        approve_and_callback(&app, &id).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_poll_refusal_closes_continuation() {
    let (app, router, origin, id) = ready_session().await;
    let grant = only_grant(&app);
    app.storage.remove(grant.id, grant.revision).unwrap();
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;

    let (code, refused) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    let outcome = &view["trace"]["attempts"][1]["outcome"];
    assert_eq!(outcome["body"]["error"], "invalid_continuation", "{view}");
    assert_eq!(view["continuation_open"], false);
    assert_eq!(view["continuation_wait_seconds"], 0);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("invalid_continuation")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_modification_refusal_closes_continuation_but_keeps_rights() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let offset = Arc::new(AtomicU64::new(0));
    let clock = offset.clone();
    let (app, router, origin, id) = ready_at(move || now() + clock.load(Ordering::SeqCst)).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "approved");
    assert_eq!(approved["continuation_open"], true);

    // The approval replaces the first offer. The browser sees a new wait,
    // and an immediate PATCH must stay local.
    assert!(approved["continuation_wait_seconds"].as_u64().unwrap() > 0);
    // Advance only the PATCH timestamp past the SDK's Unix-time guard,
    // leaving the monotonic receipt clock and the AS clock untouched.
    offset.store(10, Ordering::SeqCst);
    let (early, refused) = post(&router, &origin, &id, "downscope").await;
    offset.store(0, Ordering::SeqCst);
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(
        routes(&view),
        ["grant", "continue"],
        "early PATCH reached the AS"
    );
    assert_local_wait(early, &refused);
    assert_eq!(view["state"], "approved");

    // On an approved grant the AS returns too_fast without a new continuation.
    extend_server_wait(&app);
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, refused) = post(&router, &origin, &id, "downscope").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    let outcome = &view["trace"]["attempts"][2]["outcome"];
    assert_eq!(outcome["body"]["error"], "too_fast", "{view}");
    assert_eq!(view["continuation_open"], false);
    assert_eq!(view["continuation_wait_seconds"], 0);
    assert_eq!(view["rights"], approved["rights"]);
    assert_eq!(view["token_present"], true);
    assert!(refused["error"].as_str().unwrap().contains("too_fast"));
}

// Let the AS commit the change, then replace its successful reply on the wire.
async fn replace_continuation_reply(
    method: Method,
) -> (App, Router, String, String, mpsc::Receiver<StatusCode>) {
    let (sent, applied) = mpsc::channel();
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        router.layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let replace = request.uri().path() == "/continue" && request.method() == method;
                let poll = method == Method::POST;
                let sent = sent.clone();
                async move {
                    let response = next.run(request).await;
                    if !replace {
                        return response;
                    }
                    sent.send(response.status()).unwrap();
                    if poll {
                        // One byte beyond the demo transport's 64 KiB response limit.
                        vec![b'x'; 64 * 1024 + 1].into_response()
                    } else if response.status() == StatusCode::NO_CONTENT {
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            "{",
                        )
                            .into_response()
                    } else {
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            },
        ))
    })
    .await;
    let id = start(&router, &origin).await;
    approve_and_callback(&app, &id).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    (app, router, origin, id, applied)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_post_reply_leaves_continuation_unconfirmed() {
    let (app, router, origin, id, applied) = replace_continuation_reply(Method::POST).await;
    let (code, result) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{result}");
    assert_eq!(applied.try_recv().unwrap(), StatusCode::OK);
    assert_eq!(only_grant(&app).aggregate.tokens.len(), 1);
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant", "continue"]);
    assert_eq!(
        view["trace"]["attempts"][1]["outcome"]["kind"],
        "no_response"
    );
    assert_eq!(view["state"], "ready");
    assert_eq!(view["token_present"], false);
    assert_eq!(view["continuation_open"], true);
    assert_eq!(view["continuation_wait_seconds"], 0);
    assert_eq!(
        result["error"],
        "Grant continuation was not confirmed. The AS may have applied it. A transport error interrupted the exchange."
    );
}

async fn unusable_grant_reply(action: &str, method: Method) -> Value {
    let (app, router, origin, id, applied) = replace_continuation_reply(method).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "approved");
    let before = only_grant(&app);
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, result) = post(&router, &origin, &id, action).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{result}");
    let after = app.storage.lookup(GrantSelector::Id(before.id)).unwrap();
    assert_eq!(before.aggregate.tokens.len(), 1);
    if action == "revoke-grant" {
        assert_eq!(applied.try_recv().unwrap(), StatusCode::NO_CONTENT);
        // Lookup purges revoked grants from the demo store.
        assert!(after.is_none());
    } else {
        assert_eq!(applied.try_recv().unwrap(), StatusCode::OK);
        let after = after.unwrap();
        assert_ne!(before.revision, after.revision);
        assert_eq!(after.aggregate.tokens.len(), 1);
        let original = &before.aggregate.tokens.values().next().unwrap().token;
        let replacement = &after.aggregate.tokens.values().next().unwrap().token;
        assert!(original.value != replacement.value);
        assert_ne!(original.access, replacement.access);
    }
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant", "continue", "continue"]);
    assert_eq!(view["state"], "approved");
    assert_eq!(view["rights"], approved["rights"]);
    assert_eq!(view["continuation_open"], true);
    // No new offer was committed, so the elapsed wait stays elapsed.
    assert_eq!(view["continuation_wait_seconds"], 0);
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_delete_reply_leaves_revocation_unconfirmed() {
    let result = unusable_grant_reply("revoke-grant", Method::DELETE).await;
    assert_eq!(
        result["error"],
        "Grant revocation was not confirmed. The AS may have applied it. The client could not parse the response."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_patch_reply_leaves_modification_unconfirmed() {
    let result = unusable_grant_reply("downscope", Method::PATCH).await;
    assert_eq!(
        result["error"],
        "Grant modification was not confirmed. The AS may have applied it. The response did not meet protocol requirements."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_refuses_repeat_revocation_locally() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, revoked) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "grant_revoked");
    assert_eq!(revoked["continuation_open"], false);
    assert_eq!(routes(&revoked), ["grant", "continue"]);

    let (code, refused) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant", "continue"]);
    assert_eq!(view["state"], "grant_revoked");
    let error = refused["error"].as_str().unwrap();
    assert!(
        error.starts_with("Grant revocation refused locally. The client sent no request."),
        "{error}"
    );
    assert!(error.contains("offered no continuation"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_refuses_stale_patch_time_locally() {
    // POST uses the current time. Give PATCH the old start time even after
    // the monotonic wait on the replacement offer has elapsed.
    let start_time = now();
    let (app, router, origin, id) = ready_at(move || start_time).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "approved");
    let wait = announced_wait(&app, &id).await;
    assert!(wait > 0);
    tokio::time::sleep(Duration::from_secs(wait)).await;
    assert_eq!(announced_wait(&app, &id).await, 0);

    let (code, refused) = post(&router, &origin, &id, "downscope").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant", "continue"]);
    assert_eq!(view["continuation_wait_seconds"], 0);
    assert_eq!(view["rights"], approved["rights"]);
    let error = refused["error"].as_str().unwrap();
    assert!(
        error.starts_with("Grant modification refused locally. The client sent no request."),
        "{error}"
    );
    assert!(error.contains("wait period has not elapsed"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn time_in_transit_does_not_shorten_either_offer() {
    // Delay only the response after the real AS has handled the request.
    let (sent, delivered) = mpsc::channel();
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        router.layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let sent = sent.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    let response = next.run(request).await;
                    if matches!(path.as_str(), "/gnap" | "/continue") {
                        let held = Instant::now();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        sent.send((path, held.elapsed())).unwrap();
                    }
                    response
                }
            },
        ))
    })
    .await;
    let check_offer = |path: &str, view: &Value| {
        let (route, held) = delivered.try_recv().unwrap();
        assert_eq!(route, path);
        assert!(held >= Duration::from_secs(2));
        let wait = view["continuation_wait_seconds"].as_u64().unwrap();
        // Both offers announce five seconds. Allow a second for scheduling.
        assert!(
            (4..=5).contains(&wait),
            "{path} offered {wait} seconds after delivery"
        );
    };

    let id = start(&router, &origin).await;
    let pending = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&pending), ["grant"]);
    check_offer("/gnap", &pending);
    approve_and_callback(&app, &id).await;
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;
    let (code, approved) = post(&router, &origin, &id, "continue").await;
    assert_eq!(code, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "approved");
    assert_eq!(routes(&approved), ["grant", "continue"]);
    check_offer("/continue", &approved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_wait_survives_a_backdated_start() {
    check_backdated_start("start").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn code_wait_survives_a_backdated_start() {
    check_backdated_start("start-code").await;
}

fn assert_local_wait(code: StatusCode, refused: &Value) {
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused["error"],
        "The continuation wait since receipt has not elapsed. The client sent no request."
    );
}

async fn check_backdated_start(action: &str) {
    // Backdate only the SDK timestamp so its Unix-time guard cannot mask an early send.
    let (_app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, || now() - 10).await;
    let id = start_with(&router, &origin, action).await;
    let view = status(&router, &origin, Some(&id)).await;
    let wait = view["continuation_wait_seconds"].as_u64().unwrap();
    assert!(wait > 0);
    assert_eq!(routes(&view), ["grant"]);
    if action == "start-code" {
        let (code, refused) = post(&router, &origin, &id, "continue").await;
        assert_eq!(
            routes(&status(&router, &origin, Some(&id)).await),
            ["grant"],
            "early poll reached the AS"
        );
        assert_local_wait(code, &refused);
    }
    let (early, refused) = post(&router, &origin, &id, "revoke-grant").await;
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(routes(&view), ["grant"], "early revocation reached the AS");
    assert_local_wait(early, &refused);
    tokio::time::sleep(Duration::from_secs(wait)).await;
    let (code, revoked) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(revoked["state"], "grant_revoked");
    assert_eq!(routes(&revoked), ["grant", "continue"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_revocation_reports_the_new_wait_and_allows_a_retry() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    extend_server_wait(&app);
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;

    let (code, refused) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    let outcome = &view["trace"]["attempts"][1]["outcome"];
    assert_eq!(outcome["body"]["error"], "too_fast", "{view}");
    assert!(refused["error"].as_str().unwrap().contains("too_fast"));
    assert_eq!(view["state"], "pending");
    assert_eq!(view["continuation_open"], true);
    let wait = view["continuation_wait_seconds"].as_u64().unwrap();
    assert!(wait > 0, "the AS offered a new wait after too_fast");

    tokio::time::sleep(Duration::from_secs(wait)).await;
    let (code, revoked) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "grant_revoked");
    assert_eq!(revoked["continuation_open"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_revocation_without_a_new_continuation_closes_it() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let id = start(&router, &origin).await;
    let grant = only_grant(&app);
    app.storage.remove(grant.id, grant.revision).unwrap();
    tokio::time::sleep(Duration::from_secs(announced_wait(&app, &id).await)).await;

    let (code, refused) = post(&router, &origin, &id, "revoke-grant").await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{refused}");
    let view = status(&router, &origin, Some(&id)).await;
    let outcome = &view["trace"]["attempts"][1]["outcome"];
    assert_eq!(outcome["body"]["error"], "invalid_continuation", "{view}");
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("invalid_continuation")
    );
    assert_eq!(view["continuation_open"], false);
    assert_eq!(view["continuation_wait_seconds"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_sessions_record_their_own_exchanges_and_no_secret() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;

    // Two browsers, their steps interleaved.
    let (a, b) = (start(&router, &origin).await, start(&router, &origin).await);
    let mut handles = Vec::new();
    for id in [&a, &b] {
        let view = dispatch(&app, id.clone(), "status".into()).await.unwrap();
        handles.push(
            view["interaction_uri"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned(),
        );
        let finish = dispatch(&app, id.clone(), "approve".into()).await.unwrap();
        dispatch(
            &app,
            id.clone(),
            format!("callback:{}", finish["redirect"].as_str().unwrap()),
        )
        .await
        .unwrap();
    }
    // Each session waits for its own continuation: B started after A, and
    // its wait may end a second later.
    for id in [&a, &b] {
        tokio::time::sleep(Duration::from_secs(announced_wait(&app, id).await)).await;
        let view = dispatch(&app, id.clone(), "continue".into()).await.unwrap();
        assert_eq!(view["token_present"], true, "{view}");
    }
    dispatch(&app, a.clone(), "read".into()).await.unwrap();
    dispatch(&app, a.clone(), "rotate".into()).await.unwrap();
    dispatch(&app, b.clone(), "read-archive".into())
        .await
        .unwrap();

    let view_a = dispatch(&app, a.clone(), "status".into()).await.unwrap();
    let view_b = dispatch(&app, b.clone(), "status".into()).await.unwrap();
    assert_eq!(
        routes(&view_a),
        ["grant", "continue", "folder", "token_management"]
    );
    assert_eq!(routes(&view_b), ["grant", "continue", "archive"]);
    assert_eq!(view_a["trace"]["dropped"], 0);

    // Every secret the exchanges carried: tokens and their management
    // credentials, continuation tokens, nonces, interaction handles and
    // references.
    let mut secrets = handles;
    let ids: Vec<_> = app
        .storage
        .lock()
        .unwrap()
        .continuation_deadlines
        .keys()
        .copied()
        .collect();
    for id in ids {
        let snapshot = app.storage.lookup(GrantSelector::Id(id)).unwrap().unwrap();
        let record = &snapshot.aggregate.record;
        secrets.extend(record.continuation_token.clone());
        secrets.extend(record.as_nonce.clone());
        secrets.extend(record.interact_handle.clone());
        for (key, token) in &snapshot.aggregate.tokens {
            secrets.push(key.clone());
            secrets.push(token.token.value.as_str().to_owned());
            if let Some(manage) = &token.token.manage {
                secrets.push(manage.access_token.value.as_str().to_owned());
            }
        }
    }
    for consent in app.decisions.lock().unwrap().grants.values() {
        secrets.extend(consent.interaction_reference.clone());
    }
    assert!(secrets.len() >= 8, "the test found the secrets it checks");
    for view in [&view_a, &view_b] {
        let trace = view["trace"].to_string();
        for secret in &secrets {
            assert!(
                !trace.contains(secret.as_str()),
                "a secret reached the record"
            );
        }
    }
}

/// Over HTTP, each cookie reads its own session's record and nothing else; no
/// cookie, or an unknown one, reads none; and a session that expired while
/// the worker waited serves nothing, whatever the cookie.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_is_read_by_its_own_cookie_until_the_session_expires() {
    let lifetime = Duration::from_secs(3);
    let (_, router, origin) = lab(lifetime).await;
    // Two scenarios whose first requests differ: one token, then two labelled ones.
    let a = start(&router, &origin).await;
    let b = start_with(&router, &origin, "start-multiple").await;
    let labels = |view: &Value| {
        view["trace"]["attempts"][0]["request"]["body"]["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|token| token["label"].clone())
            .collect::<Vec<_>>()
    };
    let view_a = status(&router, &origin, Some(&a)).await;
    let view_b = status(&router, &origin, Some(&b)).await;
    assert_eq!(routes(&view_a), ["grant"]);
    assert_eq!(routes(&view_b), ["grant"]);
    assert_eq!(labels(&view_a), [Value::Null]);
    assert_eq!(labels(&view_b), [json!("documents"), json!("reports")]);
    // A well-formed identity that names no session.
    let unknown = "unknownunknownunknown1";
    let mut headers = HeaderMap::new();
    headers.insert("cookie", format!("gnap_demo={unknown}").parse().unwrap());
    assert_eq!(
        session_cookie(&headers).as_deref(),
        Some(unknown),
        "the cookie is well formed"
    );
    for cookie in [None, Some(unknown)] {
        let view = status(&router, &origin, cookie).await;
        assert!(view.get("trace").is_none_or(Value::is_null), "{view}");
    }
    // The worker now waits for its next command; the sessions expire meanwhile.
    tokio::time::sleep(lifetime + Duration::from_secs(1)).await;
    for cookie in [&a, &b] {
        let view = status(&router, &origin, Some(cookie)).await;
        assert!(view.get("trace").is_none_or(Value::is_null), "{view}");
    }
}
