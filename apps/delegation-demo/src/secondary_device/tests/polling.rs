//! Each first screen requests one code mode. A separate owner cookie and
//! rotating form ticket bind each decision to the request the owner saw.
use super::*;
use crate::trace_session_tests::{post, served_lab, start_with, status};
use gnap_as::UserCodeStore;
use std::sync::atomic::{AtomicU64, Ordering};

struct Screen {
    session: String,
    grant: GrantId,
    code: String,
    entry: String,
}

async fn start(app: &App, router: &Router, action: &str) -> Screen {
    let origin = &app.origin;
    let session = start_with(router, origin, action).await;
    let view = status(router, origin, Some(&session)).await;
    assert_eq!(view["state"], "pending");
    assert_eq!(view["interaction_uri"], Value::Null);
    let known = format!("{origin}/code");
    let (mode, code, entry) = match action {
        "start-user-code" => {
            assert!(view["user_code_uri"].is_null());
            ("user_code", &view["user_code"], known)
        }
        "start-code" => {
            assert!(view["user_code"].is_null());
            let pair = &view["user_code_uri"];
            assert_eq!(pair["uri"], known);
            (
                "user_code_uri",
                &pair["code"],
                pair["uri"].as_str().unwrap().to_owned(),
            )
        }
        _ => unreachable!(),
    };
    let code = code.as_str().unwrap().to_owned();
    assert_eq!(code.len(), 8);
    assert_eq!(gnap_as::normalize_user_code(&code).as_ref(), Some(&code));
    let grant = app.storage.lookup_user_code(&code).unwrap().unwrap();
    let request = grant.aggregate.record.request;
    assert_eq!(request.client.as_reference(), Some(session.as_str()));
    assert_eq!(json!(request.interact), json!({"start":[mode]}));
    Screen {
        session,
        grant: grant.id,
        code,
        entry,
    }
}

struct Browser {
    http: reqwest::Client,
    cookie: String,
    ticket: String,
}

impl Browser {
    async fn open(entry: &str) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let response = http.get(entry).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert!(cookie.starts_with("gnap_owner="));
        let page = response.text().await.unwrap();
        assert!(page.contains(r#"action="/code/lookup""#));
        Self {
            http,
            cookie,
            ticket: ticket(&page).to_owned(),
        }
    }

    fn id(&self) -> &str {
        self.cookie.strip_prefix("gnap_owner=").unwrap()
    }

    async fn submit(&mut self, app: &App, path: &str, input: Value, expected: StatusCode) -> Value {
        self.submit_with_retry_after(app, path, input, expected, None)
            .await
    }

    async fn submit_with_retry_after(
        &mut self,
        app: &App,
        path: &str,
        mut input: Value,
        expected: StatusCode,
        retry_after: Option<&str>,
    ) -> Value {
        input["ticket"] = json!(self.ticket);
        let response = self
            .http
            .post(format!("{}/code/{path}", app.origin))
            .header("origin", &app.origin)
            .header("cookie", &self.cookie)
            .header("content-type", "application/json")
            .body(input.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert!(response.headers().get("location").is_none());
        let delays: Vec<_> = response
            .headers()
            .get_all("retry-after")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(delays, retry_after.as_slice(), "Retry-After for {path}");
        let reply: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
        if let Some(ticket) = reply["ticket"].as_str() {
            assert_ne!(ticket, self.ticket);
            self.ticket = ticket.to_owned();
        }
        if expected == StatusCode::BAD_REQUEST {
            assert!(reply["remaining"].is_u64());
            assert_eq!(
                reply,
                json!({"error":INVALID,"remaining":reply["remaining"],"ticket":self.ticket})
            );
        }
        reply
    }

    async fn lookup(&mut self, app: &App, screen: &Screen) {
        let code = screen.code.to_ascii_lowercase();
        let formatted = format!("{} - {}", &code[..4], &code[4..]);
        let reply = self
            .submit(app, "lookup", json!({"code":formatted}), StatusCode::OK)
            .await;
        assert_eq!(
            reply["rights"][0]["rights"],
            json!([ARCHIVE_READ, FOLDER_READ])
        );
    }

    async fn decide(&mut self, app: &App, allow: bool) {
        let choice = if allow { "allow" } else { "deny" };
        let reply = self
            .submit(app, "consent", json!({"choice":choice}), StatusCode::OK)
            .await;
        assert_eq!(reply["complete"], true);
    }
}

async fn after_wait(router: &Router, origin: &str, screen: &Screen, action: &str) -> Value {
    let view = status(router, origin, Some(&screen.session)).await;
    tokio::time::sleep(Duration::from_secs(
        view["continuation_wait_seconds"].as_u64().unwrap(),
    ))
    .await;
    let (http, result) = post(router, origin, &screen.session, action).await;
    assert_eq!(http, StatusCode::OK, "{action}: {}", result["error"]);
    result
}

async fn opposite_decisions(allow_plain: bool) {
    // Capture the actual offer before the SDK or the browser view can filter it.
    let (sent, offers) = mpsc::channel();
    let shifted = Arc::new(AtomicU64::default());
    let clock = shifted.clone();
    let (app, router, _, _) = served_lab(
        SESSION_LIFETIME,
        None,
        move || now() + clock.load(Ordering::SeqCst),
        |router| {
            router.layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let grant = request.uri().path() == "/gnap";
                    let sent = sent.clone();
                    async move {
                        let response = next.run(request).await;
                        if !grant {
                            return response;
                        }
                        let (parts, body) = response.into_parts();
                        let bytes = to_bytes(body, 65_536).await.unwrap();
                        let mut reply: Value = serde_json::from_slice(&bytes).unwrap();
                        sent.send(reply["interact"].take()).unwrap();
                        Response::from_parts(parts, Body::from(bytes))
                    }
                },
            ))
        },
    )
    .await;
    let plain = start(&app, &router, "start-user-code").await;
    let uri = start(&app, &router, "start-code").await;
    assert_ne!(plain.session, uri.session);
    assert_ne!(plain.code, uri.code);
    assert_ne!(plain.grant, uri.grant);
    assert_eq!(
        offers.try_recv().unwrap(),
        json!({"user_code":plain.code,"expires_in":600})
    );
    assert_eq!(
        offers.try_recv().unwrap(),
        json!({"user_code_uri":{"code":uri.code,"uri":uri.entry},"expires_in":600})
    );
    let mut first = Browser::open(&plain.entry).await;
    let mut second = Browser::open(&uri.entry).await;
    assert_ne!(first.cookie, second.cookie);
    first.lookup(&app, &plain).await;
    second.lookup(&app, &uri).await;
    // The displayed rights are identical. Check the grant behind each form.
    {
        let entries = app.code_entries.lock().unwrap();
        for (owner, screen) in [(&first, &plain), (&second, &uri)] {
            let pending = entries.owners[owner.id()].pending.as_ref().unwrap();
            assert_eq!(pending.id, screen.grant, "owner bound to the wrong grant");
        }
    }
    // A poll while the owner reads renews only the continuation.
    for action in ["approve", "deny"] {
        let (http, refused) = post(&router, &app.origin, &plain.session, action).await;
        assert_eq!(http, StatusCode::BAD_REQUEST);
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("separate resource-owner")
        );
    }
    let pending = after_wait(&router, &app.origin, &plain, "continue").await;
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["token_present"], false);
    assert_eq!(pending["user_code"], plain.code);
    assert!(pending["interaction_uri"].is_null());
    // A valid ticket from another owner cannot decide this form.
    std::mem::swap(&mut first.ticket, &mut second.ticket);
    let refused = first
        .submit(
            &app,
            "consent",
            json!({"choice":"allow"}),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(
        refused,
        json!({"error":"Invalid form ticket or content type. Reload the page."})
    );
    std::mem::swap(&mut first.ticket, &mut second.ticket);
    assert!(app.decisions.lock().unwrap().grants.is_empty());
    first.decide(&app, allow_plain).await;
    first
        .submit(
            &app,
            "lookup",
            json!({"code":plain.code}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    second.decide(&app, !allow_plain).await;
    second
        .submit(
            &app,
            "lookup",
            json!({"code":uri.code}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    for (screen, allow, field) in [
        (&plain, allow_plain, "/user_code"),
        (&uri, !allow_plain, "/user_code_uri/code"),
    ] {
        let view = status(&router, &app.origin, Some(&screen.session)).await;
        assert_eq!(view["state"], "pending");
        assert_eq!(
            view.pointer(field).unwrap(),
            &screen.code,
            "consent is known only after a poll"
        );
        let result = after_wait(&router, &app.origin, screen, "continue").await;
        assert_eq!(result["state"], if allow { "approved" } else { "denied" });
        assert_eq!(result["token_present"], allow);
        assert_closed_offer(&result);
        assert_closed_offer(&status(&router, &app.origin, Some(&screen.session)).await);
    }

    // Only the initial interaction uses a code. Expanding rights opens a
    // fresh redirect and the same bounded finish window as a redirect start.
    let approved = if allow_plain { &plain } else { &uri };
    let narrowed = after_wait(&router, &app.origin, approved, "downscope").await;
    assert_eq!(narrowed["state"], "approved");
    assert_eq!(narrowed["rights"], json!([FOLDER_READ]));
    let expanded = after_wait(&router, &app.origin, approved, "expand").await;
    assert_eq!(expanded["state"], "pending");
    assert_eq!(expanded["rights"], json!([FOLDER_READ]));
    assert!(expanded["interaction_uri"].is_string());
    assert!(
        expanded["redirect_finish_remaining_seconds"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(expanded["user_code"].is_null() && expanded["user_code_uri"].is_null());
    shifted.store(
        if allow_plain { 0 } else { FINISH_TIMEOUT.get() },
        Ordering::SeqCst,
    );
    let response =
        crate::finish_timeout_tests::approve_and_return(&router, &app.origin, &approved.session)
            .await;
    if allow_plain {
        assert_eq!(response, StatusCode::SEE_OTHER);
        let issued = after_wait(&router, &app.origin, approved, "continue").await;
        assert_eq!(issued["state"], "approved");
        assert_eq!(issued["rights"], json!([ARCHIVE_READ, FOLDER_READ]));
    } else {
        assert_eq!(
            response,
            StatusCode::BAD_REQUEST,
            "late redirect after a code start"
        );
        assert_eq!(
            status(&router, &app.origin, Some(&approved.session)).await["state"],
            "awaiting_callback"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_plain_code_and_deny_code_with_uri() {
    opposite_decisions(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_plain_code_and_allow_code_with_uri() {
    opposite_decisions(false).await;
}

const SHORT_LIFETIME: u64 = 5;

// Adjust only the selected mode. A long wait isolates local refusals from
// network latency and avoids relying on forty requests fitting in five seconds.
async fn timed_offer(mode: &'static str, lifetime: u64, wait: Option<u64>) -> (App, Router) {
    let (app, router, _, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        router.layer(axum::middleware::from_fn(
            move |request: Request, next: Next| async move {
                let initial = request.uri().path() == "/gnap";
                let response = next.run(request).await;
                if !initial {
                    return response;
                }
                let (mut parts, body) = response.into_parts();
                let bytes = to_bytes(body, 65_536).await.unwrap();
                let mut reply: Value = serde_json::from_slice(&bytes).unwrap();
                if reply["interact"].get(mode).is_some() {
                    reply["interact"]["expires_in"] = json!(lifetime);
                    if let Some(wait) = wait {
                        reply["continue"]["wait"] = json!(wait);
                    }
                }
                parts.headers.remove("content-length");
                Response::from_parts(parts, Body::from(reply.to_string()))
            },
        ))
    })
    .await;
    (app, router)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_polls_spend_the_action_budget_but_status_reads_do_not() {
    let (app, router) = timed_offer("user_code", 600, Some(120)).await;
    let screen = start(&app, &router, "start-user-code").await;
    let id = &screen.session;
    for attempt in 1..=40 {
        let view = status(&router, &app.origin, Some(id)).await;
        assert_eq!(view["actions_exhausted"], false, "before poll {attempt}");
        assert_eq!(view["continuation_open"], true);
        assert!(view["continuation_wait_seconds"].as_u64().unwrap() > 0);
        let (http, reply) = post(&router, &app.origin, id, "continue").await;
        assert_eq!(http, StatusCode::BAD_REQUEST);
        assert_eq!(reply["error"], WAIT_MESSAGE, "early poll {attempt}");
        assert_eq!(
            reply.get("actions_exhausted"),
            (attempt == 40).then_some(&Value::Bool(true))
        );
    }
    let last = status(&router, &app.origin, Some(id)).await;
    assert_eq!(last["actions_exhausted"], true);
    for action in ["continue", "revoke-grant"] {
        let (http, reply) = post(&router, &app.origin, id, action).await;
        assert_eq!(http, StatusCode::BAD_REQUEST);
        assert_eq!(
            reply["error"], "Demo limit: 40 actions per session",
            "{action}"
        );
        let view = status(&router, &app.origin, Some(id)).await;
        assert_eq!(reply["actions_exhausted"], true);
        assert_eq!(view["actions_exhausted"], true);
        assert_eq!(view["continuation_open"], true);
        assert_eq!(view["user_code"], screen.code);
        assert_eq!(crate::trace_session_tests::routes(&view), ["grant"]);
    }
}

fn expire_interaction(app: &App, screen: &Screen, completed: bool) {
    let snapshot = app
        .storage
        .lookup(GrantSelector::Id(screen.grant))
        .unwrap()
        .unwrap();
    let mut grant = snapshot.aggregate;
    assert_eq!(grant.record.interaction_completed, completed);
    assert!(grant.record.interact_expires_at.unwrap() > now());
    grant.record.interact_expires_at = Some(now() - 1);
    app.storage
        .compare_exchange(snapshot.id, snapshot.revision, grant)
        .unwrap();
}

async fn wait_for_code_expiry(app: &App, router: &Router, screen: &Screen) {
    let view = status(router, &app.origin, Some(&screen.session)).await;
    let remaining = view["code_expires_in"].as_u64().unwrap();
    assert!(remaining <= SHORT_LIFETIME);
    tokio::time::sleep(Duration::from_secs(remaining)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_before_code_expiry_can_be_collected_afterwards() {
    let (app, router) = timed_offer("user_code_uri", SHORT_LIFETIME, None).await;
    let screen = start(&app, &router, "start-code").await;
    let mut owner = Browser::open(&screen.entry).await;
    owner.lookup(&app, &screen).await;
    owner.decide(&app, true).await;
    wait_for_code_expiry(&app, &router, &screen).await;
    expire_interaction(&app, &screen, true);
    let view = status(&router, &app.origin, Some(&screen.session)).await;
    assert_eq!(view["state"], "code_expired");
    assert_eq!(view["continuation_open"], true);
    assert_closed_offer(&view);
    let result = after_wait(&router, &app.origin, &screen, "continue").await;
    assert_eq!(result["state"], "approved");
    assert_eq!(result["token_present"], true);
    assert_closed_offer(&result);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_code_and_exhausted_owner_leave_the_other_form_usable() {
    let (app, router) = timed_offer("user_code", SHORT_LIFETIME, None).await;
    let expired = start(&app, &router, "start-user-code").await;
    let live = start(&app, &router, "start-code").await;
    let mut first = Browser::open(&expired.entry).await;
    let mut second = Browser::open(&live.entry).await;
    first.lookup(&app, &expired).await;
    second.lookup(&app, &live).await;

    // Expire the interaction while its owner reads the displayed rights.
    expire_interaction(&app, &expired, false);
    first
        .submit(
            &app,
            "consent",
            json!({"choice":"allow"}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    first
        .submit(
            &app,
            "lookup",
            json!({"code":expired.code}),
            StatusCode::BAD_REQUEST,
        )
        .await;
    wait_for_code_expiry(&app, &router, &expired).await;
    let view = status(&router, &app.origin, Some(&expired.session)).await;
    assert_eq!(view["state"], "code_expired");
    assert_eq!(view["code_expires_in"], 0);
    assert_closed_offer(&view);
    let polled = after_wait(&router, &app.origin, &expired, "continue").await;
    assert_eq!(polled["state"], "code_expired");
    assert_closed_offer(&polled);
    let (http, refused) = post(&router, &app.origin, &expired.session, "approve").await;
    assert_eq!(http, StatusCode::BAD_REQUEST);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("separate resource-owner")
    );
    // Two more bad entries exhaust this owner's five attempts. A valid
    // code for a different request then meets only the local limit.
    for remaining in [1, 0] {
        let reply = first
            .submit(
                &app,
                "lookup",
                json!({"code":"bad"}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        assert_eq!(reply["remaining"], remaining);
    }
    let reply = first
        .submit(
            &app,
            "lookup",
            json!({"code":live.code}),
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    assert_eq!(
        reply,
        json!({"error":"This owner's five attempts are exhausted. Wait for the session to expire."})
    );
    assert!(app.decisions.lock().unwrap().grants.is_empty());
    second.decide(&app, true).await;
    assert!(
        app.decisions
            .lock()
            .unwrap()
            .grants
            .contains_key(&live.grant)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_limit_blocks_a_valid_code_until_the_window_reopens() {
    let (app, router, _) = crate::trace_session_tests::lab(SESSION_LIFETIME).await;
    let live = start(&app, &router, "start-user-code").await;
    let mut owner = Browser::open(&live.entry).await;
    // Use real forms and count the last admitted attempt as well as the first refused one.
    for _ in 0..12 {
        let mut other = Browser::open(&live.entry).await;
        for _ in 0..5 {
            other
                .submit(
                    &app,
                    "lookup",
                    json!({"code":"bad"}),
                    StatusCode::BAD_REQUEST,
                )
                .await;
        }
    }
    let reply = owner
        .submit_with_retry_after(
            &app,
            "lookup",
            json!({"code":live.code}),
            StatusCode::TOO_MANY_REQUESTS,
            Some("60"),
        )
        .await;
    assert_eq!(
        reply,
        json!({"error":"The shared attempt budget is exhausted. Wait one minute."})
    );
    {
        let mut entries = app.code_entries.lock().unwrap();
        assert_eq!(entries.attempts.len(), 60);
        assert_eq!(entries.owners[owner.id()].attempts, 0);
        for at in &mut entries.attempts {
            *at -= Duration::from_secs(60);
        }
    }
    owner.lookup(&app, &live).await;
    owner.decide(&app, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_limit_keeps_the_fifth_attempt_for_the_pending_decision() {
    let (app, router, _) = crate::trace_session_tests::lab(SESSION_LIFETIME).await;
    let live = start(&app, &router, "start-code").await;
    let mut owner = Browser::open(&live.entry).await;
    for remaining in [4, 3, 2] {
        let reply = owner
            .submit(
                &app,
                "lookup",
                json!({"code":"bad"}),
                StatusCode::BAD_REQUEST,
            )
            .await;
        assert_eq!(reply["remaining"], remaining);
    }
    owner.lookup(&app, &live).await;
    let ticket = owner.ticket.clone();
    {
        let mut entries = app.code_entries.lock().unwrap();
        assert_eq!(entries.attempts.len(), 4);
        entries.attempts.resize(GLOBAL_ATTEMPTS, Instant::now());
    }
    let reply = owner
        .submit_with_retry_after(
            &app,
            "consent",
            json!({"choice":"allow"}),
            StatusCode::TOO_MANY_REQUESTS,
            Some("60"),
        )
        .await;
    assert_eq!(
        reply,
        json!({"error":"The shared attempt budget is exhausted. Wait one minute."})
    );
    assert!(app.decisions.lock().unwrap().grants.is_empty());
    {
        let mut entries = app.code_entries.lock().unwrap();
        let form = &entries.owners[owner.id()];
        assert_eq!(form.attempts, 4);
        assert_eq!(form.ticket, ticket);
        assert!(form.pending.is_some());
        for at in &mut entries.attempts {
            *at -= Duration::from_secs(60);
        }
    }
    // The owner can still change their mind. The refused choice never ran.
    let result = owner
        .submit(&app, "consent", json!({"choice":"deny"}), StatusCode::OK)
        .await;
    assert_eq!(result["complete"], true);
    assert_eq!(result["remaining"], 0);
    let view = after_wait(&router, &app.origin, &live, "continue").await;
    assert_eq!(view["state"], "denied");
    assert_eq!(view["token_present"], false);
}

fn assert_closed_offer(view: &Value) {
    for name in [
        "user_code",
        "user_code_uri",
        "interaction_uri",
        "redirect_finish_remaining_seconds",
    ] {
        assert_eq!(view.get(name), Some(&Value::Null), "stale {name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_revocation_clears_both_code_offers() {
    let (app, router, _) = crate::trace_session_tests::lab(SESSION_LIFETIME).await;
    let plain = start(&app, &router, "start-user-code").await;
    let uri = start(&app, &router, "start-code").await;
    for screen in [plain, uri] {
        let view = status(&router, &app.origin, Some(&screen.session)).await;
        tokio::time::sleep(Duration::from_secs(
            view["continuation_wait_seconds"].as_u64().unwrap(),
        ))
        .await;
        let (http, result) = post(&router, &app.origin, &screen.session, "revoke-grant").await;
        assert_eq!(http, StatusCode::OK);
        assert_eq!(result["state"], "grant_revoked");
        assert_closed_offer(&result);
        assert_closed_offer(&status(&router, &app.origin, Some(&screen.session)).await);
        assert!(app.server.resolve_user_code(&screen.code, now()).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_revocation_then_terminal_refusal_hides_the_code() {
    check_lost_revocation("start-code").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_revocation_then_terminal_refusal_hides_the_redirect() {
    check_lost_revocation("start").await;
}

async fn check_lost_revocation(action: &str) {
    // Drop the successful DELETE reply, but pass the AS refusal on retry.
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        router.layer(axum::middleware::from_fn(
            |request: Request, next: Next| async move {
                let delete =
                    request.method() == Method::DELETE && request.uri().path() == "/continue";
                let response = next.run(request).await;
                if delete && response.status() == StatusCode::NO_CONTENT {
                    StatusCode::BAD_GATEWAY.into_response()
                } else {
                    response
                }
            },
        ))
    })
    .await;
    let session = start_with(&router, &origin, action).await;
    let id = &session;
    let view = status(&router, &origin, Some(id)).await;
    assert_eq!(view["state"], "pending");
    assert_eq!(view["continuation_open"], true);
    let handle = if action == "start" {
        view["interaction_uri"]
            .as_str()
            .unwrap()
            .strip_prefix(&format!("{origin}/interact/"))
            .unwrap()
            .to_owned()
    } else {
        let code = view["user_code_uri"]["code"].as_str().unwrap();
        app.server.resolve_user_code(code, now()).unwrap()
    };
    let grant = app
        .storage
        .lookup(GrantSelector::Interaction(&handle))
        .unwrap()
        .unwrap()
        .id;
    tokio::time::sleep(Duration::from_secs(
        view["continuation_wait_seconds"].as_u64().unwrap(),
    ))
    .await;
    let (http, lost) = post(&router, &origin, id, "revoke-grant").await;
    assert_eq!(http, StatusCode::BAD_REQUEST);
    assert!(lost["error"].as_str().unwrap().contains("not confirmed"));
    assert!(
        app.storage
            .lookup(GrantSelector::Id(grant))
            .unwrap()
            .is_none()
    );
    let (http, retry) = post(&router, &origin, id, "revoke-grant").await;
    assert_eq!(http, StatusCode::BAD_REQUEST);
    assert!(
        retry["error"]
            .as_str()
            .unwrap()
            .contains("invalid_continuation")
    );
    let view = status(&router, &origin, Some(id)).await;
    assert_eq!(view["continuation_open"], false);
    assert_closed_offer(&view);
    if action == "start" {
        return;
    }
    assert_eq!(view["state"], "code_closed");
    let (http, refused) = post(&router, &origin, id, "deny").await;
    assert_eq!(http, StatusCode::BAD_REQUEST);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("separate resource-owner")
    );
}
