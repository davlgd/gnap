//! Each first screen requests one code mode. A separate owner cookie and
//! rotating form ticket bind each decision to the request the owner saw.
use super::*;
use crate::trace_session_tests::{post, served_lab, start_with, status};
use gnap_as::UserCodeStore;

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

    async fn submit(
        &mut self,
        app: &App,
        path: &str,
        mut input: Value,
        expected: StatusCode,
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

async fn opposite_decisions(allow_plain: bool) {
    // Capture the actual offer before the SDK or the browser view can filter it.
    let (sent, offers) = mpsc::channel();
    let (app, router, _, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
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
    })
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
    for (screen, allow) in [(&plain, allow_plain), (&uri, !allow_plain)] {
        let view = status(&router, &app.origin, Some(&screen.session)).await;
        tokio::time::sleep(Duration::from_secs(
            view["continuation_wait_seconds"].as_u64().unwrap(),
        ))
        .await;
        let (http, result) = post(&router, &app.origin, &screen.session, "continue").await;
        assert_eq!(http, StatusCode::OK);
        assert_eq!(result["state"], if allow { "approved" } else { "denied" });
        assert_eq!(result["token_present"], allow);
        assert_closed_offer(&result);
        assert_closed_offer(&status(&router, &app.origin, Some(&screen.session)).await);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_code_and_exhausted_owner_leave_the_other_form_usable() {
    let (app, router, _) = crate::trace_session_tests::lab(SESSION_LIFETIME).await;
    let expired = start(&app, &router, "start-user-code").await;
    let live = start(&app, &router, "start-code").await;
    let mut first = Browser::open(&expired.entry).await;
    let mut second = Browser::open(&live.entry).await;
    first.lookup(&app, &expired).await;
    second.lookup(&app, &live).await;

    // Expire the interaction while its owner reads the displayed rights.
    let snapshot = app
        .storage
        .lookup(GrantSelector::Id(expired.grant))
        .unwrap()
        .unwrap();
    let mut grant = snapshot.aggregate;
    grant.record.interact_expires_at = Some(now());
    app.storage
        .compare_exchange(snapshot.id, snapshot.revision, grant)
        .unwrap();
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
        .submit(
            &app,
            "lookup",
            json!({"code":live.code}),
            StatusCode::TOO_MANY_REQUESTS,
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

fn assert_closed_offer(view: &Value) {
    for name in ["user_code", "user_code_uri", "interaction_uri"] {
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
