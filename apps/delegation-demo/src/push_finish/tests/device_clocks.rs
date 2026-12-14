use super::*;
use crate::trace_session_tests::{routes, start_with, status, timed_lab};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

// The loopback fixture exercises consent and callback delivery only. The
// synthetic issuer never sends an assertion or receives a network request.
fn enable_identity(app: &App) {
    let identity = identity::Identity::generate("https://demo.example", &app.signer).unwrap();
    app.decisions.lock().unwrap().identity = identity;
}

async fn start_device(app: &App, router: &Router, action: &str) -> (String, String) {
    let id = start_with(router, &app.origin, action).await;
    let view = status(router, &app.origin, Some(&id)).await;
    assert_eq!(view["state"], "awaiting_push");
    assert_eq!(view["identity_requested"], true);
    assert!((1..=CALLBACK_WINDOW.as_secs()).contains(&view["code_expires_in"].as_u64().unwrap()));
    let code = match action {
        "start-push-code" => &view["user_code_uri"]["code"],
        "start-push-user-code" => &view["user_code"],
        _ => unreachable!(),
    };
    (id, code.as_str().unwrap().to_owned())
}

fn hold_device_push(app: &App, code: &str) -> Notification {
    let handle = app.server.resolve_user_code(code, now()).unwrap();
    let grant = app
        .storage
        .lookup(GrantSelector::Interaction(&handle))
        .unwrap()
        .unwrap();
    let mut choices = app.decisions.lock().unwrap();
    complete_device(
        app,
        grant.id,
        &grant.aggregate.record.request,
        &handle,
        &mut choices,
    )
    .unwrap();
    choices
        .push
        .slots
        .values_mut()
        .find(|s| s.grant == Some(grant.id))
        .unwrap()
        .outbox
        .take()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_push_obeys_the_sdk_deadline_while_registration_is_fresh() {
    let clock = Arc::new(AtomicU64::new(now()));
    let worker_clock = clock.clone();
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, move || {
        worker_clock.load(Ordering::SeqCst)
    })
    .await;
    enable_identity(&app);
    for action in ["start-push-code", "start-push-user-code"] {
        for (elapsed, expected, state) in [
            (299, StatusCode::NO_CONTENT, "ready"),
            (300, StatusCode::BAD_REQUEST, "awaiting_push"),
        ] {
            let started = now() - 10;
            clock.store(started, Ordering::SeqCst);
            let (id, code) = start_device(&app, &router, action).await;
            let job = hold_device_push(&app, &code);
            clock.store(started + elapsed, Ordering::SeqCst);
            let request = Request::builder()
                .method("POST")
                .uri(job.uri.strip_prefix(&origin).unwrap())
                .header("host", origin.strip_prefix("http://").unwrap())
                .header("content-type", "application/json")
                .body(axum::body::Body::from(job.body))
                .unwrap();
            let reply = router.clone().oneshot(request).await.unwrap();
            let view = status(&router, &origin, Some(&id)).await;
            assert_eq!(view["push_finish"]["expired"], false);
            assert_eq!(routes(&view), ["grant"]);
            assert_eq!(view["user_code"], Value::Null);
            assert_eq!(view["user_code_uri"], Value::Null);
            assert_eq!(view["interaction_uri"], Value::Null);
            assert_eq!(reply.status(), expected, "{action} after {elapsed} seconds");
            assert_eq!(view["state"], state);
            assert_eq!(view["push_finish"]["received"], elapsed == 299);
        }
    }
}

async fn owner_post(
    router: &Router,
    origin: &str,
    cookie: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", origin.strip_prefix("http://").unwrap())
        .header("origin", origin)
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let reply = router.clone().oneshot(request).await.unwrap();
    let status = reply.status();
    let body = axum::body::to_bytes(reply.into_body(), 16384)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn lookup_code(router: &Router, origin: &str, code: &str) -> (String, Value) {
    let entry = Request::builder()
        .uri("/code")
        .header("host", origin.strip_prefix("http://").unwrap())
        .body(axum::body::Body::empty())
        .unwrap();
    let reply = router.clone().oneshot(entry).await.unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    let cookie = reply.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let page = axum::body::to_bytes(reply.into_body(), 16384)
        .await
        .unwrap();
    let ticket = std::str::from_utf8(&page)
        .unwrap()
        .split_once("data-ticket=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let (status, offer) = owner_post(
        router,
        origin,
        &cookie,
        "/code/lookup",
        json!({"ticket":ticket, "code":code}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!offer["rights"].as_array().unwrap().is_empty());
    (cookie, offer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_must_match_the_identity_disclosure_in_the_code_offer() {
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, now).await;
    enable_identity(&app);
    // Observe enqueueing without starting a background delivery.
    app.push_outbound.close();
    for (action, wrong, valid) in [
        ("start-push-code", "allow", "allow-sky"),
        ("start-push-user-code", "allow", "allow-river"),
        ("start-code", "allow-sky", "allow"),
        ("start-code", "allow-river", "allow"),
    ] {
        let push = matches!(action, "start-push-code" | "start-push-user-code");
        let id = start_with(&router, &origin, action).await;
        let view = status(&router, &origin, Some(&id)).await;
        let code = match action {
            "start-push-user-code" => &view["user_code"],
            _ => &view["user_code_uri"]["code"],
        }
        .as_str()
        .unwrap();
        let handle = app.server.resolve_user_code(code, now()).unwrap();
        let grant = app
            .storage
            .lookup(GrantSelector::Interaction(&handle))
            .unwrap()
            .unwrap()
            .id;

        // After refusal, the same code must still resolve and accept a matching choice.
        for (choice, expected) in [(wrong, StatusCode::BAD_REQUEST), (valid, StatusCode::OK)] {
            assert_eq!(app.server.resolve_user_code(code, now()).unwrap(), handle);
            let (cookie, offer) = lookup_code(&router, &origin, code).await;
            assert_eq!(offer["identity"], push);
            let (status, result) = owner_post(
                &router,
                &origin,
                &cookie,
                "/code/consent",
                json!({"ticket":offer["ticket"],"choice":choice}),
            )
            .await;
            assert_eq!(status, expected, "{action} with {choice}");
            assert_eq!(result["remaining"], 3);
            let approved = choice == valid;
            assert_eq!(result.get("complete") == Some(&Value::Bool(true)), approved);
            let choices = app.decisions.lock().unwrap();
            assert_eq!(choices.grants.contains_key(&grant), approved);
            if approved && push {
                assert!(
                    matches!(
                        (choice, choices.grants[&grant].owner),
                        ("allow-river", identity::Owner::River)
                            | ("allow-sky", identity::Owner::Sky)
                    ),
                    "{action} with {choice} recorded the wrong owner"
                );
            }
            let slot = choices.push.slots.values().find(|s| s.client == id);
            assert_eq!(slot.is_some(), push);
            if let Some(slot) = slot {
                assert_eq!(slot.grant, Some(grant));
                assert_eq!(slot.registration.status.lock().unwrap().queued, approved);
                assert!(slot.outbox.is_none());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_push_registration_blocks_code_lookup_and_consent() {
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, now).await;
    enable_identity(&app);
    for action in ["start-push-user-code", "start-push-code"] {
        let (id, code) = start_device(&app, &router, action).await;
        let handle = app.server.resolve_user_code(&code, now()).unwrap();
        let (cookie, offer) = lookup_code(&router, &origin, &code).await;
        assert_eq!(offer["identity"], true);

        let registration = app
            .decisions
            .lock()
            .unwrap()
            .push
            .slots
            .values()
            .find(|slot| slot.client == id)
            .unwrap()
            .registration
            .clone();
        let elapsed = Duration::from_secs(200);
        registration.status.lock().unwrap().created = Instant::now() - elapsed;
        let aging = crate::trace_session_tests::status(&router, &origin, Some(&id)).await;
        assert!(
            (1..=(CALLBACK_WINDOW - elapsed).as_secs())
                .contains(&aging["code_expires_in"].as_u64().unwrap())
        );

        // The AS code is still live. Only the push registration expires
        // between the owner seeing the offer and submitting a decision.
        registration.status.lock().unwrap().created = Instant::now() - CALLBACK_WINDOW;
        let expired = crate::trace_session_tests::status(&router, &origin, Some(&id)).await;
        assert_eq!(expired["push_finish"]["expired"], true);
        assert_eq!(expired["user_code"], Value::Null);
        assert_eq!(expired["user_code_uri"], Value::Null);
        assert_eq!(expired["interaction_uri"], Value::Null);
        let mut ticket = offer["ticket"].clone();
        for (path, mut input, remaining) in [
            ("/code/consent", json!({"choice":"allow-river"}), 3),
            ("/code/lookup", json!({"code":code}), 2),
        ] {
            assert_eq!(app.server.resolve_user_code(&code, now()).unwrap(), handle);
            input["ticket"] = ticket.clone();
            let (status, result) = owner_post(&router, &origin, &cookie, path, input).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{action} on {path} after push expiry"
            );
            assert!(result["ticket"].is_string());
            assert_ne!(result["ticket"], ticket);
            ticket = result["ticket"].clone();
            assert_eq!(
                result,
                json!({
                    "error":"The code or request is unavailable. Check the first screen and try again.",
                    "ticket":ticket, "remaining":remaining
                })
            );
        }
        assert_eq!(app.server.resolve_user_code(&code, now()).unwrap(), handle);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_code_receiver_opens_only_after_consent() {
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, now).await;
    enable_identity(&app);
    let (id, code) = start_device(&app, &router, "start-push-code").await;
    let uri = app
        .decisions
        .lock()
        .unwrap()
        .push
        .slots
        .values()
        .find(|slot| slot.client == id)
        .unwrap()
        .registration
        .uri
        .clone();
    for expected in [StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST] {
        let request = Request::builder()
            .method("POST")
            .uri(uri.strip_prefix(&origin).unwrap())
            .header("host", origin.strip_prefix("http://").unwrap())
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{"))
            .unwrap();
        let reply = router.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status(), expected);
        let body = axum::body::to_bytes(reply.into_body(), MAX_CALLBACK_BODY)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error":"unknown_interaction"})
        );
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view["state"], "awaiting_push");
        assert_eq!(view["push_finish"]["received"], false);
        assert_eq!(routes(&view), ["grant"]);
        if expected == StatusCode::NOT_FOUND {
            assert_eq!(view["user_code_uri"]["code"], code);
            let held = hold_device_push(&app, &code);
            assert_eq!(held.uri, uri);
        } else {
            assert_eq!(view["user_code_uri"], Value::Null);
        }
    }
}
