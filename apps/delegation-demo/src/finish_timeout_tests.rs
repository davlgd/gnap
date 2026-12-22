//! The route tests shift the client clock when start or PATCH opens the window
//! and again at callback acceptance. They respect the AS's actual continuation
//! waits without sleeping five minutes for the finish deadline.
use super::*;
use crate::trace_session_tests::{post, routes, served_lab, start, start_with, status, timed_lab};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_client_policy_refuses_late_finish_before_the_as_window_ends() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = tests::test_app_at(&origin);
    let router = application_router(app.clone(), CanonicalOrigin::parse(&origin).unwrap());
    let serving = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let outcome = tokio::task::spawn_blocking(move || scenario(app, origin)).await;
    serving.abort();
    let _ = serving.await;
    outcome.unwrap();
}

fn scenario(app: App, origin: String) {
    let network = Network::new(origin.clone(), reqwest::Client::builder());
    let references = app.bootstrap.get().unwrap().as_ref().unwrap();
    for offset in [FINISH_TIMEOUT.get() - 1, FINISH_TIMEOUT.get()] {
        // Use exactly the constructor used by the browser's command worker.
        let mut client = client_session(
            crate::trace::Recording::new(
                &network,
                origin.clone(),
                crate::trace::SharedTrace::default(),
            ),
            crate::lab::LabSigner::Shared(app.signer.as_ref()),
            &origin,
        );
        let request: GrantRequest = serde_json::from_value(json!({
            "client":"test-client", "access_token":{"access":[references.both]},
            "interact":{"start":["redirect"],"finish":{"method":"redirect","uri":format!("{origin}/callback"),"nonce":fresh_nonce().unwrap()}}
        })).unwrap();
        let started = now();
        let pending = client.start(&request, started).unwrap();
        let interaction = pending.response().interact.as_ref().unwrap();
        assert!(interaction.expires_in.unwrap() > FINISH_TIMEOUT.get());
        let handle = interaction
            .redirect
            .as_ref()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap();
        let snapshot = app
            .storage
            .lookup(GrantSelector::Interaction(handle))
            .unwrap()
            .unwrap();
        // Consent is completed by the application's real policy/storage path;
        // this test does not drive the browser's /callback HTTP handler.
        let callback = consent_finish(
            &app.server,
            &app.storage,
            &app.decisions,
            "test-client",
            snapshot.id,
            handle,
            true,
        )
        .unwrap();
        let result = client.accept_redirect(&callback, started + offset);
        if offset < FINISH_TIMEOUT.get() {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("client-configured"));
            assert!(client.continuation().is_some());
            assert!(client.continue_grant(started + offset).is_err());
            // A local refusal is not a remote grant deletion.
            assert!(
                app.storage
                    .lookup(GrantSelector::Id(snapshot.id))
                    .unwrap()
                    .is_some()
            );
        }
    }
}

pub(super) async fn approve_and_return(router: &Router, origin: &str, id: &str) -> StatusCode {
    let (code, response) = post(router, origin, id, "approve").await;
    assert_eq!(code, StatusCode::OK);
    let path = response["redirect"]
        .as_str()
        .unwrap()
        .strip_prefix(origin)
        .unwrap();
    let request = Request::builder()
        .uri(path)
        .header("host", origin.strip_prefix("http://").unwrap())
        .header("cookie", format!("gnap_demo={id}"))
        .body(axum::body::Body::empty())
        .unwrap();
    router.clone().oneshot(request).await.unwrap().status()
}

const REDIRECT: &str = "redirect_finish_remaining_seconds";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_redirect_decisions_show_the_client_finish_window() {
    let at = now();
    let (app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, move || at).await;
    app.decisions.lock().unwrap().identity =
        identity::Identity::generate("https://demo.example", &app.signer).unwrap();
    for action in [
        "start-multiple",
        "start-identity",
        "start-push",
        "start-code",
        "start-user-code",
        "start-push-code",
        "start-push-user-code",
    ] {
        let id = start_with(&router, &origin, action).await;
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view["continuation_open"], true);
        if matches!(action, "start-multiple" | "start-identity") {
            assert_eq!(view[REDIRECT], 300, "{action}");
        } else {
            assert_eq!(view.get(REDIRECT), Some(&Value::Null), "{action}");
            if action.contains("push") {
                assert_eq!(view["push_finish"]["expired"], false);
            }
            if action.ends_with("code") {
                assert!(view["code_expires_in"].as_u64().unwrap() > 0);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shorter_redirect_offer_counts_time_in_transit_and_refuses_clock_reversal() {
    let at = now();
    let clock = Arc::new(AtomicU64::new(at));
    let client = clock.clone();
    let transit = clock.clone();
    let (_, router, origin, _) = served_lab(
        SESSION_LIFETIME,
        None,
        move || client.load(Ordering::SeqCst),
        |router| {
            router.layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let transit = transit.clone();
                    async move {
                        let grant = request.uri().path() == "/gnap";
                        let response = next.run(request).await;
                        if !grant {
                            return response;
                        }
                        let (mut parts, body) = response.into_parts();
                        let bytes = axum::body::to_bytes(body, MAX_LAB_RESPONSE).await.unwrap();
                        let mut reply: Value = serde_json::from_slice(&bytes).unwrap();
                        assert!(reply["interact"]["redirect"].is_string());
                        reply["interact"]["expires_in"] = json!(7);
                        transit.store(at + 2, Ordering::SeqCst);
                        parts.headers.remove("content-length");
                        Response::from_parts(parts, axum::body::Body::from(reply.to_string()))
                    }
                },
            ))
        },
    )
    .await;
    let id = start(&router, &origin).await;
    let view = status(&router, &origin, Some(&id)).await;
    assert_eq!(view[REDIRECT], 5);
    for (time, left) in [(at - 1, 0), (at + 6, 1), (at + 7, 0)] {
        clock.store(time, Ordering::SeqCst);
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view[REDIRECT], left);
    }
    assert_eq!(
        approve_and_return(&router, &origin, &id).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn callback_route_enforces_the_finish_deadline_before_continuation() {
    let clock = Arc::new(AtomicU64::new(now()));
    let worker_clock = clock.clone();
    let (_app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, move || {
        worker_clock.load(Ordering::SeqCst)
    })
    .await;
    for (offset, expected, state) in [
        (299, StatusCode::SEE_OTHER, "ready"),
        (300, StatusCode::BAD_REQUEST, "awaiting_callback"),
    ] {
        // A start on the system clock would accept the callback at 300.
        let started = now() - 10;
        clock.store(started, Ordering::SeqCst);
        let id = start(&router, &origin).await;
        let initial = status(&router, &origin, Some(&id)).await;
        assert_eq!(initial[REDIRECT], 300);
        clock.store(started + offset, Ordering::SeqCst);
        let pending = status(&router, &origin, Some(&id)).await;
        assert_eq!(pending[REDIRECT], 300 - offset);
        let reply = approve_and_return(&router, &origin, &id).await;
        assert_eq!(reply, expected, "finish after {offset} seconds");
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view["state"], state);
        assert_eq!(view.get(REDIRECT), Some(&Value::Null));
        assert_eq!(routes(&view), ["grant"]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expansion_opens_its_own_redirect_window() {
    let clock = Arc::new(AtomicU64::new(now()));
    let worker_clock = clock.clone();
    let (_app, router, origin, _) = timed_lab(SESSION_LIFETIME, None, move || {
        worker_clock.load(Ordering::SeqCst)
    })
    .await;

    // Run both grants against the same AS, respecting each actual wait.
    let mut ids = Vec::new();
    for _ in 0..2 {
        clock.store(now(), Ordering::SeqCst);
        let id = start(&router, &origin).await;
        assert_eq!(
            approve_and_return(&router, &origin, &id).await,
            StatusCode::SEE_OTHER
        );
        ids.push(id);
    }
    for action in ["continue", "downscope", "expand"] {
        for (id, offset) in ids.iter().zip([299, 300]) {
            let view = status(&router, &origin, Some(id)).await;
            let wait = view["continuation_wait_seconds"].as_u64().unwrap();
            tokio::time::sleep(Duration::from_secs(wait)).await;
            // Put the expansion clock ahead. A PATCH on the system clock would
            // reject the valid callback at 299, as would reusing the first window.
            let started = if action == "expand" {
                now() + 10
            } else {
                now()
            };
            clock.store(started, Ordering::SeqCst);
            let (code, result) = post(&router, &origin, id, action).await;
            assert_eq!(code, StatusCode::OK, "{action}");
            if action != "expand" {
                assert_eq!(result["state"], "approved");
                assert_eq!(result.get(REDIRECT), Some(&Value::Null));
                continue;
            }
            assert_eq!(result["state"], "pending");
            assert_eq!(result["rights"], json!([FOLDER_READ]));
            assert_eq!(result[REDIRECT], 300);
            clock.store(started + offset, Ordering::SeqCst);
            let pending = status(&router, &origin, Some(id)).await;
            assert_eq!(pending[REDIRECT], 300 - offset);
            let reply = approve_and_return(&router, &origin, id).await;
            let valid = offset == 299;
            assert_eq!(
                reply,
                if valid {
                    StatusCode::SEE_OTHER
                } else {
                    StatusCode::BAD_REQUEST
                },
                "expanded finish after {offset} seconds"
            );
            let after = status(&router, &origin, Some(id)).await;
            assert_eq!(after.get(REDIRECT), Some(&Value::Null));
            assert_eq!(
                after["state"],
                if valid { "ready" } else { "awaiting_callback" }
            );
            assert_eq!(
                routes(&after),
                ["grant", "continue", "continue", "continue"]
            );
        }
    }
}
