//! Only the named object completes a live push.
use super::*;
use crate::trace_session_tests::{routes, served_lab, start_with, status};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_needs_an_object_even_with_the_right_values() {
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| router).await;
    let id = start_with(&router, &origin, "start-push").await;
    let job = hold_notification(&app, &id, "approve").await;
    let expected = InteractCallback::from_push(&job.body).unwrap();
    let array = serde_json::to_vec(&[&expected.hash, &expected.interact_ref]).unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (body, code, state) in [
        (array, StatusCode::BAD_REQUEST, "awaiting_push"),
        (job.body, StatusCode::NO_CONTENT, "ready"),
    ] {
        let reply = http
            .post(&job.uri)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap_or_else(|_| panic!("delivery to the local push route failed"));
        assert_eq!(reply.status(), code, "push format");
        if code == StatusCode::BAD_REQUEST {
            let error: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
            assert_eq!(error, json!({"error":"unknown_interaction"}));
        }
        let view = status(&router, &origin, Some(&id)).await;
        assert_eq!(view["state"], state);
        assert_eq!(
            view["push_finish"]["received"],
            code == StatusCode::NO_CONTENT
        );
        assert_eq!(routes(&view), ["grant"]);
    }
}
