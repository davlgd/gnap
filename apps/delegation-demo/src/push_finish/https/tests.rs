use super::*;
use crate::{
    push_finish::{
        tests::hold_notification,
        transport::{Delivery, Destination},
    },
    trace_session_tests::{lab, routes, start_with, status},
};

impl Receiver {
    fn check_counts(&self, attempts: usize, requests: usize) {
        assert_eq!(self.endpoint.attempts.load(Ordering::SeqCst), attempts);
        assert_eq!(self.requests.load(Ordering::SeqCst), requests);
    }
}

async fn settled(router: &Router, origin: &str, id: &str) -> Value {
    tokio::time::timeout(CONNECTION_LIMIT, async {
        loop {
            let view = status(router, origin, Some(id)).await;
            if view["push_finish"]["delivery"] != "queued" {
                break view;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("delivery did not settle")
}

fn requeue(app: &App, client: &str, notification: Notification) {
    let mut choices = app.decisions.lock().unwrap();
    let slot = choices
        .push
        .slots
        .values_mut()
        .find(|slot| slot.client == client)
        .unwrap();
    assert!(slot.outbox.replace(notification).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_registered_https_destination_gets_a_notification() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let receiver = Receiver::start(&app).await;
    let first = start_with(&router, &origin, "start-push").await;
    let second = start_with(&router, &origin, "start-push").await;
    let mut changed = hold_notification(&app, &first, "approve").await;
    let correct = hold_notification(&app, &second, "approve").await;
    let endpoint = &receiver.endpoint;
    assert!(
        correct
            .uri
            .starts_with(&format!("{}/push-callback/", endpoint.origin()))
    );
    assert!(changed.uri != correct.uri);
    assert_eq!(
        Destination::Deployment(endpoint.origin())
            .send(&correct.uri, correct.body.clone())
            .await,
        Delivery::RefusedBeforeSend
    );
    let elsewhere = correct.uri.replacen(endpoint.origin(), &origin, 1);
    assert_eq!(
        Destination::Pinned(endpoint)
            .send(&elsewhere, correct.body.clone())
            .await,
        Delivery::RefusedBeforeSend
    );
    assert_eq!(
        Destination::Pinned(endpoint)
            .send(&correct.uri, vec![0; MAX_CALLBACK_BODY + 1])
            .await,
        Delivery::RefusedBeforeSend
    );
    // Same receiver and a real second registration, but not this grant's URI.
    changed.uri.clone_from(&correct.uri);
    requeue(&app, &first, changed);
    kick(&app, &first);
    let refused = settled(&router, &origin, &first).await;
    assert_eq!(refused["push_finish"]["delivery"], "refused_before_send");
    assert_eq!(refused["push_finish"]["received"], false);
    receiver.check_counts(0, 0);

    // Trust only this receiver's certificate, even at the exact same address.
    let mut untrusted = endpoint.clone();
    untrusted.certificate = tls().1;
    untrusted.attempts = Arc::default();
    assert_eq!(
        Destination::Pinned(&untrusted)
            .send(&correct.uri, correct.body.clone())
            .await,
        Delivery::Uncertain
    );
    assert_eq!(untrusted.attempts.load(Ordering::SeqCst), 1);
    receiver.check_counts(0, 0);
    requeue(&app, &second, correct);
    kick(&app, &second);
    let view = settled(&router, &origin, &second).await;
    assert_eq!(view["state"], "ready");
    assert_eq!(view["push_finish"]["received"], true);
    assert_eq!(view["push_finish"]["delivery"], "delivered");
    receiver.check_counts(1, 1);
}

fn changed_hash(notification: &Notification) -> Vec<u8> {
    let mut callback = InteractCallback::from_push(&notification.body).unwrap();
    let first = if callback.hash.starts_with('A') {
        "B"
    } else {
        "A"
    };
    callback.hash.replace_range(..1, first);
    serde_json::to_vec(&callback).unwrap()
}

async fn check_callback(client: &reqwest::Client, uri: &str, body: &[u8], expected: StatusCode) {
    let response = client
        .post(uri)
        .header("content-type", "application/json")
        .body(body.to_owned())
        .send()
        .await
        .unwrap_or_else(|_| panic!("callback request failed"));
    assert_eq!(response.status(), expected);
    if matches!(expected, StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST) {
        let bytes = response.bytes().await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error":"unknown_interaction"})
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_callback_is_private_to_one_origin_session_and_window() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let receiver = Receiver::start(&app).await;
    let endpoint = &receiver.endpoint;
    let first = start_with(&router, &origin, "start-push").await;
    let second = start_with(&router, &origin, "start-push").await;
    let left = hold_notification(&app, &first, "approve").await;
    let right = hold_notification(&app, &second, "deny").await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([endpoint.certificate.clone()])
        .redirect(reqwest::redirect::Policy::none())
        .timeout(transport::DEADLINE)
        .build()
        .unwrap();

    let wrong_host = client
        .post(&right.uri)
        .header("host", "other.example")
        .header("content-type", "application/json")
        .body(right.body.clone())
        .send()
        .await
        .unwrap_or_else(|_| panic!("callback request failed"));
    assert_eq!(wrong_host.status(), StatusCode::MISDIRECTED_REQUEST);
    let status_page = client
        .get(format!("{}/api/status", endpoint.origin()))
        .send()
        .await
        .unwrap();
    assert_eq!(status_page.status(), StatusCode::NOT_FOUND);

    // A real, valid callback must not also be reachable on the lab origin.
    let at_lab = right.uri.replacen(endpoint.origin(), &origin, 1);
    check_callback(&client, &at_lab, &right.body, StatusCode::NOT_FOUND).await;
    let unknown = format!("{}/push-callback/abcdefghijklmnopqrstuv", endpoint.origin());
    check_callback(&client, &unknown, &right.body, StatusCode::NOT_FOUND).await;
    assert!(app.decisions.lock().unwrap().push.attempts.is_empty());
    check_callback(
        &client,
        &right.uri,
        &[0; MAX_CALLBACK_BODY + 1],
        StatusCode::PAYLOAD_TOO_LARGE,
    )
    .await;
    for body in [b"{".as_slice(), &left.body, &changed_hash(&right)] {
        check_callback(&client, &right.uri, body, StatusCode::BAD_REQUEST).await;
    }
    assert_eq!(app.decisions.lock().unwrap().push.attempts.len(), 3);
    for id in [&first, &second] {
        let view = status(&router, &origin, Some(id)).await;
        assert_eq!(view["state"], "awaiting_push");
        assert_eq!(view["push_finish"]["received"], false);
        assert_eq!(routes(&view), ["grant"]);
    }
    left.status.lock().unwrap().created = Instant::now() - CALLBACK_WINDOW;
    check_callback(&client, &left.uri, &left.body, StatusCode::NOT_FOUND).await;
    let expired = status(&router, &origin, Some(&first)).await;
    assert_eq!(expired["push_finish"]["expired"], true);
    assert_eq!(expired["push_finish"]["received"], false);
    check_callback(&client, &right.uri, &right.body, StatusCode::NO_CONTENT).await;
    check_callback(&client, &right.uri, &right.body, StatusCode::NOT_FOUND).await;
    assert_eq!(app.decisions.lock().unwrap().push.attempts.len(), 4);
    let ready = status(&router, &origin, Some(&second)).await;
    assert_eq!(ready["state"], "ready");
    assert_eq!(ready["push_finish"]["received"], true);
}
