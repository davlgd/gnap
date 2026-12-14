use super::*;
use crate::{
    push_finish::{
        tests::hold_notification,
        transport::{Delivery, Destination},
    },
    trace_session_tests::{lab, post, routes, start_with, status},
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
    untrusted.certificate = tls(Host::Loopback).1;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_loopback_delivery_preserves_the_registered_dns_name() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    // The certificate names only the DNS host. The address comes from the
    // test listener, and the router also checks the HTTP authority.
    let receiver = Receiver::listen(&app, Host::Named, false).await;
    let id = start_with(&router, &origin, "start-push").await;
    let job = hold_notification(&app, &id, "approve").await;
    let port = receiver.endpoint.address().port();
    assert!(
        job.uri
            .starts_with(&format!("https://callback.example:{port}/push-callback/"))
    );
    requeue(&app, &id, job);
    kick(&app, &id);
    let view = settled(&router, &origin, &id).await;
    assert_eq!(view["push_finish"]["delivery"], "delivered");
    assert_eq!(view["push_finish"]["received"], true);
    assert_eq!(view["state"], "ready");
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

fn consent(app: &App, id: &str) -> multiple::Choice {
    let choices = app.decisions.lock().unwrap();
    let slot = choices
        .push
        .slots
        .values()
        .find(|slot| slot.client == id)
        .unwrap();
    assert!(slot.outbox.is_none());
    let saved = &choices.grants[&slot.grant.unwrap()];
    assert!(saved.interaction_reference.is_some());
    saved.allowed.clone()
}

async fn after_wait(router: &Router, origin: &str, id: &str) {
    let view = status(router, origin, Some(id)).await;
    assert_eq!(routes(&view), ["grant"]);
    assert_eq!(view["token_present"], false);
    assert_eq!(view["continuation_open"], true);
    let wait = view["continuation_wait_seconds"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_secs(wait)).await;
    let refreshed = status(router, origin, Some(id)).await;
    assert_eq!(refreshed["continuation_wait_seconds"], 0);
    assert_eq!(refreshed["push_finish"], view["push_finish"]);
    assert_eq!(routes(&refreshed), ["grant"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn losing_the_reply_does_not_repeat_consent_or_delivery() {
    for (action, decision, lose_reply, delivery, state) in [
        (
            "approve",
            multiple::Choice::All,
            true,
            "uncertain",
            "approved",
        ),
        (
            "deny",
            multiple::Choice::Denied,
            false,
            "delivered",
            "denied",
        ),
    ] {
        let (app, router, origin) = lab(SESSION_LIFETIME).await;
        let receiver = Receiver::listen(&app, Host::Loopback, lose_reply).await;
        let id = start_with(&router, &origin, "start-push").await;
        let initial = status(&router, &origin, Some(&id)).await;
        assert_eq!(initial["push_finish"]["delivery"], "waiting_for_consent");
        receiver.check_counts(0, 0);
        let (code, pending) = post(&router, &origin, &id, action).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(pending["state"], "awaiting_push");
        let view = settled(&router, &origin, &id).await;
        assert_eq!(view["state"], "ready");
        assert_eq!(view["push_finish"]["delivery"], delivery);
        assert_eq!(view["push_finish"]["received"], true);
        assert_eq!(consent(&app, &id), decision);
        receiver.check_counts(1, 1);
        let opposite = if action == "approve" {
            "deny"
        } else {
            "approve"
        };
        let (code, refused) = post(&router, &origin, &id, opposite).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(refused["error"], "Consent already completed");
        assert_eq!(consent(&app, &id), decision);
        after_wait(&router, &origin, &id).await;
        let (code, result) = post(&router, &origin, &id, "continue").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(result["state"], state);
        assert_eq!(result["token_present"], action == "approve");
        assert_eq!(result["continuation_open"], false);
        assert_eq!(routes(&result), ["grant", "continue"]);
        let request = &result["trace"]["attempts"][1]["request"];
        assert_eq!(request["proof"], "httpsig");
        assert_eq!(request["method"], "POST");
        assert_eq!(request["gnap_authorization"], true);
        assert!(
            request["body"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["name"] == "interact_ref")
        );
        assert_eq!(
            post(&router, &origin, &id, "continue").await.0,
            StatusCode::BAD_REQUEST
        );
        let final_view = status(&router, &origin, Some(&id)).await;
        assert_eq!(routes(&final_view), ["grant", "continue"]);
        receiver.check_counts(1, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_or_invalid_push_never_enables_polling() {
    let (app, router, origin) = lab(SESSION_LIFETIME).await;
    let receiver = Receiver::start(&app).await;
    let first = start_with(&router, &origin, "start-push").await;
    let second = start_with(&router, &origin, "start-push").await;
    // Refuse the delivery before the connector, but commit the decision.
    let permits = app.push_outbound.available_permits().try_into().unwrap();
    let full = app.push_outbound.try_acquire_many(permits).unwrap();
    assert_eq!(
        post(&router, &origin, &first, "approve").await.0,
        StatusCode::OK
    );
    let refused = settled(&router, &origin, &first).await;
    assert_eq!(refused["push_finish"]["delivery"], "refused_before_send");
    drop(full);
    receiver.check_counts(0, 0);
    let mut job = hold_notification(&app, &second, "approve").await;
    job.body = changed_hash(&job);
    requeue(&app, &second, job);
    kick(&app, &second);
    let uncertain = settled(&router, &origin, &second).await;
    assert_eq!(uncertain["push_finish"]["delivery"], "uncertain");
    receiver.check_counts(1, 1);

    for id in [&first, &second] {
        assert_eq!(consent(&app, id), multiple::Choice::All);
        let (code, refused) = post(&router, &origin, id, "deny").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert_eq!(refused["error"], "Consent already completed");
        after_wait(&router, &origin, id).await;
        let (code, response) = post(&router, &origin, id, "continue").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("interaction reference from the callback")
        );
        let view = status(&router, &origin, Some(id)).await;
        assert_eq!(view["state"], "awaiting_push");
        assert_eq!(view["push_finish"]["received"], false);
        assert_eq!(routes(&view), ["grant"]);
        assert_eq!(consent(&app, id), multiple::Choice::All);
    }
    receiver.check_counts(1, 1);
}

#[test]
fn piped_pem_version_check_requires_openssl_3_or_later() {
    assert!(supports_piped_pem(b"OpenSSL 3.0.0"));
    assert!(supports_piped_pem(b"OpenSSL 4.1.1 1 Dec 2026"));
    for version in [
        "LibreSSL 3.3.6",
        "OpenSSL 1.1.1",
        "OpenSSL 2.9",
        "OpenSSL 3",
        "",
    ] {
        assert!(!supports_piped_pem(version.as_bytes()));
    }
}
