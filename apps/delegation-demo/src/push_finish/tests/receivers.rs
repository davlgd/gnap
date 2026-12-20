//! Both callback receivers must keep the reference local until validation.
use super::*;
use crate::trace_session_tests::{post, routes, served_lab, start_with, status};
use gnap_crypto::hash::{HashMethod, InteractionHashInput, interaction_hash};

struct Return {
    session: String,
    callback: InteractCallback,
    uri: String,
    push: Option<Vec<u8>>,
}

impl Return {
    async fn deliver(&self, http: &reqwest::Client, hash: &str) -> StatusCode {
        let request = if let Some(body) = &self.push {
            let mut callback = InteractCallback::from_push(body).unwrap();
            callback.hash = hash.to_owned();
            let bytes = serde_json::to_vec(&callback).unwrap();
            if hash == self.callback.hash {
                assert!(bytes == *body);
            }
            http.post(&self.uri)
                .header("content-type", "application/json")
                .body(bytes)
        } else {
            let url = self.uri.replacen(&self.callback.hash, hash, 1);
            let parsed = InteractCallback::from_redirect(&url).unwrap();
            assert_eq!(parsed.hash, hash);
            assert_eq!(parsed.interact_ref, self.callback.interact_ref);
            http.get(url)
                .header("cookie", format!("gnap_demo={}", self.session))
        };
        request
            .send()
            .await
            .unwrap_or_else(|_| panic!("callback delivery failed"))
            .status()
    }
}

async fn hold(app: &App, router: &Router, push: bool) -> Return {
    let action = if push { "start-push" } else { "start" };
    let session = start_with(router, &app.origin, action).await;
    let view = status(router, &app.origin, Some(&session)).await;
    let handle = view["interaction_uri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    let pending = app
        .storage
        .lookup(GrantSelector::Interaction(handle))
        .unwrap()
        .unwrap();
    let record = pending.aggregate.record;
    assert_eq!(record.request.client.as_reference(), Some(session.as_str()));
    assert!(record.interact_ref.is_none());
    let finish = record.request.interact.unwrap().finish.unwrap();
    let (callback, uri, body) = if push {
        let job = hold_notification(app, &session, "approve").await;
        assert_eq!(finish.uri.as_deref(), Some(job.uri.as_str()));
        (
            InteractCallback::from_push(&job.body).unwrap(),
            job.uri,
            Some(job.body),
        )
    } else {
        let (code, response) = post(router, &app.origin, &session, "approve").await;
        assert_eq!(code, StatusCode::OK);
        let uri = response["redirect"].as_str().unwrap();
        assert_eq!(uri.split_once('?').unwrap().0, finish.uri.as_ref().unwrap());
        (
            InteractCallback::from_redirect(uri).unwrap(),
            uri.to_owned(),
            None,
        )
    };
    let completed = app
        .storage
        .lookup(GrantSelector::Id(pending.id))
        .unwrap()
        .unwrap();
    let reference = completed.aggregate.record.interact_ref.unwrap();
    assert_eq!(callback.interact_ref, reference);
    let digest = interaction_hash(
        &InteractionHashInput {
            client_nonce: &finish.nonce,
            as_nonce: record.as_nonce.as_deref().unwrap(),
            interact_ref: &reference,
            grant_endpoint: &format!("{}/gnap", app.origin),
        },
        HashMethod::Sha256,
    )
    .unwrap();
    assert_eq!(callback.hash, digest);
    Return {
        session,
        callback,
        uri,
        push: body,
    }
}

fn observe_continuations(router: Router, posts: Arc<Mutex<Vec<String>>>) -> Router {
    router.layer(axum::middleware::map_request(move |request: Request| {
        let posts = posts.clone();
        async move {
            if request.uri().path() != "/continue" {
                return request;
            }
            assert_eq!(request.method(), Method::POST);
            let (parts, body) = request.into_parts();
            let bytes = axum::body::to_bytes(body, crate::trace::MAX_PARSED_BODY)
                .await
                .unwrap();
            let sent: ContinueRequest = serde_json::from_slice(&bytes).unwrap();
            posts.lock().unwrap().push(sent.interact_ref.unwrap());
            Request::from_parts(parts, axum::body::Body::from(bytes))
        }
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_and_push_validate_the_pending_session_before_posting_its_reference() {
    let posts = Arc::new(Mutex::new(Vec::new()));
    let (app, router, origin, _) = served_lab(SESSION_LIFETIME, None, now, |router| {
        observe_continuations(router, posts.clone())
    })
    .await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(transport::DEADLINE)
        .build()
        .unwrap();
    let redirect = hold(&app, &router, false).await;
    let push = hold(&app, &router, true).await;
    assert_ne!(redirect.callback.hash, push.callback.hash);
    assert_ne!(redirect.callback.interact_ref, push.callback.interact_ref);
    let latest = status(&router, &origin, Some(&push.session)).await;
    let wait = latest["continuation_wait_seconds"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_secs(wait)).await;

    // Keep the receiver, session and reference. Replace only the digest.
    for (receiver, other, state) in [
        (&redirect, &push, "awaiting_callback"),
        (&push, &redirect, "awaiting_push"),
    ] {
        assert_eq!(
            receiver.deliver(&http, &other.callback.hash).await,
            StatusCode::BAD_REQUEST
        );
        let (code, refusal) = post(&router, &origin, &receiver.session, "continue").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(
            refusal["error"]
                .as_str()
                .unwrap()
                .contains("interaction reference from the callback")
        );
        let view = status(&router, &origin, Some(&receiver.session)).await;
        assert_eq!(view["state"], state);
        assert_eq!(view["continuation_wait_seconds"], 0);
        assert_eq!(routes(&view), ["grant"]);
        assert!(posts.lock().unwrap().is_empty());
    }

    for (index, receiver, expected) in [
        (0, &redirect, StatusCode::SEE_OTHER),
        (1, &push, StatusCode::NO_CONTENT),
    ] {
        assert_eq!(
            receiver.deliver(&http, &receiver.callback.hash).await,
            expected
        );
        let view = status(&router, &origin, Some(&receiver.session)).await;
        assert_eq!(view["state"], "ready");
        assert_eq!(routes(&view), ["grant"]);
        assert_eq!(posts.lock().unwrap().len(), index);
        let (code, approved) = post(&router, &origin, &receiver.session, "continue").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(approved["state"], "approved");
        assert_eq!(approved["token_present"], true);
        assert_eq!(routes(&approved), ["grant", "continue"]);
        let sent = posts.lock().unwrap();
        assert_eq!(sent.len(), index + 1);
        assert_eq!(sent[index], receiver.callback.interact_ref);
    }
}
