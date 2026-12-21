//! Test both applications with the same signed messages on their own listeners.
use crate::{
    Result,
    crypto::{
        Ed25519Signer,
        digest::{DigestAlgorithm, content_digest},
        verify::{Expectations, SignedRequest, verify_request},
    },
    sdk::{HttpRequest, HttpResponse, HttpTransport, sign_request},
    transport::Wire,
};
use std::{
    cell::RefCell,
    collections::HashSet,
    sync::mpsc::{Receiver, Sender},
};

const NOW: u64 = 1_700_000_000;
pub const COUNT: usize = 3;

pub fn capture(tx: Sender<HttpRequest>) -> impl Fn(HttpRequest) -> Result<HttpResponse> {
    move |request| {
        tx.send(request).map_err(|_| "receiver closed")?;
        Ok(HttpResponse {
            status: 204,
            headers: vec![
                ("X-Test".into(), "three".into()),
                ("X-Test".into(), "four".into()),
            ],
            body: vec![],
        })
    }
}

pub fn exercise(wire: &Wire, rx: &Receiver<HttpRequest>) -> Result<()> {
    let signer = Ed25519Signer::generate("test").map_err(|_| "test signer")?;
    let url = format!("{}/a%2Fb?x=%41&x=2", wire.origin());
    let bodies: [_; COUNT] = [None, Some(vec![]), Some(vec![0, 0xff, 13, 10])];
    let seen = RefCell::new(HashSet::new());
    for body in bodies {
        let mut message = HttpRequest::new("POST", &url)
            .header("X-Test", "one")
            .header("X-Test", "two");
        message.body = body.clone();
        let outgoing = sign_request(message, &signer, None, NOW).map_err(|_| "signature")?;
        let digest = body
            .as_deref()
            .map(|b| content_digest(b, DigestAlgorithm::Sha256));
        assert_eq!(outgoing.header_value("content-digest"), digest.as_deref());
        let reply = wire.send(outgoing)?;
        assert_eq!(reply.status, 204);
        assert!(reply.header_values("x-test").eq(["three", "four"]));

        // The listener has already passed these values to its application handler.
        let received = rx.try_recv().map_err(|_| "missing request")?;
        assert_eq!(received.method, "POST");
        assert_eq!(received.url, url);
        assert!(received.header_values("x-test").eq(["one", "two"]));
        assert!(
            received
                .header_values("content-digest")
                .eq(digest.as_deref())
        );
        assert_eq!(
            received.body, body,
            "the receiver changed the signed content"
        );
        let verified = verify_request(
            &SignedRequest {
                method: &received.method,
                target_uri: &received.url,
                headers: &received.headers,
                body: received.body.as_deref(),
            },
            &signer.verifier(),
            &Expectations {
                now: NOW,
                max_clock_skew: 0,
                key_id: Some("test"),
            },
            &|nonce: &str, _: u64| seen.borrow_mut().insert(nonce.to_owned()),
        );
        assert!(verified.is_ok(), "the received request must verify");
    }
    Ok(())
}
