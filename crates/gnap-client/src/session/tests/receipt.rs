use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const OFFER: &str =
    r#"{"continue":{"uri":"https://as.example/c","access_token":{"value":"old-cont"},"wait":5}}"#;
const RETRY: &str = r#"{"error":"too_fast","continue":{"uri":"https://as.example/new","access_token":{"value":"new-cont"},"wait":2}}"#;

struct Timed<'a> {
    script: &'a Script,
    millis: Arc<AtomicU64>,
    delay: u64,
}

impl HttpTransport for Timed<'_> {
    type Error = String;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let response = self.script.send(request);
        self.millis.fetch_add(self.delay, Ordering::Relaxed);
        response
    }
}

fn refused<T: std::fmt::Debug>(result: &Result<T, ClientError>) {
    assert!(
        matches!(result, Err(ClientError::Usage(reason)) if reason.contains("receipt")),
        "{result:?}"
    );
}

#[test]
fn slow_offer_blocks_every_method_until_five_seconds_after_receipt() {
    let key = signer();
    for (offer, delay) in [
        (OFFER.to_owned(), 3000),
        (OFFER.to_owned(), 3750),
        (OFFER.replace(r#","wait":5"#, ""), 3000),
    ] {
        let transport = Script::new(vec![
            Ok(response(200, &offer)),
            Ok(response(200, APPROVED)),
            Ok(response(204, "")),
        ]);
        let millis = Arc::new(AtomicU64::new(0));
        let timed = Timed {
            script: &transport,
            millis: millis.clone(),
            delay,
        };
        let clock = millis.clone();
        let mut session = Session::new(timed, &key, ENDPOINT)
            .with_continuation_clock(move || Duration::from_millis(clock.load(Ordering::Relaxed)));
        session.start(&request(), 0).unwrap();
        let before = session.protocol.clone();
        for time in [7000, 1000, delay + 4999] {
            millis.store(time, Ordering::Relaxed);
            refused(&session.continue_grant(time.max(7000) / 1000));
            refused(&session.modify_grant(&ContinueRequest::default(), 7));
            refused(&session.revoke_grant(7));
            assert_eq!(transport.seen.borrow().len(), 1);
            assert_eq!(session.protocol, before);
        }
        millis.store(delay + 5000, Ordering::Relaxed);
        assert!(matches!(session.continue_grant(8), Ok(Step::Approved(_))));
        session.revoke_grant(8).unwrap();
        assert_eq!(transport.seen.borrow().len(), 3);
    }
}

#[test]
fn replacement_after_refusal_restarts_only_the_continuation_wait() {
    let key = signer();
    for method in ["POST", "PATCH", "DELETE"] {
        let transport = Script::new(vec![
            Ok(response(200, PENDING)),
            Ok(response(400, RETRY)),
            Ok(response(204, "")),
        ]);
        let millis = Arc::new(AtomicU64::new(0));
        let timed = Timed {
            script: &transport,
            millis: millis.clone(),
            delay: 3000,
        };
        let mut session = Session::new(timed, &key, ENDPOINT);
        session.start(&request(), 0).unwrap();
        session.accept_callback(&callback(), 1).unwrap();
        let clock = millis.clone();
        let mut session = session
            .with_continuation_clock(move || Duration::from_millis(clock.load(Ordering::Relaxed)));
        match method {
            "POST" => assert!(matches!(
                session.continue_grant(1),
                Ok(Step::Recoverable(_))
            )),
            "PATCH" => assert!(matches!(
                session.modify_grant(&ContinueRequest::default(), 1),
                Ok(Step::Recoverable(_))
            )),
            _ => assert!(matches!(
                session.revoke_grant(1),
                Err(ClientError::Server(_))
            )),
        }
        assert_eq!(transport.seen.borrow()[1].method, method);
        millis.store(7000, Ordering::Relaxed);
        refused(&session.revoke_grant(7));
        assert_eq!(transport.seen.borrow().len(), 2);
        millis.store(8000, Ordering::Relaxed);
        session.revoke_grant(8).unwrap();
        assert_eq!(
            transport.seen.borrow()[2].header_value("authorization"),
            Some("GNAP new-cont")
        );
        assert!(session.continuation().is_none());
    }
}
#[test]
fn the_longest_wait_never_wraps() {
    let key = signer();
    let transport = Script::new(vec![
        Ok(response(
            200,
            &OFFER.replace(":5", &format!(":{}", u64::MAX)),
        )),
        Ok(response(204, "")),
    ]);
    let high = Arc::new(AtomicU64::new(1));
    let clock = high.clone();
    let mut session = Session::new(&transport, &key, ENDPOINT)
        .with_continuation_clock(move || Duration::from_secs(clock.load(Ordering::Relaxed)));
    session.start(&request(), 0).unwrap();
    high.store(u64::MAX, Ordering::Relaxed);
    refused(&session.revoke_grant(u64::MAX));
    assert_eq!(transport.seen.borrow().len(), 1);
}

#[test]
fn a_new_clock_starts_a_full_wait_without_extending_an_issued_token() {
    let key = signer();
    let offer = APPROVED.replace(r#""wait":0"#, r#""wait":5"#);
    let transport = Script::new(vec![Ok(response(200, &offer)), Ok(response(204, ""))]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    session.start(&request(), 0).unwrap();
    let time = Arc::new(AtomicU64::new(15));
    let clock = time.clone();
    let mut session =
        session.with_continuation_clock(move || Duration::from_secs(clock.load(Ordering::Relaxed)));
    time.store(19, Ordering::Relaxed);
    refused(&session.revoke_grant(19));
    assert!(session.usable_tokens(19).is_some());
    time.store(20, Ordering::Relaxed);
    assert!(session.usable_tokens(20).is_none());
    // The first wait has elapsed. Replacing the clock starts a full new wait.
    let second = Arc::new(AtomicU64::new(50));
    let clock = second.clone();
    let mut session =
        session.with_continuation_clock(move || Duration::from_secs(clock.load(Ordering::Relaxed)));
    refused(&session.revoke_grant(20));
    second.store(54, Ordering::Relaxed);
    refused(&session.revoke_grant(24));
    assert_eq!(transport.seen.borrow().len(), 1);
    assert!(session.usable_tokens(24).is_none());
    second.store(55, Ordering::Relaxed);
    session.revoke_grant(25).unwrap();
}

#[test]
fn each_method_can_use_the_offer_at_and_after_the_receipt_deadline() {
    let key = signer();
    for method in ["POST", "PATCH", "DELETE"] {
        for elapsed in [5_000, 5_001] {
            let reply = if method == "DELETE" {
                response(204, "")
            } else {
                response(200, APPROVED)
            };
            let transport = Script::new(vec![Ok(response(200, OFFER)), Ok(reply)]);
            let millis = Arc::new(AtomicU64::new(0));
            let timed = Timed {
                script: &transport,
                millis: millis.clone(),
                delay: 3_000,
            };
            let clock = millis.clone();
            let mut session =
                Session::new(timed, &key, ENDPOINT).with_continuation_clock(move || {
                    Duration::from_millis(clock.load(Ordering::Relaxed))
                });
            session.start(&request(), 0).unwrap();
            millis.store(3_000 + elapsed, Ordering::Relaxed);
            match method {
                "POST" => assert!(matches!(session.continue_grant(8), Ok(Step::Approved(_)))),
                "PATCH" => assert!(matches!(
                    session.modify_grant(&ContinueRequest::default(), 8),
                    Ok(Step::Approved(_))
                )),
                _ => session.revoke_grant(8).unwrap(),
            }
            let sent = transport.seen.borrow();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[1].method, method);
            assert_eq!(sent[1].header_value("authorization"), Some("GNAP old-cont"));
        }
    }
}
