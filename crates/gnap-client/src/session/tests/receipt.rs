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
    let omitted = OFFER.replace(r#","wait":5"#, "");
    for (offer, wait, delay) in [
        (OFFER, Some(5), 3000),
        (OFFER, Some(5), 3750),
        (omitted.as_str(), None, 3000),
        (omitted.as_str(), None, 3750),
    ] {
        let transport = Script::new(vec![
            Ok(response(200, offer)),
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
        assert_eq!(session.continuation().unwrap().wait, wait);
        let received = millis.load(Ordering::Relaxed);
        assert_eq!(received, delay);
        let before = session.protocol.clone();
        let immediate = session.continue_grant(received / 1_000);
        assert!(
            matches!(immediate, Err(ClientError::Usage(reason)) if reason.contains("wait period"))
        );
        assert_eq!(transport.seen.borrow().len(), 1, "no immediate poll");
        assert_eq!(session.protocol, before);
        // Keep the Unix guard open so only the receipt clock can refuse.
        for time in [received, 7000, 1000, received + 4999] {
            millis.store(time, Ordering::Relaxed);
            refused(&session.continue_grant(time.max(7000) / 1000));
            refused(&session.modify_grant(&ContinueRequest::default(), 7));
            refused(&session.revoke_grant(7));
            assert_eq!(transport.seen.borrow().len(), 1);
            assert_eq!(session.protocol, before);
        }
        millis.store(received + 5000, Ordering::Relaxed);
        assert!(matches!(session.continue_grant(8), Ok(Step::Approved(_))));
        session.revoke_grant(8).unwrap();
        assert_eq!(transport.seen.borrow().len(), 3);
    }
}

#[test]
fn an_explicit_finish_hash_is_resolved_during_preparation() {
    let key = signer();
    let named = |name: &str| {
        let mut grant = request();
        let interaction = grant.interact.as_mut().unwrap();
        interaction.finish.as_mut().unwrap().hash_method = Some(name.into());
        grant
    };
    for name in ["sha256", "PS256"] {
        let transport = Script::new(vec![Ok(response(200, PENDING))]);
        let mut client = Session::new(&transport, &key, ENDPOINT);
        let before = client.protocol.clone();
        let result = client.start(&named(name), 1_000);
        assert!(matches!(result, Err(ClientError::Usage(reason))
            if reason.contains(&format!("interact.finish.hash_method `{name}`"))));
        assert!(transport.seen.borrow().is_empty());
        assert_eq!(client.protocol, before);
    }

    // Include a non-default method to distinguish selection from fallback.
    for (name, method) in [
        ("sha-256", HashMethod::Sha256),
        ("sha3-512", HashMethod::Sha3_512),
    ] {
        let transport = Script::new(vec![Ok(response(200, PENDING))]);
        let grant = named(name);
        let mut preparing = Session::new(&transport, &key, ENDPOINT);
        preparing
            .prepare_interaction(grant.interact.as_ref())
            .unwrap();
        assert_eq!(preparing.protocol.hash_method, Some(method));
        assert!(transport.seen.borrow().is_empty());

        let mut client = Session::new(&transport, &key, ENDPOINT);
        assert!(matches!(client.start(&grant, 1_000), Ok(Step::Pending(_))));
        assert_eq!(client.protocol.hash_method, Some(method));
        let calls = transport.seen.borrow();
        assert_eq!(calls.len(), 1);
        let posted: serde_json::Value =
            serde_json::from_slice(calls[0].body.as_deref().unwrap()).unwrap();
        assert_eq!(posted["interact"]["finish"]["hash_method"], name);
        let mut accepted = callback();
        accepted.hash = interaction_hash(
            &InteractionHashInput {
                client_nonce: "client-nonce",
                as_nonce: "as-nonce",
                interact_ref: &accepted.interact_ref,
                grant_endpoint: ENDPOINT,
            },
            method,
        )
        .unwrap();
        client.accept_callback(&accepted, 1_001).unwrap();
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
        assert_eq!(
            session.continuation_wait_remaining().unwrap(),
            Some(Duration::from_secs(2))
        );
        millis.store(7000, Ordering::Relaxed);
        assert_eq!(
            session.continuation_wait_remaining().unwrap(),
            Some(Duration::from_secs(1))
        );
        refused(&session.revoke_grant(7));
        assert_eq!(transport.seen.borrow().len(), 2);
        millis.store(8000, Ordering::Relaxed);
        session.revoke_grant(8).unwrap();
        assert_eq!(
            transport.seen.borrow()[2].header_value("authorization"),
            Some("GNAP new-cont")
        );
        assert!(session.continuation().is_none());
        assert_eq!(session.continuation_wait_remaining().unwrap(), None);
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
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::from_secs(u64::MAX))
    );
    high.store(u64::MAX, Ordering::Relaxed);
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::from_secs(1))
    );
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
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::from_secs(5))
    );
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
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::from_secs(5))
    );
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
            assert_eq!(
                session.continuation_wait_remaining().unwrap(),
                Some(Duration::ZERO)
            );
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

#[test]
fn reading_the_wait_distinguishes_no_offer_no_clock_and_zero() {
    let key = signer();
    let transport = Script::new(vec![
        Ok(response(200, PENDING)),
        Ok(response(200, APPROVED)),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    assert_eq!(session.continuation_wait_remaining().unwrap(), None);
    session.start(&request(), 100).unwrap();
    assert!(matches!(session.continuation_wait_remaining(),
        Err(ClientError::Usage(reason)) if reason.contains("clock")));
    let mut session = session.with_continuation_clock(|| Duration::ZERO);
    let before = session.protocol.clone();
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::ZERO)
    );
    let result = session.continue_grant(100);
    assert!(
        matches!(&result, Err(ClientError::Usage(msg)) if msg.contains("callback")),
        "{result:?}"
    );
    assert_eq!(session.protocol, before);
    session.accept_callback(&callback(), 101).unwrap();
    let result = session.continue_grant(99);
    assert!(
        matches!(&result, Err(ClientError::Usage(msg)) if msg.contains("wait period")),
        "{result:?}"
    );
    assert_eq!(transport.seen.borrow().len(), 1);
    assert!(matches!(session.continue_grant(101), Ok(Step::Approved(_))));
    assert_eq!(transport.seen.borrow().len(), 2);
}

#[test]
fn a_lost_reply_keeps_the_elapsed_wait_without_retrying() {
    let key = signer();
    let transport = Script::new(vec![Ok(response(200, OFFER)), Err("lost reply".into())]);
    let millis = Arc::new(AtomicU64::new(0));
    let clock = millis.clone();
    let mut session = Session::new(&transport, &key, ENDPOINT)
        .with_continuation_clock(move || Duration::from_millis(clock.load(Ordering::Relaxed)));
    session.start(&request(), 100).unwrap();
    millis.store(5_000, Ordering::Relaxed);
    let before = session.protocol.clone();
    assert!(matches!(
        session.continue_grant(105),
        Err(ClientError::Transport(_))
    ));
    assert_eq!(session.protocol, before);
    assert_eq!(
        session.continuation_wait_remaining().unwrap(),
        Some(Duration::ZERO)
    );
    assert_eq!(transport.seen.borrow().len(), 2);
}

#[test]
fn reading_the_remaining_wait_uses_receipt_even_after_a_slow_offer() {
    let key = signer();
    let omitted = OFFER.replace(r#","wait":5"#, "");
    for offer in [OFFER, omitted.as_str()] {
        let transport = Script::new(vec![Ok(response(200, offer))]);
        let millis = Arc::new(AtomicU64::new(0));
        let timed = Timed {
            script: &transport,
            millis: millis.clone(),
            delay: 3750,
        };
        let clock = millis.clone();
        let mut session = Session::new(timed, &key, ENDPOINT)
            .with_continuation_clock(move || Duration::from_millis(clock.load(Ordering::Relaxed)));
        session.start(&request(), 0).unwrap();
        assert_eq!(millis.load(Ordering::Relaxed), 3750);
        let before = session.protocol.clone();
        // The reply arrived at 3.750 s. Going back before receipt restores
        // the full wait, even though the previous read showed less time.
        for (time, left) in [
            (3750, 5000),
            (7000, 1750),
            (1000, 5000),
            (8749, 1),
            (8750, 0),
            (8751, 0),
        ] {
            millis.store(time, Ordering::Relaxed);
            assert_eq!(
                session.continuation_wait_remaining().unwrap(),
                Some(Duration::from_millis(left)),
                "wait at {time} ms"
            );
            assert_eq!(session.protocol, before);
            assert_eq!(transport.seen.borrow().len(), 1);
        }
    }
}
