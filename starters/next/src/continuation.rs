//! Scripted responses let us vary receipt time, credentials and delivery.
use crate::{GRANT, NOW, READ, Result, reply};
use gnap::{
    client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step},
    crypto::Ed25519Signer,
    registry::ErrorCode,
};
use serde_json::json;
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const ORIGINAL: &str = "https://as.example/continue";
const REPLACEMENT: &str = "https://as.example/replaced";
const RECEIVED: u64 = 3;
const WAIT: u64 = 5;

#[derive(Default)]
struct Script {
    calls: Cell<u32>,
    elapsed: Arc<AtomicU64>,
    lose_last_reply: bool,
}

impl HttpTransport for Script {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        assert!(request.method == "POST" && request.header_value("Signature").is_some());
        let authorization = request.header_values("Authorization");
        match self.calls.get() {
            1 => {
                assert!(request.url == GRANT && authorization.count() == 0);
                Ok(reply(
                    200,
                    &json!({
                        "continue": {"uri": ORIGINAL, "access_token": {"value": "fixture-one"}, "wait": 0},
                        "interact": {"redirect": "https://as.example/interact"}
                    }),
                ))
            }
            2 => {
                assert!(
                    request.url == ORIGINAL && authorization.eq(["GNAP fixture-one"]),
                    "wrong initial continuation"
                );
                self.elapsed.store(RECEIVED, Ordering::Relaxed);
                Ok(reply(
                    400,
                    &json!({
                        "error": "too_fast",
                        "continue": {"uri": REPLACEMENT, "access_token": {"value": "fixture-two"}, "wait": WAIT}
                    }),
                ))
            }
            3 => {
                assert!(
                    request.url == REPLACEMENT && authorization.eq(["GNAP fixture-two"]),
                    "wrong replacement continuation"
                );
                if self.lose_last_reply {
                    return Err("simulated lost reply");
                }
                Ok(reply(
                    200,
                    &json!({
                        "access_token": {"access": [READ], "value": "fixture-read", "expires_in": 60}
                    }),
                ))
            }
            _ => Err("unexpected extra request"),
        }
    }
}

fn follow(key: &Ed25519Signer, lose_last_reply: bool) -> Result<()> {
    let request = serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": key.public_jwk()?}},
        "access_token": {"access": [READ]}, "interact": {"start": ["redirect"]}
    }))?;
    let script = Script {
        lose_last_reply,
        ..Script::default()
    };
    let clock = script.elapsed.clone();
    let mut session = Session::new(&script, key, GRANT)
        .supporting(&["redirect"])
        .with_continuation_clock(move || Duration::from_secs(clock.load(Ordering::Relaxed)));

    assert!(matches!(session.start(&request, NOW)?, Step::Pending(_)));
    assert_eq!(session.continuation_wait_remaining()?, Some(Duration::ZERO));
    let Step::Recoverable(refusal) = session.continue_grant(NOW)? else {
        return Err("expected a refusal with another continuation".into());
    };
    assert!(refusal.error.is_some_and(|e| e.code == ErrorCode::TooFast));
    let remaining = session
        .continuation_wait_remaining()?
        .ok_or("missing replacement")?;
    assert_eq!(remaining, Duration::from_secs(WAIT));
    assert_eq!(script.calls.get(), 2);

    // Seven seconds since sending, but only four since receiving the refusal.
    let ready = RECEIVED + remaining.as_secs();
    script.elapsed.store(ready - 1, Ordering::Relaxed);
    assert_eq!(
        session.continuation_wait_remaining()?,
        Some(Duration::from_secs(1))
    );
    let early = session.continue_grant(NOW + ready - 1);
    assert_eq!(
        script.calls.get(),
        2,
        "early continuation reached the transport"
    );
    assert!(matches!(early, Err(ClientError::Usage(_))));

    script.elapsed.store(ready, Ordering::Relaxed);
    assert_eq!(session.continuation_wait_remaining()?, Some(Duration::ZERO));
    let outcome = session.continue_grant(NOW + ready);
    assert_eq!(
        script.calls.get(),
        3,
        "expected exactly one call with the replacement"
    );
    if lose_last_reply {
        assert!(matches!(outcome, Err(ClientError::Transport(_))));
        assert!(session.usable_tokens(NOW + ready).is_none());
        // The last known wait has elapsed. We still don't know what the AS did.
        assert_eq!(session.continuation_wait_remaining()?, Some(Duration::ZERO));
        assert_eq!(script.calls.get(), 3);
        println!("Script | lost reply | outcome unknown, 3 requests, no retry");
    } else {
        assert!(matches!(outcome?, Step::Approved(_)));
        assert_eq!(session.continuation_wait_remaining()?, None);
        assert!(session.usable_tokens(NOW + ready).is_some());
        println!("Script | pending, then too_fast | 2 requests after 4 s from receipt");
        println!("Script | approved with replacement | 3 requests after 5 s");
    }
    Ok(())
}

/// Compare a successful continuation with one whose last reply never arrives.
pub fn run(key: &Ed25519Signer) -> Result<()> {
    follow(key, false)?;
    follow(key, true)
}
