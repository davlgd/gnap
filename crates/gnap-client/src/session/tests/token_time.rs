//! An earlier clock reading cannot make a locally issued token usable.
use super::*;

#[test]
fn both_lookups_require_the_issuance_time_and_an_open_lifetime() {
    let key = signer();
    for (expiry, live) in [(Some(0), false), (Some(20), true), (None, true)] {
        let reply = expiry.map_or_else(
            || APPROVED.replace(r#","expires_in":20"#, ""),
            |seconds| APPROVED.replace(r#""expires_in":20"#, &format!(r#""expires_in":{seconds}"#)),
        );
        let transport = Script::new(vec![Ok(response(200, &reply))]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        assert!(matches!(
            session.start(&request(), 100),
            Ok(Step::Approved(_))
        ));
        for (now, available) in [
            (100, live),
            (119, live),
            (120, expiry.is_none()),
            (u64::MAX, expiry.is_none()),
            (99, false),
            (0, false),
        ] {
            let one = session.usable_token(None, now);
            let all = session.usable_tokens(now);
            assert_eq!(
                one.is_some(),
                available,
                "single lookup at {now}, expires_in={expiry:?}"
            );
            assert_eq!(
                all.is_some(),
                available,
                "all tokens at {now}, expires_in={expiry:?}"
            );
            assert_eq!(one, all.as_ref().map(|list| list[0]));
        }
        assert_eq!(transport.seen.borrow().len(), 1);
    }
}

#[test]
fn an_expiry_beyond_the_clock_range_keeps_the_last_second_usable() {
    let key = signer();
    let issued_at = 100;
    let last = u64::MAX;
    let elapsed = last - issued_at;
    for (seconds, live) in [
        (elapsed - 1, false),
        (elapsed, false),
        (elapsed + 1, true),
        (last, true),
    ] {
        let reply = APPROVED.replace(r#""expires_in":20"#, &format!(r#""expires_in":{seconds}"#));
        let transport = Script::new(vec![Ok(response(200, &reply))]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        assert!(matches!(
            session.start(&request(), issued_at),
            Ok(Step::Approved(_))
        ));
        let available = |now| {
            (
                session.usable_token(None, now).is_some(),
                session.usable_tokens(now).is_some(),
            )
        };
        assert_eq!(available(issued_at - 1), (false, false));
        assert_eq!(available(issued_at), (true, true));
        assert_eq!(available(last), (live, live), "expires_in={seconds}");
        assert_eq!(transport.seen.borrow().len(), 1);
    }
}
