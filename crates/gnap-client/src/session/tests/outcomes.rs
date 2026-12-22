//! How the next call changes after a definitive reply.
use super::*;

const CONTINUE: &str =
    r#"{"continue":{"uri":"https://as.example/c","access_token":{"value":"third"},"wait":0}}"#;

#[test]
fn a_decision_spends_the_reference_even_if_negotiation_can_continue() {
    let key = signer();
    let changes: ContinueRequest =
        serde_json::from_str(r#"{"access_token":{"access":["files"]}}"#).unwrap();
    let reference = br#"{"interact_ref":"accepted-ref"}"#.as_slice();
    for (error, retry) in [
        ("user_denied", false),
        ("request_denied", false),
        ("too_fast", true),
    ] {
        let reply = format!(
            r#"{{"error":"{error}","continue":{{"uri":"https://as.example/c","access_token":{{"value":"second"}},"wait":0}}}}"#
        );
        for patch in [true, false] {
            for status in [400, 200] {
                let mut answers = vec![Ok(response(200, PENDING)), Ok(response(status, &reply))];
                if patch {
                    answers.push(Ok(response(200, CONTINUE)));
                }
                answers.push(Ok(response(200, APPROVED)));
                let transport = Script::new(answers);
                let mut session = Session::new(&transport, &key, ENDPOINT);
                session.start(&request(), 100).unwrap();
                session.accept_callback(&callback(), 101).unwrap();
                let Ok(Step::Recoverable(refusal)) = session.continue_grant(102) else {
                    panic!("expected a recoverable response for {error}");
                };
                assert_eq!(refusal.error.as_ref().unwrap().code.as_str(), error);
                assert!(session.accept_callback(&callback(), 102).is_err());
                if patch {
                    assert!(matches!(
                        session.modify_grant(&changes, 103),
                        Ok(Step::Pending(_))
                    ));
                }
                assert!(matches!(session.continue_grant(104), Ok(Step::Approved(_))));
                let sent = transport.seen.borrow();
                assert_eq!(sent.len(), if patch { 4 } else { 3 });
                assert_eq!(sent[1].method, "POST");
                assert_eq!(sent[1].body.as_deref(), Some(reference));
                assert_eq!(sent[2].header_value("authorization"), Some("GNAP second"));
                if patch {
                    assert_eq!(sent[2].method, "PATCH");
                    assert_eq!(
                        sent[2].body.as_deref(),
                        Some(br#"{"access_token":{"access":["files"]}}"#.as_slice())
                    );
                    assert_eq!(sent[3].header_value("authorization"), Some("GNAP third"));
                }
                let last = sent.last().unwrap();
                assert_eq!(last.method, "POST");
                assert_eq!(
                    last.body.as_deref(),
                    retry.then_some(reference),
                    "after {error}, patch={patch}, status={status}"
                );
            }
        }
    }
}

#[test]
fn a_final_refusal_ends_the_callback_offer() {
    let key = signer();
    for operation in ["pending PATCH", "POST", "DELETE"] {
        let transport = Script::new(vec![
            Ok(response(200, PENDING)),
            Ok(response(400, r#"{"error":"user_denied"}"#)),
        ]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        session.start(&request(), 100).unwrap();
        let err = match operation {
            "pending PATCH" => session
                .modify_grant(&ContinueRequest::default(), 102)
                .unwrap_err(),
            "POST" => {
                session.accept_callback(&callback(), 101).unwrap();
                session.continue_grant(102).unwrap_err()
            }
            _ => session.revoke_grant(102).unwrap_err(),
        };
        assert!(matches!(err, ClientError::Server(e) if e.code.as_str() == "user_denied"));
        assert_eq!(session.protocol.grant.state(), State::Finalized);
        assert!(session.continuation().is_none());
        let before = session.protocol.clone();
        assert!(
            matches!(session.accept_callback(&callback(), 103), Err(ClientError::Usage(msg)) if msg.contains("no interaction finish")),
            "offer survived {operation}"
        );
        let cb = callback();
        let uri = format!("?hash={}&interact_ref={}", cb.hash, cb.interact_ref);
        assert!(matches!(
            session.accept_redirect(&uri, 103),
            Err(ClientError::Usage(_))
        ));
        let pushed = serde_json::to_vec(&cb).unwrap();
        let error = session.accept_push(&pushed, 103).unwrap_err();
        assert_eq!(
            error.as_callback_error().unwrap().code,
            gnap_registry::ErrorCode::UnknownInteraction
        );
        assert!(session.protocol.interaction_window.is_none());
        assert!(!session.protocol.interaction_finished);
        assert!(session.protocol.validated_ref.is_none());
        assert_eq!(session.protocol, before);
        assert_eq!(transport.seen.borrow().len(), 2);
    }
}

#[test]
fn a_recoverable_denial_preserves_the_new_wait_and_the_spent_reference() {
    let key = signer();
    let denial = r#"{"error":"user_denied","continue":{"uri":"https://as.example/new","access_token":{"value":"replacement"},"wait":5}}"#;
    let transport = Script::new(vec![
        Ok(response(200, PENDING)),
        Ok(response(400, denial)),
        Ok(response(200, APPROVED)),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    session.start(&request(), 100).unwrap();
    session.accept_callback(&callback(), 101).unwrap();
    assert!(matches!(
        session.continue_grant(102),
        Ok(Step::Recoverable(_))
    ));
    assert!(matches!(
        session.accept_callback(&callback(), 103),
        Err(ClientError::Usage(_))
    ));
    assert!(
        matches!(session.continue_grant(106), Err(ClientError::Usage(msg)) if msg.contains("too_fast"))
    );
    assert_eq!(transport.seen.borrow().len(), 2);
    let mut grant = session.protocol.grant.clone();
    let old = Event::ContinueWithInteractRef(callback().interact_ref);
    let replay = grant.apply(old, 107).expect_err("lost the spent reference");
    assert_eq!(replay.code, gnap_registry::ErrorCode::InvalidInteraction);
    assert!(replay.reason.contains("already been used"));
    assert!(matches!(session.continue_grant(107), Ok(Step::Approved(_))));
    let sent = transport.seen.borrow();
    assert_eq!(sent.len(), 3);
    assert_eq!(
        sent[2].header_value("authorization"),
        Some("GNAP replacement")
    );
    assert!(sent[2].body.is_none());
}
