//! A pending offer must not require a callback the client cannot validate.
use super::*;

const POLL: &str =
    r#"{"continue":{"uri":"https://as.example/c","access_token":{"value":"next"},"wait":0}}"#;

fn without_finish() -> GrantRequest {
    let mut grant = request();
    grant.interact.as_mut().unwrap().finish = None;
    grant
}

#[test]
fn an_unrequested_finish_cannot_turn_a_poll_into_a_callback_wait() {
    let key = signer();
    let no_finish = PENDING.replace(r#","finish":"as-nonce""#, "");
    for stage in ["start", "poll", "modify"] {
        let mut replies = Vec::new();
        if stage != "start" {
            replies.push(Ok(response(200, &no_finish)));
        }
        replies.push(Ok(response(200, PENDING)));
        let transport = Script::new(replies);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        if stage != "start" {
            assert!(matches!(
                session.start(&without_finish(), 100),
                Ok(Step::Pending(_))
            ));
        }
        let before = session.protocol.clone();
        let result = match stage {
            "start" => session.start(&without_finish(), 100),
            "poll" => session.continue_grant(101),
            _ => session.modify_grant(&ContinueRequest::default(), 101),
        };
        assert!(
            matches!(&result, Err(ClientError::Protocol(msg)) if msg.contains("interact.finish") && msg.contains("request")),
            "{stage}: {result:?}"
        );
        assert_eq!(session.protocol, before);
        assert_eq!(
            transport.seen.borrow().len(),
            if stage == "start" { 1 } else { 2 }
        );
    }

    let transport = Script::new(vec![
        Ok(response(200, &no_finish)),
        Ok(response(200, APPROVED)),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    assert!(matches!(
        session.start(&without_finish(), 100),
        Ok(Step::Pending(_))
    ));
    assert!(matches!(session.continue_grant(101), Ok(Step::Approved(_))));
    assert_eq!(transport.seen.borrow().len(), 2);
}

#[test]
fn a_push_finish_does_not_need_a_start_mode() {
    let key = signer();
    let grant: GrantRequest = serde_json::from_str(r#"{"client":"client","access_token":{"access":["files"]},"interact":{"start":[],"finish":{"method":"push","uri":"https://client.example/push","nonce":"client-nonce"}}}"#).unwrap();
    let push = PENDING.replace(r#""redirect":"https://as.example/i","#, "");
    let transport = Script::new(vec![Ok(response(200, &push)), Ok(response(200, APPROVED))]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    assert!(matches!(session.start(&grant, 100), Ok(Step::Pending(_))));
    assert_eq!(session.protocol.offered_modes, Vec::<String>::new());
    session.accept_callback(&callback(), 101).unwrap();
    assert!(matches!(session.continue_grant(102), Ok(Step::Approved(_))));
    assert_eq!(transport.seen.borrow().len(), 2);
}

#[test]
fn a_finish_nonce_must_fit_the_callback_input() {
    let key = signer();
    for nonce in ["", "café", r"first\nsecond"] {
        let pending = PENDING.replace("as-nonce", nonce);
        let transport = Script::new(vec![Ok(response(200, &pending))]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        let before = session.protocol.clone();
        let result = session.start(&request(), 100);
        assert!(
            matches!(&result, Err(ClientError::Protocol(msg)) if msg.contains("interact.finish") && msg.contains("ASCII")),
            "{nonce:?}: {result:?}"
        );
        assert_eq!(session.protocol, before);
        assert_eq!(transport.seen.borrow().len(), 1);
    }
}

#[test]
fn a_replaced_interaction_cannot_wait_for_the_previous_callback() {
    let key = signer();
    for finish in [false, true] {
        for already_finished in [false, true] {
            let transport = Script::new(vec![
                Ok(response(200, PENDING)),
                Ok(response(200, POLL)),
                Ok(response(200, APPROVED)),
            ]);
            let mut session = Session::new(&transport, &key, ENDPOINT);
            session.start(&request(), 100).unwrap();
            if already_finished {
                session.accept_callback(&callback(), 101).unwrap();
            }
            let changes = ContinueRequest {
                interact: if finish { request() } else { without_finish() }.interact,
                ..ContinueRequest::default()
            };
            assert!(matches!(
                session.modify_grant(&changes, 102),
                Ok(Step::Pending(_))
            ));
            assert_eq!(session.protocol.client_nonce.is_some(), finish);
            assert!(session.protocol.as_nonce.is_none());
            assert!(session.protocol.interaction_window.is_none());
            assert!(!session.protocol.interaction_finished);
            assert!(session.protocol.validated_ref.is_none());
            assert!(matches!(session.accept_callback(&callback(), 103),
                Err(ClientError::Usage(msg)) if msg.contains("no interaction finish")));
            assert!(matches!(session.continue_grant(103), Ok(Step::Approved(_))));
            let sent = transport.seen.borrow();
            assert_eq!(sent.len(), 3);
            assert_eq!(sent[1].method, "PATCH");
            assert!(sent[2].body.is_none());
        }
    }
}

#[test]
fn a_patch_keeps_an_unchanged_interaction_and_honors_a_new_reply() {
    let key = signer();
    for replace in [false, true] {
        let reply = if replace { PENDING } else { POLL };
        let transport = Script::new(vec![
            Ok(response(200, PENDING)),
            Ok(response(200, reply)),
            Ok(response(200, APPROVED)),
        ]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        session.start(&request(), 100).unwrap();
        let changes = ContinueRequest {
            interact: if replace { request().interact } else { None },
            ..ContinueRequest::default()
        };
        assert!(matches!(
            session.modify_grant(&changes, 101),
            Ok(Step::Pending(_))
        ));
        assert!(
            matches!(session.continue_grant(102), Err(ClientError::Usage(msg)) if msg.contains("callback"))
        );
        assert_eq!(transport.seen.borrow().len(), 2);
        session.accept_callback(&callback(), 102).unwrap();
        assert!(matches!(session.continue_grant(103), Ok(Step::Approved(_))));
        assert_eq!(transport.seen.borrow().len(), 3);
    }
}

#[test]
fn an_unchanged_pending_interaction_keeps_its_unsent_reference_across_a_patch() {
    let key = signer();
    for early in [true, false] {
        let transport = Script::new(vec![
            Ok(response(200, PENDING)),
            Ok(response(200, POLL)),
            Ok(response(200, POLL)),
            Ok(response(200, APPROVED)),
        ]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        session.start(&request(), 100).unwrap();
        if early {
            session.accept_callback(&callback(), 101).unwrap();
        }
        assert!(matches!(
            session.modify_grant(&ContinueRequest::default(), 102),
            Ok(Step::Pending(_))
        ));
        if !early {
            session.accept_callback(&callback(), 103).unwrap();
        }
        assert!(matches!(session.continue_grant(104), Ok(Step::Pending(_))));
        assert!(matches!(session.continue_grant(105), Ok(Step::Approved(_))));
        let sent = transport.seen.borrow();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[1].method, "PATCH");
        assert_eq!(sent[1].body.as_deref(), Some(b"{}".as_slice()));
        assert_eq!(sent[2].method, "POST");
        assert_eq!(
            sent[2].body.as_deref(),
            Some(br#"{"interact_ref":"accepted-ref"}"#.as_slice()),
            "early = {early}"
        );
        assert!(sent[3].body.is_none());
    }
}

#[test]
fn an_approved_patch_does_not_forward_a_pending_reference() {
    let key = signer();
    let transport = Script::new(vec![
        Ok(response(200, PENDING)),
        Ok(response(200, APPROVED)),
        Ok(response(200, "{}")),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    session.start(&request(), 100).unwrap();
    session.accept_callback(&callback(), 101).unwrap();
    assert!(matches!(
        session.modify_grant(&ContinueRequest::default(), 102),
        Ok(Step::Approved(_))
    ));
    assert!(session.protocol.validated_ref.is_none());
    assert!(matches!(session.continue_grant(103), Ok(Step::Approved(_))));
    let sent = transport.seen.borrow();
    assert_eq!(sent.len(), 3);
    assert!(sent[2].body.is_none());
}

#[test]
fn a_new_interaction_reply_needs_the_new_servers_nonce() {
    let key = signer();
    let next = PENDING.replace("as-nonce", "next-as");
    let transport = Script::new(vec![
        Ok(response(200, PENDING)),
        Ok(response(200, &next)),
        Ok(response(200, APPROVED)),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    session.start(&request(), 100).unwrap();
    session.accept_callback(&callback(), 101).unwrap();
    assert!(matches!(
        session.modify_grant(&ContinueRequest::default(), 102),
        Ok(Step::Pending(_))
    ));
    assert!(session.protocol.validated_ref.is_none());
    assert!(matches!(
        session.accept_callback(&callback(), 103),
        Err(ClientError::Interaction(_))
    ));
    assert!(
        matches!(session.continue_grant(103), Err(ClientError::Usage(msg)) if msg.contains("callback"))
    );
    let next = next_callback();
    session.accept_callback(&next, 104).unwrap();
    assert!(matches!(session.continue_grant(105), Ok(Step::Approved(_))));
    let sent = transport.seen.borrow();
    assert_eq!(sent.len(), 3);
    assert_eq!(
        sent[2].body.as_deref(),
        Some(br#"{"interact_ref":"next-ref"}"#.as_slice())
    );
}

fn next_callback() -> InteractCallback {
    InteractCallback {
        hash: interaction_hash(
            &InteractionHashInput {
                client_nonce: "client-nonce",
                as_nonce: "next-as",
                interact_ref: "next-ref",
                grant_endpoint: ENDPOINT,
            },
            HashMethod::Sha256,
        )
        .unwrap(),
        interact_ref: "next-ref".into(),
    }
}

#[test]
fn approval_retires_the_finish_before_a_later_pending_patch() {
    let key = signer();
    for (accepted, now) in [(false, 104), (false, 140), (true, 104), (true, 140)] {
        let transport = Script::new(vec![
            Ok(response(200, PENDING)),
            Ok(response(200, APPROVED)),
            Ok(response(200, POLL)),
            Ok(response(200, APPROVED)),
        ]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        session.start(&request(), 100).unwrap();
        let method = session.protocol.hash_method;
        if accepted {
            session.accept_callback(&callback(), 101).unwrap();
        }
        let changes = ContinueRequest::default();
        assert!(matches!(
            session.modify_grant(&changes, 102),
            Ok(Step::Approved(_))
        ));
        assert!(matches!(
            session.modify_grant(&changes, now),
            Ok(Step::Pending(_))
        ));
        assert!(
            matches!(session.accept_callback(&callback(), now), Err(ClientError::Usage(msg)) if msg.contains("no interaction finish")),
            "old finish still active at {now}, accepted = {accepted}"
        );
        assert_eq!(
            session.protocol.client_nonce.as_deref(),
            Some("client-nonce")
        );
        assert_eq!(session.protocol.hash_method, method);
        assert!(session.protocol.interaction_window.is_none());
        assert!(!session.protocol.interaction_finished);
        assert!(matches!(
            session.continue_grant(now + 1),
            Ok(Step::Approved(_))
        ));
        let sent = transport.seen.borrow();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[3].method, "POST");
        assert!(sent[3].body.is_none());
    }
}

#[test]
fn a_new_finish_after_approval_can_use_the_original_client_offer() {
    let key = signer();
    let next = PENDING.replace("as-nonce", "next-as");
    let transport = Script::new(vec![
        Ok(response(200, PENDING)),
        Ok(response(200, APPROVED)),
        Ok(response(200, &next)),
        Ok(response(200, APPROVED)),
    ]);
    let mut session = Session::new(&transport, &key, ENDPOINT);
    session.start(&request(), 100).unwrap();
    let changes = ContinueRequest::default();
    assert!(matches!(
        session.modify_grant(&changes, 102),
        Ok(Step::Approved(_))
    ));
    assert!(matches!(
        session.modify_grant(&changes, 140),
        Ok(Step::Pending(_))
    ));
    assert!(matches!(
        session.accept_callback(&callback(), 141),
        Err(ClientError::Interaction(_))
    ));
    session.accept_callback(&next_callback(), 141).unwrap();
    assert!(matches!(session.continue_grant(142), Ok(Step::Approved(_))));
    let sent = transport.seen.borrow();
    assert_eq!(sent.len(), 4);
    assert_eq!(
        sent[3].body.as_deref(),
        Some(br#"{"interact_ref":"next-ref"}"#.as_slice())
    );
}

#[test]
fn a_push_after_approval_still_has_an_unknown_interaction_reply() {
    let key = signer();
    let grant: GrantRequest = serde_json::from_str(r#"{"client":"client","access_token":{"access":["files"]},"interact":{"start":[],"finish":{"method":"push","uri":"https://client.example/push","nonce":"client-nonce"}}}"#).unwrap();
    let push = PENDING.replace(r#""redirect":"https://as.example/i","#, "");
    let accepted = serde_json::to_vec(&callback()).unwrap();
    let wrong = br#"{"hash":"wrong","interact_ref":"duplicate"}"#;
    for patch in [true, false] {
        let transport = Script::new(vec![Ok(response(200, &push)), Ok(response(200, APPROVED))]);
        let mut session = Session::new(&transport, &key, ENDPOINT);
        let error = session.accept_push(&accepted, 99).unwrap_err();
        assert_eq!(
            error.as_callback_error().map(|e| e.code),
            Some(gnap_registry::ErrorCode::UnknownInteraction)
        );
        assert!(transport.seen.borrow().is_empty());
        session.start(&grant, 100).unwrap();
        let decision = if patch {
            session.modify_grant(&ContinueRequest::default(), 102)
        } else {
            session.accept_push(&accepted, 101).unwrap();
            session.continue_grant(102)
        };
        assert!(matches!(decision, Ok(Step::Approved(_))));
        let before = session.protocol.clone();
        for (case, input) in [
            ("malformed", b"{}".as_slice()),
            ("wrong hash", wrong.as_slice()),
            ("old reference", accepted.as_slice()),
        ] {
            let error = session.accept_push(input, 103).unwrap_err();
            assert_eq!(
                error.as_callback_error().map(|e| e.code),
                Some(gnap_registry::ErrorCode::UnknownInteraction),
                "late push: {case}, patch = {patch}"
            );
            assert_eq!(session.protocol, before);
            assert_eq!(transport.seen.borrow().len(), 2);
        }
        assert!(matches!(
            session.accept_callback(&callback(), 104),
            Err(ClientError::Usage(_))
        ));
        assert_eq!(session.protocol, before);
    }
}
