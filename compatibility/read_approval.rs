// Append these tests after the Notes policy in the first read's src/tests.rs.
fn note_request(client: &Ed25519Signer, slots: Value) -> Result<GrantRequest, Error> {
    let mut req = request(client, READ)?;
    req.access_token = serde_json::from_value(slots)?;
    Ok(req)
}

#[test]
fn guide_approval_selects_each_live_token_by_label() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let view = json!({"label": "view", "access": [READ]});
    let edit = json!({"label": "edit", "access": [WRITE]});
    for slots in [json!([view, edit]), json!([edit, view])] {
        let req = note_request(&client, slots)?;
        for allow_edit in [false, true] {
            let mut files = Files::new()?;
            let link = Local::new(Notes { allow_edit }, &files.signer)?;
            let mut session = Session::new(&link, &client, GRANT);
            let Step::Approved(reply) = session.start(&req, NOW)? else {
                return Err("expected approval".into());
            };
            let issued = reply.access_token.ok_or("missing tokens")?;
            assert_eq!(issued.cardinality, Cardinality::Multiple);
            assert_eq!(issued.tokens.len(), if allow_edit { 2 } else { 1 });
            for token in &issued.tokens {
                assert_eq!(token.expires_in, Some(60));
            }

            // Select the operation's label before asking for its signer.
            if let Some(token) = session.usable_token(Some("edit"), NOW) {
                assert!(allow_edit);
                assert_eq!(token.label.as_deref(), Some("edit"));
                assert_eq!(token.access, Some(vec![right(WRITE)]));
                assert!(session.usable_token(None, NOW).is_none());
                let put = HttpRequest::new("PUT", FILE).json_body(b"42".to_vec());
                let signer = session.signer_for(Some("edit"))?;
                let signed = sign_request(put, signer, Some(&token.value), NOW)?;
                assert_eq!(files.serve(&link, &signed), (204, vec![]));
                assert_eq!(link.active.take(), Some(true));
                assert_eq!(files.note, b"42");
                // Keep a synthetic copy only to exercise the resource server.
                let retired = token.value.clone();
                session.revoke_token(Some("edit"), NOW)?;
                assert!(session.usable_token(Some("edit"), NOW).is_none());
                let put = HttpRequest::new("PUT", FILE).json_body(b"13".to_vec());
                let later = sign_request(put, &client, Some(&retired), NOW)?;
                assert!(
                    signed
                        .header_values("Signature-Input")
                        .ne(later.header_values("Signature-Input"))
                );
                assert_eq!(files.serve(&link, &later), (403, vec![]));
                assert_eq!(link.active.take(), Some(false));
                assert_eq!(files.note, b"42");
            } else {
                assert!(!allow_edit);
                let only = session.usable_token(None, NOW).ok_or("missing view")?;
                assert_eq!(only.label.as_deref(), Some("view"));
                assert!(matches!(
                    session.signer_for(Some("edit")),
                    Err(ClientError::Usage(_))
                ));
                assert_eq!(link.active.take(), None, "no PUT reached introspection");
                assert_eq!(files.note, b"original");
            }

            let token = session
                .usable_token(Some("view"), NOW)
                .ok_or("missing view")?;
            assert_eq!(token.label.as_deref(), Some("view"));
            assert_eq!(token.access, Some(vec![right(READ)]));
            let signer = session.signer_for(Some("view"))?;
            let signed = sign_request(
                HttpRequest::new("GET", FILE),
                signer,
                Some(&token.value),
                NOW,
            )?;
            let expected = if allow_edit {
                b"42".to_vec()
            } else {
                b"original".to_vec()
            };
            assert_eq!(files.serve(&link, &signed), (200, expected));
            assert_eq!(link.active.take(), Some(true));
            assert!(session.usable_token(Some("view"), NOW + 59).is_some());
            assert!(session.usable_token(Some("view"), NOW + 60).is_none());
            assert!(session.signer_for(Some("view")).is_ok());
        }
    }
    Ok(())
}

#[test]
fn guide_approval_revokes_view_before_edit() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let mut files = Files::new()?;
    let link = Local::new(Notes { allow_edit: true }, &files.signer)?;
    let mut session = Session::new(&link, &client, GRANT);
    let slots = json!([
        {"label": "view", "access": [READ]},
        {"label": "edit", "access": [WRITE]}
    ]);
    let req = note_request(&client, slots)?;
    assert!(matches!(session.start(&req, NOW)?, Step::Approved(_)));

    let view = session
        .usable_token(Some("view"), NOW)
        .ok_or("missing view")?
        .value
        .clone();
    let get = || sign_request(HttpRequest::new("GET", FILE), &client, Some(&view), NOW);
    let first = get()?;
    assert_eq!(files.serve(&link, &first), (200, b"original".to_vec()));
    assert_eq!(link.active.take(), Some(true));
    session.revoke_token(Some("view"), NOW)?;
    assert!(session.usable_token(Some("view"), NOW).is_none());
    let later = get()?;
    assert!(
        first
            .header_values("Signature-Input")
            .ne(later.header_values("Signature-Input"))
    );
    assert_eq!(files.serve(&link, &later), (403, vec![]));
    assert_eq!(link.active.take(), Some(false));
    assert_eq!(files.note, b"original");

    let edit = session
        .usable_token(Some("edit"), NOW)
        .ok_or("missing edit")?;
    let put = HttpRequest::new("PUT", FILE).json_body(b"42".to_vec());
    let signer = session.signer_for(Some("edit"))?;
    let signed = sign_request(put, signer, Some(&edit.value), NOW)?;
    assert_eq!(files.serve(&link, &signed), (204, vec![]));
    assert_eq!(link.active.take(), Some(true));
    assert_eq!(files.note, b"42");
    Ok(())
}

#[test]
fn guide_approval_requires_both_label_and_right_pairs() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let files = Files::new()?;
    let view = json!({"label": "view", "access": [READ]});
    let edit = json!({"label": "edit", "access": [WRITE]});
    let wrong_view = json!({"label": "view", "access": [WRITE]});
    let wrong_edit = json!({"label": "edit", "access": [READ]});
    let other_read = json!({"label": "other", "access": [READ]});
    let other_write = json!({"label": "other", "access": [WRITE]});
    let broad_view = json!({"label": "view", "access": [READ, WRITE]});
    let broad_edit = json!({"label": "edit", "access": [WRITE, READ]});
    for (case, slots) in [
        ("no tokens", Value::Null), // None omits access_token on the wire.
        ("only view", json!([view])),
        ("only edit", json!([edit])),
        ("third token", json!([view, edit, other_read])),
        ("wrong read right", json!([wrong_view, edit])),
        ("wrong write right", json!([view, wrong_edit])),
        ("swapped rights", json!([wrong_view, wrong_edit])),
        ("wrong read label", json!([other_read, edit])),
        ("wrong write label", json!([view, other_write])),
        ("extra write right", json!([broad_view, edit])),
        ("extra read right", json!([view, broad_edit])),
    ] {
        let req = note_request(&client, slots)?;
        for allow_edit in [false, true] {
            let link = Local::new(Notes { allow_edit }, &files.signer)?;
            let mut session = Session::new(&link, &client, GRANT);
            let result = session.start(&req, NOW);
            assert!(
                matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::RequestDenied),
                "expected request_denied for {case} with allow_edit={allow_edit}"
            );
            assert!(session.usable_tokens(NOW).is_none());
        }
    }
    Ok(())
}
