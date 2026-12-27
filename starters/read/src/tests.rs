use super::*;
use gnap::{
    registry::KeyProofingMethod,
    server::{GrantSelector, GrantStore},
    types::{
        Cardinality,
        client::ClientObject,
        key::{Key, Proof},
        token::{AccessTokenRequest, TokenRequest, TokenValue},
    },
};

// An alternative to request() when building the fields directly in Rust.
fn typed_read(client: &Ed25519Signer) -> Result<GrantRequest, Error> {
    Ok(GrantRequest {
        client: Client::ByValue(Box::new(ClientObject {
            key: Key::ByValue(Box::new(KeyObject {
                proof: Proof::Named(KeyProofingMethod::Httpsig),
                jwk: Some(client.public_jwk()?),
                cert: None,
                cert_s256: None,
            })),
            class_id: None,
            display: None,
            extra: serde_json::Map::new(),
        })),
        access_token: Some(AccessTokenRequest {
            cardinality: Cardinality::Single,
            tokens: vec![TokenRequest {
                access: vec![right(READ)],
                label: None,
                flags: vec![],
                extra: serde_json::Map::new(),
            }],
        }),
        existing_access_token: None,
        subject: None,
        user: None,
        interact: None,
        extra: serde_json::Map::new(),
    })
}

#[test]
fn both_constructors_send_the_expected_signed_read() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let link = Local::new(Permit(READ), &Files::new()?.signer)?;
    let expected = json!({
        "client": {"key": {"proof": "httpsig", "jwk": client.public_jwk()?}},
        "access_token": {"access": ["files:read"]}
    });
    for grant in [request(&client, READ)?, typed_read(&client)?] {
        assert!(
            serde_json::to_value(&grant)? == expected,
            "wrong grant fields"
        );
        let mut session = Session::new(&link, &client, GRANT);
        assert!(matches!(session.start(&grant, NOW)?, Step::Approved(_)));
        let tokens = session.usable_tokens(NOW).ok_or("no live token")?;
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].access, Some(vec![right("files:read")]));
        assert_eq!(tokens[0].expires_in, Some(60));
    }
    let write = request(&client, WRITE)?;
    let result = Session::new(&link, &client, GRANT).start(&write, NOW);
    assert!(matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::RequestDenied));
    Ok(())
}

#[test]
fn first_run_checks_approval_and_revocation() -> Result<(), Error> {
    main()
}

fn grant(
    link: &impl HttpTransport,
    client: &Ed25519Signer,
    name: &str,
) -> Result<TokenValue, Error> {
    let mut session = Session::new(link, client, GRANT);
    assert!(matches!(
        session.start(&request(client, name)?, NOW)?,
        Step::Approved(_)
    ));
    Ok(session
        .usable_token(None, NOW)
        .ok_or("expected one live token")?
        .value
        .clone())
}

#[test]
fn only_a_write_grant_can_change_the_note() -> Result<(), Error> {
    let client = Ed25519Signer::generate("writer")?;
    let mut files = Files::new()?;
    for (name, expected_status, expected_note) in [(READ, 403, "original"), (WRITE, 204, "42")] {
        let link = Local::new(Permit(name), &files.signer)?;
        let value = grant(&link, &client, name)?;
        let put = HttpRequest::new("PUT", FILE).json_body(b"42".to_vec());
        let signed = sign_request(put, &client, Some(&value), NOW)?;
        let response = files.serve(&link, &signed);
        assert_eq!(
            files.note,
            expected_note.as_bytes(),
            "unexpected bytes after {name} PUT"
        );
        assert_eq!(response, (expected_status, vec![]));
        assert_eq!(link.active.take(), Some(name == WRITE));
    }
    Ok(())
}

#[test]
fn replay_fails_while_the_token_remains_active() -> Result<(), Error> {
    let mut files = Files::new()?;
    let link = Local::new(Permit(READ), &files.signer)?;
    let client = Ed25519Signer::generate("reader")?;
    let value = grant(&link, &client, READ)?;
    let get = || sign_request(HttpRequest::new("GET", FILE), &client, Some(&value), NOW);
    let signed = get()?;
    assert_eq!(files.serve(&link, &signed), (200, b"original".to_vec()));
    assert_eq!(link.active.take(), Some(true));
    assert_eq!(files.serve(&link, &signed), (403, vec![]));
    assert_eq!(link.active.take(), Some(true));
    assert_eq!(files.serve(&link, &get()?), (200, b"original".to_vec()));
    Ok(())
}

#[test]
fn revocation_changes_the_as_record_and_the_next_introspection() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let mut files = Files::new()?;
    let link = Local::new(Permit(READ), &files.signer)?;
    let mut session = Session::new(&link, &client, GRANT);
    assert!(matches!(
        session.start(&request(&client, READ)?, NOW)?,
        Step::Approved(_)
    ));
    let value = session
        .usable_token(None, NOW)
        .ok_or("expected one live token")?
        .value
        .clone();
    let stored = || {
        link.server
            .storage()
            .lookup(GrantSelector::AccessToken(value.as_str()))
    };
    let get = || sign_request(HttpRequest::new("GET", FILE), &client, Some(&value), NOW);
    assert!(stored()?.is_some());
    let first = get()?;
    assert_eq!(files.serve(&link, &first), (200, b"original".to_vec()));
    assert_eq!(link.active.take(), Some(true));
    session.revoke_token(None, NOW)?;
    assert!(stored()?.is_none());
    assert!(session.usable_tokens(NOW).is_none());
    let later = get()?;
    assert!(
        first
            .header_values("Signature-Input")
            .ne(later.header_values("Signature-Input"))
    );
    assert_eq!(files.serve(&link, &later), (403, vec![]));
    assert_eq!(link.active.take(), Some(false));
    Ok(())
}

// Reuse the same decision with the SDK's default token_lifetime.
struct DefaultLifetime;
impl Policy for DefaultLifetime {
    fn evaluate(&self, req: &GrantRequest) -> Decision {
        Permit(READ).evaluate(req)
    }
}

// Observe only status, dates and field presence. Never log the issuer's response.
struct Probe<'a, P> {
    link: &'a Local<P>,
    discovery: Cell<Option<u16>>,
    introspection: Cell<Option<u16>>,
    expiry: Cell<Option<u64>>,
    add_subject: bool,
}

impl<P: Policy> HttpTransport for Probe<'_, P> {
    type Error = &'static str;

    fn send(&self, req: HttpRequest) -> Result<HttpResponse, Self::Error> {
        if req.url == DISCOVERY {
            assert_eq!(req.method, "GET");
            let reply = self.link.send(req)?;
            assert_eq!(self.discovery.replace(Some(reply.status)), None);
            return Ok(reply);
        }
        assert_eq!(self.discovery.get(), Some(200));
        assert_eq!(req.url, INTROSPECT);
        assert_eq!(req.method, "POST");
        assert_eq!(req.header_values("Signature").count(), 1);
        let mut reply = self.link.send(req)?;
        assert_eq!(self.introspection.replace(Some(reply.status)), None);
        let mut fields: Value = serde_json::from_slice(&reply.body).map_err(|_| "invalid JSON")?;
        assert_eq!(fields["active"].as_bool(), Some(true));
        assert_eq!(fields["iat"].as_u64(), Some(NOW));
        assert!(fields.get("sub").is_none());
        assert!(fields.get("aud").is_none());
        assert_eq!(fields["access"], json!(["files:read"]));
        if let Some(exp) = fields.get("exp") {
            self.expiry.set(Some(exp.as_u64().ok_or("invalid expiry")?));
        }
        if self.add_subject {
            // Synthetic issuer agreement for this test alone.
            fields["sub"] = json!("approved-owner");
            reply.body = serde_json::to_vec(&fields).map_err(|_| "cannot build fixture")?;
        }
        Ok(reply)
    }
}

#[derive(Debug, PartialEq)]
struct Observation {
    expiry: Option<u64>,
    calls: usize,
    decision: Result<Vec<u8>, AuthorizationError>,
}

fn read_with(
    policy: impl Policy,
    require_subject: bool,
    add_subject: bool,
) -> Result<Observation, Error> {
    let client = Ed25519Signer::generate("reader")?;
    let files = Files::new()?;
    let distinct_keys = client.public_jwk()?["x"] != files.signer.public_jwk()?["x"];
    assert!(distinct_keys, "the RS needs a separate key");
    let link = Local::new(policy, &files.signer)?;
    let value = grant(&link, &client, READ)?;
    let req = sign_request(HttpRequest::new("GET", FILE), &client, Some(&value), NOW)?;
    let probe = Probe {
        link: &link,
        discovery: Cell::new(None),
        introspection: Cell::new(None),
        expiry: Cell::new(None),
        add_subject,
    };
    let calls = Cell::new(0);
    let validate = |token: &TokenInfo<'_>| {
        calls.set(calls.get() + 1);
        assert_eq!(token.subject.is_some(), add_subject);
        if require_subject && token.subject != Some("approved-owner") {
            return Err(AuthorizationError::Denied);
        }
        check_right(token, READ)
    };
    let decision = files.authorize(&probe, &req, READ, &validate);
    assert_eq!(probe.discovery.get(), Some(200));
    assert_eq!(probe.introspection.get(), Some(200));
    assert_eq!(link.active.take(), Some(true));
    Ok(Observation {
        expiry: probe.expiry.get(),
        calls: calls.get(),
        decision,
    })
}

#[test]
fn missing_expiry_stops_before_either_policy() -> Result<(), Error> {
    for require_subject in [true, false] {
        let observed = read_with(DefaultLifetime, require_subject, false)?;
        assert_eq!(observed.expiry, None);
        assert_eq!(observed.calls, 0);
        assert_eq!(observed.decision, Err(AuthorizationError::Unavailable));
    }
    Ok(())
}

#[test]
fn finite_read_needs_the_right_but_no_subject() -> Result<(), Error> {
    let observed = read_with(Permit(READ), false, false)?;
    assert_eq!(
        observed.expiry,
        Some(NOW + 60),
        "missing finite expiry before local policy: {observed:?}"
    );
    assert_eq!(observed.calls, 1);
    assert_eq!(observed.decision, Ok(vec![]));
    Ok(())
}

#[test]
fn subject_policy_denies_the_actual_as_response() -> Result<(), Error> {
    let observed = read_with(Permit(READ), true, false)?;
    assert_eq!(observed.expiry, Some(NOW + 60));
    assert_eq!(observed.calls, 1);
    assert_eq!(observed.decision, Err(AuthorizationError::Denied));
    Ok(())
}

#[test]
fn synthetic_subject_fixture_allows_the_same_policy() -> Result<(), Error> {
    let observed = read_with(Permit(READ), true, true)?;
    assert_eq!(observed.expiry, Some(NOW + 60));
    assert_eq!(observed.calls, 1);
    assert_eq!(observed.decision, Ok(vec![]));
    Ok(())
}

#[test]
fn the_route_conceals_an_unusable_as_response() -> Result<(), Error> {
    let mut files = Files::new()?;
    let link = Local::new(DefaultLifetime, &files.signer)?;
    let client = Ed25519Signer::generate("reader")?;
    let value = grant(&link, &client, READ)?;
    let req = sign_request(HttpRequest::new("GET", FILE), &client, Some(&value), NOW)?;
    assert_eq!(files.serve(&link, &req), (503, vec![]));
    assert_eq!(link.active.take(), Some(true));
    Ok(())
}
