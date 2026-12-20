//! Two independent HTTPS configurations. Exchange signed messages in process
//! so each control can change just one field before the client consumes it.
use super::*;
use gnap_subject::AssertionError;
use std::{cell::Cell, rc::Rc};

mod release;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Ordinary,
    AccessOnly,
    SameSubject,
    OtherSubject,
    OtherAudience,
}

struct Wire<'a> {
    app: &'a App,
    check: Check,
    at: Rc<Cell<u64>>,
    alter: &'a dyn Fn(&mut Value),
}

impl HttpTransport for Wire<'_> {
    type Error = String;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let continuing = request.url == format!("{}/continue", self.app.origin);
        let mut reply = if continuing
            && matches!(
                self.check,
                Check::SameSubject | Check::OtherSubject | Check::OtherAudience
            ) {
            release::observe(self.app, &request, self.at.get(), self.check)
        } else {
            self.app.server.handle(&request, self.at.get())
        };
        assert!(reply.has_no_store());
        if continuing && self.check == Check::OtherSubject {
            assert_eq!(reply.status, 500, "conflicting signed subject");
            assert!(
                reply.body == b"server configuration: subject identifiers name different parties"
            );
            return Ok(reply);
        }
        let mut body: Value = serde_json::from_slice(&reply.body).unwrap();
        if !continuing || body.get("error").is_some() || self.check == Check::AccessOnly {
            for name in ["subject", "sub_ids", "assertions"] {
                assert!(body.get(name).is_none(), "unexpected identity field {name}");
            }
            let decisions = self.app.decisions.lock().unwrap();
            let identity = decisions.identity.as_ref().unwrap();
            let raw = std::str::from_utf8(&reply.body).unwrap();
            assert!(!raw.contains(&identity.subject) && !raw.contains(&identity.sky));
        }
        if body.get("error").is_some() {
            assert_eq!(reply.status, 400);
            assert_eq!(
                body,
                json!({"error":{"code":"user_denied","description":"the request was denied"}})
            );
            assert!(body.get("access_token").is_none());
            assert!(body.get("subject").is_none());
        } else if continuing && self.check == Check::AccessOnly {
            assert_eq!(reply.status, 200);
            assert_eq!(body["access_token"]["access"], json!([FOLDER_READ]));
        } else if let Some(subject) = body.get_mut("subject") {
            (self.alter)(subject);
            reply.body = serde_json::to_vec(&body).unwrap();
        }
        Ok(reply)
    }
}

fn lab(origin: &str) -> (App, Arc<Identity>) {
    let app = crate::tests::test_app_at(origin);
    let identity = Identity::generate(origin, &app.signer).unwrap().unwrap();
    app.decisions.lock().unwrap().identity = Some(identity.clone());
    (app, identity)
}

fn exchange<'a>(
    app: &'a App,
    mode: &str,
    owner: Option<Owner>,
    alter: &'a dyn Fn(&mut Value),
) -> (Session<Wire<'a>, &'a Ps256Signer>, String) {
    checked_exchange(app, mode, owner, alter, Check::Ordinary)
}

fn checked_exchange<'a>(
    app: &'a App,
    mode: &str,
    owner: Option<Owner>,
    alter: &'a dyn Fn(&mut Value),
    check: Check,
) -> (Session<Wire<'a>, &'a Ps256Signer>, String) {
    let callback = app
        .decisions
        .lock()
        .unwrap()
        .push
        .register("test-client", &app.origin)
        .unwrap();
    let nonce = fresh_nonce().unwrap();
    let mut request: GrantRequest = serde_json::from_value(json!({
        "client":"test-client", "access_token":{"access":[FOLDER_READ]}, "subject":identity::request(),
        "interact":{"start":[mode], "finish":{"method":"push","uri":callback.uri,
            "nonce":nonce,"hash_method":"sha-256"}}
    })).unwrap();
    if check == Check::AccessOnly {
        request.subject = None;
    }
    let at = Rc::new(Cell::new(now()));
    let wire = Wire {
        app,
        check,
        at: at.clone(),
        alter,
    };
    let mut client =
        Session::new(wire, app.signer.as_ref(), format!("{}/gnap", app.origin)).supporting(&[mode]);
    let pending = client.start(&request, at.get()).unwrap();
    assert!(pending.response().subject.is_none());
    assert!(pending.response().access_token.is_none());
    let interaction = pending.response().interact.as_ref().unwrap();
    let handle = if check == Check::AccessOnly {
        // The lab uses a redirect start for push without a subject request.
        interaction
            .redirect
            .as_ref()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned()
    } else {
        let offer =
            secondary_device::Offer::from_response(mode, interaction, Instant::now()).unwrap();
        app.server.resolve_user_code(offer.code(), now()).unwrap()
    };
    let id = app
        .storage
        .lookup(GrantSelector::Interaction(&handle))
        .unwrap()
        .unwrap()
        .id;
    app.decisions
        .lock()
        .unwrap()
        .push
        .bind(&callback, id)
        .unwrap();

    // Record a synthetic decision and capture the AS's actual push body.
    // The browser tests exercise the owner page and delivery separately.
    let allowed = if owner.is_some() {
        multiple::Choice::All
    } else {
        multiple::Choice::Denied
    };
    let Finish::Push { uri, body } = consent_complete_choice(
        &app.server,
        &app.storage,
        &app.decisions,
        "test-client",
        id,
        &handle,
        allowed,
    )
    .unwrap() else {
        panic!("missing push")
    };
    assert_eq!(uri, callback.uri);
    if let Some(owner) = owner {
        let mut decisions = app.decisions.lock().unwrap();
        let consent = decisions.grants.get_mut(&id).unwrap();
        assert_eq!(consent.request, request);
        consent.owner = owner;
    }
    let continuation = pending.response().r#continue.as_ref().unwrap();
    // Advance both clocks past wait so an early poll can only fail for the callback.
    at.set(now() + continuation.effective_wait());
    let mut wrong = InteractCallback::from_push(&body).unwrap();
    wrong.interact_ref = fresh_nonce().unwrap();
    assert!(matches!(
        client.accept_callback(&wrong, at.get()),
        Err(ClientError::Interaction(e)) if e.contains("interaction hash does not validate")
    ));
    assert!(matches!(
        client.continue_grant(at.get()),
        Err(ClientError::Usage(e)) if e.contains("interaction reference from the callback")
    ));
    assert!(client.subject().is_none());
    assert!(client.usable_tokens(at.get()).is_none());
    client.accept_push(&body, at.get()).unwrap();
    let result = client.continue_grant(at.get());
    if check == Check::OtherSubject {
        assert!(matches!(result, Err(ClientError::Protocol(e)) if e.contains("Content-Type")));
        assert!(client.subject().is_none());
        assert!(client.usable_tokens(at.get()).is_none());
        let grant = app.storage.lookup(GrantSelector::Id(id)).unwrap().unwrap();
        assert!(grant.aggregate.tokens.is_empty());
    } else if check == Check::AccessOnly {
        assert!(result.unwrap().response().subject.is_none());
        assert!(client.subject().is_none());
        assert!(client.usable_tokens(at.get()).is_some());
    } else if owner.is_some() {
        assert!(result.unwrap().response().subject.is_some());
        assert!(client.usable_tokens(at.get()).is_some());
    } else {
        assert!(
            matches!(result, Err(ClientError::Server(e)) if e.code == gnap_registry::ErrorCode::UserDenied)
        );
        assert!(client.subject().is_none());
        assert!(client.usable_tokens(at.get()).is_none());
    }
    if check != Check::OtherSubject {
        assert!(client.continuation().is_none());
    }
    app.decisions
        .lock()
        .unwrap()
        .push
        .remove_client("test-client");
    (client, nonce)
}

fn verify_claims(
    client: &Session<Wire<'_>, &Ps256Signer>,
    identity: &Identity,
    other: &Identity,
    nonce: &str,
    expected: &str,
) {
    let at = now();
    let view = verified_view(client, identity, at);
    assert_eq!(view["status"], "verified");
    assert_eq!(view["subject"], expected);
    assert_eq!(view["issuer"], identity.issuer);
    assert_eq!(view["as_endpoint"], identity.endpoint);
    let attributed = client.subject().unwrap();
    assert_eq!(attributed.as_endpoint, identity.endpoint);
    let subject = attributed.subject;
    let verify = |audience: &str| {
        identity
            .trust()
            .verify_subject(subject, &identity.endpoint, audience, nonce, at)
    };
    assert_eq!(verify(&identity.audience).unwrap().subject(), expected);
    let accepted = client.verify_subject(&identity.trust(), at).unwrap();
    assert_eq!(accepted.as_endpoint, identity.endpoint);
    assert_eq!(accepted.identity, verify(&identity.audience).unwrap());
    assert_eq!(
        accepted.identity.expires_at(),
        accepted.identity.issued_at() + LIFETIME
    );
    assert_eq!(
        verify(&other.audience).unwrap_err(),
        AssertionError::Recipient
    );
    let other_path = format!("{}/other", identity.issuer);
    assert_eq!(
        identity.verifier.expected_key_id(),
        other.verifier.expected_key_id()
    );
    for (trust, reason) in [
        (
            Trust {
                as_endpoint: &other_path,
                ..identity.trust()
            },
            AssertionError::Context,
        ),
        (
            Trust {
                issuer: &other.issuer,
                ..identity.trust()
            },
            AssertionError::Recipient,
        ),
        (
            Trust {
                key: &other.verifier,
                ..identity.trust()
            },
            AssertionError::Signature,
        ),
    ] {
        assert_eq!(client.verify_subject(&trust, at).err(), Some(reason));
    }
    // Leave max_age open at exp so the expiration guard itself must fire.
    let expires = view["expires_at"].as_u64().unwrap();
    assert_eq!(expires, accepted.identity.expires_at());
    let trust = Trust {
        max_age: LIFETIME + 1,
        ..identity.trust()
    };
    client.verify_subject(&trust, expires - 1).unwrap();
    assert_eq!(
        verified_view(client, identity, expires - 1)["status"],
        "verified"
    );
    assert_eq!(
        client.verify_subject(&trust, expires).err(),
        Some(AssertionError::Time)
    );
    assert_eq!(
        verified_view(client, identity, expires)["status"],
        "unavailable"
    );
}

#[test]
fn code_push_binds_each_owner_to_the_proving_client_issuer_and_session() {
    let (a, first) = lab("https://first.example");
    let (b, second) = lab("https://second.example");
    assert_ne!(a.signer.thumbprint(), b.signer.thumbprint());
    assert_ne!(first.issuer, second.issuer);
    for (app, identity, other, mode) in [
        (&a, &first, &second, "user_code"),
        (&b, &second, &first, "user_code_uri"),
    ] {
        assert_eq!(identity.audience, app.signer.thumbprint());
        assert_eq!(identity.issuer, app.origin);
        assert_eq!(identity.endpoint, format!("{}/gnap", app.origin));
        assert_ne!(identity.subject, identity.sky);
        exchange(app, mode, None, &|_| {});
        checked_exchange(
            app,
            "redirect",
            Some(Owner::River),
            &|_| {},
            Check::AccessOnly,
        );
        for (owner, expected, swapped) in [
            (Owner::River, &identity.subject, &identity.sky),
            (Owner::Sky, &identity.sky, &identity.subject),
        ] {
            let (client, nonce) =
                checked_exchange(app, mode, Some(owner), &|_| {}, Check::SameSubject);
            verify_claims(&client, identity, other, &nonce, expected);
            checked_exchange(app, mode, Some(owner), &|_| {}, Check::OtherSubject);
            let (wrong_recipient, _) =
                checked_exchange(app, mode, Some(owner), &|_| {}, Check::OtherAudience);
            assert_eq!(
                wrong_recipient
                    .verify_subject(&identity.trust(), now())
                    .err(),
                Some(AssertionError::Recipient)
            );
            assert_eq!(
                verified_view(&wrong_recipient, identity, now()),
                json!({"status":"unavailable"})
            );
            let subject = client.subject().unwrap().subject;

            // Same owner, signer, issuer and recipient. Only the session is wrong.
            let replay = |s: &mut Value| s["assertions"] = json!(subject.assertions);
            let (other_session, fresh) = exchange(app, mode, Some(owner), &replay);
            assert_ne!(fresh, nonce);
            let at = now();
            client.verify_subject(&identity.trust(), at).unwrap();
            assert_eq!(
                other_session.verify_subject(&identity.trust(), at).err(),
                Some(AssertionError::Nonce)
            );
            assert_eq!(
                verified_view(&other_session, identity, now())["status"],
                "unavailable"
            );

            // The signed identity and iss_sub still verify. Only the application
            // can tell that the opaque value belongs to the other owner.
            let swap = |s: &mut Value| {
                assert_eq!(s["sub_ids"][0]["id"], *expected);
                s["sub_ids"][0]["id"] = json!(swapped);
            };
            let (conflict, _) = exchange(app, mode, Some(owner), &swap);
            assert_eq!(
                conflict
                    .verify_subject(&identity.trust(), now())
                    .unwrap()
                    .identity
                    .subject(),
                expected
            );
            assert_eq!(
                verified_view(&conflict, identity, now()),
                json!({"status":"unavailable"})
            );
        }
    }
}

#[test]
fn a_verified_assertion_still_requires_the_lab_owner_and_both_identifiers() {
    let (app, mut identity) = lab("https://owners.example");
    let (client, _) = exchange(&app, "user_code", Some(Owner::River), &|_| {});
    let river = identity.subject.clone();
    let at = now();
    assert_eq!(
        client
            .verify_subject(&identity.trust(), at)
            .unwrap()
            .identity
            .subject(),
        river
    );
    assert_eq!(verified_view(&client, &identity, at)["subject"], river);

    // All grants below release the same owner. Change only the unsigned list.
    let ids = client.subject().unwrap().subject.sub_ids.as_ref().unwrap();
    let (opaque, pair) = (&ids[0], &ids[1]);
    for (case, identifiers) in [
        ("no identifiers", Value::Null),
        ("opaque alone", json!([opaque])),
        ("extra identifier", json!([opaque, pair, opaque])),
        ("reversed order", json!([pair, opaque])),
        (
            "wrong first format",
            json!([{"format":"other", "id":river}, pair]),
        ),
        ("missing opaque id", json!([{"format":"opaque"}, pair])),
        ("no iss_sub in second position", json!([opaque, opaque])),
    ] {
        let alter = |s: &mut Value| s["sub_ids"] = identifiers.clone();
        let (changed, _) = exchange(&app, "user_code", Some(Owner::River), &alter);
        let at = now();
        assert_eq!(
            changed
                .verify_subject(&identity.trust(), at)
                .unwrap()
                .identity
                .subject(),
            river,
            "{case}"
        );
        assert_eq!(
            verified_view(&changed, &identity, at),
            json!({"status":"unavailable"}),
            "{case}"
        );
    }

    // Keep the original assertion, identifiers, issuer and verification key.
    // Only the two locally recognised owners change.
    app.decisions.lock().unwrap().identity = None;
    let identity = Arc::get_mut(&mut identity).unwrap();
    identity.subject = "another-river".into();
    identity.sky = "another-sky".into();
    assert_eq!(
        client
            .verify_subject(&identity.trust(), at)
            .unwrap()
            .identity
            .subject(),
        river
    );
    assert_eq!(
        verified_view(&client, identity, at),
        json!({"status":"unavailable"}),
        "unknown owner"
    );
}
