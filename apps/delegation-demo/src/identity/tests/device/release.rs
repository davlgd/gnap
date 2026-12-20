//! Observe the lab policy's signed response before the AS prepares a token.
use super::*;
use gnap_subject::{Expectations, issue, verify};

struct Observed<'a> {
    policy: ConsentPolicy,
    check: Check,
    seen: &'a Cell<bool>,
}

impl Policy for Observed<'_> {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        self.policy.evaluate(request)
    }

    fn keep_grant_open(&self, request: &GrantRequest) -> bool {
        self.policy.keep_grant_open(request)
    }

    fn token_lifetime(&self, request: &GrantRequest) -> Option<NonZeroU64> {
        self.policy.token_lifetime(request)
    }

    fn evaluate_context(&self, request: &GrantRequest, context: EvaluationContext<'_>) -> Decision {
        let EvaluationContext::AfterInteraction(snapshot) = context else {
            panic!("expected the completed interaction")
        };
        let mut decision = self.policy.evaluate_context(request, context);
        let Decision::Approve {
            subject: Some(released),
            ..
        } = &mut decision
        else {
            panic!("expected the lab's subject decision")
        };
        let choices = self.policy.0.lock().unwrap();
        let identity = choices.identity.as_ref().unwrap();
        let consent = choices.grants.get(&snapshot.id).unwrap();
        let (owner, other) = match consent.owner {
            Owner::River => (&identity.subject, &identity.sky),
            Owner::Sky => (&identity.sky, &identity.subject),
        };
        let finish = consent
            .request
            .interact
            .as_ref()
            .unwrap()
            .finish
            .as_ref()
            .unwrap();
        let mut expected = Expectations {
            issuer: &identity.issuer,
            audience: &identity.audience,
            nonce: &finish.nonce,
            now: now(),
            max_age: LIFETIME,
            clock_skew: 0,
        };
        let [assertion] = released.subject.assertions.as_deref_mut().unwrap() else {
            panic!("expected one assertion")
        };
        let signed = verify(assertion, &identity.verifier, &expected).unwrap();
        assert_eq!(signed.authenticated_at(), consent.decided_at);
        assert_eq!(signed.subject(), owner);
        let [opaque, pair] = released.subject.sub_ids.as_deref().unwrap() else {
            panic!("expected both identifiers")
        };
        assert_eq!(opaque.format, "opaque");
        assert_eq!(opaque.value["id"], *owner);
        assert_eq!(
            pair.issuer_subject(),
            Some((signed.issuer(), signed.subject()))
        );

        if matches!(self.check, Check::OtherSubject | Check::OtherAudience) {
            // Reissue with only sub or aud changed under the same issuer key.
            // Both unsigned identifiers still describe the consenting owner.
            let subject = if self.check == Check::OtherSubject {
                assert_ne!(other, owner);
                other
            } else {
                expected.audience = "another-lab-client";
                assert_ne!(expected.audience, identity.audience);
                owner
            };
            *assertion = issue(
                &identity.signer,
                &Issuance {
                    issuer: signed.issuer(),
                    subject,
                    audience: expected.audience,
                    nonce: expected.nonce,
                    authenticated_at: signed.authenticated_at(),
                    issued_at: signed.issued_at(),
                    expires_at: signed.expires_at(),
                },
            )
            .unwrap();
            let changed = verify(assertion, &identity.verifier, &expected).unwrap();
            assert_eq!(changed.subject(), subject);
            assert_eq!(changed.issuer(), signed.issuer());
            assert_eq!(changed.authenticated_at(), signed.authenticated_at());
            assert_eq!(changed.issued_at(), signed.issued_at());
            assert_eq!(changed.expires_at(), signed.expires_at());
        }
        assert!(!self.seen.replace(true));
        decision
    }
}

pub(super) fn observe(app: &App, request: &HttpRequest, at: u64, check: Check) -> HttpResponse {
    // Continue the existing grant with the same storage, keys and consent.
    let seen = Cell::new(false);
    let lab = app.storage.lab.clone();
    let origin = &app.origin;
    let server = AuthorizationServer::new(
        Observed {
            policy: ConsentPolicy(
                app.decisions.clone(),
                app.rs_registration.resources.clone(),
                lab.clone(),
            ),
            check,
            seen: &seen,
        },
        KnownKeys {
            signer: app.signer.clone(),
            rs_key: app.rs_registration.key.clone(),
            decisions: app.decisions.clone(),
            lab,
        },
        app.storage.clone(),
        OsNonces,
        Endpoints {
            grant: format!("{origin}/gnap"),
            continuation: format!("{origin}/continue"),
            interaction: format!("{origin}/interact"),
            token_management: format!("{origin}/token"),
        },
    )
    .with_user_code_uri(format!("{origin}/code"))
    .unwrap()
    .with_jose_proofs(true);
    let reply = server.handle(request, at);
    assert!(seen.get(), "missing approval observation");
    reply
}
