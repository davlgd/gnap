//! RFC 9635 §7.3. Inspect the proofs a Session actually sends.
//! Local proof checks skip replay tracking. The AS still enforces its own policy.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, KeyResolver,
    MemoryStorage, OsNonces, Policy, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request};
use gnap_crypto::{
    DigestAlgorithm, Ed25519Signer, Expectations, JwsKey, JwsMethod, PublicKey, ReplayId,
    SignedRequest, Signer, Verifier, VerifyError, content_digest,
    httpsig::{Component, Message, signature_base},
    verify_jws_request, verify_jws_rotation, verify_request,
};
use gnap_types::{
    client::Client,
    key::{Key, KeyObject},
    message::GrantRequest,
    token::TokenValue,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    sync::Arc,
};

const GRANT: &str = "https://as.example/gnap";
const CONTINUE: &str = "https://as.example/continue";
const NOW: u64 = 1_700_000_000;
const METHODS: [Option<JwsMethod>; 3] = [None, Some(JwsMethod::Jws), Some(JwsMethod::Jwsd)];

struct Inline;

impl KeyResolver for Inline {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let key = client.as_value()?.key.as_value()?;
        let jwk = key.jwk.as_ref()?;
        let public = match key.proof.method().as_str() {
            "httpsig" => PublicKey::for_httpsig(jwk),
            "jws" | "jwsd" => PublicKey::for_jws(jwk),
            _ => return None,
        };
        Some(Box::new(public.ok()?))
    }
}

struct Open;

impl Policy for Open {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        Decision::Approve {
            access: request.access_token.as_ref().unwrap().tokens[0]
                .access
                .clone(),
            subject: None,
        }
    }

    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }

    fn may_rotate_key(&self, _: &TokenRecord, _: &KeyObject) -> bool {
        true
    }
}

type Server = AuthorizationServer<Open, Inline, MemoryStorage, OsNonces>;

fn server() -> Server {
    AuthorizationServer::new(
        Open,
        Inline,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: CONTINUE.into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_key_rotation(true)
    .with_jose_proofs(true)
}

struct Wire<F>(F);
impl<F: Fn(HttpRequest) -> HttpResponse> HttpTransport for Wire<F> {
    type Error = std::convert::Infallible;
    fn send(&self, call: HttpRequest) -> Result<HttpResponse, Self::Error> {
        Ok(self.0(call))
    }
}

fn key(signer: &Ed25519Signer, method: Option<JwsMethod>) -> Key {
    serde_json::from_value(json!({
        "proof": method.map_or("httpsig", |m| m.name()), "jwk": signer.public_jwk().unwrap()
    }))
    .unwrap()
}

fn grant(signer: &Ed25519Signer, method: Option<JwsMethod>) -> GrantRequest {
    serde_json::from_value(json!({
        "client": {"key": key(signer, method)}, "access_token": {"access": ["read"]}
    }))
    .unwrap()
}

fn view(call: &HttpRequest) -> SignedRequest<'_> {
    SignedRequest {
        method: &call.method,
        target_uri: &call.url,
        headers: &call.headers,
        body: call.body.as_deref(),
    }
}

fn httpsig(
    call: &HttpRequest,
    signer: &Ed25519Signer,
    now: u64,
) -> Result<gnap_crypto::Accepted, VerifyError> {
    verify_request(
        &view(call),
        &signer.verifier(),
        &Expectations {
            now,
            max_clock_skew: 0,
            key_id: Some(signer.key_id()),
        },
        &|_: &str, _: u64| true,
    )
}

fn public(signer: &Ed25519Signer) -> PublicKey {
    PublicKey::for_jws(&signer.public_jwk().unwrap()).unwrap()
}

fn proposal(
    call: &HttpRequest,
    method: Option<JwsMethod>,
    old: &Ed25519Signer,
    new: &Ed25519Signer,
    now: u64,
) -> Key {
    let content = method.map_or_else(
        || {
            let previous = httpsig(call, old, now).unwrap();
            assert_eq!(previous.label, "previous");
            assert!(previous.components.contains(&Component::ContentDigest));
            call.body.clone().unwrap()
        },
        |method| {
            verify_jws_rotation(
                method,
                &view(call),
                &JwsKey::for_public_key(&public(old), now, 0),
                &JwsKey::for_public_key(&public(new), now, 0),
                &|_: &[ReplayId], _: u64| true,
            )
            .unwrap()
            .content
        },
    );
    let body: Value = serde_json::from_slice(&content).unwrap();
    serde_json::from_value(body["key"].clone()).unwrap()
}

#[test]
fn the_previous_proof_binds_the_proposed_key() {
    for method in METHODS {
        let server = server();
        let old = Ed25519Signer::generate("client").unwrap();
        let new = Arc::new(Ed25519Signer::generate("next").unwrap());
        let proposed = key(&new, method);
        let sent = RefCell::new(Vec::new());
        let now = Cell::new(NOW);
        let wire = Wire(|call: HttpRequest| {
            let response = server.handle(&call, now.get());
            sent.borrow_mut().push(call);
            response
        });
        let mut session = Session::new(&wire, &old, GRANT);
        session.start(&grant(&old, method), NOW).unwrap();
        now.set(NOW + 1);
        let changed = session
            .rotate_key(None, new.clone(), &proposed, now.get())
            .unwrap();
        let calls = sent.borrow();
        assert_eq!(calls.len(), 2);
        let authenticated = proposal(&calls[1], method, &old, &new, now.get());
        assert_eq!(authenticated, proposed);
        assert_eq!(changed.key.as_ref(), Some(&authenticated));
    }
}

// Keep only the previous HTTP signature for independent verification.
// Callers that change the body must first recompute its content digest.
fn previous_only(call: &HttpRequest) -> HttpRequest {
    let mut previous = call.clone();
    previous
        .headers
        .retain(|(_, value)| !value.starts_with("replacement="));
    for field in ["signature", "signature-input"] {
        assert_eq!(previous.header_values(field).count(), 1);
        assert!(
            previous
                .header_value(field)
                .unwrap()
                .starts_with("previous=")
        );
    }
    previous
}

#[test]
fn changing_the_proposal_after_signing_preserves_the_original_binding() {
    let server = server();
    let old = Ed25519Signer::generate("client").unwrap();
    let new = Arc::new(Ed25519Signer::generate("next").unwrap());
    let proposed = key(&new, None);
    let alternative = key(&Ed25519Signer::generate("next").unwrap(), None);
    assert_ne!(proposed, alternative);
    let now = Cell::new(NOW);
    let checked = Cell::new(false);
    let wire = Wire(|call: HttpRequest| {
        if call.url != GRANT {
            let handle = call.url.rsplit('/').next().unwrap();
            let snapshot = || {
                server
                    .storage()
                    .lookup(GrantSelector::Management(handle))
                    .unwrap()
                    .unwrap()
            };
            let before = snapshot();
            let original = &before.aggregate.tokens[handle];
            assert_eq!(original.client, grant(&old, None).client);
            assert!(original.token.key.is_none());
            assert_eq!(proposal(&call, None, &old, &new, now.get()), proposed);
            httpsig(&previous_only(&call), &old, now.get()).unwrap();
            let body = serde_json::to_vec(&json!({"key": alternative})).unwrap();
            let mut changed = call.clone();
            let digest = content_digest(&body, DigestAlgorithm::Sha256);
            changed.body = Some(body);
            let (_, field) = changed
                .headers
                .iter_mut()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-digest"))
                .unwrap();
            *field = digest;
            let failure = httpsig(&previous_only(&changed), &old, now.get()).unwrap_err();
            assert!(
                matches!(failure, VerifyError::Rejected(reason) if reason.starts_with("verification:"))
            );
            let refusal = server.handle(&changed, now.get());
            assert_eq!(refusal.status, 400);
            let body: Value = serde_json::from_slice(&refusal.body).unwrap();
            assert_eq!(body["error"]["code"], "invalid_rotation");
            assert_eq!(
                body["error"]["description"],
                "both linked key proofs must be valid and fresh"
            );
            let after = snapshot();
            assert_eq!((after.id, after.revision), (before.id, before.revision));
            let retained = &after.aggregate.tokens[handle];
            assert_eq!(retained.token, original.token);
            assert_eq!(retained.client, original.client);
            assert_eq!(retained.management_token, original.management_token);
            assert!(!checked.replace(true));
        }
        server.handle(&call, now.get())
    });
    let mut session = Session::new(&wire, &old, GRANT);
    session.start(&grant(&old, None), NOW).unwrap();
    now.set(NOW + 1);
    let result = session
        .rotate_key(None, new.clone(), &proposed, now.get())
        .unwrap();
    assert!(checked.get());
    assert_eq!(result.key, Some(proposed));
}

fn proves(call: &HttpRequest, method: Option<JwsMethod>, signer: &Ed25519Signer, now: u64) -> bool {
    method.map_or_else(
        || httpsig(call, signer, now).is_ok(),
        |method| {
            verify_jws_request(
                method,
                &view(call),
                &JwsKey::for_public_key(&public(signer), now, 0),
                &|_: &[ReplayId], _: u64| true,
            )
            .is_ok()
        },
    )
}

fn targets(call: &HttpRequest, verb: &str, uri: &str, token: &TokenValue) {
    assert_eq!(call.method, verb);
    assert_eq!(call.url, uri);
    assert_eq!(
        call.header_value("authorization"),
        Some(format!("GNAP {}", token.as_str()).as_str())
    );
}

#[test]
fn only_management_follows_the_rotated_resource_key() {
    // Use a fresh grant for each verb. PATCH can reissue a token and DELETE
    // terminates negotiation, so neither should precede another observation.
    for method in METHODS {
        for verb in ["POST", "PATCH", "DELETE"] {
            let server = server();
            let old = Ed25519Signer::generate("shared").unwrap();
            let new = Arc::new(Ed25519Signer::generate("shared").unwrap());
            let proposed = key(&new, method);
            let sent = RefCell::new(Vec::new());
            let now = Cell::new(NOW);
            let wire = Wire(|call: HttpRequest| {
                let response = server.handle(&call, now.get());
                sent.borrow_mut().push(call);
                response
            });
            let mut session = Session::new(&wire, &old, GRANT);
            session.start(&grant(&old, method), NOW).unwrap();
            let offer = session.continuation().unwrap().clone();
            now.set(NOW + 1);
            let changed = session
                .rotate_key(None, new.clone(), &proposed, now.get())
                .unwrap();
            assert_eq!(changed.key, Some(proposed));
            let management = changed.manage.unwrap();
            assert_eq!(offer.uri, CONTINUE);
            assert_ne!(management.uri, offer.uri);
            assert_ne!(management.access_token.value, offer.access_token.value);
            now.set(NOW + 2);
            session.rotate_token(None, now.get()).unwrap();
            assert_eq!(session.continuation(), Some(&offer));
            now.set(NOW + 5);
            match verb {
                "POST" => assert!(matches!(
                    session.continue_grant(now.get()),
                    Ok(Step::Approved(_))
                )),
                "PATCH" => {
                    let patch =
                        serde_json::from_value(json!({"access_token":{"access":["write"]}}))
                            .unwrap();
                    assert!(matches!(
                        session.modify_grant(&patch, now.get()),
                        Ok(Step::Approved(_))
                    ));
                }
                _ => session.revoke_grant(now.get()).unwrap(),
            }
            let calls = sent.borrow();
            assert_eq!(calls.len(), 4);
            let manage = &calls[2];
            targets(
                manage,
                "POST",
                &management.uri,
                &management.access_token.value,
            );
            assert!(proves(manage, method, &new, NOW + 2));
            assert!(!proves(manage, method, &old, NOW + 2));
            let continuation = &calls[3];
            targets(continuation, verb, &offer.uri, &offer.access_token.value);
            assert!(proves(continuation, method, &old, NOW + 5));
            assert!(!proves(continuation, method, &new, NOW + 5));
        }
    }
}

#[test]
fn the_signer_supplies_created_and_the_verifier_requires_it() {
    let signer = Ed25519Signer::generate("client").unwrap();
    let token = TokenValue::new("synthetic-offer").unwrap();
    let original = sign_request(
        HttpRequest::new("POST", CONTINUE),
        &signer,
        Some(&token),
        NOW,
    )
    .unwrap();
    let input = original.header_value("signature-input").unwrap();
    let (label, raw) = input.split_once('=').unwrap();
    let params = gnap_crypto::parse_signature_params(raw).unwrap();
    assert_eq!(params.created, Some(NOW));
    let accepted = httpsig(&original, &signer, NOW).unwrap();
    let without_time = raw.replace(&format!(";created={NOW}"), "");
    assert_ne!(without_time, raw);

    // Re-sign the same components. Removing the parameter must not turn
    // this into a test of an invalid signature or an out-of-window time.
    let message = Message {
        method: &original.method,
        target_uri: &original.url,
        authorization: original.header_value("authorization"),
        content_digest: None,
        other: Vec::new(),
    };
    let base = signature_base(&message, &accepted.components, &without_time).unwrap();
    let signature = signer.sign(base.as_bytes()).unwrap();
    signer
        .verifier()
        .verify(base.as_bytes(), &signature)
        .unwrap();
    let mut missing = original.clone();
    missing.headers.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("signature") && !name.eq_ignore_ascii_case("signature-input")
    });
    let missing = missing
        .header("Signature-Input", format!("{label}={without_time}"))
        .header(
            "Signature",
            format!("{label}=:{}:", STANDARD.encode(signature)),
        );
    let refusal = httpsig(&missing, &signer, NOW).unwrap_err();
    assert!(
        matches!(refusal, VerifyError::Rejected(reason) if reason.contains("no `created` parameter"))
    );
}
