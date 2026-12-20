//! Every supported key type runs a grant from end to end over `httpsig`:
//! issuance, continuation, value rotation, a key change to another algorithm,
//! and revocation.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, KeyResolver, MemoryStorage, OsNonces, Policy,
    TokenApproval, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, SharedSigner, Step};
use gnap_crypto::{Ed25519Signer, Es256Signer, JwkSigner, Ps256Signer, PublicKey, Verifier};
use gnap_types::client::Client;
use gnap_types::key::{Key, KeyObject};
use gnap_types::message::GrantRequest;
use serde_json::json;
use std::cell::Cell;
use std::sync::Arc;

const GRANT: &str = "https://as.example/gnap";
const NOW: u64 = 1_700_000_000;

/// Accepts any public key by value that `httpsig` supports.
struct PresentedKey;
impl KeyResolver for PresentedKey {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let key = client.as_value()?.key.as_value()?;
        Some(Box::new(PublicKey::for_httpsig(key.jwk.as_ref()?).ok()?))
    }
}

/// Approves the requested token, keeps the grant open, and allows rotation.
struct Approve;
impl Policy for Approve {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        let requested = &request.access_token.as_ref().unwrap().tokens[0];
        Decision::ApproveTokens {
            tokens: vec![TokenApproval {
                requested_label: requested.label.clone(),
                access: requested.access.clone(),
            }],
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

type Server = AuthorizationServer<Approve, PresentedKey, MemoryStorage, OsNonces>;

struct Direct<'a> {
    server: &'a Server,
    now: Cell<u64>,
    sent: Cell<usize>,
}
impl HttpTransport for Direct<'_> {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        self.sent.set(self.sent.get() + 1);
        Ok(self.server.handle(&request, self.now.get()))
    }
}

fn presented(signer: &dyn JwkSigner) -> KeyObject {
    serde_json::from_value(json!({"proof": "httpsig", "jwk": signer.public_jwk().unwrap()}))
        .unwrap()
}

type KeyPair = Arc<dyn JwkSigner + Send + Sync>;

/// One generated key of each supported algorithm.
fn keys() -> Vec<KeyPair> {
    vec![
        Arc::new(Ps256Signer::generate(2048, "ps256-key").unwrap()),
        Arc::new(Es256Signer::generate("es256-key").unwrap()),
        Arc::new(Ed25519Signer::generate("ed25519-key").unwrap()),
    ]
}

fn server() -> Server {
    with_policy(Approve)
}

fn with_policy<P: Policy>(
    policy: P,
) -> AuthorizationServer<P, PresentedKey, MemoryStorage, OsNonces> {
    AuthorizationServer::new(
        policy,
        PresentedKey,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_key_rotation(true)
}

#[test]
fn every_key_type_runs_a_grant_and_changes_to_every_other() {
    let keys = keys();
    let jwk = |signer: &KeyPair| signer.key_id().to_owned();
    for original in &keys {
        for replacement in keys.iter().filter(|key| jwk(key) != jwk(original)) {
            let server = server();
            let wire = Direct {
                server: &server,
                now: Cell::new(NOW),
                sent: Cell::new(0),
            };
            let original_key = presented(original.as_ref());
            let request: GrantRequest = serde_json::from_value(json!({
                "client": {"key": original_key},
                "access_token": {"access": ["read"]}
            }))
            .unwrap();
            let pair = format!("{} to {}", original.algorithm(), replacement.algorithm());
            let mut client = Session::new(&wire, Arc::clone(original), GRANT);
            assert!(
                matches!(client.start(&request, NOW).unwrap(), Step::Approved(_)),
                "{pair}"
            );

            // The continuation and the token management prove the original key.
            let poll = NOW + client.continuation().unwrap().wait.unwrap_or(0).max(1);
            wire.now.set(poll);
            assert!(matches!(
                client.continue_grant(poll).unwrap(),
                Step::Approved(_)
            ));
            wire.now.set(poll + 1);
            client.rotate_token(None, poll + 1).unwrap();

            // The token changes to a key of another algorithm, which then signs.
            wire.now.set(poll + 2);
            let new_key = Key::ByValue(Box::new(presented(replacement.as_ref())));
            let changed = client
                .rotate_key(
                    None,
                    Arc::clone(replacement) as SharedSigner,
                    &new_key,
                    poll + 2,
                )
                .unwrap_or_else(|error| panic!("{pair}: {error}"));
            assert_eq!(changed.key, Some(new_key), "{pair}");
            assert_eq!(client.signer_for(None).unwrap().key_id(), jwk(replacement));
            wire.now.set(poll + 3);
            client.rotate_token(None, poll + 3).unwrap();
            wire.now.set(poll + 4);
            client.revoke_token(None, poll + 4).unwrap();
        }
    }
}

fn grant(signer: &dyn JwkSigner, proof: &serde_json::Value) -> GrantRequest {
    serde_json::from_value(json!({
        "client":{"key":{"proof":proof,"jwk":signer.public_jwk().unwrap()}},
        "access_token":{"access":["read"]}
    }))
    .unwrap()
}

/// RFC 9635 §7.3.1 requires both algorithm names in the object form.
/// Sign each invalid declaration directly to exercise the server separately.
#[test]
fn httpsig_parameters_are_checked_by_both_peers() {
    let signer = Ed25519Signer::generate("client").unwrap();
    let server = server();
    let wire = Direct {
        server: &server,
        now: Cell::new(NOW),
        sent: Cell::new(0),
    };
    for proof in [
        json!({"method":"httpsig"}),
        json!({"method":"httpsig","content-digest-alg":"sha-256"}),
        json!({"method":"httpsig","alg":"ed25519"}),
        json!({"method":"httpsig","alg":5,"content-digest-alg":"sha-256"}),
        json!({"method":"httpsig","alg":"ed25519","content-digest-alg":null}),
        json!({"method":"httpsig","alg":"ed25519","content-digest-alg":"sha-512"}),
        json!({"method":"httpsig","alg":"ecdsa-p256-sha256","content-digest-alg":"sha-256"}),
        json!({"method":"httpsig","alg":"ed25519","content-digest-alg":"sha-256","extra":true}),
    ] {
        let request = grant(&signer, &proof);
        assert!(
            matches!(
                Session::new(&wire, &signer, GRANT).start(&request, NOW),
                Err(gnap_client::ClientError::Usage(reason)) if reason.contains("httpsig parameters")
            ),
            "{proof}"
        );
        let raw = HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&request).unwrap());
        let http = gnap_client::sign_request(raw, &signer, None, NOW).unwrap();
        let response = server.handle(&http, NOW);
        assert_eq!(response.status, 400, "{proof}");
        let result: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(result["error"]["code"], "invalid_client");
        assert!(
            result["error"]["description"]
                .as_str()
                .unwrap()
                .contains("httpsig parameters")
        );
        assert!(result.get("access_token").is_none());
    }
    assert!(server.storage().is_empty().unwrap());
    assert_eq!(server.storage().remembered_nonces().unwrap(), 0);
}

#[test]
fn explicit_httpsig_parameters_survive_key_rotation() {
    let pairs: [(KeyPair, KeyPair, &str); 2] = [
        (
            Arc::new(Ed25519Signer::generate("a").unwrap()),
            Arc::new(Ed25519Signer::generate("b").unwrap()),
            "ed25519",
        ),
        (
            Arc::new(Es256Signer::generate("a").unwrap()),
            Arc::new(Es256Signer::generate("b").unwrap()),
            "ecdsa-p256-sha256",
        ),
    ];
    for (first, next, alg) in pairs {
        let server = server();
        let wire = Direct {
            server: &server,
            now: Cell::new(NOW),
            sent: Cell::new(0),
        };
        let proof = json!({"method":"httpsig","alg":alg,"content-digest-alg":"sha-256"});
        let request = grant(first.as_ref(), &proof);
        let mut session = Session::new(&wire, first, GRANT);
        assert!(matches!(
            session.start(&request, NOW).unwrap(),
            Step::Approved(_)
        ));
        let mut replacement = presented(next.as_ref());
        let named = Key::ByValue(Box::new(replacement.clone()));
        assert!(matches!(
            session.rotate_key(None, next.clone(), &named, NOW),
            Err(gnap_client::ClientError::Usage(reason)) if reason.contains("same parameters")
        ));
        replacement.proof = serde_json::from_value(proof).unwrap();
        let key = Key::ByValue(Box::new(replacement));
        let rotated = session.rotate_key(None, next, &key, NOW).unwrap();
        assert_eq!(rotated.key, Some(key));
        session.revoke_token(None, NOW).unwrap();
    }
}

#[test]
fn unchanged_parameters_must_still_match_the_replacement_key() {
    let server = server();
    let wire = Direct {
        server: &server,
        now: Cell::new(NOW),
        sent: Cell::new(0),
    };
    let first = Ed25519Signer::generate("original").unwrap();
    let proof = json!({"method":"httpsig","alg":"ed25519","content-digest-alg":"sha-256"});
    let request = grant(&first, &proof);
    let mut session = Session::new(&wire, &first, GRANT);
    assert!(matches!(
        session.start(&request, NOW).unwrap(),
        Step::Approved(_)
    ));
    let before = session.usable_tokens(NOW).unwrap()[0].clone();
    assert_eq!(wire.sent.get(), 1);

    // Only the replacement key's algorithm conflicts with the original proof.
    let declared_key = |key: &dyn JwkSigner| {
        let mut object = presented(key);
        object.proof = serde_json::from_value(proof.clone()).unwrap();
        Key::ByValue(Box::new(object))
    };
    let wrong = Arc::new(Es256Signer::generate("next").unwrap());
    let key = declared_key(wrong.as_ref());
    let result = session.rotate_key(None, wrong, &key, NOW);
    assert_eq!(
        wire.sent.get(),
        1,
        "the rotation left the client: {result:?}"
    );
    assert!(
        matches!(&result, Err(gnap_client::ClientError::Usage(reason))
            if reason.contains("do not match the replacement key")),
        "{result:?}"
    );
    assert_eq!(session.usable_tokens(NOW).unwrap()[0], &before);
    assert_eq!(session.signer_for(None).unwrap().key_id(), "original");

    let matching = Arc::new(Ed25519Signer::generate("next").unwrap());
    let key = declared_key(matching.as_ref());
    let rotated = session.rotate_key(None, matching, &key, NOW).unwrap();
    assert_eq!(rotated.key, Some(key));
    assert_eq!(wire.sent.get(), 2);
}

/// Sign the digest as sent, including when it only contains SHA-512. A
/// valid signature and a correct digest still have to match the proof.
#[test]
fn httpsig_requires_the_declared_digest_before_reserving_the_nonce() {
    use gnap_crypto::httpsig::{Component, Message, SignatureInput, Tag, sign};
    use gnap_crypto::{DigestAlgorithm, content_digest};
    let signer = Ed25519Signer::generate("client").unwrap();
    for proof in [
        json!("httpsig"),
        json!({"method":"httpsig","alg":"ed25519","content-digest-alg":"sha-256"}),
    ] {
        let fresh = server();
        let server = server();
        let body = serde_json::to_vec(&grant(&signer, &proof)).unwrap();
        let sha512 = content_digest(&body, DigestAlgorithm::Sha512);
        let sha256 = content_digest(&body, DigestAlgorithm::Sha256);
        let with_digest = |digest: &str| {
            let message = Message {
                method: "POST",
                target_uri: GRANT,
                content_digest: Some(digest),
                authorization: None,
                other: Vec::new(),
            };
            let input = SignatureInput {
                components: vec![
                    Component::Method,
                    Component::TargetUri,
                    Component::ContentDigest,
                ],
                created: NOW,
                keyid: "client".into(),
                nonce: Some("digest-test".into()),
                tag: Tag::Gnap,
            };
            let (params, signature) = sign(&message, &input, &signer, "client").unwrap();
            HttpRequest::new("POST", GRANT)
                .json_body(body.clone())
                .header("Content-Digest", digest)
                .header("Signature-Input", params)
                .header("Signature", signature)
        };
        let response = server.handle(&with_digest(&sha512), NOW);
        assert_eq!(response.status, 400);
        let result: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(result["error"]["code"], "invalid_client");
        assert!(
            result["error"]["description"]
                .as_str()
                .unwrap()
                .contains("requires sha-256")
        );
        assert!(server.storage().is_empty().unwrap());
        assert_eq!(server.storage().remembered_nonces().unwrap(), 0);
        let sha256_only = fresh.handle(&with_digest(&sha256), NOW);
        assert_eq!(sha256_only.status, 200);
        assert_eq!(fresh.storage().remembered_nonces().unwrap(), 1);
        let response = server.handle(&with_digest(&format!("{sha512}, {sha256}")), NOW);
        assert_eq!(response.status, 200);
        assert_eq!(server.storage().remembered_nonces().unwrap(), 1);
    }
}

fn refused_proof(response: &HttpResponse, reason: &str) {
    assert_eq!(response.status, 400, "{reason}");
    let result: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(result["error"]["code"], "invalid_client", "{reason}");
    let detail = result["error"]["description"].as_str().unwrap();
    assert!(detail.contains(reason), "{reason}: {detail}");
    assert!(result.get("access_token").is_none());
    assert!(result.get("continue").is_none());
}

#[test]
fn the_same_key_material_needs_the_same_name_at_both_peers() {
    let signer = Ed25519Signer::generate("client").unwrap();
    let server = server();
    let wire = Direct {
        server: &server,
        now: Cell::new(NOW),
        sent: Cell::new(0),
    };
    let original = grant(&signer, &json!("httpsig"));
    let mut renamed = serde_json::to_value(&original).unwrap();
    renamed["client"]["key"]["jwk"]["kid"] = json!("renamed");
    let request = serde_json::from_value(renamed).unwrap();
    let mut session = Session::new(&wire, &signer, GRANT);
    assert!(matches!(session.start(&request, NOW),
        Err(gnap_client::ClientError::Usage(reason)) if reason == "key: JWK kid differs from the signer's key identifier"
    ));
    assert_eq!(wire.sent.get(), 0);

    // Sign the renamed grant separately to exercise the AS decision.
    let raw = HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&request).unwrap());
    let prepared = gnap_client::sign_request(raw, &signer, None, NOW).unwrap();
    refused_proof(&server.handle(&prepared, NOW), "keyid MUST be set");
    assert!(server.storage().is_empty().unwrap());
    assert_eq!(server.storage().remembered_nonces().unwrap(), 0);
    assert!(matches!(
        session.start(&original, NOW).unwrap(),
        Step::Approved(_)
    ));
    assert_eq!(wire.sent.get(), 1);
    assert_eq!(server.storage().remembered_nonces().unwrap(), 1);
}

struct Counted<'a>(&'a Cell<usize>);

impl Policy for Counted<'_> {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        self.0.set(self.0.get() + 1);
        Approve.evaluate(request)
    }

    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
}

fn stored(store: &MemoryStorage, token: &str) -> gnap_as::GrantSnapshot {
    use gnap_as::{GrantSelector, GrantStore};
    store
        .lookup(GrantSelector::Continuation(token))
        .unwrap()
        .unwrap()
}

#[test]
fn the_as_dispatches_only_a_matching_grant_and_poll() {
    use gnap_crypto::httpsig::{Component, Message, SignatureInput, Tag, sign};
    use gnap_crypto::{DigestAlgorithm, content_digest};
    let signer = Ed25519Signer::generate("client").unwrap();
    let decisions = Cell::new(0);
    let server = with_policy(Counted(&decisions));
    let body = serde_json::to_vec(&grant(&signer, &json!("httpsig"))).unwrap();
    let digest = content_digest(&body, DigestAlgorithm::Sha256);
    let mut grant_request = HttpRequest::new("POST", GRANT).json_body(body);
    grant_request = grant_request.header("Content-Digest", &digest);

    // Keep the request routable and vary just one value at signing time.
    let check = |request: &HttpRequest, auth: Option<&str>, now, nonce: &str, reserved| {
        let mut components = vec![Component::Method, Component::TargetUri];
        let field = if auth.is_some() {
            components.push(Component::Authorization);
            "authorization"
        } else {
            components.push(Component::ContentDigest);
            "digest"
        };
        let input = SignatureInput {
            components,
            created: now,
            keyid: "client".into(),
            nonce: Some(nonce.into()),
            tag: Tag::Gnap,
        };
        let complete = Message {
            method: &request.method,
            target_uri: &request.url,
            authorization: auth,
            content_digest: request.header_value("Content-Digest"),
            other: Vec::new(),
        };
        let apply_proof = |message: &Message<'_>| {
            let (params, signature) = sign(message, &input, &signer, "client").unwrap();
            request
                .clone()
                .header("Signature-Input", params)
                .header("Signature", signature)
        };
        let revision = || {
            auth.map(|value| {
                stored(server.storage(), value.strip_prefix("GNAP ").unwrap()).revision
            })
        };
        let before = revision();
        let other_digest = content_digest(b"{}", DigestAlgorithm::Sha256);
        for part in ["method", "target", field] {
            let mut other = complete.clone();
            match part {
                "method" => other.method = "PUT",
                "target" => other.target_uri = "https://as.example/elsewhere",
                "digest" => other.content_digest = Some(&other_digest),
                "authorization" => other.authorization = Some("GNAP different"),
                _ => unreachable!(),
            }
            refused_proof(&server.handle(&apply_proof(&other), now), "verification:");
            assert_eq!(decisions.get(), usize::from(auth.is_some()), "{part}");
            assert_eq!(revision(), before, "{part}");
            assert_eq!(
                server.storage().remembered_nonces().unwrap(),
                reserved,
                "{part}"
            );
        }
        let matching = apply_proof(&complete);
        if auth.is_none() {
            let mut changed = matching.clone();
            changed.body.as_mut().unwrap().push(b' ');
            refused_proof(
                &server.handle(&changed, now),
                "digest does not match the content",
            );
            assert!(server.storage().is_empty().unwrap());
            assert_eq!(decisions.get(), 0);
            assert_eq!(server.storage().remembered_nonces().unwrap(), 0);
        }
        let response = server.handle(&matching, now);
        assert_eq!(decisions.get(), 1);
        assert_eq!(response.status, 200);
        assert_eq!(server.storage().remembered_nonces().unwrap(), reserved + 1);
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()
    };
    let response = check(&grant_request, None, NOW, "grant", 0);
    assert!(response["access_token"]["value"].is_string());
    let next = &response["continue"];
    let token = next["access_token"]["value"].as_str().unwrap();
    let authorization = format!("GNAP {token}");
    let poll = HttpRequest::new("POST", next["uri"].as_str().unwrap())
        .header("Authorization", &authorization);
    let at = NOW + next["wait"].as_u64().unwrap_or(0).max(1);
    let initial = stored(server.storage(), token);
    let approved = check(&poll, Some(&authorization), at, "poll", 1);
    assert!(approved.get("access_token").is_none());
    let rotated = approved["continue"]["access_token"]["value"]
        .as_str()
        .unwrap();
    assert_ne!(rotated, token);
    let updated = stored(server.storage(), rotated);
    assert_eq!(updated.id, initial.id);
    assert_ne!(updated.revision, initial.revision);
}
