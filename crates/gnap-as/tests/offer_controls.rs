//! RFC 9635 §3.1. Observe both the response bytes and the grant they address.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, Finish, GrantSelector, GrantSnapshot, GrantStore,
    KeyResolver, MemoryStorage, OsNonces, Policy,
};
use gnap_client::{HttpRequest, HttpResponse, sign_request};
use gnap_core::State;
use gnap_crypto::verify::{Expectations, SignedRequest, verify_request};
use gnap_crypto::{Ed25519Signer, PublicKey, Verifier};
use gnap_types::{client::Client, message::GrantRequest, token::TokenValue};
use serde_json::{Value, json};

const GRANT: &str = "https://as.example/gnap";
const CONTINUE: &str = "https://as.example/continue";
const NOW: u64 = 1_700_000_000;

struct Inline;

impl KeyResolver for Inline {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
        Some(Box::new(PublicKey::for_httpsig(jwk).ok()?))
    }
}

struct Consent;

impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        Decision::Approve {
            access: request.access_token.as_ref().unwrap().tokens[0]
                .access
                .clone(),
            subject: None,
        }
    }
}

type Server = AuthorizationServer<Consent, Inline, MemoryStorage, OsNonces>;

fn server() -> Server {
    AuthorizationServer::new(
        Consent,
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
}

fn request(signer: &Ed25519Signer) -> Value {
    json!({
        "client": {"key": {"proof": "httpsig", "jwk": signer.public_jwk().unwrap()}},
        "access_token": {"access": ["read"]},
        "interact": {"start": ["redirect"]}
    })
}

fn reply(response: &HttpResponse, status: u16) -> Value {
    assert_eq!(response.status, status);
    serde_json::from_slice(&response.body).unwrap()
}

fn offer(response: &Value) -> TokenValue {
    assert_eq!(response["continue"]["uri"], CONTINUE);
    let credential = &response["continue"]["access_token"];
    assert!(credential.get("key").is_none());
    TokenValue::new(credential["value"].as_str().unwrap()).unwrap()
}

fn pending(server: &Server, token: &TokenValue, signer: &Ed25519Signer) -> GrantSnapshot {
    let snapshot = server
        .storage()
        .lookup(GrantSelector::Continuation(token.as_str()))
        .unwrap()
        .unwrap();
    let record = &snapshot.aggregate.record;
    assert_eq!(record.grant.state(), State::Pending);
    assert_eq!(record.continuation_token.as_deref(), Some(token.as_str()));
    assert_eq!(
        serde_json::to_value(&record.request.client).unwrap(),
        request(signer)["client"]
    );
    assert!(snapshot.aggregate.tokens.is_empty());
    snapshot
}

fn start(server: &Server, signer: &Ed25519Signer) -> TokenValue {
    let post =
        HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&request(signer)).unwrap());
    let initial = sign_request(post, signer, None, NOW).unwrap();
    let response = reply(&server.handle(&initial, NOW), 200);
    let token = offer(&response);
    pending(server, &token, signer);
    let redirect = response["interact"]["redirect"].as_str().unwrap();
    let handle = redirect.rsplit('/').next().unwrap();
    assert!(matches!(
        server.complete_interaction(handle, NOW + 1),
        Ok(Finish::SendTheUserBack)
    ));
    token
}

fn poll(signer: &Ed25519Signer, token: &TokenValue, now: u64) -> HttpRequest {
    sign_request(HttpRequest::new("POST", CONTINUE), signer, Some(token), now).unwrap()
}

fn approve(server: &Server, signer: &Ed25519Signer, token: &TokenValue, now: u64) {
    let before = pending(server, token, signer);
    let response = reply(&server.handle(&poll(signer, token, now), now), 200);
    assert!(response["access_token"]["value"].is_string());
    assert!(
        server
            .storage()
            .lookup(GrantSelector::Continuation(token.as_str()))
            .unwrap()
            .is_none()
    );
    let after = server
        .storage()
        .lookup(GrantSelector::Id(before.id))
        .unwrap()
        .unwrap();
    assert_eq!(after.aggregate.record.grant.state(), State::Approved);
    assert_eq!(after.revision.0, before.revision.0 + 1);
}

#[test]
fn the_current_value_requires_the_original_key() {
    let server = server();
    let signer = Ed25519Signer::generate("client").unwrap();
    let other = Ed25519Signer::generate("client").unwrap();
    assert_ne!(other.public_jwk().unwrap(), signer.public_jwk().unwrap());
    let token = start(&server, &signer);
    let before = pending(&server, &token, &signer);
    assert!(before.aggregate.record.interaction_completed);
    let now = NOW + 6;
    let foreign = poll(&other, &token, now);
    verify_request(
        &SignedRequest {
            method: &foreign.method,
            target_uri: &foreign.url,
            headers: &foreign.headers,
            body: foreign.body.as_deref(),
        },
        &other.verifier(),
        &Expectations {
            now,
            max_clock_skew: 0,
            key_id: Some("client"),
        },
        &|_: &str, _: u64| true,
    )
    .expect("the other key made a valid proof with the same kid");
    let value_only = HttpRequest::new("POST", CONTINUE)
        .header("Authorization", format!("GNAP {}", token.as_str()));
    for (call, reason) in [
        (foreign, "verification:"),
        (value_only, "the request carries no proof"),
    ] {
        let refusal = reply(&server.handle(&call, now), 400);
        assert_eq!(refusal["error"]["code"], "invalid_client");
        assert!(
            refusal["error"]["description"]
                .as_str()
                .unwrap()
                .starts_with(reason)
        );
        assert!(refusal.get("continue").is_none());
        assert!(refusal.get("access_token").is_none());
        let after = pending(&server, &token, &signer);
        assert_eq!((after.id, after.revision), (before.id, before.revision));
        assert!(after.aggregate.record.interaction_completed);
    }
    approve(&server, &signer, &token, now);
}

#[test]
fn both_offers_inherit_the_inline_client_key() {
    let server = server();
    let signer = Ed25519Signer::generate("client").unwrap();
    let original = start(&server, &signer);
    let before = pending(&server, &original, &signer);
    let early = poll(&signer, &original, NOW + 2);
    let recovery = reply(&server.handle(&early, NOW + 2), 400);
    assert_eq!(recovery["error"]["code"], "too_fast");
    let replacement = offer(&recovery);
    assert_ne!(replacement, original);
    assert!(
        server
            .storage()
            .lookup(GrantSelector::Continuation(original.as_str()))
            .unwrap()
            .is_none()
    );
    let after = pending(&server, &replacement, &signer);
    assert_eq!(after.id, before.id);
    assert_eq!(after.revision.0, before.revision.0 + 1);
    approve(&server, &signer, &replacement, NOW + 8);
}
