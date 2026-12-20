//! Follow an attached JSON modification from a local AS to a resource
//! handler using the new token and the AS's own introspection response.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, IntrospectionDecision,
    IntrospectionPolicy, KeyResolver, MemoryStorage, OsNonces, Policy, ResolvedResourceServer,
    ResourceServerResolver, RsId, TokenApproval, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, sign_jose_request};
use gnap_crypto::{Ed25519Signer, JwsMethod, PublicKey, ReplayCache, Verifier};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{
    access::AccessItem,
    client::Client,
    message::{GrantRequest, GrantResponse},
    rs::ResourceServer,
    token::TokenValue,
};
use serde_json::{Value, json};
use std::{cell::Cell, num::NonZeroU64};

const GRANT: &str = "https://as.example/gnap";
const INTROSPECT: &str = "https://as.example/introspect";
const NOW: u64 = 1_005;

struct Access;

impl KeyResolver for Access {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
        Some(Box::new(PublicKey::for_jws(jwk).ok()?))
    }
}

impl Policy for Access {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        Decision::ApproveTokens {
            tokens: vec![TokenApproval {
                requested_label: None,
                access: request.access_token.as_ref().unwrap().tokens[0]
                    .access
                    .clone(),
            }],
            subject: None,
        }
    }

    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(600)
    }
}

impl IntrospectionPolicy for Access {
    fn evaluate(
        &self,
        service: &ResourceServer,
        record: &TokenRecord,
        requested: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let granted = record.token.access.as_ref().unwrap();
        assert_eq!(service.as_reference(), Some("files"));
        assert_eq!(requested, Some(granted.as_slice()));
        IntrospectionDecision::Active {
            access: granted.clone(),
            key: record.client.as_value().unwrap().key.as_value().cloned(),
        }
    }
}

struct Files<'a> {
    issuer: &'a AuthorizationServer<Access, Access, MemoryStorage, OsNonces>,
    signer: Ed25519Signer,
    nonces: MemoryStorage,
}

impl ResourceServerResolver for Files<'_> {
    fn resolve(&self, identity: &ResourceServer) -> Option<ResolvedResourceServer> {
        (identity.as_reference() == Some("files")).then(|| ResolvedResourceServer {
            id: RsId("files".into()),
            key: serde_json::from_value(json!({
                "proof":"httpsig", "jwk":self.signer.public_jwk().unwrap()
            }))
            .unwrap(),
        })
    }
}

impl HttpTransport for Files<'_> {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        Ok(self
            .issuer
            .resource_server_api(self, &Access, &self.nonces, INTROSPECT)
            .unwrap()
            .handle(&request, NOW))
    }
}

/// Keep the same protected header and signature, replacing just the JSON
/// segment with the encoding from a second SDK request.
fn pair(
    request: &HttpRequest,
    signer: &Ed25519Signer,
    token: &TokenValue,
    body: &[u8],
    alternative: &[u8],
) -> (HttpRequest, HttpRequest) {
    let sign = |bytes: &[u8]| {
        sign_jose_request(
            request.clone().json_body(bytes.to_vec()),
            JwsMethod::Jws,
            signer,
            Some(token),
            NOW,
        )
        .unwrap()
    };
    let original = sign(body);
    assert_eq!(
        original.header_value("content-type"),
        Some("application/jose")
    );
    let second = sign(alternative);
    let first = std::str::from_utf8(original.body.as_deref().unwrap()).unwrap();
    let second = std::str::from_utf8(second.body.as_deref().unwrap()).unwrap();
    let (protected, rest) = first.split_once('.').unwrap();
    let (payload, signature) = rest.split_once('.').unwrap();
    let (other, rest) = second.split_once('.').unwrap();
    let (replacement, _) = rest.split_once('.').unwrap();
    assert_eq!(protected, other);
    assert_ne!(payload, replacement);
    let mut altered = original.clone();
    altered.body = Some(format!("{protected}.{replacement}.{signature}").into_bytes());
    (original, altered)
}

fn approved(response: &HttpResponse, right: &str) -> GrantResponse {
    assert_eq!(response.status, 200);
    let grant: GrantResponse = serde_json::from_slice(&response.body).unwrap();
    let issued = &grant.access_token.as_ref().unwrap().tokens;
    assert_eq!(issued.len(), 1);
    assert_eq!(
        issued[0].access.as_deref().unwrap(),
        [AccessItem::Reference(right.into())]
    );
    grant
}

#[test]
fn only_the_verified_json_changes_the_grant_and_reaches_the_handler() {
    let issuer = AuthorizationServer::new(
        Access,
        Access,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_jose_proofs(true);
    let client = Ed25519Signer::generate("client").unwrap();
    let body = serde_json::to_vec(&json!({
        "client":{"key":{"proof":"jws","jwk":client.public_jwk().unwrap()}},
        "access_token":{"access":["read"]}
    }))
    .unwrap();
    let request = sign_jose_request(
        HttpRequest::new("POST", GRANT).json_body(body),
        JwsMethod::Jws,
        &client,
        None,
        1_000,
    )
    .unwrap();
    let initial = approved(&issuer.handle(&request, 1_000), "read");
    let offer = initial.r#continue.unwrap();
    let token = &offer.access_token.value;
    let snapshot = || {
        issuer
            .storage()
            .lookup(GrantSelector::Continuation(token.as_str()))
            .unwrap()
            .unwrap()
    };
    let before = snapshot();
    let (patch, altered) = pair(
        &HttpRequest::new("PATCH", offer.uri),
        &client,
        token,
        br#"{"access_token":{"access":["write"]}}"#,
        br#"{"access_token":{"access":["list"]}}"#,
    );
    let refusal = issuer.handle(&altered, NOW);
    assert_eq!(refusal.status, 400);
    let error: Value = serde_json::from_slice(&refusal.body).unwrap();
    assert_eq!(error["error"]["code"], "invalid_client");
    assert!(String::from_utf8_lossy(&refusal.body).contains("JWS signature"));
    let unchanged = snapshot();
    assert_eq!(unchanged.id, before.id);
    assert_eq!(unchanged.revision, before.revision);
    assert_eq!(
        unchanged.aggregate.record.request,
        before.aggregate.record.request
    );
    let changed = approved(&issuer.handle(&patch, NOW), "write");
    let value = &changed.access_token.as_ref().unwrap().tokens[0].value;
    let stored = issuer
        .storage()
        .lookup(GrantSelector::AccessToken(value.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, before.id);
    assert_ne!(stored.revision, before.revision);
    assert_eq!(
        stored.aggregate.record.request.access_token.unwrap().tokens[0].access,
        [AccessItem::Reference("write".into())]
    );

    let files = Files {
        issuer: &issuer,
        signer: Ed25519Signer::generate("files").unwrap(),
        nonces: MemoryStorage::new(),
    };
    // Whitespace makes the comparison sensitive to reserialization.
    let body = br#"{ "note" : "hello" }"#;
    let delivered = deliver(&files, &client, value, body);
    assert_eq!(delivered, [body.to_vec()]);
}

fn deliver(
    files: &Files<'_>,
    client: &Ed25519Signer,
    token: &TokenValue,
    body: &[u8],
) -> Vec<Vec<u8>> {
    let (post, altered) = pair(
        &HttpRequest::new("POST", "https://rs.example/files"),
        client,
        token,
        body,
        br#"{ "note" : "other" }"#,
    );
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let identity = ResourceServer::ByReference("files".into());
    let replay = ReplayCache::new(16, 300);
    let authorizer = Authorizer::new(
        &trusted,
        &identity,
        files,
        &files.signer,
        &|_: &str, _: u64| true,
        &AudiencePolicy::IntrospectionContext,
    )
    .with_jose_proofs(&replay);
    let checks = Cell::new(0);
    let mut delivered = Vec::new();
    let dispatch = |request: &HttpRequest, handler: &mut Vec<Vec<u8>>| {
        let rights = [AccessItem::Reference("write".into())];
        let accepted = authorizer.authorize(
            request,
            &rights,
            &|info: &TokenInfo<'_>| {
                assert_eq!(info.access, rights);
                checks.set(checks.get() + 1);
                Ok(())
            },
            || NOW,
        )?;
        handler.push(accepted.content().to_vec());
        Ok(())
    };
    assert_eq!(
        dispatch(&altered, &mut delivered),
        Err(AuthorizationError::Denied)
    );
    assert_eq!(checks.get(), 1);
    assert_eq!(delivered.len(), 0);
    assert!(replay.is_empty());
    dispatch(&post, &mut delivered).unwrap();
    assert_eq!(checks.get(), 2);
    assert_eq!(replay.len(), 1);
    delivered
}
