//! Node produces the requests. Check proof details separately from the AS's
//! deliberately generic rejection of an invalid rotation.
use super::{Jwk, NOW, Wire, binding, checked};
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, KeyResolver,
    MemoryStorage, OsNonces, Policy, TokenApproval, TokenRecord,
};
use gnap_crypto::{
    JwsKey, JwsMethod, PublicKey, ReplayCache, SignedRequest, Verifier, VerifyError,
    verify_jws_request, verify_jws_rotation,
};
use gnap_types::client::Client;
use gnap_types::http::{HttpRequest, HttpResponse};
use gnap_types::key::{Key, KeyObject};
use gnap_types::message::{GrantRequest, GrantResponse};
use gnap_types::token::AccessToken;
use serde::Deserialize;
use serde_json::{Value, json};

const GRANT: &str = "https://as.example/gnap";
const CLOCK_SKEW: u64 = 0;
const CACHE_CAPACITY: usize = 4;

struct Local;

impl KeyResolver for Local {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
        Some(Box::new(PublicKey::for_jws(jwk).ok()?))
    }
}

impl Policy for Local {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        let requested = &request.access_token.as_ref().unwrap().tokens[0];
        Decision::ApproveTokens {
            tokens: vec![TokenApproval {
                requested_label: None,
                access: requested.access.clone(),
            }],
            subject: None,
        }
    }

    fn may_rotate_key(&self, _: &TokenRecord, _: &KeyObject) -> bool {
        true
    }
}

#[derive(Deserialize)]
struct Start {
    previous: Jwk,
    replacement: Jwk,
    grant: Wire,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Changes {
    previous_only: Wire,
    replacement_only: Wire,
    switched: Wire,
    changed: Wire,
    inner_headers: [Wire; 4],
    rotation: Wire,
}

fn granted(response: HttpResponse) -> AccessToken {
    assert_eq!(response.status, 200);
    let decoded: GrantResponse = checked(serde_json::from_slice(&response.body), "AS response");
    let mut issued = decoded.access_token.unwrap().tokens;
    assert_eq!(issued.len(), 1);
    issued.pop().unwrap()
}

fn refused(response: HttpResponse, code: &str, reason: &str) {
    assert_eq!(response.status, 400);
    let error: Value = checked(serde_json::from_slice(&response.body), "AS response");
    assert!(error["error"]["code"] == code);
    assert!(
        error["error"]["description"]
            .as_str()
            .is_some_and(|s| s.contains(reason)),
        "expected {reason}"
    );
}

fn signed(request: &HttpRequest) -> SignedRequest<'_> {
    SignedRequest {
        method: &request.method,
        target_uri: &request.url,
        headers: &request.headers,
        body: request.body.as_deref(),
    }
}

fn check_proofs(
    method: JwsMethod,
    keys: (&Jwk, &Jwk),
    singles: [&HttpRequest; 2],
    rotation: &HttpRequest,
    changed: &HttpRequest,
    inner_headers: [HttpRequest; 4],
) {
    let previous = checked(PublicKey::for_jws(keys.0), "previous key");
    let replacement = checked(PublicKey::for_jws(keys.1), "replacement key");
    assert_ne!(previous.thumbprint(), replacement.thumbprint());
    let body = binding(method, keys.1);
    // Each single proof is valid on its own. Only the link is missing.
    let ordinary = ReplayCache::new(CACHE_CAPACITY, CLOCK_SKEW);
    for (wire, key) in singles.into_iter().zip([&previous, &replacement]) {
        let verified = checked(
            verify_jws_request(
                method,
                &signed(wire),
                &JwsKey::for_public_key(key, NOW, CLOCK_SKEW),
                &ordinary,
            ),
            "ordinary proof",
        );
        assert!(verified.content == body.as_bytes(), "ordinary bytes");
    }
    let cache = ReplayCache::new(CACHE_CAPACITY, CLOCK_SKEW);
    let verify = |wire: SignedRequest<'_>| {
        verify_jws_rotation(
            method,
            &wire,
            &JwsKey::for_public_key(&previous, NOW, CLOCK_SKEW),
            &JwsKey::for_public_key(&replacement, NOW, CLOCK_SKEW),
            &cache,
        )
    };
    let reject = |wire, reason: &str| {
        assert!(
            matches!(verify(wire), Err(VerifyError::Rejected(s)) if s.contains(reason)),
            "expected {reason}"
        );
    };
    let valid = signed(rotation);
    // Keep the expected key ID so each refusal reaches signature verification.
    let renamed = |key: &Jwk, named: &Jwk| {
        let mut jwk = key.clone();
        jwk.insert("kid".into(), named["kid"].clone());
        checked(PublicKey::for_jws(&jwk), "substituted key")
    };
    let other_previous = renamed(keys.1, keys.0);
    let other_replacement = renamed(keys.0, keys.1);
    for (layer, old, new) in [
        ("inner", &other_previous, &replacement),
        ("outer", &previous, &other_replacement),
    ] {
        let result = verify_jws_rotation(
            method,
            &valid,
            &JwsKey::for_public_key(old, NOW, CLOCK_SKEW),
            &JwsKey::for_public_key(new, NOW, CLOCK_SKEW),
            &cache,
        );
        assert!(
            matches!(result, Err(VerifyError::Rejected(s)) if s.contains("signature doesn't verify")),
            "expected {layer} signature refusal"
        );
        assert!(cache.is_empty());
    }
    for (wire, field) in inner_headers
        .iter()
        .zip(["JWS uri", "JWS htm", "JWS ath", "JWS created"])
    {
        reject(signed(wire), field);
        assert!(cache.is_empty());
    }
    let other_uri = format!("{}?extra=1", rotation.url);
    reject(
        SignedRequest {
            target_uri: &other_uri,
            ..valid
        },
        "JWS uri",
    );
    reject(
        SignedRequest {
            method: "PUT",
            ..valid
        },
        "JWS htm",
    );
    let mut other = rotation.clone();
    other
        .headers
        .iter_mut()
        .find(|(k, _)| k == "Authorization")
        .unwrap()
        .1
        .push('x');
    reject(signed(&other), "JWS ath");
    reject(
        signed(changed),
        match method {
            JwsMethod::Jws => "signature doesn't verify",
            JwsMethod::Jwsd => "inner JWS payload",
        },
    );
    assert!(cache.is_empty());
    let checked = checked(verify(valid), "linked signatures");
    assert_eq!(checked.created, NOW);
    assert!(checked.content == body.as_bytes(), "rotation bytes");
    assert_eq!(cache.len(), 2);
    reject(valid, "already used");
}

pub(super) fn exercise(
    method: JwsMethod,
    alg: &str,
    start: Value,
    exchange: impl FnOnce(Value) -> Value,
) {
    let server = AuthorizationServer::new(
        Local,
        Local,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_jose_proofs(true)
    .with_key_rotation(true);
    let Start {
        previous,
        replacement,
        grant,
    } = checked(serde_json::from_value(start), "grant fixture");
    assert!(previous["alg"] == alg && replacement["alg"] == alg);
    let grant = grant.request(GRANT, method);
    let token = granted(server.handle(&grant, NOW));
    refused(server.handle(&grant, NOW), "invalid_client", "already used");
    let manage = token.manage.unwrap();
    let access = manage.access_token.value.as_str();
    let changes: Changes = checked(
        serde_json::from_value(exchange(json!({
            "target": manage.uri, "access": access,
        }))),
        "rotation fixtures",
    );
    let request = |wire: Wire| {
        wire.request(&manage.uri, method)
            .header("Authorization", format!("GNAP {access}"))
    };
    let rotation = request(changes.rotation);
    let changed = request(changes.changed);
    let previous_only = request(changes.previous_only);
    let replacement_only = request(changes.replacement_only);
    check_proofs(
        method,
        (&previous, &replacement),
        [&previous_only, &replacement_only],
        &rotation,
        &changed,
        changes.inner_headers.map(request),
    );

    let snapshot = |value: &str| {
        server
            .storage()
            .lookup(GrantSelector::AccessToken(value))
            .unwrap()
    };
    let binding_key = |jwk: Jwk| -> Key {
        checked(
            serde_json::from_value(json!({"proof": method.name(), "jwk": jwk})),
            "binding",
        )
    };
    let original = binding_key(previous);
    let before = snapshot(token.value.as_str()).unwrap();
    let missing = if method == JwsMethod::Jws {
        "attached JWS cannot be read"
    } else {
        "both linked key proofs"
    };
    for (bad, stage) in [
        (previous_only, missing),
        (replacement_only, missing),
        (request(changes.switched), "cannot change the proof method"),
        (changed, "both linked key proofs"),
    ] {
        refused(server.handle(&bad, NOW), "invalid_rotation", stage);
        let after = snapshot(token.value.as_str()).expect("original token remains active");
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.aggregate.tokens.len(), 1);
        let record = after.aggregate.tokens.values().next().unwrap();
        let key = record
            .token
            .key
            .as_ref()
            .unwrap_or(&record.client.as_value().unwrap().key);
        assert!(
            key == &original && record.management_token == access,
            "preserved binding"
        );
    }
    let rotated = granted(server.handle(&rotation, NOW));
    assert!(snapshot(token.value.as_str()).is_none());
    let expected = binding_key(replacement);
    assert!(rotated.key.as_ref() == Some(&expected));
    let after = snapshot(rotated.value.as_str()).expect("replacement token");
    assert_eq!(after.aggregate.tokens.len(), 1);
    let record = after.aggregate.tokens.values().next().unwrap();
    assert!(record.token.key.as_ref() == Some(&expected));
}
