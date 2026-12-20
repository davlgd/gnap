//! Node signs each omission afresh. Check the exact SDK diagnostic against an
//! intact proof with the same key, content, timestamp and request context.
use super::{CONTENT, GRANT, NOW, RESOURCE};
use gnap_crypto::{
    Ed25519Verifier, Es256Verifier, JwsKey, JwsMethod, PublicKey, ReplayCache, Rs256Verifier,
    SignedRequest, Verifier, VerifyError, verify_jws_request,
};
use gnap_types::http::HttpRequest;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const TOKEN: &str = "GNAP synthetic-reader";
const ALWAYS: [&str; 5] = ["alg", "typ", "htm", "uri", "created"];
const CACHE_CAPACITY: usize = 1;
const MAX_SKEW: u64 = 0;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Controls {
    method: String,
    jwk: Map<String, Value>,
    public_pem: String,
    grant: Proofs,
    post: Proofs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proofs {
    body: String,
    intact: String,
    missing: BTreeMap<String, String>,
}

enum Target<'a> {
    Grant,
    Resource { unnamed: &'a PublicKey },
}

fn compare(method: JwsMethod, proofs: &Proofs, named: &PublicKey, target: Target<'_>) {
    let token = matches!(target, Target::Resource { .. });
    let verify = |compact: &str, key: &PublicKey| {
        let mut request = HttpRequest::new("POST", if token { RESOURCE } else { GRANT });
        if token {
            request = request.header("Authorization", TOKEN);
        }
        request = match method {
            JwsMethod::Jws => {
                request.body = Some(compact.as_bytes().to_vec());
                request.header("Content-Type", "application/jose")
            }
            JwsMethod::Jwsd => request
                .json_body(proofs.body.as_bytes().to_vec())
                .header("Detached-JWS", compact),
        };
        let signed = SignedRequest {
            method: &request.method,
            target_uri: &request.url,
            headers: &request.headers,
            body: request.body.as_deref(),
        };
        // A fresh cache isolates the header check from replay handling.
        verify_jws_request(
            method,
            &signed,
            &JwsKey::for_public_key(key, NOW, MAX_SKEW),
            &ReplayCache::new(CACHE_CAPACITY, MAX_SKEW),
        )
    };
    let accepted = verify(&proofs.intact, named).expect("intact named proof");
    assert_eq!(accepted.created, NOW);
    assert!(accepted.content == proofs.body.as_bytes());
    let mut required = ALWAYS.to_vec();
    required.push("kid");
    if token {
        required.push("ath");
    }
    assert_eq!(proofs.missing.len(), required.len());
    for member in required {
        let compact = &proofs.missing[member];
        let missing = verify(compact, named);
        let expected = match member {
            "kid" => "the JWS kid must be reader".to_owned(),
            "ath" => "the JWS ath must hash the presented access token".to_owned(),
            name => format!("the JWS protected header lacks {name}"),
        };
        assert!(
            matches!(missing, Err(VerifyError::Rejected(reason)) if reason == expected),
            "{} omitted {member}, token present: {token}",
            method.name()
        );
    }
    // At the proof verifier, the same resource POST also works without kid
    // when the same key comes from an unnamed SPKI instead of a named JWK.
    if let Target::Resource { unnamed } = target {
        let accepted = verify(&proofs.missing["kid"], unnamed).expect("unnamed key");
        assert!(accepted.content == CONTENT);
    }
}

pub(super) fn check(received: &[u8]) {
    let replies: [Controls; 6] = serde_json::from_slice(received)
        .unwrap_or_else(|_| panic!("expected six independent control sets"));
    let mut replies = replies.into_iter();
    for method in [JwsMethod::Jws, JwsMethod::Jwsd] {
        for alg in ["RS256", "ES256", "EdDSA"] {
            let controls = replies.next().unwrap();
            assert_eq!(controls.method, method.name());
            let named = PublicKey::for_jws(&controls.jwk).unwrap();
            assert_eq!(named.algorithm(), alg);
            assert_eq!(named.expected_key_id(), Some("reader"));
            let pem = &controls.public_pem;
            let unnamed = match alg {
                "RS256" => PublicKey::Rs256(Rs256Verifier::from_public_key_pem(pem).unwrap()),
                "ES256" => PublicKey::Es256(Es256Verifier::from_public_key_pem(pem).unwrap()),
                "EdDSA" => PublicKey::Ed25519(Ed25519Verifier::from_public_key_pem(pem).unwrap()),
                _ => unreachable!(),
            };
            assert_eq!(unnamed.expected_key_id(), None);
            assert_eq!(named.thumbprint(), unnamed.thumbprint());
            let body: Value = serde_json::from_str(&controls.grant.body).unwrap();
            assert!(
                body == json!({
                    "client":{"key":{"proof":method.name(),"jwk":controls.jwk}},
                    "access_token":{"access":["read"]}
                })
            );
            assert!(controls.post.body.as_bytes() == CONTENT);
            compare(method, &controls.grant, &named, Target::Grant);
            compare(
                method,
                &controls.post,
                &named,
                Target::Resource { unnamed: &unnamed },
            );
        }
    }
}
