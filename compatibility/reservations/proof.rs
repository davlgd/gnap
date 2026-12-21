//! Repeat the same synthetic HTTP signatures in independent processes.
//! Only the signed examples and public keys survive the first process.

use super::store::Store;
use gnap_as::{MAX_CLOCK_SKEW, NonceStore, RotationNonceStore};
use gnap_crypto::httpsig::{Component, Message, SignatureInput, Tag, sign};
use gnap_crypto::{
    DigestAlgorithm, Ed25519Signer, Expectations, PublicKey, ReceivedParams, RotationProof,
    SignedRequest, Signer, VerifyError, content_digest, verify_key_rotation,
    verify_request_with_policy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::File;

const FIRST: u64 = 1_000;
const URI: &str = "https://as.example/manage";
const AUTH: &str = "GNAP synthetic";
const BODY: &[u8] = br#"{"key":"replacement"}"#;
type Headers = Vec<(String, String)>;

#[derive(Serialize, Deserialize)]
struct Sample {
    previous: Map<String, Value>,
    replacement: Map<String, Value>,
    single: Headers,
    linked: Headers,
}

fn signed(first: &Ed25519Signer, second: Option<&Ed25519Signer>, created: u64) -> Headers {
    let digest = content_digest(BODY, DigestAlgorithm::Sha256);
    let mut message = Message {
        method: "POST",
        target_uri: URI,
        authorization: Some(AUTH),
        content_digest: Some(&digest),
        other: vec![],
    };
    let mut input = SignatureInput {
        components: vec![
            Component::Method,
            Component::TargetUri,
            Component::Authorization,
            Component::ContentDigest,
        ],
        created,
        nonce: Some(if second.is_some() { "old" } else { "solo" }.into()),
        keyid: first.key_id().into(),
        tag: Tag::Gnap,
    };
    let (params, signature) = sign(&message, &input, first, "first").unwrap();
    let mut fields = vec![
        ("authorization".into(), AUTH.into()),
        ("content-digest".into(), digest.clone()),
        ("signature-input".into(), params),
        ("signature".into(), signature),
    ];
    if let Some(key) = second {
        input.tag = Tag::GnapRotate;
        input.keyid = key.key_id().into();
        input.nonce = Some("new".into());
        for field in ["signature", "signature-input"] {
            input.components.push(Component::DictionaryMember {
                field: field.into(),
                key: "first".into(),
            });
        }
        message = message
            .with_dictionary_fields(&input.components, |name| {
                fields
                    .iter()
                    .filter(|(k, _)| k == name)
                    .map(|(_, v)| v.as_str())
                    .collect::<Vec<_>>()
            })
            .unwrap();
        let (params, signature) = sign(&message, &input, key, "second").unwrap();
        fields.push(("signature-input".into(), params));
        fields.push(("signature".into(), signature));
    }
    fields
}

pub fn create() {
    let first = Ed25519Signer::generate("current").unwrap();
    let second = Ed25519Signer::generate("replacement").unwrap();
    for (name, created) in [
        ("initial", FIRST + MAX_CLOCK_SKEW),
        ("fresh", FIRST + 2 * MAX_CLOCK_SKEW + 1),
    ] {
        let sample = Sample {
            previous: first.public_jwk().unwrap(),
            replacement: second.public_jwk().unwrap(),
            single: signed(&first, None, created),
            linked: signed(&first, Some(&second), created),
        };
        serde_json::to_writer(File::create_new(name).unwrap(), &sample).unwrap();
    }
}

fn present(params: &ReceivedParams) -> bool {
    params.nonce.as_deref().is_some_and(|n| !n.is_empty())
}

pub fn verify(store: &Store, now: u64, name: &str, linked: bool) {
    let sample: Sample = serde_json::from_reader(File::open(name).unwrap()).unwrap();
    let request = SignedRequest {
        method: "POST",
        target_uri: URI,
        headers: if linked {
            &sample.linked
        } else {
            &sample.single
        },
        body: Some(BODY),
    };
    let previous = PublicKey::for_httpsig(&sample.previous).unwrap();
    let expected = Expectations {
        now,
        max_clock_skew: MAX_CLOCK_SKEW,
        key_id: Some("current"),
    };
    let verdict = if linked {
        let replacement = PublicKey::for_httpsig(&sample.replacement).unwrap();
        verify_key_rotation(
            &request,
            &RotationProof {
                verifier: &previous,
                expectations: expected,
                policy: &present,
            },
            &RotationProof {
                verifier: &replacement,
                expectations: Expectations {
                    key_id: Some("replacement"),
                    ..expected
                },
                policy: &present,
            },
            &|a: Option<&str>, b: Option<&str>, at| store.remember_nonce_pair(a, b, at),
        )
        .map(|pair| {
            assert_eq!(pair.previous.params.nonce.as_deref(), Some("old"));
            assert_eq!(pair.replacement.params.nonce.as_deref(), Some("new"));
        })
    } else {
        verify_request_with_policy(
            &request,
            &previous,
            &expected,
            &|n: &str, at| store.remember_nonce(n, at),
            &present,
        )
        .map(|one| assert_eq!(one.params.nonce.as_deref(), Some("solo")))
    };
    if store.untouched() {
        assert!(name == "initial" && now > FIRST + 2 * MAX_CLOCK_SKEW);
        if linked {
            // The paired verifier reports one reason for all rejected pairs.
            assert!(matches!(verdict, Err(VerifyError::Rejected(_))));
            println!("RejectedBeforeStore");
        } else {
            assert!(
                matches!(verdict, Err(VerifyError::Rejected(reason)) if reason.contains("beyond"))
            );
            println!("Expired");
        }
    } else {
        println!("{:?}", store.decision(verdict.is_ok()));
    }
}
