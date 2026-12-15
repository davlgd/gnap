//! Verify both public inline key encodings independently of signer selection.
use gnap_registry::KeyProofingMethod;
use gnap_types::{GrantRequest, key::KeyObject};
use serde_json::{from_str, from_value, json, to_value};

#[test]
fn inline_keys_require_proof_and_detailed_proofs_require_method() {
    let jwk = json!({"kty":"RSA","kid":"example","alg":"PS256"});
    for proof in [json!("httpsig"), json!({"method":"httpsig"})] {
        let wire = json!({"client":{"key":{"jwk":jwk,"proof":proof}}});
        let grant: GrantRequest = from_value(wire.clone()).expect("inline proof must decode");
        let key = grant.client.as_value().unwrap().key.as_value().unwrap();
        assert_eq!(key.proof.method(), &KeyProofingMethod::Httpsig);
        assert_eq!(to_value(grant).unwrap(), wire);
    }
    let absent = from_value::<KeyObject>(json!({"jwk":jwk})).unwrap_err();
    assert!(absent.to_string().contains("missing field `proof`"));
    let empty = from_value::<KeyObject>(json!({"jwk":jwk,"proof":{}})).unwrap_err();
    assert!(empty.to_string().contains("the `method` field is required"));
    let duplicate = from_str::<KeyObject>(
        r#"{"jwk":{"kty":"RSA","kid":"example","alg":"PS256"},"proof":{"method":"httpsig","method":"jws"}}"#,
    ).unwrap_err();
    assert!(
        duplicate
            .to_string()
            .contains("a method object repeats a field")
    );
}

#[test]
fn the_public_jwk_profile_requires_two_strings() {
    use gnap_types::key::KeyError;
    let key: KeyObject =
        from_value(json!({"proof":"httpsig","jwk":{"kty":"RSA","kid":"example","alg":"PS256"}}))
            .unwrap();
    assert_eq!(key.validate(), Ok(()));
    for field in ["kid", "alg"] {
        let mut missing = key.clone();
        missing.jwk.as_mut().unwrap().remove(field);
        assert_eq!(missing.validate(), Err(KeyError::JwkMissing(field)));
        let mut numeric = key.clone();
        numeric.jwk.as_mut().unwrap().insert(field.into(), json!(1));
        assert_eq!(numeric.validate(), Err(KeyError::JwkNotAString(field)));
    }
}
