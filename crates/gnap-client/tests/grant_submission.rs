//! Look at the content handed to a transport, without issuing network requests.
use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, Session, sign_jose_request, sign_request,
};
use gnap_crypto::{
    Ed25519Signer, Es256Signer, Expectations, JwkSigner, JwsKey, JwsMethod, Ps256Signer, PublicKey,
    ReplayCache, Rs256Signer, SignedRequest, Verifier, VerifyError, unverified_attached_payload,
    verify_jws_request, verify_request,
};
use gnap_types::GrantRequest;
use gnap_types::token::TokenValue;
use serde_json::{Value, from_slice, from_value, json};
use std::cell::OnceCell;

#[derive(Default)]
struct Capture(OnceCell<HttpRequest>);

impl HttpTransport for Capture {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        assert!(self.0.set(request).is_ok());
        Err("captured")
    }
}

fn received(request: &HttpRequest) -> SignedRequest<'_> {
    SignedRequest {
        method: &request.method,
        target_uri: &request.url,
        headers: &request.headers,
        body: request.body.as_deref(),
    }
}

fn verified_content(
    request: &HttpRequest,
    method: &str,
    key: &PublicKey,
) -> Result<Vec<u8>, VerifyError> {
    let signed = received(request);
    let expectations = Expectations {
        now: 1000,
        max_clock_skew: 0,
        key_id: Some("client"),
    };
    if method == "httpsig" {
        verify_request(&signed, key, &expectations, &|_: &str, _| true)?;
        Ok(signed.body.unwrap().to_vec())
    } else {
        let method = match method {
            "jws" => JwsMethod::Jws,
            "jwsd" => JwsMethod::Jwsd,
            _ => panic!("unsupported fixture method"),
        };
        let binding = JwsKey {
            verifier: key,
            identity: "client".into(),
            expectations,
        };
        Ok(verify_jws_request(method, &signed, &binding, &ReplayCache::new(1, 0))?.content)
    }
}

#[test]
fn each_grant_uses_the_public_key_imported_for_its_method() {
    // Both RSA signers use the same published RFC 9421 test material.
    let rsa = include_str!("fixtures/rfc9421-b12.pkcs1.pem");
    let ps = Ps256Signer::from_pkcs1_pem(rsa, "client").unwrap();
    let rs = Rs256Signer::from_pkcs1_pem(rsa, "client").unwrap();
    let ec = Es256Signer::generate("client").unwrap();
    let ed = Ed25519Signer::generate("client").unwrap();
    for method in ["httpsig", "jws", "jwsd"] {
        let rsa: &dyn JwkSigner = if method == "httpsig" { &ps } else { &rs };
        let expected = if method == "httpsig" {
            "PS256"
        } else {
            "RS256"
        };
        for (signer, algorithm) in [(rsa, expected), (&ec, "ES256"), (&ed, "EdDSA")] {
            let grant: GrantRequest = from_value(json!({
                "client":{"key":{"jwk":signer.public_jwk().unwrap(),"proof":method}},
                "access_token":{"access":["read"]}
            }))
            .unwrap();
            let presented = grant.client.as_value().unwrap().key.as_value().unwrap();
            let jwk = presented.jwk.as_ref().unwrap();
            assert_eq!(jwk["alg"], algorithm);
            let key = if method == "httpsig" {
                PublicKey::for_httpsig(jwk)
            } else {
                PublicKey::for_jws(jwk)
            }
            .unwrap();
            assert_eq!(key.algorithm(), signer.algorithm());
            let capture = Capture::default();
            let result =
                Session::new(&capture, signer, "https://as.example/tx").start(&grant, 1000);
            assert!(matches!(result, Err(ClientError::Transport(_))));
            let outgoing = capture.0.into_inner().unwrap();
            let verified = verified_content(&outgoing, method, &key).unwrap();
            assert_eq!(verified, serde_json::to_vec(&grant).unwrap());
        }
    }
}

#[test]
fn the_proof_name_selects_the_grant_envelope() {
    let signer = Es256Signer::generate("client").unwrap();
    let endpoint = "https://as.example/tx";
    for method in ["jws", "jwsd"] {
        for proof in [json!(method), json!({"method":method})] {
            let input = json!({"client":{"key":{"jwk":signer.public_jwk().unwrap(),"proof":proof}},
                "access_token":{"access":["read"]}});
            let grant: GrantRequest = from_value(input.clone()).expect("valid proof form");
            let capture = Capture::default();
            let result = Session::new(&capture, &signer, endpoint).start(&grant, 1000);
            assert!(matches!(result, Err(ClientError::Transport(_))));
            let request = capture.0.into_inner().unwrap();
            assert_eq!(request.method, "POST");
            let media = request.header_value("content-type").unwrap();
            let original: Value = if method == "jws" {
                assert_eq!(media, "application/jose");
                assert_eq!(request.header_values("content-type").count(), 1);
                assert!(request.header_value("detached-jws").is_none());
                let compact = std::str::from_utf8(request.body.as_deref().unwrap()).unwrap();
                assert_eq!(compact.split('.').count(), 3);
                assert!(compact.split('.').all(|segment| !segment.is_empty()));
                let public = PublicKey::for_jws(&signer.public_jwk().unwrap()).unwrap();
                let accepted = verified_content(&request, method, &public).unwrap();
                assert_eq!(accepted, serde_json::to_vec(&grant).unwrap());
                let payload = unverified_attached_payload(&received(&request)).unwrap();
                from_slice(&payload).unwrap()
            } else {
                assert_eq!(media, "application/json");
                assert_eq!(request.header_values("detached-jws").count(), 1);
                from_slice(request.body.as_deref().unwrap()).unwrap()
            };
            assert_eq!(original, input);
        }
    }
}

#[test]
fn a_token_presented_after_signing_lacks_the_required_binding() {
    let signer = Es256Signer::generate("client").unwrap();
    let jwk = signer.public_jwk().unwrap();
    let token = TokenValue::new("example-token").unwrap();
    let body = br#"{"action":"read"}"#;
    for (method, jose) in [
        ("httpsig", None),
        ("jws", Some(JwsMethod::Jws)),
        ("jwsd", Some(JwsMethod::Jwsd)),
    ] {
        let public = if jose.is_some() {
            PublicKey::for_jws(&jwk)
        } else {
            PublicKey::for_httpsig(&jwk)
        }
        .unwrap();
        let sign = |credential| {
            let request =
                HttpRequest::new("POST", "https://rs.example/files").json_body(body.to_vec());
            match jose {
                Some(mode) => sign_jose_request(request, mode, &signer, credential, 1000),
                None => sign_request(request, &signer, credential, 1000),
            }
            .unwrap()
        };
        let check = |request: &HttpRequest| verified_content(request, method, &public);
        let bound = sign(Some(&token));
        let unbound = sign(None);
        assert_eq!(
            bound.header_value("authorization"),
            Some("GNAP example-token")
        );
        assert!(unbound.header_value("authorization").is_none());
        assert_eq!(check(&bound).unwrap(), body);
        assert_eq!(check(&unbound).unwrap(), body);
        let augmented = unbound.header("Authorization", "GNAP example-token");
        let Err(VerifyError::Rejected(reason)) = check(&augmented) else {
            panic!("expected a binding refusal from {method}");
        };
        if jose.is_some() {
            assert!(reason.contains("ath must hash"), "{method}: {reason}");
        } else {
            assert!(
                reason.contains("`authorization` is not covered"),
                "{reason}"
            );
        }
    }
}
