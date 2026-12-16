//! Look at the content handed to a transport, without issuing network requests.
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session};
use gnap_crypto::{Es256Signer, SignedRequest, unverified_attached_payload};
use gnap_types::GrantRequest;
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
                assert!(request.header_value("detached-jws").is_none());
                // Only compare the captured payload. Verification at an AS is a separate check.
                let payload = unverified_attached_payload(&SignedRequest {
                    method: &request.method,
                    target_uri: &request.url,
                    headers: &request.headers,
                    body: request.body.as_deref(),
                })
                .unwrap();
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
