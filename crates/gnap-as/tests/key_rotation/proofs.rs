//! Observe the inputs and outputs of the two SDK signers through a real AS exchange.

use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use gnap_client::{HttpTransport, Session, Step};
use gnap_crypto::{Ed25519Signer, ProofError};
use std::cell::RefCell;
use std::sync::Mutex;

impl Observation {
    pub(super) fn compact(&self) -> String {
        format!("{}.{}", self.input, URL_SAFE_NO_PAD.encode(&self.signature))
    }
    pub(super) fn jose_parts(&self) -> (Value, Vec<u8>) {
        let (header, payload) = self.input.split_once('.').unwrap();
        let protected = URL_SAFE_NO_PAD.decode(header).unwrap();
        (
            serde_json::from_slice(&protected).unwrap(),
            URL_SAFE_NO_PAD.decode(payload).unwrap(),
        )
    }
}

struct Recorder {
    signer: Ed25519Signer,
    calls: Mutex<Vec<Observation>>,
}
impl Recorder {
    fn new(name: &str) -> Self {
        Self {
            signer: Ed25519Signer::generate(name).unwrap(),
            calls: Mutex::default(),
        }
    }
    fn one(&self) -> Observation {
        let mut calls = self.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        calls.pop().unwrap()
    }
    fn key(&self, method: &str) -> Key {
        serde_json::from_value(json!({"proof":method,"jwk":self.signer.public_jwk().unwrap()}))
            .unwrap()
    }
}
impl Signer for Recorder {
    fn key_id(&self) -> &str {
        self.signer.key_id()
    }
    fn algorithm(&self) -> &'static str {
        self.signer.algorithm()
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, ProofError> {
        let signature = self.signer.sign(data)?;
        self.calls.lock().unwrap().push(Observation {
            input: String::from_utf8(data.to_vec()).unwrap(),
            signature: signature.clone(),
        });
        Ok(signature)
    }
}

struct Direct {
    server: Server,
    last: RefCell<Option<HttpRequest>>,
}
impl HttpTransport for Direct {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let at = if request.url == GRANT { NOW } else { NOW + 1 };
        let response = self.server.handle(&request, at);
        assert_eq!(response.status, 200);
        self.last.replace(Some(request));
        Ok(response)
    }
}

impl Observation {
    pub(super) fn rotate(method: &str) -> (HttpRequest, String, Self, Self) {
        let wire = Direct {
            server: server(true, true).with_jose_proofs(true),
            last: RefCell::default(),
        };
        let current = Recorder::new("current");
        let next = Arc::new(Recorder::new("next"));
        let request = serde_json::from_value(json!({
            "client":{"key":current.key(method)},
            "access_token":{"access":["read"]}
        }))
        .unwrap();
        let mut client = Session::new(&wire, &current, GRANT);
        assert!(matches!(client.start(&request, NOW), Ok(Step::Approved(_))));
        let token = client.usable_tokens(NOW).unwrap()[0].clone();
        let management = token.manage.as_ref().unwrap();
        assert_ne!(token.value, management.access_token.value);
        let _grant = current.one();

        let replacement = next.key(method);
        let rotated = client
            .rotate_key(None, next.clone(), &replacement, NOW + 1)
            .unwrap();
        assert_eq!(rotated.key, Some(replacement));
        assert_ne!(rotated.value, token.value);
        let sent = wire.last.take().unwrap();
        assert_eq!(sent.method, "POST");
        assert_eq!(sent.url, management.uri);
        (
            sent,
            management.access_token.value.as_str().to_owned(),
            current.one(),
            next.one(),
        )
    }
}
