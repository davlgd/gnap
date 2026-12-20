//! Compare requests captured at the SDK transport boundary with a Node reader.
//! Only synthetic grants, public keys and temporary credentials cross the pipes.
mod omissions;

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, KeyResolver, MemoryStorage, OsNonces, Policy,
    TokenApproval, TokenRecord,
};
use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_jose_request,
    sign_request_with_key,
};
use gnap_crypto::{
    Ed25519Signer, Es256Signer, JwkSigner, JwsMethod, PublicKey, Rs256Signer, Verifier,
};
use gnap_types::{
    client::Client,
    key::{Key, KeyObject},
    message::GrantRequest,
};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

const GRANT: &str = "https://as.example/gnap";
const RESOURCE: &str = "https://rs.example/documents?item=a%2Fb";
const CONTENT: &[u8] = "{\"title\":\"résumé\"}\n".as_bytes();
const NOW: u64 = 1_700_000_000;
const RSA_BITS: usize = 2048;
const READER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/interop/proof-compare/reader.mjs"
);
type LocalKey = Arc<dyn JwkSigner + Send + Sync>;

// Pin the resolver's key before starting the client. The public JWK in the
// request is a separate input to both the AS and the Node reader.
struct Registered(PublicKey);

impl KeyResolver for Registered {
    fn resolve(&self, _: &Client) -> Option<Box<dyn Verifier>> {
        Some(Box::new(self.0.clone()))
    }
}

struct AllowRead;

impl Policy for AllowRead {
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

struct Direct {
    server: AuthorizationServer<AllowRead, Registered, MemoryStorage, OsNonces>,
    sent: RefCell<Vec<HttpRequest>>,
    now: Cell<u64>,
}

impl Direct {
    fn new(public: &PublicKey) -> Self {
        let endpoints = Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        };
        let server = AuthorizationServer::new(
            AllowRead,
            Registered(public.clone()),
            MemoryStorage::new(),
            OsNonces,
            endpoints,
        )
        .with_key_rotation(true)
        .with_jose_proofs(true);
        Self {
            server,
            sent: RefCell::new(Vec::new()),
            now: Cell::new(NOW),
        }
    }
}

impl HttpTransport for Direct {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let response = self.server.handle(&request, self.now.get());
        self.sent.borrow_mut().push(request);
        Ok(response)
    }
}

fn grant(key: &KeyObject) -> GrantRequest {
    serde_json::from_value(json!({
        "client": {"key": key}, "access_token": {"access": ["read"]}
    }))
    .unwrap()
}

fn wire(request: &HttpRequest) -> Value {
    // Keep repeated header fields and body bytes exactly as sent.
    json!({
        "method": request.method, "url": request.url,
        "headers": request.headers, "body": request.body
    })
}

fn http(alg: &str, first: LocalKey, next: LocalKey) -> Value {
    let declared = |signer: &LocalKey| -> KeyObject {
        serde_json::from_value(json!({
            "proof": {"method":"httpsig","alg":alg,"content-digest-alg":"sha-256"},
            "jwk": signer.public_jwk().unwrap()
        }))
        .unwrap()
    };
    let key = declared(&first);
    let next_key = Key::ByValue(Box::new(declared(&next)));
    let public = PublicKey::for_httpsig(key.jwk.as_ref().unwrap()).unwrap();
    let transport = Direct::new(&public);
    let mut client = Session::new(&transport, first.clone(), GRANT);
    let started = client.start(&grant(&key), NOW).unwrap();
    assert!(matches!(started, Step::Approved(_)));
    let token = &started.response().access_token.as_ref().unwrap().tokens[0];
    let sign = |request| {
        sign_request_with_key(request, first.as_ref(), &key, Some(&token.value), NOW + 1).unwrap()
    };
    let read = sign(HttpRequest::new("GET", RESOURCE));
    let write = sign(HttpRequest::new("POST", RESOURCE).json_body(CONTENT.to_vec()));

    transport.now.set(NOW + 2);
    let rotated = client.rotate_key(None, next, &next_key, NOW + 2).unwrap();
    assert!(rotated.key.as_ref() == Some(&next_key));
    transport.now.set(NOW + 3);
    client.revoke_token(None, NOW + 3).unwrap();
    let calls = transport.sent.borrow();
    assert_eq!(calls.len(), 3);
    json!({
        "alg":alg, "key":key, "grant":wire(&calls[0]), "token":token.value,
        "read":wire(&read), "write":wire(&write),
        "rotate":wire(&calls[1]), "previous":token.manage,
        "revoke":wire(&calls[2]), "next":rotated.manage, "bound":rotated.key
    })
}

fn jose(method: JwsMethod, signer: &LocalKey) -> Value {
    let jwk = signer.public_jwk().unwrap();
    let public = PublicKey::for_jws(&jwk).unwrap();
    let transport = Direct::new(&public);
    let key = serde_json::from_value(json!({"proof":method.name(),"jwk":jwk})).unwrap();
    let request = grant(&key);
    let mut client = Session::new(&transport, signer.clone(), GRANT);
    if method == JwsMethod::Jws && signer.algorithm() == "RS256" {
        // Keep the RSA key, identifier and signer. Vary only the declaration.
        let mut other = key.clone();
        other
            .jwk
            .as_mut()
            .unwrap()
            .insert("alg".into(), json!("PS256"));
        let result = client.start(&grant(&other), NOW);
        assert!(matches!(result, Err(ClientError::Usage(reason)) if reason.contains("PS256")));
        assert!(transport.sent.borrow().is_empty());
    }
    let started = client.start(&request, NOW).unwrap();
    assert!(matches!(started, Step::Approved(_)));
    let token = &started.response().access_token.as_ref().unwrap().tokens[0].value;
    let post = sign_jose_request(
        HttpRequest::new("POST", RESOURCE).json_body(CONTENT.to_vec()),
        method,
        signer.as_ref(),
        Some(token),
        NOW + 1,
    )
    .unwrap();
    let calls = transport.sent.borrow();
    assert_eq!(calls.len(), 1);
    json!({
        "method":method.name(), "alg":public.algorithm(),
        "resolver":public.expected_key_id().unwrap(), "jwk":jwk,
        "grant":wire(&calls[0]), "original":serde_json::to_vec(&request).unwrap(),
        "post":wire(&post), "token":token
    })
}

fn main() {
    let http = [
        http(
            "ed25519",
            Arc::new(Ed25519Signer::generate("first").unwrap()),
            Arc::new(Ed25519Signer::generate("next").unwrap()),
        ),
        http(
            "ecdsa-p256-sha256",
            Arc::new(Es256Signer::generate("first").unwrap()),
            Arc::new(Es256Signer::generate("next").unwrap()),
        ),
    ];
    let keys: [LocalKey; 3] = [
        Arc::new(Rs256Signer::generate(RSA_BITS, "registered").unwrap()),
        Arc::new(Es256Signer::generate("registered").unwrap()),
        Arc::new(Ed25519Signer::generate("registered").unwrap()),
    ];
    let mut cases = Vec::new();
    for method in [JwsMethod::Jws, JwsMethod::Jwsd] {
        for key in &keys {
            cases.push(jose(method, key));
        }
    }
    let mut node = Command::new("node")
        .arg(READER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the local Node reader");
    let batch = json!({"http":http, "jose":cases});
    node.stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&batch).unwrap())
        .unwrap();
    let result = node.wait_with_output().unwrap();
    assert!(result.status.success(), "independent comparison failed");
    omissions::check(&result.stdout);
    for alg in ["ed25519", "ecdsa-p256-sha256"] {
        println!("PASS httpsig {alg} grant request rotation revocation");
    }
    for method in ["jws", "jwsd"] {
        for alg in ["RS256", "ES256", "EdDSA"] {
            println!("PASS {method} {alg} grant token omissions");
        }
    }
    println!("PASS jws RSA PS256 refused");
}
