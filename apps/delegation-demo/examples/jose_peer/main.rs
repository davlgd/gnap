//! Compare synthetic JOSE proofs with a separate Node.js implementation.
//! The private keys stay in the processes that generated them.
mod server;

use gnap_crypto::{
    Ed25519Signer, Es256Signer, JwkSigner, JwsMethod, JwsParams, JwsProof, Rs256Signer, sign_jws,
    sign_jws_rotation,
};
use gnap_types::http::HttpRequest;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

type Jwk = Map<String, Value>;
const NOW: u64 = 1_700_000_000;
const RSA_BITS: usize = 2048;
const PEER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/interop/jose/peer.mjs"
);

#[derive(Deserialize, Serialize)]
struct Wire {
    body: String,
    detached: Option<String>,
}

impl Wire {
    fn new(proof: JwsProof, body: &str) -> Self {
        match proof {
            JwsProof::Attached(body) => Self {
                body,
                detached: None,
            },
            JwsProof::Detached(signature) => Self {
                body: body.into(),
                detached: Some(signature),
            },
        }
    }

    fn request(self, target: &str, method: JwsMethod) -> HttpRequest {
        let mut request = HttpRequest::new("POST", target);
        match (method, self.detached) {
            (JwsMethod::Jwsd, Some(proof)) => request
                .json_body(self.body.into_bytes())
                .header("Detached-JWS", proof),
            (JwsMethod::Jws, None) => {
                request.body = Some(self.body.into_bytes());
                request.header("Content-Type", "application/jose")
            }
            _ => panic!("unexpected proof placement"),
        }
    }
}

fn binding(method: JwsMethod, jwk: &Jwk) -> String {
    format!("{}\n", json!({"key":{"jwk":jwk,"proof":method.name()}}))
}

fn fixtures(method: JwsMethod, old: &dyn JwkSigner, new: &dyn JwkSigner) -> Value {
    let params = JwsParams {
        method: "POST",
        target_uri: "https://as.example/manage?item=a%2Fb",
        created: NOW,
        access_token: Some("synthetic-management-value"),
    };
    let replacement = new.public_jwk().unwrap();
    let content = binding(method, &replacement);
    let ordinary = sign_jws(method, &params, content.as_bytes(), old).unwrap();
    let single = sign_jws(method, &params, content.as_bytes(), new).unwrap();
    let rotation = sign_jws_rotation(method, &params, content.as_bytes(), old, new).unwrap();
    json!({
        "method": method.name(), "alg": old.algorithm(),
        "previous": old.public_jwk().unwrap(), "replacement": replacement,
        "ordinary": Wire::new(ordinary, &content), "single": Wire::new(single, &content),
        "rotation": Wire::new(rotation, &content)
    })
}

// Parser errors can quote rejected fields. Keep diagnostics independent of peer data.
fn checked<T, E>(result: Result<T, E>, stage: &'static str) -> T {
    result.unwrap_or_else(|_| panic!("{stage}"))
}

fn compare(method: JwsMethod, old: &dyn JwkSigner, new: &dyn JwkSigner) {
    eprintln!("Checking {} {}", method.name(), old.algorithm());
    let mut child = Command::new("node")
        .arg(PEER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the local Node.js peer");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut exchange = |message: Value| {
        writeln!(input, "{message}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        checked(
            serde_json::from_str::<Value>(&line),
            "expected a local peer reply",
        )
    };
    // Node sends its own grant only after verifying the Rust proofs.
    let grant = exchange(fixtures(method, old, new));
    server::exercise(method, old.algorithm(), grant, exchange);
    drop(input);
    assert!(child.wait().unwrap().success());
    for direction in ["node-to-rust", "rust-to-node"] {
        println!("PASS {} {} {direction}", method.name(), old.algorithm());
    }
}

fn main() {
    let export = match std::env::args().nth(1).as_deref() {
        Some("--fixtures") => true,
        None => false,
        _ => panic!("expected --fixtures or no arguments"),
    };
    let keys = |kid: &str| -> [Box<dyn JwkSigner>; 3] {
        [
            Box::new(Rs256Signer::generate(RSA_BITS, kid).unwrap()),
            Box::new(Es256Signer::generate(kid).unwrap()),
            Box::new(Ed25519Signer::generate(kid).unwrap()),
        ]
    };
    let (old, new) = (keys("old"), keys("new"));
    for method in [JwsMethod::Jws, JwsMethod::Jwsd] {
        for (old, new) in old.iter().zip(&new) {
            if export {
                println!("{}", fixtures(method, old.as_ref(), new.as_ref()));
            } else {
                compare(method, old.as_ref(), new.as_ref());
            }
        }
    }
}
