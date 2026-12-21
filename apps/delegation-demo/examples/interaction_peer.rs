//! Capture initial SDK request bodies and compute finish values on public inputs.
//! The transport stops before any HTTP exchange. Signing keys and headers stay here.
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session};
use gnap_crypto::Ed25519Signer;
use gnap_crypto::hash::{InteractionHashInput, interaction_hash_named};
use gnap_types::message::GrantRequest;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

const MAX_FRAME_BYTES: u64 = 16_384;
const CAPTURED: &str = "captured SDK request";
const START: u64 = 1_700_000_000;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    client: String,
    subject: Value,
    access_token: Value,
    starts: BTreeMap<String, Map<String, Value>>,
    finishes: BTreeMap<String, Finish>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    client_nonce: String,
    as_nonce: String,
    interact_ref: String,
    grant_endpoint: String,
    hash_method: Option<String>,
}

impl Finish {
    fn value(&self) -> Result<String> {
        let input = InteractionHashInput {
            client_nonce: &self.client_nonce,
            as_nonce: &self.as_nonce,
            interact_ref: &self.interact_ref,
            grant_endpoint: &self.grant_endpoint,
        };
        Ok(interaction_hash_named(&input, self.hash_method.as_deref())?)
    }
}

#[derive(Default)]
struct Capture(Cell<Option<HttpRequest>>);

impl HttpTransport for Capture {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, Self::Error> {
        if self.0.replace(Some(request)).is_some() {
            return Err("multiple SDK requests");
        }
        Err(CAPTURED)
    }
}

fn capture(signer: &Ed25519Signer, endpoint: &str, input: Value) -> Result<String> {
    let adapter = Capture::default();
    let mut session = Session::new(&adapter, signer, endpoint);
    let grant: GrantRequest = serde_json::from_value(input)?;
    let result = session.start(&grant, START);
    if !matches!(result, Err(ClientError::Transport(reason)) if reason == CAPTURED) {
        return Err("missing SDK request".into());
    }
    let request = adapter.0.take().ok_or("missing POST")?;
    if request.method != "POST" || request.url != endpoint {
        return Err("unexpected SDK target".into());
    }
    Ok(String::from_utf8(request.body.ok_or("missing body")?)?)
}

fn run() -> Result<()> {
    let mut input = Vec::new();
    io::stdin()
        .take(MAX_FRAME_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_FRAME_BYTES {
        return Err("oversized recipe".into());
    }
    let recipe: Recipe = serde_json::from_slice(&input)?;
    let synthetic = recipe
        .finishes
        .get("synthetic-default")
        .ok_or("no sample")?;
    let signer = Ed25519Signer::generate("reader")?;
    let mut requests = BTreeMap::new();
    for (mode, mut finish) in recipe.starts {
        finish.insert("nonce".into(), json!(synthetic.client_nonce));
        let mut grant = json!({
            "client": recipe.client, "subject": recipe.subject,
            "interact": {"start": [mode], "finish": finish}
        });
        let endpoint = &synthetic.grant_endpoint;
        requests.insert(
            format!("{mode}-identity"),
            capture(&signer, endpoint, grant.clone())?,
        );
        grant["access_token"] = recipe.access_token.clone();
        requests.insert(format!("{mode}-token"), capture(&signer, endpoint, grant)?);
    }
    let mut finishes = BTreeMap::new();
    for (name, sample) in recipe.finishes {
        finishes.insert(name, sample.value()?);
    }
    let output = serde_json::to_vec(&json!({"requests": requests, "finishes": finishes}))?;
    if output.len() as u64 > MAX_FRAME_BYTES {
        return Err("oversized reply".into());
    }
    io::stdout().write_all(&output)?;
    Ok(())
}

fn main() -> std::result::Result<(), &'static str> {
    run().map_err(|_| "could not capture synthetic interactions")
}
