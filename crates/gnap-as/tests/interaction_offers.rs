//! Compare the same signed start across isolated AS policies and interaction paths.
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, KeyResolver,
    MemoryStorage, NonceError, Nonces, Policy,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{Ed25519Signer, Verifier};
use gnap_registry::ErrorCode;
use gnap_types::{GrantRequest, access::AccessItem, client::Client};
use serde_json::{Value, json};
use std::cell::Cell;

const GRANT: &str = "https://as.example/gnap";
const INTERACTION: &str = "https://as.example/interact";
const NOW: u64 = 1000;

struct Outcome(Decision);

impl Policy for Outcome {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        self.0.clone()
    }

    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
}

struct Keys<'a>(&'a Ed25519Signer);

impl KeyResolver for Keys<'_> {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        assert_eq!(client.as_reference(), Some("local"));
        Some(Box::new(self.0.verifier()))
    }
}

// Repeatable draws only for these single-grant fixtures.
struct Draws(Cell<u32>);
impl Nonces for Draws {
    fn next(&self) -> Result<String, NonceError> {
        self.0.set(self.0.get() + 1);
        Ok(format!("local-{}", self.0.get()))
    }
}

type Server<'a> = AuthorizationServer<Outcome, Keys<'a>, MemoryStorage, Draws>;

fn server<'a>(signer: &'a Ed25519Signer, decision: Decision, interaction: &str) -> Server<'a> {
    AuthorizationServer::new(
        Outcome(decision),
        Keys(signer),
        MemoryStorage::new(),
        Draws(Cell::new(0)),
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: interaction.into(),
            token_management: "https://as.example/manage".into(),
        },
    )
}

fn signed(signer: &Ed25519Signer, mode: &str) -> HttpRequest {
    let body = json!({
        "client":"local", "access_token":{"access":["read"]},
        "interact":{"start":[mode], "finish":{
            "method":"redirect","uri":"https://client.example/return","nonce":"client-nonce"
        }}
    });
    let request = HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&body).unwrap());
    sign_request(request, signer, None, NOW).unwrap()
}

fn reply(server: &Server<'_>, request: &HttpRequest, status: u16) -> Value {
    let response = server.handle(request, NOW);
    assert_eq!(response.status, status);
    serde_json::from_slice(&response.body).unwrap()
}

#[test]
fn only_the_pending_decision_offers_interaction() {
    let signer = Ed25519Signer::generate("local").unwrap();
    let request = signed(&signer, "redirect");
    let pending = server(&signer, Decision::RequireInteraction, INTERACTION);
    let offer = reply(&pending, &request, 200);
    let handle = offer["interact"]["redirect"]
        .as_str()
        .unwrap()
        .strip_prefix("https://as.example/interact/")
        .unwrap();
    let stored = pending
        .storage()
        .lookup(GrantSelector::Interaction(handle))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.aggregate.record.grant.state(),
        gnap_core::State::Pending
    );

    let approve = Decision::Approve {
        access: vec![AccessItem::Reference("read".into())],
        subject: None,
    };
    let immediate = server(&signer, approve, INTERACTION);
    let approved = reply(&immediate, &request, 200);
    assert_eq!(approved["access_token"]["access"], json!(["read"]));
    assert!(approved["continue"]["uri"].is_string());
    assert!(approved.get("interact").is_none());

    let terminal = server(
        &signer,
        Decision::Deny(ErrorCode::RequestDenied),
        INTERACTION,
    );
    let denied = reply(&terminal, &request, 400);
    assert_eq!(denied["error"]["code"], "request_denied");
    assert!(denied.get("continue").is_none());
    assert!(denied.get("interact").is_none());
}
