use gnap_as::{
    AuthorizationServer, Decision, Endpoints, KeyResolver, MemoryStorage, OsNonces, Policy,
};
use gnap_crypto::proof::Verifier;
use gnap_types::client::Client;
use gnap_types::http::HttpRequest;
use gnap_types::message::GrantRequest;

/// Refuses everything. A real policy would consult an RO (§4).
struct RefuseAll;

impl Policy for RefuseAll {
    fn evaluate(&self, _request: &GrantRequest) -> Decision {
        Decision::Deny(gnap_registry::ErrorCode::RequestDenied)
    }
}

/// Recognises nobody. A real resolver would look the client up (§2.3).
struct NoClients;

impl KeyResolver for NoClients {
    fn resolve(&self, _client: &Client) -> Option<Box<dyn Verifier>> {
        None
    }
}

fn main() {
    let server = AuthorizationServer::new(
        RefuseAll,
        NoClients,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: "https://as.example/gnap".into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        },
    );

    // An unknown client is answered with `invalid_client` (§2.3.1), and every
    // response carries the cache directive §3 requires.
    let request = HttpRequest::new("POST", "https://as.example/gnap")
        .json_body(br#"{"client":"stranger"}"#.to_vec());
    let response = server.handle(&request, 1_700_000_000);

    assert_eq!(response.status, 400);
    assert!(String::from_utf8_lossy(&response.body).contains("invalid_client"));
    assert!(response.has_no_store());
}
