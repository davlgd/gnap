//! Current SDK decisions and expiry with the restart fixture's SQLite store.

mod decisions;
mod routes;

use downstream::store::Store;
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, Finish, GrantId, GrantSelector, GrantSnapshot,
    GrantStore, KeyResolver, OsNonces, Policy, Revision, Storage, StoreError,
};
use gnap_client::{HttpRequest, HttpResponse, sign_request};
use gnap_core::State;
use gnap_crypto::{Ps256Signer, Verifier};
use gnap_registry::ErrorCode;
use gnap_types::{
    access::AccessItem,
    client::Client,
    message::{Continue, GrantRequest, GrantResponse},
    token::AccessToken,
};
use std::{fs, num::NonZeroU64};

const FIRST: GrantId = GrantId(1);
const GRANT: &str = "https://as.example/gnap";
const START: u64 = 1_000;
const ISSUED: u64 = START + 5;
const LIFETIME: u64 = 30;
const EXPIRY: u64 = ISSUED + LIFETIME;

fn signer() -> Ps256Signer {
    // Public RFC 9421 test material copied with its notice into this disposable project.
    Ps256Signer::from_pkcs1_pem(include_str!("../../rfc9421-b12.pkcs1.pem"), "fixture").unwrap()
}

struct Consent(bool);

impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn evaluate_after_interaction(&self, _: &GrantRequest) -> Decision {
        if self.0 {
            Decision::Approve {
                access: vec![AccessItem::Reference("read".into())],
                subject: None,
            }
        } else {
            Decision::Deny(ErrorCode::UserDenied)
        }
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(LIFETIME)
    }
}

struct Keys;
impl KeyResolver for Keys {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        if client.as_reference() != Some("fixture") {
            return None;
        }
        Some(Box::new(signer().verifier()))
    }
}

fn server<S: Storage>(store: S, approve: bool) -> AuthorizationServer<Consent, Keys, S, OsNonces> {
    AuthorizationServer::new(
        Consent(approve),
        Keys,
        store,
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        },
    )
}

fn seed() {
    let server = server(Store::open(), true);
    let body = br#"{"client":"fixture","access_token":{"access":["read"]},"interact":{"start":["redirect"]}}"#;
    let request = HttpRequest::new("POST", GRANT).json_body(body.to_vec());
    let reply = server.handle(
        &sign_request(request, &signer(), None, START).unwrap(),
        START,
    );
    assert_eq!(reply.status, 200);
    let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    let offer = response.r#continue.unwrap();
    let store = server.storage();
    let alias = GrantSelector::Continuation(offer.access_token.value.as_str());
    let pending = store.lookup(alias).unwrap().unwrap();
    assert_eq!((pending.id, pending.revision), (FIRST, Revision(0)));
    let handle = pending.aggregate.record.interact_handle.unwrap();
    assert!(matches!(
        server.complete_interaction(&handle, START + 1),
        Ok(Finish::SendTheUserBack)
    ));
    assert!(
        store
            .lookup(GrantSelector::Interaction(&handle))
            .unwrap()
            .is_none()
    );
    let ready = store.lookup(alias).unwrap().unwrap();
    assert_eq!((ready.id, ready.revision), (FIRST, Revision(1)));
    assert!(ready.aggregate.tokens.is_empty());
    assert!(ready.aggregate.record.interaction_completed);
    fs::write("offer.json", serde_json::to_vec(&offer).unwrap()).unwrap();
}

fn poll() -> HttpRequest {
    let offer: Continue = serde_json::from_slice(&fs::read("offer.json").unwrap()).unwrap();
    let request = HttpRequest::new("POST", &offer.uri);
    sign_request(request, &signer(), Some(&offer.access_token.value), ISSUED).unwrap()
}

fn refused(reply: &HttpResponse, code: ErrorCode) {
    assert_eq!(reply.status, 400);
    let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(response.error.unwrap().code, code);
    assert!(response.access_token.is_none() && response.r#continue.is_none());
}

fn save_token(reply: &HttpResponse, path: &str) {
    assert_eq!(reply.status, 200);
    let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    assert!(response.error.is_none() && response.r#continue.is_none());
    let tokens = response.access_token.unwrap().tokens;
    assert_eq!(tokens.len(), 1);
    fs::write(path, serde_json::to_vec(&tokens[0]).unwrap()).unwrap();
}

fn decision(reply: &HttpResponse, approved: bool) {
    if approved {
        save_token(reply, "issued.json");
    } else {
        refused(reply, ErrorCode::UserDenied);
    }
}

fn received(path: &str) -> AccessToken {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn handle(token: &AccessToken) -> &str {
    token
        .manage
        .as_ref()
        .unwrap()
        .uri
        .rsplit('/')
        .next()
        .unwrap()
}

fn indexed(token: &AccessToken) -> [GrantSelector<'_>; 3] {
    [
        GrantSelector::Id(FIRST),
        GrantSelector::Management(handle(token)),
        GrantSelector::AccessToken(token.value.as_str()),
    ]
}

fn saved(store: &Store, selector: GrantSelector<'_>, revision: Revision) -> GrantSnapshot {
    let snapshot = store
        .lookup(selector)
        .unwrap()
        .expect("missing grant index");
    assert_eq!((snapshot.id, snapshot.revision), (FIRST, revision));
    assert!(snapshot.aggregate.record.continuation_token.is_none());
    assert!(snapshot.aggregate.record.interact_handle.is_none());
    snapshot
}

fn issued(store: &Store, token: &AccessToken, revision: Revision, at: u64) {
    for selector in indexed(token) {
        let grant = saved(store, selector, revision).aggregate;
        assert_eq!(grant.record.grant.state(), State::Approved);
        assert_eq!(grant.tokens.len(), 1);
        let record = &grant.tokens[handle(token)];
        assert!(record.token == *token, "receipt differs from stored token");
        let management = &token.manage.as_ref().unwrap().access_token.value;
        assert!(record.management_token == management.as_str());
        assert_eq!(
            record.token.access,
            Some(vec![AccessItem::Reference("read".into())])
        );
        assert_eq!(record.issued_at, at);
        let end = at + LIFETIME;
        assert_eq!(record.expires_at(), Some(end));
        assert!(!record.is_valid_at(at - 1));
        assert!(record.is_valid_at(at));
        assert!(record.is_valid_at(end - 1));
        assert!(!record.is_valid_at(end));
    }
}

fn reopen(approved: bool) {
    let server = server(Store::open(), true);
    refused(
        &server.handle(&poll(), ISSUED),
        ErrorCode::InvalidContinuation,
    );
    let store = server.storage();
    if approved {
        issued(store, &received("issued.json"), Revision(2), ISSUED);
    } else {
        let grant = saved(store, GrantSelector::Id(FIRST), Revision(2)).aggregate;
        assert_eq!(grant.record.grant.state(), State::Finalized);
        assert!(grant.tokens.is_empty(), "losing approval published a token");
    }
}

fn rotation(token: &AccessToken, now: u64) -> HttpRequest {
    let manage = token.manage.as_ref().unwrap();
    let request = HttpRequest::new("POST", &manage.uri);
    sign_request(request, &signer(), Some(&manage.access_token.value), now).unwrap()
}

fn rotate(expired: bool) {
    let server = server(Store::open(), true);
    let token = received("issued.json");
    issued(server.storage(), &token, Revision(2), ISSUED);
    let now = if expired { EXPIRY } else { EXPIRY - 1 };
    let reply = server.handle(&rotation(&token, now), now);
    if expired {
        refused(&reply, ErrorCode::InvalidRotation);
        assert!(String::from_utf8_lossy(&reply.body).contains("token lifetime prevents rotation"));
        issued(server.storage(), &token, Revision(2), ISSUED);
    } else {
        save_token(&reply, "renewed.json");
    }
}

fn renewed() {
    let store = Store::open();
    let old = received("issued.json");
    let new = received("renewed.json");
    issued(&store, &new, Revision(3), EXPIRY - 1);
    assert!(
        store
            .lookup(GrantSelector::AccessToken(old.value.as_str()))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lookup(GrantSelector::Management(handle(&old)))
            .unwrap()
            .is_none()
    );
    assert!(old.manage.unwrap().access_token.value != new.manage.unwrap().access_token.value);
}

fn unavailable() {
    let server = server(Store::open(), true);
    let token = received("issued.json");
    for selector in indexed(&token) {
        assert!(
            matches!(
                server.storage().lookup(selector),
                Err(StoreError::Unavailable)
            ),
            "malformed grant must be unavailable through each index"
        );
    }
    let now = EXPIRY - 1;
    let reply = server.handle(&rotation(&token, now), now);
    assert_eq!(reply.status, 503);
    assert_eq!(reply.header_value("cache-control"), Some("no-store"));
    assert!(reply.body.is_empty());
}

fn main() {
    let action = std::env::args().nth(1).unwrap();
    match action.as_str() {
        "client" => return routes::client(),
        "route" | "before" | "after" => return routes::handle(&action),
        "seed" => seed(),
        "approve" | "deny" => decisions::race(action == "approve"),
        "approved" | "denied" => reopen(action == "approved"),
        "rotate" | "expired" => rotate(action == "expired"),
        "renewed" => renewed(),
        "unavailable" => unavailable(),
        _ => panic!("unknown durable stage"),
    }
    println!("verified {action}");
}
