//! Synthetic local client and AS. The supervisor gives each case its own directory.
mod store;
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantId, GrantSelector::*, GrantSnapshot, GrantStore,
    KeyResolver, NonceStore, OsNonces, Policy, Revision, StoreError,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_core::State;
use gnap_crypto::{Ps256Signer, Verifier};
use gnap_types::{
    access::AccessItem,
    client::Client,
    message::{Continue, GrantRequest, GrantResponse},
};
use std::{
    fs,
    sync::mpsc::{RecvTimeoutError, channel},
    time::Instant,
};
use store::{DEADLINE, Step, Store};

const FIRST: GrantId = GrantId(1);
const GRANT: &str = "https://as.example/gnap";

// Public RFC 9421 Appendix B.1.2 fixture. Never use this key for deployment.
fn signer() -> Ps256Signer {
    Ps256Signer::from_pkcs1_pem(include_str!("rfc9421-b12.pkcs1.pem"), "fixture").unwrap()
}

struct Consent;
impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
    fn evaluate_after_interaction(&self, _: &GrantRequest) -> Decision {
        Decision::Approve {
            access: vec![AccessItem::Reference("read".into())],
            subject: None,
        }
    }
}

struct Keys;
impl KeyResolver for Keys {
    fn resolve(&self, c: &Client) -> Option<Box<dyn Verifier>> {
        if c.as_reference() != Some("fixture") {
            return None;
        }
        Some(Box::new(signer().verifier()))
    }
}

type Server = AuthorizationServer<Consent, Keys, Store, OsNonces>;

fn server(store: Store) -> Server {
    AuthorizationServer::new(
        Consent,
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

fn start(server: &Server) -> (Continue, GrantSnapshot) {
    let body = br#"{"client":"fixture","access_token":{"access":["read"]},"interact":{"start":["redirect"]}}"#;
    let request = HttpRequest::new("POST", GRANT).json_body(body.to_vec());
    let reply = server.handle(&sign_request(request, &signer(), None, 1000).unwrap(), 1000);
    assert_eq!(reply.status, 200);
    let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    let offer = response.r#continue.unwrap();
    let snapshot = server
        .storage()
        .lookup(Continuation(offer.access_token.value.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, Revision(0));
    (offer, snapshot)
}

fn poll(server: &Server, offer: &Continue, now: u64, expected: u16) -> GrantResponse {
    let request = HttpRequest::new("POST", &offer.uri);
    let signed = sign_request(request, &signer(), Some(&offer.access_token.value), now).unwrap();
    let reply = server.handle(&signed, now);
    assert_eq!(reply.status, expected);
    serde_json::from_slice(&reply.body).unwrap()
}

fn issue(server: &Server, offer: &Continue) {
    let response = poll(server, offer, 1005, 200);
    let tokens = response.access_token.unwrap().tokens;
    assert_eq!(tokens.len(), 1);
    let saved = server
        .storage()
        .lookup(AccessToken(tokens[0].value.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!((saved.id, saved.revision), (FIRST, Revision(2)));
    assert!(saved.aggregate.tokens.values().next().unwrap().token == tokens[0]);
    store::check_encoding(&saved.aggregate);
    store::check_decoding(&saved.aggregate);
}

fn prepare(server: &Server) {
    let (offer, snapshot) = start(server);
    assert_eq!(snapshot.id, FIRST);
    assert!(
        server
            .storage()
            .remember_nonce("synthetic-reservation", 1000)
    );
    let handle = snapshot.aggregate.record.interact_handle.unwrap();
    server.complete_interaction(&handle, 1001).unwrap();
    assert!(
        server
            .storage()
            .lookup(Interaction(&handle))
            .unwrap()
            .is_none()
    );
    // The test client retains its old offer outside the server's transaction.
    fs::write("client.json", serde_json::to_vec(&offer).unwrap()).unwrap();
    issue(server, &offer);
}

fn recover(rolled_back: bool) {
    let start = Instant::now();
    let store = Store::open();
    let original = store.lookup(Id(FIRST)).unwrap().unwrap();
    println!("reopen_ns {}", start.elapsed().as_nanos());
    let offer: Continue = serde_json::from_slice(&fs::read("client.json").unwrap()).unwrap();
    let alias = Continuation(offer.access_token.value.as_str());
    // Initial grant and continuation proofs commit separately, even on rollback.
    let mut statement = store.db.prepare("SELECT nonce FROM reservations").unwrap();
    let nonces: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    drop(statement);
    assert_eq!(nonces.len(), 3);
    assert!(nonces.iter().any(|nonce| nonce == "synthetic-reservation"));
    for nonce in nonces {
        assert!(!store.remember_nonce(&nonce, 1005));
    }
    let server = server(store);
    if rolled_back {
        assert_eq!(
            original.revision,
            Revision(1),
            "rollback reopened revision {} instead of 1",
            original.revision.0
        );
        assert_eq!(original.aggregate.record.grant.state(), State::Pending);
        assert!(
            original.aggregate.record.interaction_completed && original.aggregate.tokens.is_empty()
        );
        assert_eq!(server.storage().lookup(alias).unwrap().unwrap().id, FIRST);
        issue(&server, &offer);
    } else {
        assert_eq!(original.revision, Revision(2));
        assert_eq!(original.aggregate.tokens.len(), 1);
    }
    let store = server.storage();
    assert!(store.lookup(alias).unwrap().is_none());
    let denied = poll(&server, &offer, 1010, 400);
    assert_eq!(denied.error.unwrap().code.as_str(), "invalid_continuation");
    assert!(denied.access_token.is_none() && denied.r#continue.is_none());
    let committed = store.lookup(Id(FIRST)).unwrap().unwrap();
    assert_eq!(committed.revision, Revision(2));
    assert_eq!(committed.aggregate.record.grant.state(), State::Approved);
    assert!(committed.aggregate.record.continuation_token.is_none());
    assert_eq!(committed.aggregate.tokens.len(), 1);
    let (handle, token) = committed.aggregate.tokens.iter().next().unwrap();
    let access = AccessToken(token.token.value.as_str());
    let indexed = store.lookup(access).unwrap().unwrap();
    assert_eq!((indexed.id, indexed.revision), (FIRST, Revision(2)));
    assert!(indexed.aggregate.tokens[handle].token == token.token);
    if !rolled_back {
        assert!(original.aggregate.tokens[handle].token == token.token);
    }
    // Compare the recovered metadata without exposing the token or its contents.
    let read_only = token.token.access == Some(vec![AccessItem::Reference("read".into())]);
    println!("issued_at {}", token.issued_at);
    println!("read_only {}", u8::from(read_only));
    println!("retained_bytes {}", fs::metadata("grant.db").unwrap().len());
    println!(
        "issued {} {} {}",
        committed.id.0,
        committed.revision.0,
        committed.aggregate.tokens.len()
    );

    // Even across grants and alias kinds these values must remain unique.
    for value in [token.token.value.as_str(), token.management_token.as_str()] {
        let mut other = committed.aggregate.clone();
        other.tokens.clear();
        other.record.continuation_token = Some(value.into());
        assert!(
            matches!(store.create(other), Err(StoreError::Collision)),
            "cross-kind collision"
        );
    }

    // Use the fixture's stored token for a maintenance check. A client losing the
    // acknowledgement does not have this value and cannot recover it by polling.
    let manage = token.token.manage.as_ref().unwrap();
    let delete = HttpRequest::new("DELETE", &manage.uri);
    let signed = sign_request(delete, &signer(), Some(&manage.access_token.value), 1011).unwrap();
    let reply = server.handle(&signed, 1011);
    if reply.status == 400 {
        let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(response.error.unwrap().code.as_str(), "invalid_client");
        assert!(store.lookup(Management(handle)).unwrap().is_none());
        panic!("missing management index at DELETE after loading the issued grant");
    }
    assert_eq!(reply.status, 204);
    for key in [access, Management(handle)] {
        assert!(store.lookup(key).unwrap().is_none());
    }
    assert!(matches!(
        store.compare_exchange(FIRST, Revision(2), committed.aggregate),
        Err(StoreError::Conflict)
    ));
    assert_eq!(store.remove(FIRST, Revision(2)), Err(StoreError::Conflict));
    let retired = store.lookup(Id(FIRST)).unwrap().unwrap();
    assert!(retired.aggregate.tokens.is_empty());
    assert_eq!(retired.revision, Revision(3));
    store.remove(FIRST, retired.revision).unwrap();
    println!("removed_grant {}", store.db.changes());
    assert!(matches!(
        store.compare_exchange(FIRST, retired.revision, retired.aggregate),
        Err(StoreError::Conflict)
    ));
}

// Two SQLite connections present different updates against the same snapshot.
fn race() {
    let server = server(Store::open());
    let store = server.storage();
    assert!(store.lookup(Id(FIRST)).unwrap().is_none());
    let (offer, snapshot) = start(&server);
    assert_eq!(snapshot.id, GrantId(2));
    store::check_budget(&snapshot.aggregate);
    assert!(matches!(
        store.create(snapshot.aggregate.clone()),
        Err(StoreError::Collision)
    ));
    let (winner, loser) = ("left", "right");
    let writer = |mut db: Store, name: &str| {
        let mut a = snapshot.aggregate.clone();
        a.record.continuation_token = Some(name.into());
        let (events, observed) = channel();
        let (resume, gate) = channel();
        let id = snapshot.id;
        let old = snapshot.revision;
        let worker = std::thread::spawn(move || {
            db.watch(events, gate);
            db.compare_exchange(id, old, a).map(|s| s.revision)
        });
        (worker, observed, resume)
    };
    let other = Store::open();
    let (first, events, release) = writer(Store::open(), winner);
    assert_eq!(events.recv_timeout(DEADLINE), Ok(Step::Checking));
    release.send(()).unwrap();
    assert_eq!(events.recv_timeout(DEADLINE), Ok(Step::Checked));

    // Hold the first transaction after reading its revision. The second must
    // encounter the lock before it can even attempt the revision check.
    let (second, attempts, retry) = writer(other, loser);
    match attempts.recv_timeout(DEADLINE) {
        Ok(Step::Busy) => {}
        Ok(Step::Checking) => panic!("second writer reached current before encountering the lock"),
        event => panic!("expected lock contention, got {event:?}"),
    }
    release.send(()).unwrap();
    assert_eq!(
        events.recv_timeout(DEADLINE),
        Err(RecvTimeoutError::Disconnected)
    );
    assert_eq!(first.join().unwrap(), Ok(Revision(1)));
    retry.send(()).unwrap();
    assert_eq!(attempts.recv_timeout(DEADLINE), Ok(Step::Checking));
    retry.send(()).unwrap();
    assert_eq!(
        attempts.recv_timeout(DEADLINE),
        Err(RecvTimeoutError::Disconnected)
    );
    assert_eq!(second.join().unwrap(), Err(StoreError::Conflict));
    let current = store.lookup(Continuation(winner)).unwrap().unwrap();
    assert_eq!(current.id, snapshot.id);
    assert_eq!(
        current.aggregate.record.continuation_token.as_deref(),
        Some(winner)
    );
    for name in [loser, offer.access_token.value.as_str()] {
        assert!(store.lookup(Continuation(name)).unwrap().is_none());
    }
    // Advance to the largest SQLite INTEGER revision, then try one more
    // update. The failed write must leave the saved alias and row intact.
    let last = i64::MAX as u64;
    assert_eq!(
        store
            .db
            .execute(
                "UPDATE grants SET revision=?2 WHERE id=?1",
                [current.id.0, last - 1]
            )
            .unwrap(),
        1
    );
    let at_limit = store
        .compare_exchange(current.id, Revision(last - 1), current.aggregate)
        .unwrap();
    assert_eq!(at_limit.revision, Revision(last));
    let mut excess = at_limit.aggregate;
    excess.record.continuation_token = Some("overflow".into());
    assert!(
        matches!(
            store.compare_exchange(current.id, at_limit.revision, excess),
            Err(StoreError::Exhausted)
        ),
        "revision exhausted"
    );
    let kept = store.lookup(Continuation(winner)).unwrap().unwrap();
    assert_eq!((kept.id, kept.revision), (current.id, Revision(last)));
    assert!(kept.aggregate.record.continuation_token.as_deref() == Some(winner));
    assert!(store.lookup(Continuation("overflow")).unwrap().is_none());
    store.remove(current.id, kept.revision).unwrap();
    for table in ["grants", "names"] {
        let n: u64 = store
            .db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
    }
    println!("removed_successor {}", store.db.changes());
    let retained: u64 = store
        .db
        .query_row("SELECT count(*) FROM reservations", [], |row| row.get(0))
        .unwrap();
    println!("retained_reservations {retained}");
}

fn main() {
    match std::env::args().nth(1).unwrap().as_str() {
        mode @ ("before" | "after" | "normal") => {
            let mut store = Store::open();
            store.interrupt = match mode {
                "before" => Some("before"),
                "after" => Some("after"),
                _ => None,
            };
            prepare(&server(store));
        }
        "resume" => recover(true),
        "inspect" => recover(false),
        "race" => race(),
        _ => panic!("unknown test stage"),
    }
}
