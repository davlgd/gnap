//! Synthetic route tests only. Send one request at a time per verifier.
use super::{HttpRequest, HttpResponse, NonceStore, fresh_nonce};
use rusqlite::Connection;
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[path = "sqlite.rs"]
mod sqlite;
pub use sqlite::{Decision, WINDOW};

/// Each verifier has a private file. No connection survives a callback.
pub struct Verifier {
    directory: PathBuf,
    capacity: usize,
    observations: Mutex<Option<Vec<Decision>>>,
}

impl Verifier {
    fn new(capacity: usize) -> Arc<Self> {
        let directory =
            std::env::temp_dir().join(format!("gnap-nonces-{}", fresh_nonce().unwrap()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&directory)
            .expect("private fixture directory");
        let store = Arc::new(Self {
            directory,
            capacity,
            observations: Mutex::default(),
        });
        sqlite::create(&store.path()).expect("initialize verifier");
        store
    }

    fn path(&self) -> PathBuf {
        self.directory.join("verifier.db")
    }

    // One scoped record for every request. A skipped or repeated reservation
    // must not be mistaken for an earlier successful proof.
    fn observe<T>(&self, operation: impl FnOnce() -> T) -> (T, Decision) {
        assert!(
            self.observations
                .lock()
                .unwrap()
                .replace(Vec::new())
                .is_none()
        );
        let reply = operation();
        let actual = self.observations.lock().unwrap().take().unwrap();
        let [decision] = actual.as_slice() else {
            panic!("expected exactly one reservation for this request");
        };
        (reply, *decision)
    }

    /// Simulate a competing writer. Only the test supervisor holds this lock.
    fn block(&self) -> Connection {
        let db = sqlite::open(&self.path()).expect("competing writer");
        assert!(db.execute_batch("BEGIN IMMEDIATE").is_ok());
        db
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).expect("remove this verifier's temporary directory");
    }
}

impl NonceStore for Verifier {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        let result = sqlite::open(&self.path()).map_or(Decision::Unavailable, |db| {
            sqlite::reserve(&db, self.capacity, [Some(nonce), None], now)
        });
        self.observations
            .lock()
            .unwrap()
            .as_mut()
            .expect("unobserved callback")
            .push(result);
        result == Decision::Reserved
    }
}

/// Keep introspection proofs at the AS separate from resource requests at the RS.
pub struct Domains {
    pub client: Arc<Verifier>,
    pub introspection: Arc<Verifier>,
}

impl Domains {
    pub fn new(capacity: usize, now: u64) -> Self {
        let domains = Self {
            client: Verifier::new(capacity),
            introspection: Verifier::new(capacity),
        };
        let same = fresh_nonce().unwrap();
        for expected in [Decision::Reserved, Decision::Replay] {
            for verifier in [&domains.client, &domains.introspection] {
                let (accepted, observed) = verifier.observe(|| verifier.remember_nonce(&same, now));
                assert_eq!(observed, expected, "independent domain");
                assert_eq!(accepted, expected == Decision::Reserved);
            }
        }
        domains
    }

    /// The caller checks its own HTTP status and delivered content at each step.
    pub fn exercise(
        &self,
        sign: impl Fn() -> HttpRequest,
        send: impl Fn(HttpRequest) -> HttpResponse,
        check: impl Fn(Decision, HttpResponse),
    ) {
        use Decision::{Replay, Reserved, Unavailable};
        let exchange = |signed, expected| {
            let ((response, client), introspection) = self
                .introspection
                .observe(|| self.client.observe(|| send(signed)));
            assert_eq!(introspection, Reserved, "fresh introspection proof");
            assert_eq!(client, expected, "client proof");
            let status = response.status;
            check(client, response);
            println!("HTTP {status} | client {client:?} | introspection {introspection:?}");
        };
        let original = sign();
        exchange(original.clone(), Reserved);
        exchange(original, Replay);
        exchange(sign(), Reserved);
        let writer = self.client.block();
        exchange(sign(), Unavailable);
        drop(writer);
        exchange(sign(), Reserved);
    }
}
