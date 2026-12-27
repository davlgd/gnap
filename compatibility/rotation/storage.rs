//! One grant per right. All signing nonces for an AS share one reservation domain.

use crate::Result;
use durable_tls::{
    checkpoint::Store,
    sqlite::{self, Decision},
};
use gnap_as::{
    GrantAggregate, GrantId, GrantSelector, GrantSnapshot, GrantStore, NonceStore, Revision,
    RotationNonceStore, StoreError,
};
use std::{fs, io::Write, path::Path, sync::Barrier, thread, time::Duration};

const RACE: &str = "reservation-outcomes";
const AS: &str = "authority.db";
const RS: &str = "resource.db";
const SLOTS: usize = 96;
const WRITER_TIMEOUT: Duration = Duration::from_secs(3);

pub fn initialize() -> Result<()> {
    if std::fs::read_dir(".")
        .map_err(|_| "private directory")?
        .next()
        .is_some()
    {
        return Err("expected an empty directory");
    }
    for name in [AS, RS] {
        sqlite::create(Path::new(name)).map_err(|_| "reservation setup")?;
    }
    Ok(())
}

pub fn races() -> usize {
    match fs::read_to_string(RACE) {
        Ok(s) => {
            assert!(
                s.ends_with('\n')
                    && s.lines()
                        .all(|pair| matches!(pair, "Reserved Replay" | "Replay Reserved")),
                "race results"
            );
            s.lines().count()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => panic!("read reservation outcomes"),
    }
}

pub fn count() -> u64 {
    sqlite::open(Path::new(AS))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM reservations", [], |row| row.get(0))
        .unwrap()
}

fn remember(domain: &str, nonce: &str, now: u64) -> bool {
    sqlite::open(Path::new(domain))
        .is_ok_and(|db| sqlite::reserve(&db, SLOTS, [Some(nonce), None], now) == Decision::Reserved)
}

pub fn resource(nonce: &str, now: u64) -> bool {
    remember(RS, nonce, now)
}

pub struct State(pub Store);

impl NonceStore for State {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        remember(AS, nonce, now)
    }
}

impl RotationNonceStore for State {
    fn remember_nonce_pair(&self, old: Option<&str>, new: Option<&str>, now: u64) -> bool {
        // Two connections compete for one verified pair. This is a store race,
        // not two management requests. No grant changes before both finish.
        if old.is_none() || new.is_none() || old == new {
            return sqlite::open(Path::new(AS)).is_ok_and(|db| {
                sqlite::reserve(&db, SLOTS, [old, new], now) == Decision::Reserved
            });
        }
        let before = count();
        let connection = || {
            let db = sqlite::open(Path::new(AS)).ok()?;
            db.busy_timeout(WRITER_TIMEOUT).ok()?;
            Some(db)
        };
        let (Some(a), Some(b)) = (connection(), connection()) else {
            return false;
        };
        let start = Barrier::new(2);
        let reserve = |db| {
            start.wait();
            sqlite::reserve(&db, SLOTS, [old, new], now)
        };
        let results = thread::scope(|scope| {
            let other = scope.spawn(|| reserve(b));
            [reserve(a), other.join().unwrap()]
        });
        if !results.contains(&Decision::Reserved) {
            assert_eq!(count(), before);
            return false;
        }
        assert!(results.contains(&Decision::Replay));
        assert_eq!(count(), before + 2);
        // Each verified pair leaves one line for the parent, including across a restart.
        writeln!(
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(RACE)
                .unwrap(),
            "{:?} {:?}",
            results[0],
            results[1]
        )
        .unwrap();
        true
    }
}

impl GrantStore for State {
    fn create(&self, grant: GrantAggregate) -> Result<GrantSnapshot, StoreError> {
        self.0.create(grant)
    }

    fn lookup(&self, key: GrantSelector<'_>) -> Result<Option<GrantSnapshot>, StoreError> {
        self.0.lookup(key)
    }

    fn compare_exchange(
        &self,
        id: GrantId,
        previous: Revision,
        grant: GrantAggregate,
    ) -> Result<GrantSnapshot, StoreError> {
        self.0.compare_exchange(id, previous, grant)
    }

    fn remove(&self, id: GrantId, previous: Revision) -> Result<(), StoreError> {
        self.0.remove(id, previous)
    }
}
