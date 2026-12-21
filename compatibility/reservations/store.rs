//! Each verifier uses a separate database. Its trusted signers share one nonce domain.

use gnap_as::{MAX_CLOCK_SKEW, NonceStore, RotationNonceStore};
use rusqlite::{Connection, OpenFlags, Result, Transaction, TransactionBehavior, params};
use std::cell::Cell;
use std::fs::File;
use std::time::Duration;

const DATABASE: &str = "reservations.db";
pub const CAPACITY: usize = 4;
pub const NONCE_BYTES: usize = 64;
// A request dated one skew ahead remains valid one skew after that date.
pub const WINDOW: u64 = 2 * MAX_CLOCK_SKEW;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Reserved,
    Replay,
    Invalid,
    Full,
    Unavailable,
}

// The SDK callback returns a bool. Retain the local reason separately so a
// refusal before reservation cannot pass for replay or a storage failure.
pub struct Store {
    db: Connection,
    hold: bool,
    outcome: Cell<Option<Decision>>,
}

fn pause(marker: &str) -> bool {
    let mut line = String::new();
    File::create_new(marker).is_ok()
        && std::io::stdin().read_line(&mut line).is_ok()
        && line == "resume\n"
}

impl Store {
    pub(super) fn create() {
        File::create_new(DATABASE).unwrap();
        Connection::open(DATABASE)
            .unwrap()
            .execute_batch(
                "CREATE TABLE reservations(
                     nonce TEXT PRIMARY KEY NOT NULL, first_seen INTEGER NOT NULL
                 ) STRICT;",
            )
            .unwrap();
    }

    pub(super) fn open(mode: &str) -> Result<Self> {
        let mut db = Connection::open_with_flags(DATABASE, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::ZERO)?;
        if mode == "wait" {
            db.busy_handler(Some(|attempt| attempt == 0 && pause("blocked")))?;
        }
        Ok(Self {
            db,
            hold: mode == "hold",
            outcome: Cell::new(None),
        })
    }

    pub(super) fn decision(&self, accepted: bool) -> Decision {
        let result = self.outcome.get().expect("verifier skipped the store");
        assert_eq!(accepted, result == Decision::Reserved);
        result
    }

    pub(super) const fn untouched(&self) -> bool {
        self.outcome.get().is_none()
    }

    pub(super) fn cleanup(&self, now: u64) -> Result<usize> {
        self.db.execute(
            "DELETE FROM reservations WHERE first_seen < ?1",
            [now.saturating_sub(WINDOW)],
        )
    }

    fn reserve(&self, pair: [Option<&str>; 2], now: u64) -> Result<Decision> {
        let names = pair.into_iter().flatten();
        if (pair[0].is_some() && pair[0] == pair[1])
            || names
                .clone()
                .any(|name| name.is_empty() || name.len() > NONCE_BYTES)
        {
            return Ok(Decision::Invalid);
        }

        // Take the writer lock before inspecting availability. All early
        // returns drop the transaction, including errors on the second insert.
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if self.hold && !pause("locked") {
            return Ok(Decision::Unavailable);
        }
        self.cleanup(now)?;
        for name in names.clone() {
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM reservations WHERE nonce=?1)",
                [name],
                |row| row.get::<_, bool>(0),
            )? {
                return Ok(Decision::Replay);
            }
        }
        let count: usize = tx.query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0))?;
        if count + names.clone().count() > CAPACITY {
            return Ok(Decision::Full);
        }
        for name in names {
            if tx.execute(
                "INSERT INTO reservations(nonce,first_seen) VALUES (?1,?2)",
                params![name, now],
            )? != 1
            {
                return Ok(Decision::Unavailable);
            }
        }
        tx.commit()?;
        Ok(Decision::Reserved)
    }
}

impl NonceStore for Store {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.remember_nonce_pair(Some(nonce), None, now)
    }
}

impl RotationNonceStore for Store {
    fn remember_nonce_pair(&self, old: Option<&str>, new: Option<&str>, now: u64) -> bool {
        let result = self
            .reserve([old, new], now)
            .unwrap_or(Decision::Unavailable);
        assert!(self.outcome.replace(Some(result)).is_none());
        result == Decision::Reserved
    }
}
