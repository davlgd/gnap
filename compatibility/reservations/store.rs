//! Coordination and observations for the competing verifier processes.

use super::sqlite::{self, Decision, Unavailable};
use gnap_as::{NonceStore, RotationNonceStore};
use rusqlite::{Connection, hooks::Action};
use std::{cell::Cell, fs::File, path::Path};

const DATABASE: &str = "reservations.db";
pub const CAPACITY: usize = 4;

// The SDK callback returns a bool. Retain the local reason separately so a
// refusal before reservation cannot pass for replay or a storage failure.
pub struct Store {
    db: Connection,
    outcome: Cell<Option<Decision>>,
}

fn pause(marker: &str) -> bool {
    let mut line = String::new();
    File::create_new(marker).is_ok()
        && std::io::stdin().read_line(&mut line).is_ok()
        && line == "resume\n"
}

impl Store {
    pub(super) fn create() -> Result<(), Unavailable> {
        sqlite::create(Path::new(DATABASE))
    }

    pub(super) fn open(mode: &str) -> Result<Self, Unavailable> {
        let mut db = sqlite::open(Path::new(DATABASE))?;
        match mode {
            "hold" => {
                // Pause after the first insert while readers can still observe
                // the previous snapshot and a second writer must wait.
                let mut first = true;
                db.update_hook(Some(move |action, _: &str, _: &str, _| {
                    if first && action == Action::SQLITE_INSERT {
                        if !pause("locked") {
                            std::process::exit(1);
                        }
                        first = false;
                    }
                }))?;
            }
            "wait" => db
                .busy_handler(Some(|attempt| attempt == 0 && pause("blocked")))
                .map_err(|_| Unavailable)?,
            _ => (),
        }
        Ok(Self {
            db,
            outcome: Cell::new(None),
        })
    }

    pub(super) fn busy_timeout(&self) -> Result<u64, Unavailable> {
        Ok(self
            .db
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))?)
    }

    pub(super) fn decision(&self, accepted: bool) -> Decision {
        let result = self.outcome.get().expect("verifier skipped the store");
        assert_eq!(accepted, result == Decision::Reserved);
        result
    }

    pub(super) const fn untouched(&self) -> bool {
        self.outcome.get().is_none()
    }

    pub(super) fn cleanup(&self, now: u64) -> Result<usize, Unavailable> {
        sqlite::cleanup(&self.db, now)
    }
}

impl NonceStore for Store {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.remember_nonce_pair(Some(nonce), None, now)
    }
}

impl RotationNonceStore for Store {
    fn remember_nonce_pair(&self, old: Option<&str>, new: Option<&str>, now: u64) -> bool {
        let result = sqlite::reserve(&self.db, CAPACITY, [old, new], now);
        assert!(self.outcome.replace(Some(result)).is_none());
        result == Decision::Reserved
    }
}
