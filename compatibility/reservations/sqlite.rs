//! SQLite reservations in one file per verifier. Use a private, trusted directory.
//! Each reservation uses the same clock as proof verification, in Unix seconds.

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::{fs::File, path::Path, time::Duration};

/// Local limit for the UTF-8 bytes of one nonce.
pub const NONCE_BYTES: usize = 64;
/// A proof dated 300 seconds ahead stays valid for another 300 seconds.
pub const WINDOW: u64 = 600;

/// The application may distinguish failures locally. Only `Reserved` means success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Reserved,
    Replay,
    Invalid,
    Full,
    Unavailable,
}

/// A database operation failed. Keep paths and database diagnostics private.
#[derive(Debug)]
pub struct Unavailable;

impl From<rusqlite::Error> for Unavailable {
    fn from(_: rusqlite::Error) -> Self {
        Self
    }
}

fn connect(path: &Path) -> Result<Connection, Unavailable> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::ZERO)?;
    Ok(db)
}

/// Initialize a new file once. Never reset an existing verifier.
pub fn create(path: &Path) -> Result<(), Unavailable> {
    File::create_new(path).map_err(|_| Unavailable)?;
    connect(path)?
        .execute_batch(
            "CREATE TABLE reservations(
                 nonce TEXT PRIMARY KEY NOT NULL, first_seen INTEGER NOT NULL
             ) STRICT;",
        )
        .map_err(|_| Unavailable)
}

/// Open existing state without creating a replacement or waiting for a writer.
pub fn open(path: &Path) -> Result<Connection, Unavailable> {
    let db = connect(path)?;
    db.prepare("SELECT nonce,first_seen FROM reservations LIMIT 0")?;
    Ok(db)
}

/// Keep every nonce through the last second a verifier can accept its proof.
pub fn cleanup(db: &Connection, now: u64) -> Result<usize, Unavailable> {
    db.execute(
        "DELETE FROM reservations WHERE first_seen < ?1",
        [now.saturating_sub(WINDOW)],
    )
    .map_err(|_| Unavailable)
}

/// Reserve a single nonce as `[Some(value), None]` or both optional rotation nonces.
/// Set one capacity for all writers in this domain. Use a connection from [`open`].
pub fn reserve(db: &Connection, capacity: usize, pair: [Option<&str>; 2], now: u64) -> Decision {
    transaction(db, capacity, pair, now).unwrap_or(Decision::Unavailable)
}

fn transaction(
    db: &Connection,
    capacity: usize,
    pair: [Option<&str>; 2],
    now: u64,
) -> Result<Decision, Unavailable> {
    let names = pair.into_iter().flatten();
    if (pair[0].is_some() && pair[0] == pair[1])
        || names
            .clone()
            .any(|name| name.is_empty() || name.len() > NONCE_BYTES)
    {
        return Ok(Decision::Invalid);
    }

    // Take the writer lock before inspecting availability. Every early return
    // rolls back the transaction, including cleanup and a first insert.
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    if pair != [None, None] {
        cleanup(&tx, now)?;
    }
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
    if names.clone().count() > capacity.saturating_sub(count) {
        return Ok(Decision::Full);
    }
    for name in names {
        if tx.execute(
            "INSERT INTO reservations(nonce,first_seen) VALUES (?1,?2)",
            params![name, now],
        )? != 1
        {
            return Err(Unavailable);
        }
    }
    tx.commit()?;
    Ok(Decision::Reserved)
}
