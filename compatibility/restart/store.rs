//! SQLite adapter for the single opaque token and redirect fixture.
use gnap_as::{
    GrantAggregate, GrantId, GrantRecord, GrantSelector, GrantSnapshot, GrantStore, MemoryStorage,
    NonceStore, Revision, StoreError, TokenRecord,
};
use gnap_core::Grant;
use gnap_types::{message::GrantRequest, token::AccessToken};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    cell::OnceCell,
    sync::mpsc::{Receiver, Sender},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, StoreError>;
const RECORD_BYTES: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    checkpoint: Vec<u8>,
    request: GrantRequest,
    continuation: Option<String>,
    interaction: Option<String>,
    as_nonce: Option<String>,
    interact_ref: Option<String>,
    expires: Option<u64>,
    completed: bool,
    token: Option<(String, AccessToken, String, u64)>,
    revoked: bool,
}

fn encode(a: &GrantAggregate) -> Result<Vec<u8>> {
    let r = &a.record;
    if r.user_code.is_some() || a.tokens.len() > 1 {
        return Err(StoreError::Invalid);
    }
    let token = if let Some((handle, t)) = a.tokens.iter().next() {
        if t.derivation.is_some() || t.identifier.is_some() || t.client != r.request.client {
            return Err(StoreError::Invalid);
        }
        Some((
            handle.clone(),
            t.token.clone(),
            t.management_token.clone(),
            t.issued_at,
        ))
    } else {
        None
    };
    let saved = Saved {
        checkpoint: r.grant.checkpoint().ok_or(StoreError::Invalid)?,
        request: r.request.clone(),
        continuation: r.continuation_token.clone(),
        interaction: r.interact_handle.clone(),
        as_nonce: r.as_nonce.clone(),
        interact_ref: r.interact_ref.clone(),
        expires: r.interact_expires_at,
        completed: r.interaction_completed,
        token,
        revoked: a.revoked,
    };
    let bytes = serde_json::to_vec(&saved).map_err(|_| StoreError::Invalid)?;
    if bytes.len() > RECORD_BYTES {
        return Err(StoreError::Exhausted);
    }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<GrantAggregate> {
    if bytes.len() > RECORD_BYTES {
        return Err(StoreError::Unavailable);
    }
    let s: Saved = serde_json::from_slice(bytes).map_err(|_| StoreError::Unavailable)?;
    let mut a = GrantAggregate::new(GrantRecord {
        grant: Grant::from_checkpoint(&s.checkpoint).ok_or(StoreError::Unavailable)?,
        request: s.request,
        continuation_token: s.continuation,
        interact_handle: s.interaction,
        interact_expires_at: s.expires,
        interaction_completed: s.completed,
        as_nonce: s.as_nonce,
        interact_ref: s.interact_ref,
        user_code: None,
    });
    a.revoked = s.revoked;
    if let Some((handle, token, key, issued_at)) = s.token {
        a.tokens.insert(
            handle,
            TokenRecord::new(token, a.record.request.client.clone(), key, issued_at),
        );
    }
    Ok(a)
}

// Exercise the codec directly. The SDK's structural checks and SQLite's
// uniqueness constraints must not stand in for refusal by the encoder.
pub fn check_encoding(original: &GrantAggregate) {
    use gnap_as::{DerivedToken, ParentToken, RsId};
    use gnap_types::client::Client;

    assert_eq!(original.tokens.len(), 1);
    let bytes = encode(original).unwrap();
    let (handle, token) = original.tokens.iter().next().unwrap();
    let restored = decode(&bytes).unwrap();
    assert!(restored.tokens[handle].client == token.client);
    assert!(restored.tokens[handle].management_token == token.management_token);

    let reject = |name: &str, a: &GrantAggregate| match encode(a) {
        Err(StoreError::Invalid) => {}
        Ok(_) => panic!("encoder accepted {name}"),
        Err(_) => panic!("wrong encoder error for {name}"),
    };
    let mut a = original.clone();
    a.record.user_code = Some("ABCDEFGH".into());
    reject("user_code", &a);

    let mut a = original.clone();
    assert!(a.tokens.insert("second".into(), token.clone()).is_none());
    reject("multiple tokens", &a);

    let mut a = original.clone();
    a.tokens.get_mut(handle).unwrap().derivation = Some(DerivedToken {
        parent: ParentToken::new(GrantId(42), &token.token.value),
        audience: RsId("metadata".into()),
    });
    reject("derivation", &a);

    let mut a = original.clone();
    a.tokens.get_mut(handle).unwrap().identifier = Some(vec![1]);
    reject("identifier", &a);

    let mut a = original.clone();
    a.tokens.get_mut(handle).unwrap().client = Client::ByReference("other".into());
    reject("different client", &a);
}

// Both malformed copies remain within the budget. The second still
// deserializes as a complete Saved row, but has no usable checkpoint.
pub fn check_decoding(original: &GrantAggregate) {
    let mut row: serde_json::Value = serde_json::from_slice(&encode(original).unwrap()).unwrap();
    let refuse = |row: &serde_json::Value, reason: &str| {
        let bytes = serde_json::to_vec(row).unwrap();
        assert!(bytes.len() <= RECORD_BYTES);
        assert!(
            matches!(decode(&bytes), Err(StoreError::Unavailable)),
            "{reason}"
        );
    };
    assert!(decode(&serde_json::to_vec(&row).unwrap()).is_ok());
    row["unknown"] = serde_json::Value::Null;
    refuse(&row, "unknown field");
    row.as_object_mut().unwrap().remove("unknown");
    row["checkpoint"] = serde_json::json!([]);
    assert!(serde_json::from_value::<Saved>(row.clone()).is_ok());
    refuse(&row, "empty checkpoint");
}

// Pad a synthetic field to hit this store's limit. The extra space in the read
// control keeps the JSON valid so only the byte budget can reject it.
pub fn check_budget(original: &GrantAggregate) {
    let mut a = original.clone();
    a.record.as_nonce = Some(String::new());
    let padding = RECORD_BYTES - encode(&a).unwrap().len();
    a.record.as_nonce = Some("x".repeat(padding));
    let mut bytes = encode(&a).unwrap();
    assert_eq!(bytes.len(), RECORD_BYTES);
    assert!(decode(&bytes).unwrap().record.as_nonce == a.record.as_nonce);
    a.record.as_nonce.as_mut().unwrap().push('x');
    assert!(matches!(encode(&a), Err(StoreError::Exhausted)));
    bytes.push(b' ');
    assert!(matches!(decode(&bytes), Err(StoreError::Unavailable)));
}

fn unavailable(_: rusqlite::Error) -> StoreError {
    StoreError::Unavailable
}

// The SQLite busy callback takes a function pointer, so each competing thread
// keeps its own channel. Dropping the sender also reports a premature return.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Checking,
    Checked,
    Busy,
}

pub const DEADLINE: Duration = Duration::from_secs(5);
thread_local! {
    static WATCH: OnceCell<(Sender<Step>, Receiver<()>)> = const { OnceCell::new() };
}

fn observe(step: Step) -> bool {
    WATCH.with(|watch| {
        watch.get().is_none_or(|(events, resume)| {
            events.send(step).is_ok() && resume.recv_timeout(DEADLINE).is_ok()
        })
    })
}

pub struct Store {
    pub db: Connection,
    // Only interrupt the first transaction that publishes a token.
    pub interrupt: Option<&'static str>,
}

impl Store {
    pub fn open() -> Self {
        let db = Connection::open("grant.db").unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS grants (
                id INTEGER PRIMARY KEY AUTOINCREMENT, revision INTEGER NOT NULL, data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS names (
                owner INTEGER NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
                kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(kind,value));
            CREATE UNIQUE INDEX IF NOT EXISTS credentials ON names(value)
                WHERE kind IN ('continuation','access','secret');
            CREATE TABLE IF NOT EXISTS reservations (nonce TEXT PRIMARY KEY NOT NULL);").unwrap();
        Self {
            db,
            interrupt: None,
        }
    }

    pub fn watch(&mut self, events: Sender<Step>, resume: Receiver<()>) {
        WATCH.with(|watch| watch.set((events, resume)).unwrap());
        self.db
            .busy_handler(Some(|attempt| attempt == 0 && observe(Step::Busy)))
            .unwrap();
    }

    fn write(&self) -> Result<Transaction<'_>> {
        Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate).map_err(unavailable)
    }

    fn current(&self, id: GrantId, revision: Revision) -> Result<GrantSnapshot> {
        self.lookup(GrantSelector::Id(id))?
            .filter(|s| s.revision == revision)
            .ok_or(StoreError::Conflict)
    }
}

fn index(tx: &Transaction<'_>, id: GrantId, a: &GrantAggregate) -> Result<()> {
    let add = |kind: &str, value: &str| {
        let n = tx
            .execute(
                "INSERT INTO names VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
                params![id.0, kind, value],
            )
            .map_err(unavailable)?;
        if n != 1 {
            return Err(StoreError::Collision);
        }
        Ok(())
    };
    if let Some(v) = &a.record.continuation_token {
        add("continuation", v)?;
    }
    if let Some(v) = &a.record.interact_handle {
        add("interaction", v)?;
    }
    for (handle, t) in &a.tokens {
        add("management", handle)?;
        add("access", t.token.value.as_str())?;
        add("secret", &t.management_token)?;
    }
    Ok(())
}

impl GrantStore for Store {
    fn create(&self, aggregate: GrantAggregate) -> Result<GrantSnapshot> {
        // Reuse the SDK's structural checks. SQLite owns IDs and uniqueness across grants.
        MemoryStorage::new().create(aggregate.clone())?;
        let data = encode(&aggregate)?;
        let tx = self.write()?;
        tx.execute("INSERT INTO grants(revision,data) VALUES(0,?1)", [data])
            .map_err(unavailable)?;
        let id = GrantId(
            tx.last_insert_rowid()
                .try_into()
                .map_err(|_| StoreError::Exhausted)?,
        );
        index(&tx, id, &aggregate)?;
        tx.commit().map_err(unavailable)?;
        Ok(GrantSnapshot {
            id,
            revision: Revision(0),
            aggregate,
        })
    }

    fn lookup(&self, selector: GrantSelector<'_>) -> Result<Option<GrantSnapshot>> {
        use GrantSelector::*;
        let read = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, u64>(0)?,
                row.get::<_, u64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        };
        let by_name = |kind: &str, value: &str| {
            self.db.query_row(
                "SELECT g.id,g.revision,g.data FROM grants g JOIN names n ON g.id=n.owner
              WHERE n.kind=?1 AND n.value=?2",
                [kind, value],
                read,
            )
        };
        let row = match selector {
            Id(id) => self.db.query_row(
                "SELECT id,revision,data FROM grants WHERE id=?1",
                [id.0],
                read,
            ),
            Interaction(v) => by_name("interaction", v),
            Continuation(v) => by_name("continuation", v),
            Management(v) => by_name("management", v),
            AccessToken(v) => by_name("access", v),
            TokenIdentifier(_) => return Ok(None),
        }
        .optional()
        .map_err(unavailable)?;
        row.map(|(id, revision, data)| {
            Ok(GrantSnapshot {
                id: GrantId(id),
                revision: Revision(revision),
                aggregate: decode(&data)?,
            })
        })
        .transpose()
    }

    fn compare_exchange(
        &self,
        id: GrantId,
        old: Revision,
        aggregate: GrantAggregate,
    ) -> Result<GrantSnapshot> {
        let tx = self.write()?;
        assert!(observe(Step::Checking));
        let previous = self.current(id, old)?;
        assert!(observe(Step::Checked));
        let validation = MemoryStorage::new();
        let original = validation.create(previous.aggregate)?;
        validation.compare_exchange(original.id, original.revision, aggregate.clone())?;
        let revision = Revision(
            old.0
                .checked_add(1)
                .filter(|n| i64::try_from(*n).is_ok())
                .ok_or(StoreError::Exhausted)?,
        );
        tx.execute(
            "UPDATE grants SET revision=?2,data=?3 WHERE id=?1",
            params![id.0, revision.0, encode(&aggregate)?],
        )
        .map_err(unavailable)?;
        tx.execute("DELETE FROM names WHERE owner=?1", [id.0])
            .map_err(unavailable)?;
        index(&tx, id, &aggregate)?;
        if self.interrupt == Some("before") && !aggregate.tokens.is_empty() {
            assert!(!self.db.is_autocommit());
            pause("before", 0);
        }
        let start = Instant::now();
        tx.commit().map_err(unavailable)?;
        let ns = start.elapsed().as_nanos();
        if self.interrupt == Some("after") && !aggregate.tokens.is_empty() {
            assert!(self.db.is_autocommit());
            pause("after", ns);
        }
        if !aggregate.tokens.is_empty() {
            println!("commit_ns {ns}");
        }
        Ok(GrantSnapshot {
            id,
            revision,
            aggregate,
        })
    }

    fn remove(&self, id: GrantId, revision: Revision) -> Result<()> {
        let tx = self.write()?;
        self.current(id, revision)?;
        tx.execute("DELETE FROM grants WHERE id=?1", [id.0])
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)
    }
}

impl NonceStore for Store {
    fn remember_nonce(&self, nonce: &str, _now: u64) -> bool {
        // Synthetic fixture. Keep every reservation until the supervisor drops the directory.
        matches!(
            self.db
                .execute("INSERT INTO reservations VALUES (?1)", [nonce]),
            Ok(1)
        )
    }
}

// Publish a marker only at the selected boundary. No destructor or acknowledgement
// runs between this marker and the supervisor killing the process.
fn pause(stage: &str, ns: u128) -> ! {
    std::fs::write("marker.tmp", format!("{stage} {ns}")).unwrap();
    std::fs::rename("marker.tmp", "marker").unwrap();
    loop {
        std::thread::park();
    }
}
