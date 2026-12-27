//! Two TLS routes and a restartable AS worker in a disposable private directory.

mod client;
mod process;
mod roles;
mod storage;

use durable_tls::{BUDGET, https::Endpoint, worker::Worker};
use gnap::{crypto::Ed25519Signer, rs::TrustedAs, types::key::KeyObject};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{task::JoinSet, time::Instant};

type Result<T, E = &'static str> = std::result::Result<T, E>;
const NOW: u64 = 1_700_000_000;
const LIFETIME: u64 = 180;
const READ: &str = "note:read";
const WRITE: &str = "note:write";
const FILES: &str = "note-service";

struct Observations {
    active: Mutex<Vec<bool>>,
    note: Mutex<Vec<u8>>,
    rotations: AtomicUsize,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
enum Case {
    Disabled,
    Refused,
    Allowed,
    ReopenBefore,
    ReopenAfter,
    RestartBefore,
    RestartAfter,
}

impl Case {
    fn interrupt(self) -> Option<&'static str> {
        match self {
            Self::RestartBefore => Some("before"),
            Self::RestartAfter => Some("after"),
            _ => None,
        }
    }
}

async fn journey(mode: Case) -> Result<String> {
    storage::initialize()?;
    let authority = Endpoint::new()?;
    let files = Endpoint::new()?;
    // Both routes share one network deadline after certificate setup.
    let deadline = Instant::now() + BUDGET;
    let (authority, issuer) = authority.bind(deadline).await?;
    let (files, resource) = files.bind(deadline).await?;
    let signer = Ed25519Signer::generate("files").map_err(|_| "RS signer")?;
    let registered: KeyObject = serde_json::from_value(serde_json::json!({
        "proof":"httpsig","jwk":signer.public_jwk().unwrap()
    }))
    .unwrap();
    let origin = authority.origin().to_owned();
    let trusted = TrustedAs::new(format!("{origin}/gnap"), format!("{origin}/introspect"))
        .map_err(|_| "trusted AS")?;
    let observed = Arc::new(Observations {
        active: Mutex::new(Vec::new()),
        note: Mutex::new(b"first".to_vec()),
        rotations: AtomicUsize::new(0),
    });
    let notes = roles::files(
        format!("{}/notes", files.origin()),
        trusted,
        authority.clone(),
        signer,
        observed.clone(),
    );
    let worker = Arc::new(Mutex::new(process::Worker::spawn()?));
    let backend = worker.clone();
    let replies = observed.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(issuer.serve(move |r| {
        if r.method == "POST" && r.url.starts_with(&format!("{origin}/token/")) {
            replies.rotations.fetch_add(1, Ordering::SeqCst);
        }
        let introspecting = r.method == "POST" && r.url == format!("{origin}/introspect");
        let reply = backend.lock().map_err(|_| "worker failed")?.handle(
            &origin,
            registered.clone(),
            mode,
            r,
        );
        if introspecting {
            let result = reply.as_ref().map_err(|_| "introspection worker")?;
            assert_eq!(result.status, 200, "introspection status");
            let body: serde_json::Value =
                serde_json::from_slice(&result.body).map_err(|_| "introspection reply")?;
            let active = body["active"].as_bool().ok_or("introspection activity")?;
            replies.active.lock().unwrap().push(active);
        }
        reply
    }));
    tasks.spawn(resource.serve(notes));
    let result = Worker::default()
        .run(move || client::exercise(mode, authority, files, worker, observed))
        .await;
    tasks.abort_all();
    while let Some(done) = tasks.join_next().await {
        assert!(matches!(done, Err(e) if e.is_cancelled()));
    }
    result?
}

fn main() -> Result<()> {
    let choice = std::env::args().nth(1).ok_or("choose a case")?;
    if choice == "authority" {
        return process::serve();
    }
    let mode = match choice.as_str() {
        "disabled" => Case::Disabled,
        "refused" => Case::Refused,
        "allowed" => Case::Allowed,
        "reopen-before" => Case::ReopenBefore,
        "reopen-after" => Case::ReopenAfter,
        "restart-before" => Case::RestartBefore,
        "restart-after" => Case::RestartAfter,
        _ => return Err("unknown case"),
    };
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?
        .block_on(journey(mode))?;
    println!("{result}");
    Ok(())
}
