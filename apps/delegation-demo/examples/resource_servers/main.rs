//! Run with cargo run --locked --example resource_servers from the lab.
mod authority;
mod process;
mod resource;
mod wire;

use process::Cluster;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Role {
    As,
    Files,
    Metadata,
}
impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::As => "as",
            Self::Files => "files",
            Self::Metadata => "metadata",
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Endpoint {
    role: Role,
    port: u16,
    certificate: Vec<u8>,
    jwk: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Network {
    authority: Endpoint,
    files: Endpoint,
    metadata: Endpoint,
}
impl Network {
    fn endpoint(&self, role: Role) -> &Endpoint {
        match role {
            Role::As => &self.authority,
            Role::Files => &self.files,
            Role::Metadata => &self.metadata,
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn check(peer: &Endpoint) -> Result<()> {
    let r = peer.get("/check")?;
    if r.status == 503 {
        return Err("AS unavailable to the RS");
    }
    if r.status != 200 || r.body != b"inactive" {
        return Err("unexpected introspection result");
    }
    Ok(())
}

fn scenarios() -> Result<()> {
    // Change only the AS's provisioned public key material for RS1. RS2
    // remains a working control on that same authority.
    let mismatch = Cluster::start(|trusted| {
        trusted
            .files
            .jwk
            .insert("x".into(), trusted.metadata.jwk["x"].clone());
    })?;
    let refusal = mismatch.peers.files.get("/check")?;
    if refusal.status != 400 || refusal.body != b"invalid_resource_server" {
        return Err("expected RS identity refusal");
    }
    check(&mismatch.peers.metadata)?;
    mismatch.shutdown()?;
    println!("PASS RS1 refused under another key, RS2 accepted by the same AS");

    let mut cluster = Cluster::start(|_| {})?;
    println!("ready AS RS1 RS2");
    let peers = &cluster.peers;
    check(&peers.files)?;
    check(&peers.metadata)?;
    let mut wrong = peers.files.clone();
    wrong.certificate.clone_from(&peers.metadata.certificate);
    if !matches!(wrong.get("/check"), Err(wire::UNTRUSTED)) {
        return Err("expected a certificate refusal");
    }
    check(&peers.files)?;
    process::startup_control(peers)?;
    check(&peers.metadata)?;
    println!("PASS signed introspection from RS1 and RS2, inactive fixture");
    cluster.stop_authority()?;
    // Keep the correct certificate and require a distinct transport error.
    if !matches!(
        cluster.peers.authority.get("/ready"),
        Err("peer unavailable")
    ) {
        return Err("expected a connection failure");
    }
    for rs in [&cluster.peers.files, &cluster.peers.metadata] {
        if rs.get("/check")?.status != 503 {
            return Err("unavailable AS expected");
        }
    }
    cluster.shutdown()?;
    println!("PASS certificate isolation, failed startup, unavailable AS and shutdown");
    Ok(())
}

fn main() -> Result<()> {
    // Do not emit request or response data on a failed assertion.
    std::panic::set_hook(Box::new(|info| {
        if let Some(at) = info.location() {
            eprintln!("fixture failure in {} at line {}", at.file(), at.line());
        }
        // Keep formatted payloads private, including assertion values.
        if let Some(reason) = info.payload().downcast_ref::<&'static str>() {
            eprintln!("{reason}");
        }
    }));
    match std::env::args().nth(1).as_deref() {
        None => scenarios(),
        Some("as") => process::worker(Role::As),
        Some("files") => process::worker(Role::Files),
        Some("metadata") => process::worker(Role::Metadata),
        _ => Err("unknown fixture role"),
    }
}
