//! Run a GNAP client and two HTTPS services on the loopback interface.
mod https;
#[cfg(test)]
mod messages;
mod roles;
mod transport;
mod worker;

use gnap::client as sdk;
#[cfg(test)]
use gnap::crypto;
use gnap::{
    client::{ClientError, HttpRequest, HttpTransport, Session, Step, sign_request},
    crypto::{Ed25519Signer, Signer},
    rs::TrustedAs,
    types::{GrantRequest, access::AccessItem},
};
use https::{Endpoint, Wire};
use roles::{Event, Probe};
use serde_json::json;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    task::JoinSet,
    time::{Instant, timeout_at},
};
use worker::Worker;

type Result<T> = std::result::Result<T, &'static str>;
const READ: &str = "files:read";
const LIFETIME: u64 = 60;
const NOW: u64 = 1_700_000_000; // Fixed protocol clock, independent of network deadlines.
const BUDGET: Duration = Duration::from_secs(30);

fn client(authority: &Wire, files: &Wire, probe: &Probe) -> Result<()> {
    let signer = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let request: GrantRequest = serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":signer.public_jwk().map_err(|_| "client JWK")?}},
        "access_token":{"access":[READ]}
    }))
    .map_err(|_| "request")?;
    let grant = format!("{}/gnap", authority.origin());
    let mut session = Session::new(authority, &signer, &grant);
    if !matches!(session.start(&request, NOW), Ok(Step::Approved(_))) {
        return Err("grant not approved");
    }
    let live = session.usable_tokens(NOW).ok_or("missing token")?;
    let [token] = live.as_slice() else {
        return Err("unexpected token count");
    };
    if !token.flags.is_empty()
        || token.expires_in != Some(LIFETIME)
        || token.access.as_deref() != Some(&[AccessItem::Reference(READ.into())])
    {
        return Err("unexpected lifetime or rights");
    }
    // Keep a test-only copy for a fresh read after revocation.
    let issued = token.value.clone();
    let send = |method: &str, key: &dyn Signer, status: u16, body: &[u8]| -> Result<()> {
        let mut r = HttpRequest::new(method, format!("{}/notes", files.origin()));
        if method == "PUT" {
            r = r.json_body(b"42".to_vec());
        }
        let presentation =
            sign_request(r, key, Some(&issued), NOW).map_err(|_| "resource signature")?;
        let response = files.send(presentation)?;
        if response.status != status || response.body != body {
            return Err("unexpected resource response");
        }
        Ok(())
    };

    let current = session.signer_for(None).map_err(|_| "presentation key")?;
    send("GET", current, 200, b"original")?;
    send("PUT", current, 403, b"")?;
    send("GET", current, 200, b"original")?;
    probe.interrupt.store(true, Ordering::SeqCst);
    send("GET", current, 503, b"")?;
    probe.interrupt.store(false, Ordering::SeqCst);
    send("GET", current, 200, b"original")?;
    session.revoke_token(None, NOW).map_err(|_| "revocation")?;
    send("GET", &signer, 403, b"")?;

    // This second grant commits. Only the AS knows that when the connection closes.
    probe.lose_reply.store(true, Ordering::SeqCst);
    let mut other = Session::new(authority, &signer, &grant);
    if !matches!(other.start(&request, NOW), Err(ClientError::Transport(reason)) if reason == https::LOST)
    {
        return Err("expected a lost grant response");
    }
    Ok(())
}

async fn journey(authority: Endpoint, files: Endpoint, deadline: Instant) -> Result<()> {
    use Event::{
        Active, Denied, Discovery, Dropped, GrantPost, Inactive, Interrupted, Read, Revoked,
        Stored, Unavailable,
    };
    let (authority, as_listener) = authority.bind(deadline).await?;
    let (files, rs_listener) = files.bind(deadline).await?;
    let service = Ed25519Signer::generate("files").map_err(|_| "service key")?;
    let registration = serde_json::from_value(json!({
        "proof":"httpsig","jwk":service.public_jwk().map_err(|_| "service JWK")?
    }))
    .map_err(|_| "registration")?;
    let trusted = TrustedAs::new(
        format!("{}/gnap", authority.origin()),
        format!("{}/introspect", authority.origin()),
    )
    .map_err(|_| "endpoints")?;
    let probe = Arc::new(Probe::default());
    let as_route = roles::authority(authority.origin(), registration, probe.clone());
    let rs_route = roles::resource(
        format!("{}/notes", files.origin()),
        trusted,
        authority.clone(),
        service,
        probe.clone(),
    );
    let mut services = JoinSet::new();
    services.spawn(as_listener.serve(as_route));
    services.spawn(rs_listener.serve(rs_route));

    let controls = probe.clone();
    let outcome = Worker::new()
        .run(move || client(&authority, &files, &controls))
        .await;
    services.abort_all();
    while let Some(done) = services.join_next().await {
        if !matches!(done, Err(e) if e.is_cancelled()) {
            return Err("listener stopped early");
        }
    }
    outcome??;

    let trace = probe
        .events
        .lock()
        .map_err(|_| "observations unavailable")?;
    if *trace
        != [
            GrantPost,
            Stored,
            Discovery,
            Active,
            Read,
            Discovery,
            Inactive,
            Denied,
            Discovery,
            Active,
            Read,
            Discovery,
            Interrupted,
            Unavailable,
            Discovery,
            Active,
            Read,
            Revoked,
            Discovery,
            Inactive,
            Denied,
            GrantPost,
            Stored,
            Dropped,
        ]
    {
        return Err("unexpected decisions or repeated grant");
    }
    drop(trace);
    Ok(())
}

fn exercise() -> Result<()> {
    let authority = Endpoint::new()?;
    let files = Endpoint::new()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?;
    runtime.block_on(async {
        let deadline = Instant::now() + BUDGET;
        timeout_at(deadline, async {
            journey(authority, files, deadline).await?;
            worker::exercise().await
        })
        .await
        .map_err(|_| "deadline")?
    })
}

fn main() -> Result<()> {
    exercise()?;
    println!("GET /notes -> 200 (original)");
    println!("PUT /notes -> 403");
    println!("GET /notes -> 200 (unchanged)");
    println!("GET /notes -> 503 (introspection interrupted)");
    println!("GET /notes -> 200 (recovered)");
    println!("GET /notes -> 403 (revoked)");
    println!("Lost grant reply -> one POST, one commit, no retry");
    println!("Cancelled caller -> busy until its job ends, then available");
    Ok(())
}

#[test]
fn signed_requests_revocation_and_lost_grant() -> Result<()> {
    exercise()
}
