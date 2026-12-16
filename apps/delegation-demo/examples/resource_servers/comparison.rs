//! Rust Files against one local AS worker. Derivation is a separate capability.
use super::{Cluster, Result, Role, access::Answer, delegation::Action, now};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::Ed25519Signer;
use std::ffi::OsStr;

pub(super) fn run(program: Option<&OsStr>, derive: bool) -> Result<()> {
    let mut cluster = Cluster::with_authority(program, |_| {})?;
    let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let files = cluster.peers.files.clone();
    let reference = files.register("/register")?;
    println!("PASS files discovery and registration");
    let mut grant = cluster.consent(&key, &reference, Role::Files)?;
    let value = grant.session.usable_tokens(now()).ok_or("missing grant")?[0]
        .value
        .clone();
    let read = || files.signed(&key, &value);
    cluster.peers.expect(&files, read()?, 200, Answer::Active)?;
    println!("PASS files read 200 active");
    let write = sign_request(
        HttpRequest::new("PUT", files.resource()),
        &key,
        Some(&value),
        now(),
    )
    .map_err(|_| "write proof")?;
    cluster.peers.expect(&files, write, 403, Answer::Inactive)?;
    println!("PASS files write 403 inactive");
    cluster.configure(|s| s.answer = Answer::MissingRight)?;
    cluster
        .peers
        .expect(&files, read()?, 403, Answer::MissingRight)?;
    println!("PASS files read 403 missing right");
    cluster.configure(|s| s.answer = Answer::Offline)?;
    cluster
        .peers
        .expect(&files, read()?, 503, Answer::Offline)?;
    println!("PASS files read 503 offline");
    cluster.configure(|s| s.answer = Answer::Active)?;
    if derive {
        cluster.derive(&key, &value, 201)?;
        cluster.derived_read(Action::Child(0), 200, Answer::Active)?;
        println!("PASS files derive 201 metadata 200 active");
    }
    cluster.configure(|s| s.instant += grant.continuation.effective_wait())?;
    cluster.peers.expect(&files, read()?, 200, Answer::Active)?;
    println!("PASS files recover 200 active");
    grant
        .session
        .revoke_grant(now())
        .map_err(|_| "grant revocation")?;
    cluster
        .peers
        .expect(&files, read()?, 401, Answer::Inactive)?;
    println!("PASS files retired 401 inactive");
    if derive {
        cluster.derived_read(Action::Child(0), 401, Answer::Inactive)?;
        println!("PASS metadata retired 401 inactive");
    }
    cluster.shutdown()
}
