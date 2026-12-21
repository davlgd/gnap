//! Optional control in a fresh copy of the local HTTPS application.
use super::*;
use gnap::{client::HttpResponse, crypto::httpsig::fresh_nonce, server::NonceStore};

#[path = "observer.rs"]
mod observer;

const SLOTS: usize = 8;
const _: () = assert!(observer::WINDOW >= 2 * gnap::server::MAX_CLOCK_SKEW);
const _: () = assert!(observer::WINDOW >= 2 * gnap::rs::MAX_CLOCK_SKEW);

fn reads(authority: Wire, files: Wire, domains: observer::Domains) -> Result<()> {
    let signer = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let request: GrantRequest = serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":signer.public_jwk().map_err(|_| "client JWK")?}},
        "access_token":{"access":[READ]}
    }))
    .map_err(|_| "request")?;
    let grant = format!("{}/gnap", authority.origin());
    let mut session = Session::new(&authority, &signer, &grant);
    if !matches!(session.start(&request, NOW), Ok(Step::Approved(_))) {
        return Err("grant not approved");
    }
    let tokens = session.usable_tokens(NOW).ok_or("missing token")?;
    let [token] = tokens.as_slice() else {
        return Err("expected one token");
    };
    let key = session.signer_for(None).map_err(|_| "presentation key")?;
    let read = HttpRequest::new("GET", format!("{}/notes", files.origin()));
    domains.exercise(
        || sign_request(read.clone(), key, Some(&token.value), NOW).expect("sign read"),
        |request| files.send(request).expect("HTTPS read"),
        |decision, response| {
            if decision == observer::Decision::Reserved {
                assert_eq!(response.status, 200);
                assert!(response.body == b"original");
            } else {
                assert_eq!(response.status, 403);
                assert!(response.body.is_empty());
            }
        },
    );
    Ok(())
}

async fn serve(authority: Endpoint, files: Endpoint, deadline: Instant) -> Result<()> {
    use Event::{Active, Denied, Discovery, GrantPost, Read, Stored};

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
    let domains = observer::Domains::new(SLOTS, NOW);
    let mut listeners = JoinSet::new();
    listeners.spawn(as_listener.serve(roles::authority_with_nonces(
        authority.origin(),
        registration,
        probe.clone(),
        domains.introspection.clone(),
    )));
    listeners.spawn(rs_listener.serve(roles::resource_with_nonces(
        format!("{}/notes", files.origin()),
        trusted,
        authority.clone(),
        service,
        probe.clone(),
        domains.client.clone(),
    )));
    let outcome = Worker::new()
        .run(move || reads(authority, files, domains))
        .await;
    listeners.shutdown().await;
    outcome??;

    // The AS must have called this token active on every presentation.
    let mut expected = vec![GrantPost, Stored];
    for decision in [Read, Denied, Read, Denied, Read] {
        expected.extend([Discovery, Active, decision]);
    }
    assert_eq!(*probe.events.lock().unwrap(), expected);
    Ok(())
}

#[test]
fn sqlite_verifiers_reopen_on_the_real_notes_route() -> Result<()> {
    let authority = Endpoint::new()?;
    let files = Endpoint::new()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?;
    runtime.block_on(async {
        let deadline = Instant::now() + BUDGET;
        timeout_at(deadline, serve(authority, files, deadline))
            .await
            .map_err(|_| "deadline")?
    })
}
