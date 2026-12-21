//! Finite runs of the actual HTTPS listener, with the same key setup as the children.
use super::*;
use gnap_client::{HttpRequest, HttpResponse};
use tokio_rustls::TlsAcceptor;

fn receive_requests(
    socket: TcpListener,
    tls: TlsAcceptor,
    own: &Endpoint,
    count: usize,
    handle: impl Fn(HttpRequest) -> Result<HttpResponse>,
) -> Result<()> {
    socket.set_nonblocking(true).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::from_std(socket).unwrap();
        for _ in 0..count {
            tokio::time::timeout(CONTROL, wire::serve_one(&listener, &tls, own, &handle))
                .await
                .map_err(|_| "no request")??;
        }
        Ok(())
    })
}

#[test]
fn signed_content_reaches_the_listener() -> Result<()> {
    let (socket, tls, own, _) = listen(Role::As)?;
    let wire = own.operation()?;
    let (tx, rx) = mpsc::channel();
    let peer = thread::spawn(move || {
        receive_requests(
            socket,
            tls,
            &own,
            crate::messages::COUNT,
            crate::messages::capture(tx),
        )
    });
    let outcome = crate::messages::exercise(&wire, &rx);
    peer.join().unwrap()?;
    outcome
}

fn cumulative_deadline(check_route: bool) -> Result<()> {
    use crate::discovery::{Fixture, WELL_KNOWN};
    use gnap_types::token::TokenValue;
    use std::cell::Cell;

    // Each pause fits one AS budget. The pair does not.
    const PAUSE: Duration = Duration::from_secs(2);
    let (a_socket, a_tls, authority, _) = listen(Role::As)?;
    let (f_socket, f_tls, files, signer) = listen(Role::Files)?;
    let (_, _, metadata, _) = listen(Role::Metadata)?;
    let peers = Network {
        fixture: Fixture::Standard,
        authority,
        files: files.clone(),
        metadata,
    };
    let config = peers.clone();
    let upstream = thread::spawn(move || {
        let server = authority::Server::new(&config);
        let calls = Cell::new(0);
        let a = &config.authority;
        receive_requests(a_socket, a_tls, a, 4, |request| {
            let index = calls.get();
            let discovery = index % 2 == 0;
            if discovery {
                assert_eq!(request.method, "GET");
                assert_eq!(request.url, a.url(WELL_KNOWN));
            } else {
                assert_eq!(request.method, "POST");
                assert_eq!(request.url, a.url("/introspect"));
                assert!(request.header_value("signature").is_some());
            }
            let response = server.handle(request);
            assert_eq!(response.status, 200);
            if !discovery {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&response.body).unwrap(),
                    serde_json::json!({"active": false})
                );
            }
            calls.set(index + 1);
            if index >= 2 {
                thread::sleep(PAUSE);
            }
            Ok(response)
        })?;
        assert_eq!(calls.get(), 4);
        Ok::<_, &'static str>(())
    });
    let resource = thread::spawn(move || {
        let service = resource::Service::new(&peers, Role::Files, Driver::new(signer));
        receive_requests(f_socket, f_tls, &peers.files, 2, |req| {
            Ok(service.handle(req))
        })
    });

    let key = Ed25519Signer::generate("reader").unwrap();
    let value = TokenValue::new("synthetic-absent").unwrap();
    let read = || {
        if check_route {
            files.get("/check")
        } else {
            files.send(files.signed(&key, &value)?)
        }
    };
    let control = read()?;
    let started = Instant::now();
    let delayed = read()?;
    let elapsed = started.elapsed();
    upstream.join().unwrap()?;
    resource.join().unwrap()?;
    assert_eq!(control.status, if check_route { 200 } else { 401 });
    assert_eq!(
        delayed.status, 503,
        "discovery must spend the introspection budget"
    );
    assert!(delayed.body.is_empty());
    assert!(elapsed >= Duration::from_secs(3));
    Ok(())
}

#[test]
fn discovery_and_introspection_share_the_resource_deadline() -> Result<()> {
    cumulative_deadline(false)
}

#[test]
fn discovery_and_introspection_share_the_check_deadline() -> Result<()> {
    cumulative_deadline(true)
}
