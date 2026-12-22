//! Run the real page, worker and protocol routes on an ephemeral loopback origin.
//! Node terminates TLS. Only its public certificate and port come back over stdout.
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

// Stay within the owner cookie's /code path across page reloads.
const OFFERED_ENTRY: &str = "/code/entry";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const DRIVER_TIMEOUT: Duration = Duration::from_secs(135);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_redirect() {
    run("redirect", "approved and denied").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secondary_device_push() {
    run("secondary-device", "both code starts approved and denied").await;
}

// The first owner looks up a valid code twice. Expire just that interaction
// after the first successful lookup, keeping the owner cookie and ticket live.
fn expire_first_code(router: Router, storage: Arc<IndexedStorage>) -> Router {
    use std::sync::atomic::{AtomicBool, Ordering};
    let first = Arc::new(AtomicBool::new(true));
    router.layer(axum::middleware::from_fn(
        move |request: Request, next: Next| {
            let lookup = request.uri().path() == "/code/lookup";
            let storage = storage.clone();
            let first = first.clone();
            async move {
                let response = next.run(request).await;
                if lookup && response.status().is_success() && first.swap(false, Ordering::SeqCst) {
                    let id = {
                        let state = storage.lock().unwrap();
                        assert_eq!(state.continuation_deadlines.len(), 1);
                        *state.continuation_deadlines.keys().next().unwrap()
                    };
                    let snapshot = storage.lookup(GrantSelector::Id(id)).unwrap().unwrap();
                    let mut grant = snapshot.aggregate;
                    let at = now();
                    assert!(grant.record.interact_expires_at.is_some_and(|end| end > at));
                    grant.record.interact_expires_at = Some(at);
                    storage
                        .compare_exchange(id, snapshot.revision, grant)
                        .unwrap();
                }
                response
            }
        },
    ))
}

// Route the test AS's distinct address through the normal owner page and
// its middleware. Leave every other request, including query input, alone.
fn with_entry_alias(router: Router) -> Router {
    Router::new()
        .fallback_service(router)
        .layer(axum::middleware::map_request(
            |mut request: Request| async move {
                if request.method() == Method::GET && request_target(request.uri()) == OFFERED_ENTRY
                {
                    let mut parts = request.uri().clone().into_parts();
                    parts.path_and_query = Some("/code".parse().unwrap());
                    *request.uri_mut() = Uri::from_parts(parts).unwrap();
                }
                request
            },
        ))
}

async fn run(scenario: &str, expected: &str) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut driver = Command::new("node")
        .arg("tests/browser/identity.mjs")
        .arg(listener.local_addr().unwrap().port().to_string())
        .arg(scenario)
        .env_remove("DEBUG")
        .env_remove("PWDEBUG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = driver.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let handshake = rx.recv_timeout(HANDSHAKE_TIMEOUT).ok();
    let Some((port, pem)) =
        handshake.and_then(|line| serde_json::from_str::<(u16, String)>(&line).ok())
    else {
        let _ = driver.kill();
        let _ = driver.wait();
        panic!("browser TLS handshake failed");
    };
    let origin = format!("https://127.0.0.1:{port}");
    let cert = reqwest::Certificate::from_pem(pem.as_bytes()).unwrap();
    let mut app = if scenario == "secondary-device" {
        crate::tests::configured_test_app(&origin, true, OFFERED_ENTRY)
    } else {
        crate::tests::test_app_at(&origin)
    };
    app.decisions.lock().unwrap().identity = Identity::generate(&origin, &app.signer).unwrap();
    let (sender, receiver) = mpsc::sync_channel(8);
    app.commands = sender;
    let _receiver = if scenario == "secondary-device" {
        Some(push_finish::https::Receiver::start(&app).await)
    } else {
        None
    };
    let worker = Worker {
        origin: origin.clone(),
        signer: app.signer.clone(),
        server: app.server.clone(),
        storage: app.storage.clone(),
        decisions: app.decisions.clone(),
        references: app.bootstrap.get().unwrap().as_ref().unwrap().clone(),
        lifetime: SESSION_LIFETIME,
        generated: None,
    };
    let router = application_router(app, CanonicalOrigin::parse(&origin).unwrap());
    let router = if scenario == "secondary-device" {
        expire_first_code(with_entry_alias(router), worker.storage.clone())
    } else {
        router
    };
    let serving = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let expire_return = scenario == "redirect";
    std::thread::spawn(move || {
        let http = reqwest::Client::builder().tls_certs_only([cert]);
        // Only the first redirect session reads this pair of client times:
        // one at start and one at its unmodified browser return. All other
        // sessions, the AS and the continuation waits keep their real clocks.
        let start = now();
        let times = std::cell::RefCell::new([start, start + FINISH_TIMEOUT.get()].into_iter());
        run_worker(worker, receiver, http, now, || {
            if expire_return {
                times.borrow_mut().next().unwrap_or_else(now)
            } else {
                now()
            }
        });
    });
    driver.stdin.take().unwrap().write_all(b"ready\n").unwrap();
    let started = Instant::now();
    while driver.try_wait().unwrap().is_none() {
        if started.elapsed() >= DRIVER_TIMEOUT {
            let _ = driver.kill();
            let _ = driver.wait();
            panic!("browser driver timed out");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    serving.abort();
    assert!(driver.wait().unwrap().success(), "browser test failed");
    assert!(
        rx.recv_timeout(HANDSHAKE_TIMEOUT)
            .is_ok_and(|line| line == expected)
    );
}
