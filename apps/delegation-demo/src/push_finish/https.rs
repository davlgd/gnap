//! Test-only callback origin. The listener and its trust anchor are created
//! together, never read from the grant or the process environment.
use super::*;
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    net::SocketAddr,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tower::ServiceExt;

const CONNECTION_LIMIT: Duration = Duration::from_secs(8);
const CONNECTIONS: usize = 4;
const KEY_BITS: &str = "rsa:2048";

#[derive(Clone)]
pub(super) struct Endpoint {
    address: SocketAddr,
    origin: String,
    certificate: reqwest::Certificate,
    attempts: Arc<AtomicUsize>,
}

impl Endpoint {
    pub(super) fn origin(&self) -> &str {
        &self.origin
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(super) fn connector(&self) -> reqwest::ClientBuilder {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        reqwest::Client::builder().tls_certs_only([self.certificate.clone()])
    }
}

fn supports_piped_pem(version: &[u8]) -> bool {
    std::str::from_utf8(version)
        .ok()
        .and_then(|v| v.strip_prefix("OpenSSL "))
        .and_then(|v| v.split_once('.'))
        .and_then(|(major, _)| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 3)
}

#[derive(Clone, Copy)]
enum Host {
    Loopback,
    Named,
}

fn tls(host: Host) -> (TlsAcceptor, reqwest::Certificate) {
    // Check the implementation before relying on "-" for both output streams.
    let version = Command::new("openssl")
        .arg("version")
        .output()
        .expect("OpenSSL 3 or later");
    assert!(
        version.status.success() && supports_piped_pem(&version.stdout),
        "the push tests require OpenSSL 3 or later"
    );
    // OpenSSL writes the ephemeral key and leaf only to a private pipe.
    let output = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            KEY_BITS,
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=Local callback test",
            "-addext",
            match host {
                Host::Loopback => "subjectAltName=IP:127.0.0.1",
                Host::Named => "subjectAltName=DNS:callback.example",
            },
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-out",
            "-",
            "-keyout",
            "-",
        ])
        .output()
        .expect("OpenSSL 3 or later");
    assert!(output.status.success(), "certificate generation failed");
    let cert = CertificateDer::from_pem_slice(&output.stdout).unwrap();
    let anchor = reqwest::Certificate::from_der(&cert).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&output.stdout).unwrap();
    let config = ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    (TlsAcceptor::from(Arc::new(config)), anchor)
}

pub(crate) struct Receiver {
    endpoint: Endpoint,
    requests: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Receiver {
    pub(crate) async fn start(app: &App) -> Self {
        Self::listen(app, Host::Loopback, false).await
    }

    async fn listen(app: &App, host: Host, lose_reply: bool) -> Self {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let origin = match host {
            Host::Loopback => format!("https://{address}"),
            Host::Named => format!("https://callback.example:{}", address.port()),
        };
        assert_ne!(origin, app.origin);
        let (acceptor, certificate) = tls(host);
        let endpoint = Endpoint {
            address,
            origin: origin.clone(),
            certificate,
            attempts: Arc::default(),
        };
        {
            let mut choices = app.decisions.lock().unwrap();
            assert!(choices.push.slots.is_empty() && choices.push.receiver.is_none());
            choices.push.receiver = Some(endpoint.clone());
        }
        let canonical = CanonicalOrigin::parse(&origin).unwrap();
        let router = Router::new()
            .route(
                "/push-callback/{id}",
                post(receive).layer(DefaultBodyLimit::max(MAX_CALLBACK_BODY)),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                canonical,
                canonical_authority,
            ))
            .with_state(App {
                origin,
                ..app.clone()
            });
        let requests = Arc::<AtomicUsize>::default();
        let count = requests.clone();
        let server = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    incoming = listener.accept(), if tasks.len() < CONNECTIONS => {
                        let Ok((socket, _)) = incoming else { break };
                        let connection = serve_callback(
                            socket, acceptor.clone(), router.clone(), count.clone(), lose_reply,
                        );
                        tasks.spawn(tokio::time::timeout(CONNECTION_LIMIT, connection));
                    }
                }
            }
        });
        Self {
            endpoint,
            requests,
            server,
        }
    }
}

async fn serve_callback(
    socket: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    router: Router,
    count: Arc<AtomicUsize>,
    lose_reply: bool,
) {
    let Ok(stream) = acceptor.accept(socket).await else {
        return;
    };
    let service = service_fn(move |request| {
        count.fetch_add(1, Ordering::SeqCst);
        let router = router.clone();
        async move {
            let response = router.oneshot(request).await.unwrap();
            // Disconnect only after the actual callback handler commits receipt.
            if lose_reply && response.status() == StatusCode::NO_CONTENT {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted));
            }
            Ok(response)
        }
    });
    let _ = http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

mod tests;
