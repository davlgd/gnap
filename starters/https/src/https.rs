//! Local certificate setup and one request per connection.
pub use crate::transport::{LOST, Wire};
use crate::{
    Result,
    transport::{BODY, HEADER_BYTES, HEADERS, pairs},
    worker::Worker,
};
use gnap::client::{HttpRequest, HttpResponse};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{process::Command, sync::Arc};
use tokio::{net::TcpListener, time::Instant};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

const TEST_KEY: &str = "rsa:2048";
const CERT_DAYS: &str = "1";

pub struct Endpoint {
    tls: TlsAcceptor,
    leaf: CertificateDer<'static>,
}

impl Endpoint {
    pub fn new() -> Result<Self> {
        // The child's output stays in memory. Nothing is installed in the system trust store.
        let pem = Command::new("openssl")
            .args([
                "req",
                "-newkey",
                TEST_KEY,
                "-noenc",
                "-x509",
                "-days",
                CERT_DAYS,
                "-subj",
                "/CN=GNAP local exercise",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-out",
                "-",
                "-keyout",
                "-",
            ])
            .output()
            .map_err(|_| "need OpenSSL 3 or later")?;
        if !pem.status.success() {
            return Err("certificate generation failed, check OpenSSL version");
        }
        let cert = CertificateDer::from_pem_slice(&pem.stdout).map_err(|_| "certificate")?;
        let key = PrivateKeyDer::from_pem_slice(&pem.stdout).map_err(|_| "TLS key")?;
        let config = ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS versions")?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .map_err(|_| "TLS identity")?;
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            leaf: cert,
        })
    }

    pub async fn bind(self, deadline: Instant) -> Result<(Wire, Listener)> {
        let socket = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| "loopback listener")?;
        let address = socket.local_addr().map_err(|_| "socket address")?;
        let wire = Wire::new(address.port(), &self.leaf, deadline)?;
        Ok((
            wire,
            Listener {
                socket,
                tls: self.tls,
                host: address.to_string(),
            },
        ))
    }
}

pub struct Listener {
    socket: TcpListener,
    tls: TlsAcceptor,
    host: String,
}

impl Listener {
    async fn request(&self, request: Request<Incoming>) -> Result<HttpRequest> {
        let (p, b) = request.into_parts();
        if p.uri.scheme().is_some()
            || p.uri.authority().is_some()
            || !p.uri.path().starts_with('/')
            || !p
                .headers
                .get_all("host")
                .iter()
                .map(hyper::header::HeaderValue::as_bytes)
                .eq([self.host.as_bytes()])
        {
            return Err("wrong local target");
        }
        let body = Limited::new(b, BODY)
            .collect()
            .await
            .map_err(|_| "request read")?
            .to_bytes();
        Ok(HttpRequest {
            method: p.method.to_string(),
            url: format!("https://{}{}", self.host, p.uri),
            headers: pairs(&p.headers)?,
            // The SDK signs empty content with a digest and omits it for absent content.
            body: (!body.is_empty() || p.headers.contains_key("content-digest"))
                .then(|| body.to_vec()),
        })
    }

    pub async fn serve(
        self,
        route: impl Fn(HttpRequest) -> Result<HttpResponse> + Send + Sync + 'static,
    ) -> Result<()> {
        let worker = Worker::new();
        let route = Arc::new(route);
        let service = service_fn(|request| async {
            let request = self.request(request).await?;
            let route = route.clone();
            // An error ends this connection without writing a response.
            let reply = worker.run(move || route(request)).await??;
            let mut out = Response::builder().status(reply.status);
            for (name, value) in reply.headers {
                out = out.header(name, value);
            }
            out.body(Full::new(Bytes::from(reply.body)))
                .map_err(|_| "response")
        });
        loop {
            let (socket, _) = self.socket.accept().await.map_err(|_| "accept")?;
            if let Ok(stream) = self.tls.accept(socket).await {
                let _ = http1::Builder::new()
                    .max_headers(HEADERS)
                    .max_buf_size(HEADER_BYTES)
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), &service)
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnap::client::HttpTransport;
    use std::{sync::Mutex, time::Duration};
    use tokio::sync::oneshot;
    use tokio::time::timeout_at;

    fn check(test: impl Future<Output = Result<()>>) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async { tokio::time::timeout(crate::BUDGET, test).await.unwrap() })
    }

    #[test]
    fn signed_content_reaches_the_listener() -> Result<()> {
        let endpoint = Endpoint::new()?;
        check(async move {
            let (wire, listener) = endpoint.bind(Instant::now() + crate::BUDGET).await?;
            let (tx, rx) = std::sync::mpsc::channel();
            let task = tokio::spawn(listener.serve(crate::messages::capture(tx)));
            let outcome = Worker::new()
                .run(move || crate::messages::exercise(&wire, &rx))
                .await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            outcome?
        })
    }

    #[test]
    fn local_tls_target_and_body_limits() -> Result<()> {
        let endpoint = Endpoint::new()?;
        let other = Endpoint::new()?;
        check(async move {
            let deadline = Instant::now() + crate::BUDGET;
            let direct = crate::transport::pinned(&endpoint.leaf)?;
            let (wire, listener) = endpoint.bind(deadline).await?;
            let listener_port = listener.socket.local_addr().unwrap().port();
            let url = |tail: &str| format!("{}{tail}", wire.origin());
            let echo = url("/a%2Fb?x=1&x=2");
            let redirect = url("/redirect");
            let large = url("/large");
            let oversize = url("/wide");
            let many = url("/many");
            let task = tokio::spawn(listener.serve(move |r| {
                let (status, headers, body) = if r.url == echo
                    && r.method == "POST"
                    && r.header_values("x-test").eq(["one", "two"])
                {
                    (200, vec![], r.body.ok_or("missing body")?)
                } else if r.url == redirect {
                    (307, vec![("Location".into(), "/changed".into())], vec![])
                } else if r.url == oversize {
                    (
                        200,
                        vec![("X-Wide".into(), "x".repeat(HEADER_BYTES + 1))],
                        vec![],
                    )
                } else if r.url == many {
                    (
                        200,
                        vec![("X-Test".into(), "x".into()); HEADERS + 1],
                        vec![],
                    )
                } else if r.url == large {
                    (200, vec![], vec![0; BODY + 1])
                } else {
                    (404, vec![], vec![])
                };
                Ok(HttpResponse {
                    status,
                    headers,
                    body,
                })
            }));
            let post = |size| {
                HttpRequest::new("POST", url("/a%2Fb?x=1&x=2"))
                    .header("X-Test", "one")
                    .header("X-Test", "two")
                    .json_body(vec![b' '; size])
            };
            let get = |path| HttpRequest::new("GET", url(path));
            let bad_trust = Wire::new(listener_port, &other.leaf, deadline)?;
            let send = async |wire: &Wire, request| {
                let wire = wire.clone();
                Worker::new().run(move || wire.send(request)).await?
            };
            assert_eq!(
                send(&bad_trust, post(BODY)).await.err(),
                Some("certificate refused")
            );
            let echoed = send(&wire, post(BODY)).await?;
            assert!(echoed.status == 200 && echoed.body == vec![b' '; BODY]);
            assert_eq!(send(&wire, get("/redirect")).await?.status, 307);
            assert_eq!(
                send(&wire, get("/a/../b")).await.err(),
                Some("target changed")
            );
            assert_eq!(
                send(&wire, get("/a#part")).await.err(),
                Some("target changed")
            );
            let http = HttpRequest::new("GET", url("/a").replace("https:", "http:"));
            assert_eq!(send(&wire, http).await.err(), Some("unexpected origin"));
            assert_eq!(
                send(&wire, post(BODY + 1)).await.err(),
                Some("request too large")
            );
            assert_eq!(
                send(&wire, get("/large")).await.err(),
                Some("response too large")
            );
            assert_eq!(
                send(&wire, get("/wide")).await.err(),
                Some("headers too large")
            );
            assert_eq!(send(&wire, get("/many")).await.err(), Some(LOST));
            listener_limits(&direct, &url("/a%2Fb?x=1&x=2")).await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            connection_limits(other).await
        })
    }

    async fn connection_limits(endpoint: Endpoint) -> Result<()> {
        let leaf = endpoint.leaf.clone();
        let (wire, listener) = endpoint
            .bind(Instant::now() + Duration::from_secs(5))
            .await?;
        let socket = listener.socket.into_std().unwrap();
        let expired = Wire::new(socket.local_addr().unwrap().port(), &leaf, Instant::now())?;
        let request = HttpRequest::new("GET", format!("{}/pending", wire.origin()));
        let first = request.clone();
        let outcome = Worker::new().run(move || expired.send(first)).await?;
        assert_eq!(outcome.err(), Some("deadline"));
        assert_eq!(
            socket.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // Accept TCP but leave the TLS handshake pending. Its own limit fires first.
        let socket = TcpListener::from_std(socket).unwrap();
        let started = Instant::now();
        let caller =
            tokio::spawn(async move { Worker::new().run(move || wire.send(request)).await });
        let _pending = socket.accept().await.unwrap();
        let outcome = caller.await.unwrap()?;
        assert_eq!(
            outcome.err(),
            Some(LOST),
            "the TLS handshake must time out first"
        );
        assert!(started.elapsed() >= Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn body_progress_cannot_extend_the_operation() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PARTS: usize = 24;
        const PAUSE: Duration = Duration::from_millis(250);
        let endpoint = Endpoint::new()?;
        check(async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            let (wire, listener) = endpoint.bind(deadline).await?;
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.socket.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let mut tls = listener.tls.accept(socket).await.unwrap();
                let mut request = vec![0; HEADER_BYTES];
                let mut used = 0;
                while !request[..used].ends_with(b"\r\n\r\n") {
                    let count = tls.read(&mut request[used..]).await.unwrap();
                    assert!(count > 0);
                    used += count;
                }
                assert!(request[..used].starts_with(b"GET /slow HTTP/1.1\r\n"));
                let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {PARTS}\r\n\r\n");
                tls.write_all(response.as_bytes()).await.unwrap();
                let mut written = 0;
                for _ in 0..PARTS {
                    if tls.write_all(b"x").await.is_err() || tls.flush().await.is_err() {
                        break;
                    }
                    written += 1;
                    tokio::time::sleep(PAUSE).await;
                }
                written
            });
            let request = HttpRequest::new("GET", format!("{}/slow", wire.origin()));
            let outcome = Worker::new().run(move || wire.send(request)).await?;
            assert_eq!(outcome.err(), Some("deadline"));
            assert!(Instant::now() >= deadline);
            assert!(
                Instant::now() < deadline + Duration::from_secs(2),
                "progress extended the body deadline"
            );
            let written = peer.await.unwrap();
            assert!(
                (3..PARTS).contains(&written),
                "expected several writes and cancellation"
            );
            Ok(())
        })
    }

    // Bypass the sender's guards to reach the listener's own bounds.
    async fn listener_limits(client: &reqwest::Client, echo: &str) {
        let direct = |size| {
            client
                .post(echo)
                .header("X-Test", "one")
                .header("X-Test", "two")
                .body(vec![0; size])
        };
        let status = async |r: reqwest::RequestBuilder| {
            r.send()
                .await
                .ok()
                .map(|response| response.status().as_u16())
        };
        assert_eq!(status(direct(BODY)).await, Some(200));
        assert_eq!(status(direct(BODY + 1)).await, None);
        let many = (0..HEADERS).fold(direct(1), |r, _| r.header("X-Extra", "1"));
        assert_eq!(status(many).await, Some(431));
        let long = direct(1).header("X-Wide", "x".repeat(HEADER_BYTES + 1));
        assert_eq!(status(long).await, Some(431));
        assert_eq!(status(direct(1).header("host", "unexpected")).await, None);
        assert_eq!(status(direct(1)).await, Some(200));
    }

    #[test]
    fn an_outstanding_request_uses_the_original_deadline() -> Result<()> {
        let endpoint = Endpoint::new()?;
        check(async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            let (wire, listener) = endpoint.bind(deadline).await?;
            let (started, running) = oneshot::channel();
            let (release, gate) = oneshot::channel();
            let rendezvous = Mutex::new(Some((started, gate)));
            let task = tokio::spawn(listener.serve(move |_| {
                let (ready, wait) = rendezvous.lock().unwrap().take().unwrap();
                ready.send(()).unwrap();
                let _ = wait.blocking_recv();
                Err("end of exercise")
            }));
            let caller = tokio::spawn(async move {
                Worker::new()
                    .run(move || {
                        wire.send(HttpRequest::new(
                            "GET",
                            format!("{}/pending", wire.origin()),
                        ))
                    })
                    .await
            });
            running.await.map_err(|_| "handler did not start")?;
            assert!(Instant::now() < deadline);
            let result = timeout_at(deadline + Duration::from_secs(2), caller)
                .await
                .map_err(|_| "outstanding request missed its deadline")?
                .unwrap()?;
            assert!(Instant::now() >= deadline && result == Err("deadline"));
            release.send(()).unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            Ok(())
        })
    }
}
