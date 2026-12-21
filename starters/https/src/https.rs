//! One pinned HTTPS origin per role. One request per connection.
use crate::{Result, worker::Worker};
use gnap::client::{HttpRequest, HttpResponse, HttpTransport};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{process::Command, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    runtime::Handle,
    time::{Instant, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

const BODY: usize = 8192;
const HEADERS: usize = 32;
const HEADER_BYTES: usize = 16384;
const CONNECT: Duration = Duration::from_secs(2);
const TEST_KEY: &str = "rsa:2048";
const CERT_DAYS: &str = "1";
pub const LOST: &str = "local exchange failed";

// A failed connection alone would not demonstrate certificate verification.
fn transport_error(error: &reqwest::Error) -> &'static str {
    let mut cause: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(rustls::Error::InvalidCertificate(_)) = cause.downcast_ref::<rustls::Error>() {
            return "certificate refused";
        }
        let inner = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|e| e as &(dyn std::error::Error + 'static));
        match inner.or_else(|| cause.source()) {
            Some(next) => cause = next,
            None => return LOST,
        }
    }
}

pub struct Endpoint {
    tls: TlsAcceptor,
    client: reqwest::Client,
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
        let pinned = reqwest::Certificate::from_der(&cert).map_err(|_| "trust anchor")?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .http1_max_headers(HEADERS)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_certs_only([pinned])
            .connect_timeout(CONNECT)
            .build()
            .map_err(|_| "HTTPS client")?;
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            client,
        })
    }

    pub async fn bind(self, deadline: Instant) -> Result<(Wire, Listener)> {
        let socket = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| "loopback listener")?;
        let host = socket
            .local_addr()
            .map_err(|_| "socket address")?
            .to_string();
        let wire = Wire {
            origin: format!("https://{host}"),
            client: self.client,
            deadline,
        };
        Ok((
            wire,
            Listener {
                socket,
                tls: self.tls,
                host,
            },
        ))
    }
}

#[derive(Clone)]
pub struct Wire {
    pub origin: String,
    client: reqwest::Client,
    deadline: Instant,
}

impl HttpTransport for Wire {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        // Only a blocking worker calls this adapter. Each nested request and
        // every body chunk draws on the same budget as the original call.
        if Instant::now() >= self.deadline {
            return Err("deadline");
        }
        Handle::current().block_on(async {
            timeout_at(self.deadline, self.exchange(request))
                .await
                .map_err(|_| "deadline")?
        })
    }
}

impl Wire {
    async fn exchange(&self, r: HttpRequest) -> Result<HttpResponse> {
        if !r.url.starts_with(&format!("{}/", self.origin)) {
            return Err("unexpected origin");
        }
        if r.body.as_ref().is_some_and(|b| b.len() > BODY) {
            return Err("request too large");
        }
        let method = reqwest::Method::from_bytes(r.method.as_bytes()).map_err(|_| "method")?;
        let mut builder = self.client.request(method, &r.url);
        for (k, v) in r.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = r.body {
            builder = builder.body(body);
        }
        let outgoing = builder.build().map_err(|_| "request")?;
        if outgoing.url().as_str() != r.url || outgoing.url().fragment().is_some() {
            return Err("target changed");
        }
        let mut response = self
            .client
            .execute(outgoing)
            .await
            .map_err(|e| transport_error(&e))?;
        let status = response.status().as_u16();
        let headers = pairs(response.headers())?;
        let mut body = Vec::new();
        while let Some(bytes) = response.chunk().await.map_err(|_| "response read")? {
            if bytes.len() > BODY - body.len() {
                return Err("response too large");
            }
            body.extend_from_slice(&bytes);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn pairs(headers: &hyper::HeaderMap) -> Result<Vec<(String, String)>> {
    if headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum::<usize>()
        > HEADER_BYTES
    {
        return Err("headers too large");
    }
    headers
        .iter()
        .map(|(k, v)| Ok((k.as_str().into(), v.to_str().map_err(|_| "header")?.into())))
        .collect()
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
            body: (!body.is_empty()).then(|| body.to_vec()),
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
    use std::sync::Mutex;
    use tokio::sync::oneshot;

    fn check(test: impl Future<Output = Result<()>>) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async { tokio::time::timeout(crate::BUDGET, test).await.unwrap() })
    }

    #[test]
    fn local_tls_target_and_body_limits() -> Result<()> {
        let endpoint = Endpoint::new()?;
        let other = Endpoint::new()?;
        check(async move {
            let (wire, listener) = endpoint.bind(Instant::now() + crate::BUDGET).await?;
            let url = |tail: &str| format!("{}{tail}", wire.origin);
            let echo = url("/a%2Fb?x=1&x=2");
            let redirect = url("/redirect");
            let large = url("/large");
            let oversize = url("/wide");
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
            let bad_trust = Wire {
                client: other.client,
                ..wire.clone()
            };
            assert_eq!(
                bad_trust.exchange(post(BODY)).await.err(),
                Some("certificate refused")
            );
            let echoed = wire.exchange(post(BODY)).await?;
            assert!(echoed.status == 200 && echoed.body == vec![b' '; BODY]);
            assert_eq!(wire.exchange(get("/redirect")).await?.status, 307);
            assert_eq!(
                wire.exchange(get("/a/../b")).await.err(),
                Some("target changed")
            );
            assert_eq!(
                wire.exchange(get("/a#part")).await.err(),
                Some("target changed")
            );
            let http = HttpRequest::new("GET", url("/a").replace("https:", "http:"));
            assert_eq!(wire.exchange(http).await.err(), Some("unexpected origin"));
            assert_eq!(
                wire.exchange(post(BODY + 1)).await.err(),
                Some("request too large")
            );
            assert_eq!(
                wire.exchange(get("/large")).await.err(),
                Some("response too large")
            );
            assert_eq!(
                wire.exchange(get("/wide")).await.err(),
                Some("headers too large")
            );
            listener_limits(&wire, &url("/a%2Fb?x=1&x=2")).await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            Ok(())
        })
    }

    // Bypass the sender's guards to reach the listener's own bounds.
    async fn listener_limits(wire: &Wire, echo: &str) {
        let direct = |size| {
            wire.client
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
                        wire.send(HttpRequest::new("GET", format!("{}/pending", wire.origin)))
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
