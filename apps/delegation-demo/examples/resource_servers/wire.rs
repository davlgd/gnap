//! HTTPS on one ephemeral loopback port per role. Handlers run serially.
use super::{Endpoint, Result, Role};
use axum::body::{Body, to_bytes};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{io::Read, net::TcpListener, time::Duration};
use tokio_rustls::TlsAcceptor;

const BODY_LIMIT: usize = 8192;
const CONNECT: Duration = Duration::from_secs(2);
// Leave each caller time to report an upstream timeout to its own caller.
const AUTHORITY_REQUEST: Duration = Duration::from_secs(3);
// /retry performs discovery and two registration requests.
const METADATA_REQUEST: Duration = AUTHORITY_REQUEST
    .saturating_mul(3)
    .saturating_add(Duration::from_secs(2));
const FILES_REQUEST: Duration = Duration::from_secs(16);
const CONNECTION: Duration = Duration::from_secs(20);

pub fn upstream_failure(reason: &str) -> HttpResponse {
    match reason {
        "peer unavailable" | "response read" => reply(503, b""),
        super::discovery::REFUSED => reply(502, reason.as_bytes()),
        _ => reply(502, b""),
    }
}

impl Endpoint {
    pub fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.send(HttpRequest::new("GET", self.url(path)))
    }
}

// Inspect the TLS error itself. A timeout or unrelated connection failure
// cannot establish the result of the certificate control.
pub const UNTRUSTED: &str = "certificate refused";

fn transport_error(error: reqwest::Error) -> &'static str {
    let mut cause: &(dyn std::error::Error + 'static) = &error;
    loop {
        if let Some(tokio_rustls::rustls::Error::InvalidCertificate(_)) =
            cause.downcast_ref::<tokio_rustls::rustls::Error>()
        {
            return UNTRUSTED;
        }
        let nested = cause
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.get_ref())
            .map(|e| e as &(dyn std::error::Error + 'static));
        match nested.or_else(|| cause.source()) {
            Some(next) => cause = next,
            None => return "peer unavailable",
        }
    }
}

impl HttpTransport for Endpoint {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        if !request.url.starts_with(&self.url("/")) {
            return Err("unconfigured origin");
        }
        let cert = reqwest::Certificate::from_der(&self.certificate).map_err(|_| "invalid leaf")?;
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([cert])
            .connect_timeout(CONNECT)
            .timeout(match self.role {
                Role::As => AUTHORITY_REQUEST,
                Role::Metadata => METADATA_REQUEST,
                Role::Files => FILES_REQUEST,
            })
            .build()
            .map_err(|_| "HTTPS client")?;
        let method =
            reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| "method")?;
        let mut outgoing = client.request(method, &request.url);
        for (name, value) in request.headers {
            outgoing = outgoing.header(name, value);
        }
        if let Some(body) = request.body {
            outgoing = outgoing.body(body);
        }
        let response = outgoing.send().map_err(transport_error)?;
        let status = response.status().as_u16();
        let headers = fields(response.headers())?;
        let mut body = Vec::new();
        response
            .take(BODY_LIMIT as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| "response read")?;
        if body.len() > BODY_LIMIT {
            return Err("response too large");
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn fields(headers: &hyper::HeaderMap) -> Result<Vec<(String, String)>> {
    headers
        .iter()
        .map(|(name, value)| {
            Ok((
                name.to_string(),
                value.to_str().map_err(|_| "invalid header")?.to_owned(),
            ))
        })
        .collect()
}

async fn incoming(req: Request<Incoming>, endpoint: &Endpoint) -> Result<HttpRequest> {
    let (parts, stream) = req.into_parts();
    let host = format!("127.0.0.1:{}", endpoint.port);
    if parts.headers.get("host").is_none_or(|h| h != host.as_str())
        || parts.uri.authority().is_some()
        || parts.uri.scheme().is_some()
        || !parts.uri.path().starts_with('/')
    {
        return Err("invalid target");
    }
    let bytes = to_bytes(Body::new(stream), BODY_LIMIT)
        .await
        .map_err(|_| "request read")?;
    Ok(HttpRequest {
        method: parts.method.to_string(),
        url: endpoint.url(&parts.uri.to_string()),
        headers: fields(&parts.headers)?,
        body: (!bytes.is_empty()).then(|| bytes.to_vec()),
    })
}

pub fn reply(status: u16, body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![],
        body: body.to_vec(),
    }
}

pub fn serve(
    socket: TcpListener,
    tls: TlsAcceptor,
    endpoint: &Endpoint,
    handle: impl Fn(HttpRequest) -> Result<HttpResponse>,
) -> Result<()> {
    socket.set_nonblocking(true).map_err(|_| "listener")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "runtime")?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::from_std(socket).map_err(|_| "listener")?;
        let service = service_fn(|request| async {
            let response = match incoming(request, endpoint).await {
                Ok(req) if req.method == "GET" && req.url == endpoint.url("/ready") => {
                    reply(200, endpoint.role.name().as_bytes())
                }
                Ok(req) => tokio::task::block_in_place(|| handle(req))?,
                Err(_) => reply(400, b""),
            };
            let mut out = Response::builder().status(response.status);
            for (name, value) in response.headers {
                out = out.header(name, value);
            }
            out.body(Body::from(response.body))
                .map_err(|_| "invalid reply")
        });
        loop {
            let (socket, _) = listener.accept().await.map_err(|_| "accept")?;
            // One connection at a time, no pipelining or persistent clients.
            let _ = tokio::time::timeout(CONNECTION, async {
                if let Ok(stream) = tls.accept(socket).await {
                    let _ = http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), &service)
                        .await;
                }
            })
            .await;
        }
    })
}
