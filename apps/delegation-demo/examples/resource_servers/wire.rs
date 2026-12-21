//! HTTPS on one ephemeral loopback port per role. Handlers run serially.
pub use super::transport::UNTRUSTED;
use super::{
    Endpoint, Result, Role,
    transport::{BODY, Wire, pairs},
};
use axum::body::{Body, to_bytes};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{net::TcpListener, time::Duration};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

// Leave each caller time to report an upstream timeout to its own caller.
const AUTHORITY_REQUEST: Duration = Duration::from_secs(3);
const METADATA_REQUEST: Duration = Duration::from_secs(11);
const FILES_REQUEST: Duration = Duration::from_secs(16);
const CONNECTION: Duration = Duration::from_secs(20);

pub fn upstream_failure(reason: &str) -> HttpResponse {
    match reason {
        "peer unavailable" | "response read" | "deadline" => reply(503, b""),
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

    // A peer identity crosses process boundaries. An operation never does.
    pub fn operation(&self) -> Result<Wire> {
        let budget = match self.role {
            Role::As => AUTHORITY_REQUEST,
            Role::Metadata => METADATA_REQUEST,
            Role::Files => FILES_REQUEST,
        };
        Wire::new(self.port, &self.certificate, Instant::now() + budget)
    }

    pub fn get(&self, path: &str) -> Result<HttpResponse> {
        self.send(HttpRequest::new("GET", self.url(path)))
    }

    // Single exchanges only. The SDK requires a Wire for multi-step operations.
    pub fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.operation()?.send(request)
    }
}

impl Wire {
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }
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
    let bytes = to_bytes(Body::new(stream), BODY)
        .await
        .map_err(|_| "request read")?;
    Ok(HttpRequest {
        method: parts.method.to_string(),
        url: endpoint.url(&parts.uri.to_string()),
        headers: pairs(&parts.headers)?,
        // The SDK signs empty content with a digest and omits it for absent content.
        body: (!bytes.is_empty() || parts.headers.contains_key("content-digest"))
            .then(|| bytes.to_vec()),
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
        loop {
            serve_one(&listener, &tls, endpoint, &handle).await?;
        }
    })
}

pub(super) async fn serve_one(
    listener: &tokio::net::TcpListener,
    tls: &TlsAcceptor,
    endpoint: &Endpoint,
    handle: &impl Fn(HttpRequest) -> Result<HttpResponse>,
) -> Result<()> {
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
    Ok(())
}
