//! One pinned IPv4 loopback origin for a synchronous SDK operation.
use crate::sdk::{HttpRequest, HttpResponse, HttpTransport};
use std::time::Duration;
use tokio::{
    runtime::Builder,
    time::{Instant, timeout_at},
};
use tokio_rustls::rustls;

type Result<T> = std::result::Result<T, &'static str>;

pub const BODY: usize = 8192;
pub const HEADERS: usize = 32;
pub const HEADER_BYTES: usize = 16384;
const CONNECT: Duration = Duration::from_secs(2);
pub const LOST: &str = "peer unavailable";
pub const UNTRUSTED: &str = "certificate refused";

// A failed connection alone would not demonstrate certificate verification.
fn transport_error(error: &reqwest::Error) -> &'static str {
    let mut cause: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(rustls::Error::InvalidCertificate(_)) = cause.downcast_ref::<rustls::Error>() {
            return UNTRUSTED;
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

/// Configure the HTTP client used by Wire and the direct listener tests.
pub fn pinned(leaf: &[u8]) -> Result<reqwest::Client> {
    let cert = reqwest::Certificate::from_der(leaf).map_err(|_| "trust anchor")?;
    reqwest::Client::builder()
        .https_only(true)
        .http1_only()
        .http1_max_headers(HEADERS)
        .pool_max_idle_per_host(0)
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_certs_only([cert])
        .connect_timeout(CONNECT)
        .build()
        .map_err(|_| "HTTPS client")
}

/// Clone this handle for related calls. They share the original deadline.
#[derive(Clone)]
pub struct Wire {
    origin: String,
    client: reqwest::Client,
    deadline: Instant,
}

impl HttpTransport for Wire {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        // Call from synchronous code, a blocking job or block_in_place.
        // Each connection lives only as long as this private runtime.
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "HTTP runtime")?;
        runtime.block_on(before(self.deadline, self.exchange(request)))
    }
}

async fn before<T>(deadline: Instant, task: impl Future<Output = Result<T>>) -> Result<T> {
    if Instant::now() >= deadline {
        return Err("deadline");
    }
    let outcome = timeout_at(deadline, task).await;
    // A ready result and the timer can become ready on the same poll.
    if Instant::now() >= deadline {
        return Err("deadline");
    }
    outcome.map_err(|_| "deadline")?
}

impl Wire {
    /// Supply the configured local port, its certificate in DER and the operation deadline.
    pub fn new(port: u16, leaf: &[u8], deadline: Instant) -> Result<Self> {
        Ok(Self {
            origin: format!("https://127.0.0.1:{port}"),
            client: pinned(leaf)?,
            deadline,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    async fn exchange(&self, r: HttpRequest) -> Result<HttpResponse> {
        if !r.url.starts_with(&format!("{}/", self.origin())) {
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

/// Keep repeated field values in their original order.
pub fn pairs(headers: &reqwest::header::HeaderMap) -> Result<Vec<(String, String)>> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn skip_expired_work_and_discard_a_late_result() {
        let runtime = Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            let started = Cell::new(false);
            let operation = async {
                started.set(true);
                Ok(())
            };
            assert_eq!(before(Instant::now(), operation).await, Err("deadline"));
            assert!(!started.get(), "an expired operation must not start");

            // A task can finish in its first poll, after consuming the entire budget.
            let deadline = Instant::now() + Duration::from_millis(100);
            let slow_poll = async {
                started.set(true);
                std::thread::sleep(Duration::from_millis(150));
                Ok(())
            };
            assert_eq!(before(deadline, slow_poll).await, Err("deadline"));
            assert!(started.get(), "the slow operation must actually run");
        });
    }
}
