//! A bounded HTTP transport, shared by the workbench and the command line.
//!
//! Each call is checked against the caller's [`Destinations`] and canonical
//! [`endpoint`] rules, then resolved, pinned to the public addresses it
//! resolved to, and sent without proxy, redirect, or retry. Resolution, TLS,
//! and the streamed response read share one deadline, and [`Limits`] bound
//! the calls, the time, and every size. This is the transport of operator
//! tools, not an SSRF-safe client for arbitrary input.

use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use reqwest::Url;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

/// The bounds of one transport: its calls, its time, and its sizes.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most requests the transport sends.
    pub calls: usize,
    /// Total time the transport may spend, from its first request, so that
    /// a transport created ahead of its phase keeps its whole budget.
    pub budget: Duration,
    /// Longest exchange: resolution, connection, TLS, and response read.
    pub exchange: Duration,
    /// Longest connection setup.
    pub connect: Duration,
    /// Longest request, once connected.
    pub request: Duration,
    /// Largest request body, in bytes.
    pub request_body: usize,
    /// Largest response body, in bytes.
    pub response_body: usize,
    /// Most response header fields.
    pub headers: usize,
    /// Longest response header name, in bytes.
    pub header_name: usize,
    /// Longest response header value, in bytes.
    pub header_value: usize,
    /// Most addresses a host may resolve to.
    pub addresses: usize,
}

impl Limits {
    /// The authenticated lifecycle scenario of the workbench.
    pub const LIFECYCLE: Self = Self {
        calls: 16,
        budget: Duration::from_secs(300),
        exchange: Duration::from_secs(4),
        connect: Duration::from_secs(2),
        request: Duration::from_secs(3),
        request_body: 8192,
        response_body: 8192,
        headers: 64,
        header_name: 128,
        header_value: 4096,
        addresses: 16,
    };

    /// Cleanup after a command-line scenario: a reserved budget that the
    /// scenario's own calls never spend, for a token's revocation and the
    /// grant's. The scenario's wait before it, `scenario::CLEANUP_WAIT`, is
    /// not part of it.
    pub const CLEANUP: Self = Self {
        calls: 2,
        budget: Duration::from_secs(10),
        exchange: Duration::from_secs(4),
        connect: Duration::from_secs(2),
        request: Duration::from_secs(3),
        request_body: 8192,
        response_body: 8192,
        headers: 64,
        header_name: 128,
        header_value: 4096,
        addresses: 16,
    };

    /// A command-line scenario gets one poll per whole second of `wait`,
    /// up to [`crate::scenario::MAX_WAIT`], plus eight other requests. The
    /// time budget includes two extra minutes for exchanges and saturates
    /// for waits beyond the scenario's own bound.
    #[must_use]
    pub const fn scenario(wait: Duration) -> Self {
        // Discovery, grant, three resource reads, two rotations and revocation.
        const OTHER_CALLS: usize = 8;
        let polls = if wait.as_secs() > crate::scenario::MAX_WAIT {
            crate::scenario::MAX_WAIT
        } else {
            wait.as_secs()
        };
        #[allow(clippy::cast_possible_truncation, reason = "MAX_WAIT is 600 seconds")]
        let calls = OTHER_CALLS + polls as usize;
        Self {
            calls,
            budget: Duration::from_secs(wait.as_secs().saturating_add(120)),
            ..Self::LIFECYCLE
        }
    }

    /// The command line's discovery and probe checks: one or two requests,
    /// and a discovery document of up to 32 KiB.
    pub const DIAGNOSTIC: Self = Self {
        calls: 2,
        budget: Duration::from_secs(30),
        exchange: Duration::from_secs(10),
        connect: Duration::from_secs(3),
        request: Duration::from_secs(8),
        request_body: 8192,
        response_body: 32_768,
        headers: 64,
        header_name: 128,
        header_value: 4096,
        addresses: 16,
    };
}

/// Which requests a transport may send: an exact list, never an origin.
pub trait Destinations {
    /// Whether the transport may send `method` to `url`.
    fn permits(&self, method: &str, url: &str) -> bool;
}

/// Exactly one request: one method to one URL, compared byte for byte.
#[derive(Debug, Clone)]
pub struct Exact {
    /// The HTTP method.
    pub method: &'static str,
    /// The exact URL.
    pub url: String,
}

impl Destinations for Exact {
    fn permits(&self, method: &str, url: &str) -> bool {
        method == self.method && url == self.url
    }
}

impl<D: Destinations + ?Sized> Destinations for std::sync::Arc<D> {
    fn permits(&self, method: &str, url: &str) -> bool {
        (**self).permits(method, url)
    }
}

/// Requests admitted one by one: the command's own, then the exact URIs a
/// scenario reads from responses it accepted, when they share the grant
/// endpoint's origin. An origin is never admitted as a whole.
#[derive(Debug)]
pub struct Admitted {
    origin: String,
    local: bool,
    exact: Mutex<Vec<(&'static str, String)>>,
}

impl Admitted {
    /// The admissions of a scenario against `grant`, which must be a
    /// canonical [`endpoint`].
    ///
    /// # Errors
    ///
    /// Fails for an endpoint [`endpoint`] refuses.
    pub fn new(grant: &str, local: bool) -> Result<Self, &'static str> {
        let origin = endpoint(grant, local)?.origin().ascii_serialization();
        Ok(Self {
            origin,
            local,
            exact: Mutex::new(Vec::new()),
        })
    }

    /// Admits `method` to `url`, which the caller supplied itself.
    pub fn allow(&self, method: &'static str, url: &str) {
        if let Ok(mut exact) = self.exact.lock() {
            exact.push((method, url.to_owned()));
        }
    }

    /// Admits `method` to a URI a response supplied, if it is a canonical
    /// endpoint of the grant endpoint's origin; returns whether it did.
    pub fn admit_same_origin(&self, method: &'static str, url: &str) -> bool {
        let same = endpoint(url, self.local)
            .is_ok_and(|parsed| parsed.origin().ascii_serialization() == self.origin);
        if same {
            self.allow(method, url);
        }
        same
    }
}

impl Destinations for Admitted {
    fn permits(&self, method: &str, url: &str) -> bool {
        self.exact
            .lock()
            .is_ok_and(|exact| exact.iter().any(|(m, u)| *m == method && u == url))
    }
}

/// Two transports in sequence: the scenario's, then, once
/// [`Phased::clean_up`] is called, a separate one with its own reserved
/// budget, so that cleanup never depends on what the scenario spent.
pub struct Phased<A, B> {
    scenario: A,
    cleanup: B,
    cleaning: std::sync::atomic::AtomicBool,
}

impl<A, B> Phased<A, B> {
    /// Destinations that permit `scenario`'s requests until cleanup starts,
    /// then only `cleanup`'s.
    pub const fn new(scenario: A, cleanup: B) -> Self {
        Self {
            scenario,
            cleanup,
            cleaning: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Sends every later request through the cleanup transport.
    pub fn clean_up(&self) {
        self.cleaning
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl<A, B> HttpTransport for Phased<A, B>
where
    A: HttpTransport<Error = &'static str>,
    B: HttpTransport<Error = &'static str>,
{
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        if self.cleaning.load(std::sync::atomic::Ordering::SeqCst) {
            self.cleanup.send(request)
        } else {
            self.scenario.send(request)
        }
    }
}

/// A bounded transport for the requests `target` permits.
///
/// Used from a dedicated thread: each call blocks on `runtime`.
pub struct Bounded<D> {
    /// The requests this transport may send.
    pub target: D,
    limits: Limits,
    runtime: tokio::runtime::Handle,
    local: bool,
    scenario: bool,
    started: std::sync::OnceLock<Instant>,
    calls: Mutex<usize>,
    /// The response to the last request, for assertions only: it is cleared
    /// before each request, so a failed request leaves it empty.
    pub observed: Mutex<Vec<HttpResponse>>,
}

impl<D: Destinations> Bounded<D> {
    /// A transport for `target`, within `limits`; `local` admits explicit
    /// HTTP loopback endpoints.
    pub const fn with_limits(
        target: D,
        limits: Limits,
        local: bool,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            target,
            limits,
            local,
            scenario: false,
            runtime,
            started: std::sync::OnceLock::new(),
            calls: Mutex::new(0),
            observed: Mutex::new(Vec::new()),
        }
    }

    /// A transport for the command-line lifecycle, with [`Limits::scenario`].
    /// Admit OPTIONS only for discovery. Its response has the same 32 KiB
    /// bound as [`Limits::DIAGNOSTIC`]. Admit GET only for resource checks.
    /// Those responses keep the status and checked headers but return an
    /// empty body, regardless of size. Other bodies keep their 8 KiB limit.
    /// The caller still supplies the exact destinations and opts into
    /// HTTP loopback explicitly with `local`.
    pub const fn for_scenario(
        target: D,
        wait: Duration,
        local: bool,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let mut transport = Self::with_limits(target, Limits::scenario(wait), local, runtime);
        transport.scenario = true;
        transport
    }

    /// The last response, which the transport keeps for assertions only.
    pub fn last(&self) -> Option<HttpResponse> {
        self.observed.lock().ok()?.last().cloned()
    }

    #[allow(
        clippy::future_not_send,
        reason = "`block_on` runs this future on the calling thread; it is never spawned"
    )]
    async fn request(&self, request: HttpRequest) -> Result<HttpResponse, ()> {
        let mut limits = self.limits;
        if self.scenario && request.method == "OPTIONS" {
            limits.response_body = Limits::DIAGNOSTIC.response_body;
        }
        let url = endpoint(&request.url, self.local).map_err(|_| ())?;
        let host = url.host_str().ok_or(())?;
        let port = url.port_or_known_default().ok_or(())?;
        let addresses = if url.scheme() == "http" {
            let address = if host == "[::1]" {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            vec![SocketAddr::new(address, port)]
        } else {
            let addresses: Vec<_> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| ())?
                .take(limits.addresses.saturating_add(1))
                .collect();
            if addresses.is_empty()
                || addresses.len() > limits.addresses
                || addresses.iter().any(|a| !gnap_net::public_ip(a.ip()))
            {
                return Err(());
            }
            addresses
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(url.scheme() == "https")
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .resolve_to_addrs(host, &addresses)
            .connect_timeout(limits.connect)
            .timeout(limits.request)
            .build()
            .map_err(|_| ())?;
        let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| ())?;
        let mut outgoing = client.request(method, url);
        for (name, value) in request.headers {
            outgoing = outgoing.header(name, value);
        }
        if let Some(body) = request.body {
            outgoing = outgoing.body(body);
        }
        let mut response = outgoing.send().await.map_err(|_| ())?;
        let status = response.status().as_u16();
        let headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(n, v)| {
                v.to_str()
                    .map(|v| (n.to_string(), v.to_owned()))
                    .map_err(|_| ())
            })
            .collect::<Result<_, _>>()?;
        if headers.len() > limits.headers
            || headers
                .iter()
                .any(|(n, v)| n.len() > limits.header_name || v.len() > limits.header_value)
        {
            return Err(());
        }
        if self.scenario && request.method == "GET" {
            return Ok(HttpResponse {
                status,
                headers,
                body: Vec::new(),
            });
        }
        if response
            .content_length()
            .is_some_and(|n| n > limits.response_body as u64)
        {
            return Err(());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if body.len() + chunk.len() > limits.response_body {
                return Err(());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

impl<D: Destinations> HttpTransport for Bounded<D> {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        const ERROR: &str = "Network operation unavailable";
        let limits = self.limits;
        let started = *self.started.get_or_init(Instant::now);
        self.observed.lock().map_err(|_| ERROR)?.clear();
        if !self.target.permits(&request.method, &request.url)
            || request
                .body
                .as_ref()
                .is_some_and(|b| b.len() > limits.request_body)
            || started.elapsed() >= limits.budget
        {
            return Err(ERROR);
        }
        {
            let mut calls = self.calls.lock().map_err(|_| ERROR)?;
            if *calls >= limits.calls {
                return Err(ERROR);
            }
            *calls += 1;
        }
        let remaining = limits
            .budget
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(ERROR)?;
        let response = self
            .runtime
            .block_on(async {
                tokio::time::timeout(remaining.min(limits.exchange), self.request(request))
                    .await
                    .map_err(|_| ())?
            })
            .map_err(|()| ERROR)?;
        // Keep only the most recent bounded response for the independent
        // assertion layer. It is never part of a downloadable report.
        {
            let mut observed = self.observed.lock().map_err(|_| ERROR)?;
            observed.clear();
            observed.push(response.clone());
        }
        Ok(response)
    }
}

const MAX_ENDPOINT_BYTES: usize = 2048;

/// A canonical endpoint without credentials, query or fragment.
///
/// Use a lowercase host and a path (`/` for the root) without `.` or `..`
/// segments. For HTTPS, use a public DNS name and omit the port, even `:443`.
/// Use Punycode (`xn--`) for non-ASCII domain labels.
/// Use `/` between path segments and `%5C` for a literal backslash.
/// Percent-encode spaces and non-ASCII characters in the path.
/// Also encode braces, double quotes, angle brackets, carets and backticks.
/// HTTP is limited to loopback when `local` allows it.
///
/// # Errors
///
/// Refuses any other URL, with a reason that doesn't repeat it.
pub fn endpoint(raw: &str, local: bool) -> Result<Url, &'static str> {
    if raw.len() > MAX_ENDPOINT_BYTES {
        return Err("Use an endpoint URL of at most 2048 bytes.");
    }
    let url = Url::parse(raw).map_err(|_| "Use an absolute URL.")?;
    if url.as_str() != raw
        || !url.username().is_empty()
        || url.password().is_some()
        || raw
            .split("://")
            .nth(1)
            .is_some_and(|s| s.split('/').next().is_some_and(|a| a.contains('@')))
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "Use a canonical URL with a lowercase host and a path (/ for the root). \
             Avoid . and .. path segments. Omit :443 for HTTPS. \
             Parsing adds a missing / and removes the default port. \
             Use Punycode (xn--) for non-ASCII domain labels. \
             Use / between path segments and %5C for a literal backslash. \
             Percent-encode spaces and non-ASCII characters in the path. \
             Also encode braces, double quotes, angle brackets, carets and backticks. \
             Leave out credentials, query and fragment.",
        );
    }
    if url.scheme() == "http" && loopback(&url) {
        return if local {
            Ok(url)
        } else {
            Err(
                "For local HTTP tests, add --allow-loopback-http. Discovery still checks for HTTPS.",
            )
        };
    }
    let host = url.host_str().ok_or("Supply a host in the URL.")?;
    if url.scheme() != "https"
        || url.port_or_known_default() != Some(443)
        || !host.contains('.')
        || host.starts_with('[')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err("Use HTTPS with a public DNS name and no explicit port.");
    }
    Ok(url)
}

/// Whether a URL names the loopback host.
#[must_use]
pub fn loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transport whose runtime is never reached: every refusal below is
    /// decided before any network work.
    fn exact(runtime: &tokio::runtime::Runtime) -> Bounded<Exact> {
        Bounded::with_limits(
            Exact {
                method: "OPTIONS",
                url: "https://as.example/gnap".into(),
            },
            Limits::DIAGNOSTIC,
            false,
            runtime.handle().clone(),
        )
    }

    #[test]
    fn an_exact_destination_permits_only_its_request() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let transport = exact(&runtime);
        for (method, url) in [
            ("POST", "https://as.example/gnap"),
            ("OPTIONS", "https://as.example/gnap/"),
            ("OPTIONS", "https://as.example/continue"),
            ("OPTIONS", "https://other.example/gnap"),
            ("OPTIONS", "https://as.example/gnap?x=1"),
        ] {
            assert!(
                transport.send(HttpRequest::new(method, url)).is_err(),
                "{method} {url}"
            );
        }
        assert!(transport.last().is_none(), "nothing was sent");
    }

    /// A cleanup transport is created with the scenario, and used after it:
    /// its budget counts from its first request.
    #[test]
    fn the_budget_counts_from_the_first_request() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://127.0.0.1:{}/x",
            listener.local_addr().unwrap().port()
        );
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 1024];
            let _ = stream.read(&mut buffer).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let transport = Bounded::with_limits(
            Exact {
                method: "DELETE",
                url: url.clone(),
            },
            Limits {
                budget: Duration::from_millis(300),
                ..Limits::CLEANUP
            },
            true,
            runtime.handle().clone(),
        );
        std::thread::sleep(Duration::from_millis(400));
        let response = transport.send(HttpRequest::new("DELETE", &url)).unwrap();
        assert_eq!(response.status, 204);
        server.join().unwrap();
    }

    #[test]
    fn the_limits_are_project_constants() {
        for limits in [Limits::LIFECYCLE, Limits::DIAGNOSTIC] {
            assert!(limits.calls > 0 && limits.exchange <= limits.budget);
            assert!(limits.connect <= limits.exchange && limits.request <= limits.exchange);
        }
        assert_eq!(
            Limits::LIFECYCLE.response_body,
            8192,
            "the workbench's bound is kept"
        );
        assert_eq!(Limits::LIFECYCLE.calls, 16);
    }

    /// Drive the real transport at the fastest polling cadence without
    /// sleeping between requests. The two cleanup calls have a separate budget.
    #[test]
    fn the_last_poll_leaves_room_for_the_rest_of_the_scenario() {
        use crate::scenario::MAX_WAIT;
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/c", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for _ in 0..MAX_WAIT + 8 {
                let (mut stream, _) = listener.accept().unwrap();
                for line in BufReader::new(&stream).lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
            listener
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let scenario = |wait| {
            Bounded::for_scenario(
                Exact {
                    method: "POST",
                    url: url.clone(),
                },
                wait,
                true,
                runtime.handle().clone(),
            )
        };
        let transport = scenario(Duration::from_secs(MAX_WAIT));
        for call in 1..=MAX_WAIT + 8 {
            let response = transport.send(HttpRequest::new("POST", &url));
            assert_eq!(response.map(|r| r.status), Ok(204), "call {call}");
        }
        // A closed listener would also cause a transport error. Keep it
        // open and make sure no connection reached its queue.
        let listener = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(transport.send(HttpRequest::new("POST", &url)).is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(*transport.calls.lock().unwrap(), 608);
        assert_eq!(transport.limits.calls, 608);
        assert_eq!(scenario(Duration::ZERO).limits.calls, 8);
        assert_eq!(scenario(Duration::from_secs(120)).limits.calls, 128);
        assert_eq!(scenario(Duration::MAX).limits.calls, 608);
    }

    /// Return an answer over loopback. Keep the destination and request
    /// identical when comparing a scenario with an ordinary transport.
    fn exchange(
        method: &'static str,
        scenario: bool,
        answer: String,
    ) -> Result<HttpResponse, &'static str> {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&stream).lines();
            assert_eq!(
                lines.next().unwrap().unwrap(),
                format!("{method} /x HTTP/1.1")
            );
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            // The transport can close after reading just the headers.
            let _ = stream.write_all(answer.as_bytes());
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let target = Exact {
            method,
            url: url.clone(),
        };
        let handle = runtime.handle().clone();
        let transport = if scenario {
            Bounded::for_scenario(target, Duration::ZERO, true, handle)
        } else {
            Bounded::with_limits(target, Limits::LIFECYCLE, true, handle)
        };
        let response = transport.send(HttpRequest::new(method, &url));
        server.join().unwrap();
        response
    }

    fn answer(bytes: usize) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n{}",
            "x".repeat(bytes)
        )
    }

    #[test]
    fn only_scenario_discovery_gets_the_larger_body_limit() {
        let discovered = exchange("OPTIONS", true, answer(32_768)).unwrap();
        assert_eq!(discovered.body.len(), 32_768);
        assert!(exchange("OPTIONS", true, answer(32_769)).is_err());
        assert!(exchange("OPTIONS", false, answer(8193)).is_err());
        assert!(exchange("POST", true, answer(8193)).is_err());
        assert_eq!(
            exchange("POST", true, answer(8192)).unwrap().body.len(),
            8192
        );
    }

    #[test]
    fn only_scenario_reads_drop_the_resource_body() {
        for size in [10, 10_240] {
            let resource = exchange("GET", true, answer(size)).unwrap();
            assert_eq!(resource.status, 200);
            assert_eq!(resource.body.len(), 0);
        }
        let refused = exchange("GET", true, format!(
            "HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n2800\r\n{}\r\n0\r\n\r\n",
            "x".repeat(10_240)
        )).unwrap();
        assert_eq!(refused.status, 401);
        assert_eq!(refused.body.len(), 0);
        let long_header = format!(
            "HTTP/1.1 200 OK\r\nX-Large: {}\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(4097)
        );
        assert!(exchange("GET", true, long_header).is_err());
        assert_eq!(exchange("GET", false, answer(10)).unwrap().body.len(), 10);
        assert!(exchange("GET", false, answer(10_240)).is_err());
    }

    /// A caller's wait can't overflow the scenario's budget.
    #[test]
    fn a_scenario_budget_saturates() {
        assert_eq!(
            Limits::scenario(Duration::from_secs(600)).budget,
            Duration::from_mins(12)
        );
        assert_eq!(
            Limits::scenario(Duration::MAX).budget,
            Duration::from_secs(u64::MAX)
        );
    }
}
