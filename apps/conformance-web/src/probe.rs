//! Deliberately small active test against operator-owned, exact allowlist URLs.
//! No URL supplied in the public request is ever resolved or fetched.

use crate::{Check, Observation, discovery, observation};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use gnap_net::public_ip;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[path = "../../response_headers.rs"]
mod response_headers;

const COOLDOWN: Duration = Duration::from_secs(60);
const RESPONSE_LIMIT: usize = 32_768;
const MAX_TARGETS_PER_LIST: usize = 8;

#[derive(Clone)]
pub struct Probes {
    targets: Arc<Vec<ConfiguredTarget>>,
    last_started: Arc<Mutex<Option<Instant>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    As,
    Rs,
}

#[derive(Clone)]
struct ConfiguredTarget {
    url: reqwest::Url,
    role: Role,
}

impl Probes {
    /// Shared admission budget for unsigned probes and authenticated scenarios.
    pub(crate) fn admit(&self) -> Result<(), StatusCode> {
        let mut last = self
            .last_started
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if last.is_some_and(|previous| previous.elapsed() < COOLDOWN) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        *last = Some(Instant::now());
        Ok(())
    }
    /// Configuration is operator consent to send the fixed malformed-grant or
    /// OPTIONS discovery probe. No third-party ownership verification is implied.
    pub fn from_json(configuration: &str) -> Result<Self, String> {
        Ok(Self {
            targets: Arc::new(Self::parse_targets(configuration, Role::As)?),
            last_started: Arc::new(Mutex::new(None)),
        })
    }

    fn parse_targets(configuration: &str, role: Role) -> Result<Vec<ConfiguredTarget>, String> {
        let (list, kind) = match role {
            Role::As => ("GNAP_TEST_TARGETS", "grant endpoint"),
            Role::Rs => ("GNAP_RS_TEST_TARGETS", "protected resource"),
        };
        let targets: Vec<String> = serde_json::from_str(configuration)
            .map_err(|_| format!("{list} must be a JSON array of exact HTTPS {kind} URLs"))?;
        if targets.len() > MAX_TARGETS_PER_LIST {
            return Err(format!("{list} accepts at most eight {kind} URLs"));
        }
        targets
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                let url = Self::target_url(&raw)
                    .map_err(|reason| format!("{list}[{index}] is invalid. {reason}"))?;
                Ok(ConfiguredTarget { url, role })
            })
            .collect()
    }

    fn target_url(raw: &str) -> Result<reqwest::Url, &'static str> {
        let url = reqwest::Url::parse(raw)
            .map_err(|_| "Use an absolute HTTPS URL with a host and a path.")?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port_or_known_default() != Some(443)
            || url.query().is_some()
            || url.fragment().is_some()
            || url.as_str() != raw
        {
            return Err(
                "Use an exact, canonical HTTPS URL for each probe target. Omit the port, even :443. \
                 Use a lowercase public DNS name and a path (/ for the root). \
                 Avoid . and .. path segments. \
                 Use Punycode (xn--) for non-ASCII domain labels. \
                 Use / between path segments and %5C for a literal backslash. \
                 Percent-encode spaces and non-ASCII characters in the path. \
                 Also encode braces, double quotes, angle brackets, carets and backticks. \
                 Leave out credentials, query and fragment.",
            );
        }
        if url.host_str().is_some_and(|host| {
            host.parse::<IpAddr>().is_ok() || host.starts_with('[') || !host.contains('.')
        }) {
            return Err(
                "Use a public DNS hostname. IP addresses and single-label hosts aren't supported.",
            );
        }
        Ok(url)
    }

    pub fn disabled() -> Self {
        Self::from_json("[]").expect("empty probe configuration is valid")
    }

    /// Protected RS endpoints use the identical URL and network safety policy.
    pub fn with_resource_targets(mut self, configuration: &str) -> Result<Self, String> {
        let resources = Self::parse_targets(configuration, Role::Rs)?;
        let mut combined = self.targets.as_ref().clone();
        combined.extend(resources);
        self.targets = Arc::new(combined);
        Ok(self)
    }
}

#[derive(Serialize)]
pub struct Target {
    id: usize,
    url: String,
    role: Role,
}

pub async fn targets(State(probes): State<Probes>) -> Json<Vec<Target>> {
    Json(
        probes
            .targets
            .iter()
            .enumerate()
            .map(|(id, target)| Target {
                id,
                url: target.url.to_string(),
                role: target.role,
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequest {
    target_id: usize,
    consent: bool,
    #[serde(default)]
    operation: Operation,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    #[default]
    Rejection,
    AsDiscovery,
}

#[derive(Serialize)]
pub struct ProbeReport {
    schema_version: u8,
    profile: &'static str,
    certification: bool,
    observation: Observation,
    target_id: usize,
    role: Role,
    operation: Operation,
    checks: Vec<Check>,
    limitations: &'static str,
}

fn report(target_id: usize, role: Role, operation: Operation, checks: Vec<Check>) -> ProbeReport {
    ProbeReport {
        schema_version: 1,
        profile: if operation == Operation::AsDiscovery {
            "gnap-as-discovery-probe-v1"
        } else {
            match role {
                Role::As => "gnap-malformed-initial-request-v1",
                Role::Rs => "gnap-protected-resource-unauthenticated-v1",
            }
        },
        certification: false,
        observation: observation("live"),
        target_id,
        role,
        operation,
        checks,
        limitations: if operation == Operation::AsDiscovery {
            discovery::INDEPENDENCE
        } else {
            "One unsigned request only. AS: malformed initial request. RS: credential-free GET against an operator-declared protected resource (policy test, not a general RFC requirement for all resources). No successful grants, proof verification, replay defense, rights enforcement, introspection or overall conformance. Scenarios are separate from SDK tests; AS response parsing reuses gnap-types. Network failures are inconclusive."
        },
    }
}

/// Redact extractor errors, which can otherwise reflect caller-supplied values.
pub async fn handler(
    State(probes): State<Probes>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected application/json.",
        )
            .into_response();
    }
    let Ok(input) = serde_json::from_slice::<ProbeRequest>(&body) else {
        return (StatusCode::BAD_REQUEST, "Invalid probe envelope; provide target_id, consent, and optional operation: rejection or as_discovery. Caller URLs and credentials are not accepted.").into_response();
    };
    run(State(probes), Json(input)).await
}

pub async fn run(State(probes): State<Probes>, Json(input): Json<ProbeRequest>) -> Response {
    if !input.consent {
        return (
            StatusCode::BAD_REQUEST,
            "Explicit consent is required for the fixed test request.",
        )
            .into_response();
    }
    let Some(target) = probes.targets.get(input.target_id) else {
        return (StatusCode::NOT_FOUND, "No such operator-approved target.").into_response();
    };
    if input.operation == Operation::AsDiscovery && target.role != Role::As {
        return (
            StatusCode::BAD_REQUEST,
            "AS discovery requires an operator-approved AS target, not an RS target.",
        )
            .into_response();
    }
    if let Err(status) = probes.admit() {
        return (
            status,
            "Global probe cooldown: one request per 60 seconds per process.",
        )
            .into_response();
    }
    match tokio::time::timeout(Duration::from_secs(4), request(target, input.operation)).await {
        Ok(Ok(checks)) => Json(report(input.target_id, target.role, input.operation, checks)).into_response(),
        _ => (StatusCode::BAD_GATEWAY, "Probe inconclusive: target resolution, address policy, TLS, deadline, body limit or network failed. No response content is returned.").into_response(),
    }
}

async fn request(target: &ConfiguredTarget, operation: Operation) -> Result<Vec<Check>, ()> {
    let host = target.url.host_str().ok_or(())?;
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, 443))
        .await
        .map_err(|_| ())?
        .take(17)
        .collect();
    if addresses.is_empty()
        || addresses.len() > 16
        || addresses.iter().any(|address| !public_ip(address.ip()))
    {
        return Err(());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|_| ())?;
    let request = outgoing_request(&client, target, operation);
    let response = request.send().await.map_err(|_| ())?;
    response_checks(response, target, operation).await
}

fn outgoing_request(
    client: &reqwest::Client,
    target: &ConfiguredTarget,
    operation: Operation,
) -> reqwest::RequestBuilder {
    let request = match (target.role, operation) {
        (Role::As, Operation::AsDiscovery) => {
            client.request(reqwest::Method::OPTIONS, target.url.clone())
        }
        (Role::As, Operation::Rejection) => client
            .post(target.url.clone())
            .header("Content-Type", "application/json")
            .body("{"),
        (Role::Rs, _) => client.get(target.url.clone()),
    };
    request.header("Accept", "application/json").header(
        "User-Agent",
        "gnap-conformance-web/0.1 bounded-unsigned-probe",
    )
}

async fn response_checks(
    mut response: reqwest::Response,
    target: &ConfiguredTarget,
    operation: Operation,
) -> Result<Vec<Check>, ()> {
    let status = response.status();
    let headers = response_headers::capture(response.headers());
    if response
        .content_length()
        .is_some_and(|len| len > RESPONSE_LIMIT as u64)
    {
        return Err(());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len() + chunk.len() > RESPONSE_LIMIT {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    if operation == Operation::AsDiscovery {
        return Ok(discovery::checks(
            &body,
            Some(&headers),
            Some(status.as_u16()),
            Some(target.url.as_str()),
        ));
    }
    if target.role == Role::Rs {
        return Ok(gnap_conformance::probe::unauthenticated_resource_checks(
            status.as_u16(),
        ));
    }
    Ok(gnap_conformance::probe::rejection_checks(
        status.as_u16(),
        &headers,
        &body,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn discovery_target() -> ConfiguredTarget {
        ConfiguredTarget {
            url: reqwest::Url::parse("https://as.example/gnap").unwrap(),
            role: Role::As,
        }
    }

    #[test]
    fn discovery_sends_only_options_to_the_configured_url_without_credentials_or_body() {
        let request = outgoing_request(
            &reqwest::Client::new(),
            &discovery_target(),
            Operation::AsDiscovery,
        )
        .build()
        .unwrap();
        assert_eq!(request.method(), reqwest::Method::OPTIONS);
        assert_eq!(request.url().as_str(), "https://as.example/gnap");
        assert!(request.body().is_none());
        assert_eq!(request.headers()["accept"], "application/json");
        assert!(!request.headers().contains_key("authorization"));
        assert!(!request.headers().contains_key("cookie"));
        assert!(!request.headers().contains_key("signature"));
        assert!(!request.headers().contains_key("origin"));
    }

    #[tokio::test]
    async fn response_fixtures_exercise_live_discovery_assertions_and_bounds() {
        let target = discovery_target();
        for code in [200, 302, 401, 403, 405] {
            let response: reqwest::Response = axum::http::Response::builder()
                .status(code)
                .header("content-type", "application/json")
                .header("location", "http://169.254.169.254/TOP-SECRET")
                .body(r#"{"grant_request_endpoint":"https://as.example/gnap"}"#)
                .unwrap()
                .into();
            let checks = response_checks(response, &target, Operation::AsDiscovery)
                .await
                .unwrap();
            let report = report(0, target.role, Operation::AsDiscovery, checks);
            let wire = serde_json::to_value(&report).unwrap();
            assert_eq!(wire["profile"], "gnap-as-discovery-probe-v1");
            assert_eq!(wire["target_id"], 0);
            assert_eq!(wire["role"], "as");
            assert_eq!(wire["operation"], "as_discovery");
            assert!(wire.get("kind").is_none(), "not the import Report envelope");
            let http = report
                .checks
                .iter()
                .find(|c| c.id == "discovery-http-200")
                .unwrap();
            assert_eq!(
                http.status,
                if code == 200 {
                    crate::Status::Pass
                } else {
                    crate::Status::Fail
                }
            );
            assert!(
                !serde_json::to_string(&report)
                    .unwrap()
                    .contains("TOP-SECRET")
            );
        }
        let response: reqwest::Response = axum::http::Response::builder()
            .status(200)
            .header("content-type", "text/html")
            .body("<html>TOP-SECRET</html>")
            .unwrap()
            .into();
        let checks = response_checks(response, &target, Operation::AsDiscovery)
            .await
            .unwrap();
        assert_eq!(
            checks
                .iter()
                .find(|c| c.id == "discovery-json-object")
                .unwrap()
                .status,
            crate::Status::Fail
        );
        for known_length in [true, false] {
            let mut response = axum::http::Response::builder().status(200);
            if known_length {
                response = response.header("content-length", (RESPONSE_LIMIT + 1).to_string());
            }
            let response: reqwest::Response = response
                .body("x".repeat(RESPONSE_LIMIT + 1))
                .unwrap()
                .into();
            assert!(
                response_checks(response, &target, Operation::AsDiscovery)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn probe_downloads_explain_what_the_reader_could_decide() {
        let target = discovery_target();
        for (operation, status, body, id, expected) in [
            (
                Operation::Rejection,
                400,
                r#"{"error":{"code":"invalid_request","marker":"SYNTHETIC_REPLY","ext":1e309}}"#,
                "malformed-request-gnap-error-only",
                crate::Status::Pass,
            ),
            (
                Operation::AsDiscovery,
                200,
                r#"{"grant_request_endpoint":"https://as.example/gnap","marker":"SYNTHETIC_REPLY","ext":1e309}"#,
                "discovery-json-object",
                crate::Status::NotTested,
            ),
        ] {
            let response = axum::http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .body(body)
                .unwrap()
                .into();
            let checks = response_checks(response, &target, operation).await.unwrap();
            let finding = checks.iter().find(|c| c.id == id).unwrap();
            assert_eq!(finding.status, expected);
            assert!(finding.remediation.is_none());
            assert!(checks.iter().all(|c| c.status != crate::Status::Fail));
            let download =
                serde_json::to_string(&report(0, target.role, operation, checks)).unwrap();
            assert!(!download.contains("SYNTHETIC_REPLY"));
            assert!(!download.contains("undecided"));
            if expected == crate::Status::NotTested {
                assert!(download.contains("nesting limit"));
            }
        }
    }

    #[tokio::test]
    async fn opaque_bytes_preserve_cache_directives_in_the_probe_report() {
        let target = discovery_target();
        for (fields, wanted) in [
            (
                &[b"x=\"SYNTHETIC_REPLY\x80\", no-store".as_slice()][..],
                crate::Status::Pass,
            ),
            (&[b"x=\"\xff", b"no-store", b"end\""], crate::Status::Fail),
            (
                &[b"x=\"\xc3\xa9", b"no-store", b"end\", No-Store"],
                crate::Status::Pass,
            ),
            (&[b"x=\"\xff\\\",no-store,end\""], crate::Status::Fail),
        ] {
            let mut response = axum::http::Response::builder()
                .status(400)
                .header("content-type", "application/json");
            for &value in fields {
                response = response.header("cache-control", value);
            }
            let response = response
                .body(r#"{"error":"invalid_request"}"#)
                .unwrap()
                .into();
            let checks = response_checks(response, &target, Operation::Rejection)
                .await
                .unwrap();
            let cache = checks
                .iter()
                .find(|c| c.id == "error-response-no-store")
                .unwrap();
            assert_eq!(cache.status, wanted);
            assert!(
                checks
                    .iter()
                    .all(|c| c.id == cache.id || c.status != crate::Status::Fail)
            );
            let json = serde_json::to_string(&report(0, target.role, Operation::Rejection, checks))
                .unwrap();
            assert!(!json.contains("SYNTHETIC_REPLY"));
        }
    }

    #[tokio::test]
    async fn discovery_and_rejection_share_cooldown_and_old_envelopes_still_work() {
        let probes = Probes::from_json(r#"["https://as.example/gnap"]"#).unwrap();
        *probes.last_started.lock().unwrap() = Some(Instant::now());
        for operation in [Operation::AsDiscovery, Operation::Rejection] {
            assert_eq!(
                run(
                    State(probes.clone()),
                    Json(ProbeRequest {
                        target_id: 0,
                        consent: true,
                        operation
                    })
                )
                .await
                .status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        let old: ProbeRequest = serde_json::from_str(r#"{"target_id":0,"consent":true}"#).unwrap();
        assert_eq!(old.operation, Operation::Rejection);
    }

    #[test]
    fn probe_target_errors_name_the_operators_list() {
        for malformed in ["[", r#"{"url":"PRIVATE"}"#, r#"["PRIVATE",4]"#] {
            assert_eq!(
                Probes::from_json(malformed).err().as_deref(),
                Some("GNAP_TEST_TARGETS must be a JSON array of exact HTTPS grant endpoint URLs")
            );
            assert_eq!(
                Probes::disabled()
                    .with_resource_targets(malformed)
                    .err()
                    .as_deref(),
                Some(
                    "GNAP_RS_TEST_TARGETS must be a JSON array of exact HTTPS protected resource URLs"
                )
            );
        }

        let list = |host: &str, count: usize| {
            let urls: Vec<_> = (0..count)
                .map(|n| format!("https://{host}.example/{n}"))
                .collect();
            serde_json::to_string(&urls).unwrap()
        };
        let probes = Probes::from_json(&list("as", 8))
            .unwrap()
            .with_resource_targets(&list("rs", 8))
            .unwrap();
        assert_eq!(probes.targets.len(), 16);
        for (i, target) in probes.targets.iter().enumerate() {
            let (role, host) = if i < 8 {
                (Role::As, "as")
            } else {
                (Role::Rs, "rs")
            };
            assert_eq!(target.role, role);
            assert_eq!(
                target.url.as_str(),
                format!("https://{host}.example/{}", i % 8)
            );
        }
        assert_eq!(
            Probes::from_json(&list("as", 9)).err().as_deref(),
            Some("GNAP_TEST_TARGETS accepts at most eight grant endpoint URLs")
        );
        assert_eq!(
            probes
                .with_resource_targets(&list("rs", 9))
                .err()
                .as_deref(),
            Some("GNAP_RS_TEST_TARGETS accepts at most eight protected resource URLs")
        );
    }

    #[test]
    fn targets_are_exact_canonical_operator_config_not_user_urls() {
        fn refusal(target: &str) -> String {
            let config = serde_json::to_string(&["https://example.com/ok", target]).unwrap();
            let grants = Probes::from_json(&config).err().expect("invalid grant URL");
            let resources = Probes::disabled()
                .with_resource_targets(&config)
                .err()
                .expect("invalid resource URL");
            let reason = grants
                .strip_prefix("GNAP_TEST_TARGETS[1] is invalid. ")
                .unwrap_or_else(|| panic!("{grants}"));
            assert_eq!(
                resources,
                format!("GNAP_RS_TEST_TARGETS[1] is invalid. {reason}")
            );
            assert!(!reason.contains(target));
            assert!(!reason.contains("PRIVATE"));
            reason.to_owned()
        }

        let valid = r#"["https://example.com/", "https://example.com/gnap", "https://example.com/Notes.v1"]"#;
        assert!(Probes::from_json(valid).is_ok());
        assert!(Probes::disabled().with_resource_targets(valid).is_ok());
        let encoded = r#"["https://example.com/caf%C3%A9%20menu",
            "https://xn--caf-dma.example/gnap", "https://rs.example/files/%7Bid%7D",
            "https://rs.example/a/b", "https://rs.example/a%5Cb"]"#;
        assert!(Probes::from_json(encoded).is_ok());
        assert!(Probes::disabled().with_resource_targets(encoded).is_ok());
        assert_eq!(
            refusal("PRIVATE"),
            "Use an absolute HTTPS URL with a host and a path."
        );
        for target in [
            "https://localhost/gnap",
            "https://127.0.0.1/gnap",
            "https://[::1]/gnap",
        ] {
            assert_eq!(
                refusal(target),
                "Use a public DNS hostname. IP addresses and single-label hosts aren't supported."
            );
        }
        for target in [
            "https://example.com:443/gnap",
            "https://example.com",
            "https://example.com:8443/gnap",
            "https://EXAMPLE.com/Notes.v1",
            "https://example.com/./gnap",
            "https://example.com/a/../gnap",
            "http://example.com/gnap",
            "https://user:PRIVATE@example.com/gnap",
            "https://example.com/gnap?token=PRIVATE",
            "https://example.com/gnap#PRIVATE",
            "https://example.com/café",
            "https://example.com/a b",
            "https://café.example/gnap",
            "https://rs.example/files/{id}",
            r"https://rs.example/a\b",
            "https://rs.example/\"<>^`",
        ] {
            let reason = refusal(target);
            for hint in [
                "Omit the port, even :443.",
                "canonical HTTPS URL",
                "lowercase public DNS name",
                "path (/ for the root)",
                "Avoid . and .. path segments.",
                "Use Punycode (xn--) for non-ASCII domain labels.",
                "Use / between path segments and %5C for a literal backslash.",
                "Percent-encode spaces and non-ASCII characters in the path.",
                "Also encode braces, double quotes, angle brackets, carets and backticks.",
                "credentials, query and fragment",
            ] {
                assert!(
                    reason.contains(hint),
                    "{target}: missing {hint:?} in {reason}"
                );
            }
        }
        assert!(
            serde_json::from_str::<ProbeRequest>(
                r#"{"target_id":0,"consent":true,"url":"https://attacker.example"}"#
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn roles_use_server_selected_targets_and_shared_cooldown() {
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use tower::ServiceExt as _;

        let probes = Probes::from_json(r#"["https://example.com/gnap"]"#).unwrap();
        probes.admit().unwrap();
        let started = probes.last_started.lock().unwrap().unwrap();
        let probes = probes
            .with_resource_targets(r#"["https://example.com/resource"]"#)
            .unwrap();
        assert_eq!(*probes.last_started.lock().unwrap(), Some(started));
        assert_eq!(probes.targets[0].role, Role::As);
        assert_eq!(probes.targets[1].role, Role::Rs);

        let response = crate::app_with_probes(probes.clone())
            .oneshot(Request::get("/api/targets").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!([
                {"id":0, "role":"as", "url":"https://example.com/gnap"},
                {"id":1, "role":"rs", "url":"https://example.com/resource"}
            ])
        );
        assert_eq!(*probes.last_started.lock().unwrap(), Some(started));

        *probes.last_started.lock().unwrap() = Some(Instant::now());
        assert_eq!(
            run(
                State(probes.clone()),
                Json(ProbeRequest {
                    target_id: 0,
                    consent: true,
                    operation: Operation::Rejection,
                })
            )
            .await
            .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            run(
                State(probes),
                Json(ProbeRequest {
                    target_id: 1,
                    consent: true,
                    operation: Operation::Rejection,
                })
            )
            .await
            .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    #[tokio::test]
    async fn missing_consent_and_unknown_target_never_fetch() {
        assert_eq!(
            run(
                State(Probes::disabled()),
                Json(ProbeRequest {
                    target_id: 0,
                    consent: false,
                    operation: Operation::Rejection,
                })
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            run(
                State(Probes::disabled()),
                Json(ProbeRequest {
                    target_id: 0,
                    consent: true,
                    operation: Operation::Rejection,
                })
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }
}
