use super::*;
use crate::net::Destinations as _;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use std::sync::OnceLock;
use tower::ServiceExt;

pub(super) fn target() -> Target {
    Target {
        name: "Synthetic test".into(),
        grant: "https://as.example/gnap".into(),
        continuation: "https://as.example/continue".into(),
        interaction: "https://as.example/interact/".into(),
        management: "https://as.example/token/".into(),
        resource: "https://rs.example/resource/folder".into(),
    }
}

fn fixture_signer() -> Arc<Ps256Signer> {
    static KEY: OnceLock<Arc<Ps256Signer>> = OnceLock::new();
    KEY.get_or_init(|| {
        Arc::new(
            Ps256Signer::from_pkcs1_pem(
                include_str!("../../../../crates/gnap-crypto/tests/rfc9421-b12.pkcs1.pem"),
                "workbench-test",
            )
            .unwrap(),
        )
    })
    .clone()
}

fn state() -> Lifecycle {
    Lifecycle(Some(Arc::new(Inner {
        origin: "https://workbench.example".into(),
        local: false,
        targets: vec![target()],
        signer: fixture_signer(),
        wrong_signer: fixture_signer(),
        probes: crate::probe::Probes::disabled(),
        workers: Arc::new(Semaphore::new(4)),
        sessions: Mutex::new(HashMap::new()),
    })))
}

async fn bytes(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 16_384)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

fn https_targets(raw: &str) -> Vec<Target> {
    let enabled = config::parse(raw, "https://workbench.example")
        .unwrap()
        .unwrap();
    assert!(!enabled.local);
    enabled.targets
}

#[test]
fn configuration_and_destinations_never_follow_response_urls_freely() {
    let t = target();
    let raw = serde_json::to_string(&vec![t.clone()]).unwrap();
    assert_eq!(https_targets(&raw).len(), 1);
    assert!(t.permits("POST", &t.grant));
    assert!(t.permits("DELETE", "https://as.example/token/abc_-12"));
    for uri in [
        "https://as.example/token/",
        "https://as.example/token/../gnap",
        "https://as.example/token/abc?secret=x",
        "https://as.example/token/abc/def",
        "https://as.example/token/abc%2fdef",
        "https://evil.example/token/abc",
    ] {
        assert!(!t.permits("DELETE", uri), "{uri}");
    }
    assert!(!t.permits("GET", &t.continuation));
    assert!(!t.permits("GET", "https://rs.example/resource/folder?x=1"));
    for raw in [
        "https://user@as.example/gnap",
        "https://as.example:444/gnap",
        "http://as.example/gnap",
        "https://127.0.0.1/gnap",
        "https://as.example/gnap#x",
        "https://as.example/gnap?x=1",
        "https://as.example/a/../gnap",
        "https://AS.EXAMPLE/gnap",
    ] {
        assert!(config::endpoint(raw, false).is_err(), "{raw}");
    }
    assert!(config::endpoint("http://127.0.0.1:18081/gnap", false).is_err());
    assert!(config::endpoint("http://127.0.0.1:18081/gnap", true).is_ok());
    assert!(config::endpoint("http://10.0.0.1/gnap", true).is_err());
}

fn startup_error(raw: &str, origin: &str) -> String {
    let error = Lifecycle::from_json(raw, origin, crate::probe::Probes::disabled())
        .err()
        .expect("configuration should fail");
    assert!(!error.contains("PRIVATE"));
    error
}

#[test]
fn lifecycle_checks_the_list_before_requiring_an_origin() {
    let parse = |raw: &str, origin: &str| {
        Lifecycle::from_json(raw, origin, crate::probe::Probes::disabled())
    };
    for raw in ["[]", "[ ]", "[\n]", " \t[\r\n \t]\n"] {
        for origin in ["", "PRIVATE", "https://workbench.example"] {
            assert!(parse(raw, origin).unwrap().0.is_none(), "{raw:?}");
        }
    }

    let full = format!("{}[]", " ".repeat(16_384 - 2));
    assert!(parse(&full, "").unwrap().0.is_none());
    assert_eq!(
        startup_error(&format!(" {full}"), ""),
        "GNAP_LIFECYCLE_TARGETS exceeds 16 KiB."
    );
    for raw in ["", "[", "null", "[null]", "[] PRIVATE", "\u{a0}[]"] {
        let reason = startup_error(raw, "");
        assert!(
            reason.starts_with("GNAP_LIFECYCLE_TARGETS takes a JSON array."),
            "{reason}"
        );
    }

    let named = Target {
        name: "Équipe".into(),
        ..target()
    };
    let one = serde_json::to_string(&[named]).unwrap();
    assert_eq!(
        startup_error(&one, ""),
        "GNAP_WORKBENCH_ORIGIN needs an absolute URL."
    );

    let exact = format!("{}{}", " ".repeat(16_384 - one.len()), one);
    let enabled = parse(&exact, "https://workbench.example")
        .unwrap()
        .0
        .expect("one valid target enables the lifecycle");
    assert_eq!(enabled.targets.len(), 1);
    assert_eq!(enabled.targets[0].name, "Équipe");

    let extra = format!(" {exact}");
    assert_eq!(extra.chars().count(), 16_384);
    assert_eq!(extra.len(), 16_385);
    assert_eq!(
        startup_error(&extra, ""),
        "GNAP_LIFECYCLE_TARGETS exceeds 16 KiB."
    );
}

#[test]
fn workbench_origins_omit_the_https_port_and_path() {
    assert_eq!(config::origin("https://workbench.example"), Ok(false));
    assert_eq!(config::origin("https://xn--caf-dma.example"), Ok(false));
    assert_eq!(config::origin("http://127.0.0.1:8080"), Ok(true));
    assert_eq!(config::origin("http://127.0.0.1"), Ok(true));
    assert!(
        config::origin("http://127.0.0.1:80")
            .unwrap_err()
            .contains("For loopback HTTP, omit :80.")
    );
    for origin in [
        "https://workbench.example/",
        "https://user@workbench.example",
        "http://workbench.example",
        "https://workbench.example/path",
        "https://workbench.example?token=PRIVATE",
        "https://workbench.example#PRIVATE",
        "https://workbench.example:443",
        "https://workbench.example:8443",
        "https://café.example",
    ] {
        let reason = config::origin(origin).unwrap_err();
        assert!(reason.starts_with("GNAP_WORKBENCH_ORIGIN"));
        assert!(
            reason.contains("For HTTPS, omit the port, even :443."),
            "{origin}: {reason}"
        );
        assert!(reason.contains("trailing slash"));
        assert!(reason.contains("Use Punycode (xn--) for non-ASCII domain labels."));
        assert!(!reason.contains("PRIVATE"));
    }
    let raw = serde_json::to_string(&[target()]).unwrap();
    assert!(startup_error(&raw, "PRIVATE").starts_with("GNAP_WORKBENCH_ORIGIN"));
}

fn target_error(raw: &str) -> String {
    startup_error(raw, "https://workbench.example")
}

#[test]
fn lifecycle_target_errors_name_the_entry_and_url_field() {
    let t = target();
    for field in [
        "grant",
        "continuation",
        "interaction",
        "management",
        "resource",
    ] {
        let mut bad = serde_json::to_value(&t).unwrap();
        bad[field] = "https://AS.example/PRIVATE/".into();
        let raw = serde_json::json!([t, bad]).to_string();
        let error = target_error(&raw);
        assert!(
            error.starts_with(&format!(
                "GNAP_LIFECYCLE_TARGETS[1].{field} is invalid. Use a canonical URL"
            )),
            "{error}"
        );
        assert!(error.contains("Use Punycode (xn--) for non-ASCII domain labels."));
        assert!(error.contains("Use / between path segments and %5C for a literal backslash."));
        assert!(error.contains("Percent-encode spaces and non-ASCII characters in the path."));
        assert!(
            error.contains(
                "Also encode braces, double quotes, angle brackets, carets and backticks."
            )
        );
    }
    let mut local = t.clone();
    local.resource = "http://127.0.0.1:18081/PRIVATE".into();
    let raw = serde_json::to_string(&[local]).unwrap();
    let enabled = config::parse(&raw, "http://127.0.0.1:8080")
        .unwrap()
        .unwrap();
    assert!(enabled.local);
    assert_eq!(enabled.targets.len(), 1);
    let error = target_error(&raw);
    assert!(error.starts_with("GNAP_LIFECYCLE_TARGETS[0].resource is invalid."));
    assert!(error.contains("GNAP_WORKBENCH_ORIGIN"));
    assert!(!error.contains("--allow-loopback-http"));
}

#[test]
fn lifecycle_target_lists_require_six_string_fields() {
    let t = target();
    let valid = serde_json::to_value(&t).unwrap();
    let mut extra = valid.clone();
    extra["PRIVATE"] = "PRIVATE".into();
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("resource").unwrap();
    let mut wrong_type = valid.clone();
    wrong_type["management"] = 42.into();
    let json_error = target_error("[");
    assert_eq!(
        json_error,
        "GNAP_LIFECYCLE_TARGETS takes a JSON array. Use one object per target. \
         Set name, grant, continuation, interaction, management and resource to strings. \
         Omit other fields."
    );
    for bad in [extra, missing, wrong_type] {
        assert_eq!(
            target_error(&serde_json::json!([valid, bad]).to_string()),
            json_error
        );
    }
    assert_eq!(target_error(&" ".repeat(16_384)), json_error);
    assert_eq!(
        target_error(&" ".repeat(16_385)),
        "GNAP_LIFECYCLE_TARGETS exceeds 16 KiB."
    );
    let four = serde_json::to_string(&vec![t.clone(); 4]).unwrap();
    assert_eq!(https_targets(&four).len(), 4);
    let too_many = serde_json::to_string(&vec![t; 5]).unwrap();
    assert!(config::parse(&too_many, "https://workbench.example").is_err());
    for origin in ["", "https://workbench.example"] {
        assert_eq!(
            startup_error(&too_many, origin),
            "GNAP_LIFECYCLE_TARGETS accepts at most four targets."
        );
    }
}

#[test]
fn lifecycle_target_names_count_utf8_bytes() {
    let limit = "é".repeat(40);
    assert_eq!(limit.len(), 80);
    for name in ["x", &limit] {
        let mut t = target();
        t.name = name.into();
        let raw = serde_json::to_string(&[t]).unwrap();
        assert_eq!(https_targets(&raw)[0].name, name);
    }
    for name in ["", "PRIVATE\n", &format!("{limit}x")] {
        let mut t = target();
        t.name = name.into();
        let raw = serde_json::to_string(&[target(), t]).unwrap();
        assert_eq!(
            target_error(&raw),
            "GNAP_LIFECYCLE_TARGETS[1].name is invalid. Use 1 to 80 bytes without control characters."
        );
    }
}

#[test]
fn lifecycle_prefixes_end_in_slashes_and_endpoints_differ() {
    let t = target();
    for (field, value, hint) in [
        (
            "interaction",
            "https://as.example/PRIVATE",
            ".interaction must end in a slash.",
        ),
        (
            "management",
            "https://as.example/PRIVATE",
            ".management must end in a slash.",
        ),
        ("resource", t.grant.as_str(), " needs distinct grant"),
        ("continuation", t.grant.as_str(), " needs distinct grant"),
        ("resource", t.continuation.as_str(), " needs distinct grant"),
    ] {
        let mut bad = serde_json::to_value(&t).unwrap();
        bad[field] = value.into();
        let raw = serde_json::json!([t, bad]).to_string();
        assert!(target_error(&raw).starts_with(&format!("GNAP_LIFECYCLE_TARGETS[1]{hint}")));
    }
}

#[tokio::test]
async fn disabled_feature_keeps_diagnostics_available_and_exposes_no_key() {
    let router = crate::app();
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lifecycle/key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = router
        .oneshot(
            Request::builder()
                .uri("/api/lifecycle/targets")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bytes(response).await, "[]");
}

#[tokio::test]
async fn public_key_is_only_public_and_does_not_start_work() {
    let state = state();
    let response = state
        .clone()
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/lifecycle/key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw: Value = serde_json::from_str(&bytes(response).await).unwrap();
    assert_eq!(raw["jwk"]["kty"], "RSA");
    assert_eq!(raw["jwk"]["alg"], "PS256");
    for field in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        assert!(raw["jwk"].get(field).is_none());
    }
    assert_eq!(
        raw["callback"],
        "https://workbench.example/lifecycle/callback"
    );
    assert_eq!(state.0.unwrap().sessions.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn start_refuses_cross_origin_bad_envelopes_and_capacity_without_network() {
    let state = state();
    for (host, origin, body, expected) in [
        (
            "workbench.example",
            "https://evil.example",
            r#"{"target_id":0,"consent":true}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            "evil.example",
            "https://workbench.example",
            r#"{"target_id":0,"consent":true}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            "workbench.example",
            "https://workbench.example",
            r#"{"target_id":0,"consent":false}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "workbench.example",
            "https://workbench.example",
            r#"{"target_id":0,"consent":true,"url":"TOP-SECRET"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "workbench.example",
            "https://workbench.example",
            r#"{"target_id":9,"consent":true}"#,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = state
            .clone()
            .router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/lifecycle/start")
                    .header("host", host)
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert!(!bytes(response).await.contains("TOP-SECRET"));
    }
    let permit = state
        .0
        .as_ref()
        .unwrap()
        .workers
        .clone()
        .acquire_many_owned(4)
        .await
        .unwrap();
    let response = state
        .clone()
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/lifecycle/start")
                .header("host", "workbench.example")
                .header("origin", "https://workbench.example")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target_id":0,"consent":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(state.0.as_ref().unwrap().sessions.lock().unwrap().len(), 0);
    drop(permit);
}

#[test]
fn shared_cooldown_and_cookie_parsing_are_fail_closed() {
    let probes = crate::probe::Probes::disabled();
    assert!(probes.admit().is_ok());
    assert_eq!(probes.clone().admit(), Err(StatusCode::TOO_MANY_REQUESTS));
    let id = "abcdefghijklmnopqrstuv";
    let mut headers = HeaderMap::new();
    headers.insert("cookie", format!("gnap_lifecycle={id}").parse().unwrap());
    assert_eq!(cookie(&headers), Some(id));
    headers.append("cookie", format!("gnap_lifecycle={id}").parse().unwrap());
    assert_eq!(cookie(&headers), None);
}

#[tokio::test]
async fn callback_without_matching_live_cookie_cannot_reach_a_worker() {
    let state = state();
    for cookie in [None, Some("gnap_lifecycle=abcdefghijklmnopqrstuv")] {
        let mut request = Request::builder()
            .uri("/lifecycle/callback?hash=TOP-SECRET&interact_ref=secret")
            .header("host", "workbench.example");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let response = state
            .clone()
            .router()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!bytes(response).await.contains("TOP-SECRET"));
    }
}

#[tokio::test]
async fn bounded_network_runs_on_a_dedicated_thread_and_rejects_redirects_and_oversize() {
    use gnap_client::{HttpRequest, HttpTransport};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/ok", get(|| async { "ok" }))
        .route("/large", get(|| async { "x".repeat(8193) }))
        .route(
            "/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [("location", "http://169.254.169.254/secret")],
                )
            }),
        );
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let runtime = tokio::runtime::Handle::current();
    for (path, expected) in [
        ("/ok", Some(200)),
        ("/large", None),
        ("/redirect", Some(302)),
    ] {
        let mut target = target();
        target.resource = format!("http://{address}{path}");
        let runtime = runtime.clone();
        let result = tokio::task::spawn_blocking(move || {
            let network = network::network(target, true, runtime);
            let response = network.send(HttpRequest::new("GET", &network.target.resource));
            assert!(
                network
                    .send(HttpRequest::new("GET", "http://169.254.169.254/secret"))
                    .is_err()
            );
            assert!(
                network.last().is_none(),
                "failure clears previous captured response"
            );
            response.ok().map(|r| r.status)
        })
        .await
        .unwrap();
        assert_eq!(result, expected);
    }
    server.abort();
}
