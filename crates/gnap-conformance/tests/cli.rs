//! The `gnap-conformance` binary: its usage errors, which send nothing, and
//! a real exchange through the bounded transport with a loopback server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gnap-conformance"))
}

#[test]
fn usage_errors_exit_with_two_before_any_network() {
    for arguments in [
        vec![],
        vec!["C1"],
        vec!["discover"],
        vec!["unknown", "https://as.example/gnap"],
        vec!["discover", "https://as.example/gnap", "--unknown"],
        vec!["discover", "http://as.example/gnap"],
        vec!["discover", "https://as.example/gnap?query=1"],
        vec!["discover", "http://127.0.0.1:9/gnap"],
    ] {
        let output = cli().args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(error.lines().count(), 2);
        assert_eq!(
            error.lines().nth(1),
            Some("Run gnap-conformance --help for usage.")
        );
        assert!(
            output.stdout.is_empty(),
            "{arguments:?}: a usage error prints no report"
        );
        if arguments.len() < 2 {
            assert_eq!(
                error.lines().next(),
                Some(
                    "gnap-conformance: use analyze, c1 or c2 without an endpoint or supply one grant endpoint for discover, probe or lifecycle"
                ),
                "{arguments:?}"
            );
        }
    }
    // A refusal repeats none of its input: not a secret in the endpoint, nor
    // a terminal control character.
    for arguments in [
        vec!["discover", "https://user:SYNTHETIC_SECRET@as.example/gnap"],
        vec!["discover", "https://as.example/gnap?token=SYNTHETIC_SECRET"],
        vec!["discover", "https://as.example/gnap#SYNTHETIC_SECRET"],
        vec![
            "discover",
            "https://as.example/gnap",
            "--SYNTHETIC_SECRET\u{1b}[31m",
        ],
        vec!["SYNTHETIC_SECRET\u{1b}[31m", "https://as.example/gnap"],
    ] {
        let output = cli().args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        for stream in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(
                !text.contains("SYNTHETIC_SECRET") && !text.contains('\u{1b}'),
                "{text}"
            );
        }
    }
    // An argument that isn't Unicode is refused without a panic or an echo.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let mut raw = b"https://as.example/gnap?SYNTHETIC_SECRET=".to_vec();
        raw.push(0xff);
        let output = cli()
            .arg("discover")
            .arg(std::ffi::OsStr::from_bytes(&raw))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("SYNTHETIC_SECRET"));
        assert_eq!(String::from_utf8_lossy(&output.stderr).lines().count(), 2);
    }
    let help = cli().arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let usage = String::from_utf8_lossy(&help.stdout);
    assert!(usage.contains("discover"));
    assert!(usage.contains("Use a public DNS name and a path, as in https://as.example/gnap."));
    assert!(usage.contains("Use / for the root."));
    assert!(usage.contains("Omit the port, even :443."));
    assert!(usage.contains("The same URL rules apply to --resource."));
    assert!(usage.contains("Limit each URL to 2048 bytes."));
    assert!(usage.contains("Use a lowercase host. Avoid . and .. path segments."));
    assert!(usage.contains("HTTPS parsing adds a missing / and removes :443."));
    assert!(usage.contains("The CLI rejects both changes."));
    assert!(usage.contains("Use Punycode (xn--) for non-ASCII domain labels."));
    assert!(usage.lines().any(|line| line
        == r#"Write "https://café.example/a b" as "https://xn--caf-dma.example/a%20b"."#));
    assert!(usage.contains("Use / between path segments and %5C for a literal backslash."));
    assert!(usage.contains("Percent-encode spaces and non-ASCII characters in the path."));
    assert!(
        usage.contains("Also encode braces, double quotes, angle brackets, carets and backticks.")
    );
    assert!(usage.contains("analyze [--json] < import.json"));
    assert!(usage.contains("headers as an array of [name, value] pairs"));
    assert!(usage.contains("queried_endpoint and http_status"));
    assert!(usage.contains("rs_context"));
    assert!(usage.contains("as_discovery profile skips the digest check"));
    assert!(usage.contains("token_exchange, omit headers and content_digest"));
    assert!(usage.contains("--access=--rotate-key"));
    assert!(usage.contains("This example exits with 0. Missing evidence can give not_tested"));
    assert!(usage.contains("JSON also uses not_tested for undecided checks."));
    assert!(usage.contains("If no check fails, an undecided check gives exit code 2."));
    assert!(usage.contains("Omit --json to see which checks say not_tested (undecided)."));
}

#[test]
fn endpoint_refusals_name_the_command_and_send_nothing() {
    use std::io::ErrorKind;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/PRIVATE", listener.local_addr().unwrap());
    for command in ["discover", "probe", "lifecycle"] {
        for json in [false, true] {
            let mut invocation = cli();
            invocation.args([command, &endpoint]);
            if command == "lifecycle" {
                invocation.args(["--access", "read"]);
            }
            if json {
                invocation.arg("--json");
            }
            let output = invocation.output().unwrap();
            assert!(matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
            assert_eq!(output.status.code(), Some(2));
            assert!(
                output.stdout.is_empty(),
                "a refusal must not print a report"
            );
            let diagnostic = String::from_utf8(output.stderr).unwrap();
            let reason = format!(
                "gnap-conformance: {command} refused the endpoint. For local HTTP tests, add --allow-loopback-http. Discovery still checks for HTTPS."
            );
            assert_eq!(diagnostic.lines().next(), Some(reason.as_str()));
            assert_eq!(diagnostic.lines().count(), 2);
            assert!(!diagnostic.contains("PRIVATE"));
        }
    }

    // The grant endpoint is valid with local HTTP enabled. Reject the
    // resource before sending the grant, even when the caller wants JSON.
    for resource in [
        "https://rs.example:443/PRIVATE",
        "https://RS.example/PRIVATE",
        "https://rs.example/a/../PRIVATE",
        "https://rs.example/files?token=PRIVATE",
        "https://rs.example/PRIVATE file",
        "https://rs.example/PRIVATE-é",
        "https://café.example/PRIVATE",
        "https://rs.example/PRIVATE/{id}",
        r"https://rs.example/PRIVATE/a\b",
    ] {
        for json in [false, true] {
            let mut invocation = cli();
            invocation.args([
                "lifecycle",
                &endpoint,
                "--allow-loopback-http",
                "--access",
                "read",
                "--wait",
                "0",
                "--resource",
                resource,
            ]);
            if json {
                invocation.arg("--json");
            }
            let output = invocation.output().unwrap();
            assert!(matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
            assert_eq!(output.status.code(), Some(2), "{resource}");
            assert!(output.stdout.is_empty(), "{resource}: unexpected report");
            let diagnostic = String::from_utf8(output.stderr).unwrap();
            assert!(
                diagnostic.starts_with(
                    "gnap-conformance: lifecycle refused the resource. Use a canonical URL"
                ),
                "{resource}: {diagnostic}"
            );
            assert!(
                diagnostic.contains("Percent-encode spaces and non-ASCII characters in the path.")
            );
            assert!(diagnostic.contains("Use Punycode (xn--) for non-ASCII domain labels."));
            assert!(
                diagnostic.contains("Use / between path segments and %5C for a literal backslash.")
            );
            assert!(diagnostic.contains(
                "Also encode braces, double quotes, angle brackets, carets and backticks."
            ));
            assert!(!diagnostic.contains("PRIVATE"));
        }
    }
}

#[test]
fn https_endpoints_require_a_path_and_an_implicit_default_port() {
    use gnap_conformance::net::endpoint;

    // Parse locally. No DNS lookup or connection is needed.
    for (raw, canonical) in [
        ("https://AS.Example/Notes.v1", "https://as.example/Notes.v1"),
        ("https://as.example", "https://as.example/"),
        ("https://as.example:443", "https://as.example/"),
        ("https://as.example:443/gnap", "https://as.example/gnap"),
        ("https://as.example/./gnap", "https://as.example/gnap"),
        ("https://as.example/a/../gnap", "https://as.example/gnap"),
        ("https://as.example/é", "https://as.example/%C3%A9"),
        ("https://as.example/a b", "https://as.example/a%20b"),
        (r"https://rs.example/a\b", "https://rs.example/a/b"),
        (
            "https://café.example/a b",
            "https://xn--caf-dma.example/a%20b",
        ),
        (
            "https://café.example/gnap",
            "https://xn--caf-dma.example/gnap",
        ),
        (
            "https://rs.example/files/{id}",
            "https://rs.example/files/%7Bid%7D",
        ),
        (
            "https://rs.example/\"<>^`",
            "https://rs.example/%22%3C%3E%5E%60",
        ),
    ] {
        let url = endpoint(canonical, false).unwrap();
        assert_eq!(url.as_str(), canonical);
        assert_eq!(url.port(), None);
        assert_eq!(url.port_or_known_default(), Some(443));
        assert_eq!(reqwest::Url::parse(raw).unwrap(), url);

        let reason = endpoint(raw, false).unwrap_err();
        assert!(reason.contains("lowercase host"), "{raw}: {reason}");
        assert!(
            reason.contains("Use / between path segments and %5C for a literal backslash."),
            "{raw}: {reason}"
        );
        assert!(
            reason.contains("Use Punycode (xn--) for non-ASCII domain labels."),
            "{raw}: {reason}"
        );
        assert!(
            reason.contains(
                "Also encode braces, double quotes, angle brackets, carets and backticks."
            ),
            "{raw}: {reason}"
        );
        assert!(reason.contains("path (/ for the root)"), "{raw}: {reason}");
        assert!(
            reason.contains("Avoid . and .. path segments."),
            "{raw}: {reason}"
        );
        assert!(reason.contains("Omit :443 for HTTPS."), "{raw}: {reason}");
        assert!(reason.contains("Parsing adds a missing / and removes the default port."));
        assert!(
            reason.contains("Percent-encode spaces and non-ASCII characters in the path."),
            "{raw}: {reason}"
        );
    }
    let literal = "https://rs.example/a%5Cb";
    assert_eq!(endpoint(literal, false).unwrap().as_str(), literal);
    let reason = endpoint("https://as.example:8443/gnap", false).unwrap_err();
    assert!(reason.contains("no explicit port"));
}

#[test]
fn endpoint_length_has_its_own_diagnostic() {
    use gnap_conformance::net::endpoint;
    for (size, valid) in [(2047, true), (2048, true), (2049, false), (2050, false)] {
        let prefix = "https://as.example/PRIVATE";
        let url = format!("{prefix}{}", "x".repeat(size - prefix.len()));
        assert_eq!(url.len(), size);
        if valid {
            assert_eq!(endpoint(&url, false).unwrap().as_str(), url);
        } else {
            let reason = "Use an endpoint URL of at most 2048 bytes.";
            assert_eq!(endpoint(&url, false).unwrap_err(), reason);
            let output = cli().args(["probe", &url, "--json"]).output().unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert_eq!(output.stdout, b"");
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!(
                    "gnap-conformance: probe refused the endpoint. {reason}\nRun gnap-conformance --help for usage.\n"
                )
            );
        }
    }
}

fn local_reply(command: &'static str, json: bool, body: &str, status: i32) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/gnap", listener.local_addr().unwrap());
    let mut invocation = cli();
    invocation.args([command, &endpoint, "--allow-loopback-http"]);
    if json {
        invocation.arg("--json");
    }
    let binary = std::thread::spawn(move || invocation.output().unwrap());
    let mut requests = 0;
    let output = serve_while_running(&listener, binary, |stream| {
        requests += 1;
        if command == "discover" {
            let document = body.replace("ENDPOINT", &endpoint);
            let request = answer_request(stream, "OPTIONS /gnap", "200 OK", &document);
            assert!(request.is_empty(), "OPTIONS sent a body");
        } else {
            let request = answer_request(stream, "POST /gnap", "400 Bad Request", body);
            assert_eq!(request, b"{");
        }
    });
    assert_eq!(requests, 1);
    assert_eq!(output.status.code(), Some(status));
    assert!(
        output.stderr.is_empty(),
        "a completed probe printed diagnostics"
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("PRIVATE"));
    if json {
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(report["schema"], "gnap-conformance/1");
        assert_eq!(report["target"], endpoint);
        assert_eq!(report["command"], command);
    } else {
        assert!(stdout.starts_with(&format!("{command} {endpoint} ")));
    }
    stdout
}

#[test]
fn discover_checks_a_loopback_server_through_the_bounded_transport() {
    let document = r#"{"grant_request_endpoint":"ENDPOINT","extra":"PRIVATE"}"#;
    let text = local_reply("discover", false, document, 1);
    assert!(text.contains("PASS  discovery-http-200\n"));
    assert!(text.contains("PASS  discovery-endpoint-match\n"));
    assert!(text.contains("FAIL  discovery-endpoint\n"));
    assert!(text.contains("HTTPS"));

    let json = local_reply("discover", true, document, 1);
    let report: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["summary"]["failed"], 1);
    let findings = report["findings"].as_array().unwrap();
    let outcome = |id| &findings.iter().find(|f| f["id"] == id).unwrap()["outcome"];
    assert_eq!(outcome("discovery-http-200"), "passed");
    assert_eq!(outcome("discovery-endpoint-match"), "passed");
    assert_eq!(outcome("discovery-endpoint"), "failed");
}

#[test]
fn probe_reports_a_pass_and_an_undecided_code_without_the_raw_reply() {
    for (code, status, marker, outcome) in [
        ("invalid_request", 0, "PASS", "passed"),
        ("PRIVATE", 2, "????", "inconclusive"),
    ] {
        let body = serde_json::json!({"error":{"code":code,"description":"PRIVATE"}}).to_string();
        let text = local_reply("probe", false, &body, status);
        assert!(text.contains("PASS  malformed-request-http-4xx\n"));
        assert!(text.contains(&format!("{marker}  known-error-code\n")));

        let json = local_reply("probe", true, &body, status);
        let report: serde_json::Value = serde_json::from_str(&json).unwrap();
        let findings = report["findings"].as_array().unwrap();
        let known = findings
            .iter()
            .find(|f| f["id"] == "known-error-code")
            .unwrap();
        assert_eq!(known["outcome"], outcome);
        assert_eq!(report["summary"]["failed"], 0);
        assert_eq!(report["summary"]["inconclusive"], usize::from(status == 2));
    }
}

#[test]
fn only_lifecycle_accepts_scenario_options_even_with_default_values() {
    let endpoint = "http://127.0.0.1:0/gnap";
    let options: &[&[&str]] = &[
        &["--proof", "httpsig"],
        &["--alg", "ES256"],
        &["--access", "read"],
        &["--access=--rotate-key"],
        &["--resource", "http://127.0.0.1:0/files"],
        &["--rotate-key"],
        &["--wait", "120"],
    ];
    for command in ["discover", "probe"] {
        for option in options {
            let output = cli()
                .args(*option)
                .args([command, endpoint, "--allow-loopback-http"])
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{command} {option:?}");
            assert!(
                error.contains("requires lifecycle"),
                "{command} {option:?}: {error}"
            );
            assert!(
                output.stdout.is_empty(),
                "{command} {option:?} printed a report"
            );
        }
    }

    // An unreachable endpoint still produces a report after successful parsing.
    let output = cli()
        .args(["lifecycle", endpoint, "--allow-loopback-http", "--json"])
        .args(options.iter().copied().flatten())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "lifecycle");
    // Even when the grant request also fails, discovery has its own finding.
    let rotation: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["id"] == "key-rotation")
        .map(|finding| finding["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(rotation, ["inconclusive"]);
    let grant = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "grant-request")
        .unwrap();
    assert_eq!(grant["outcome"], "inconclusive");
    let detail = grant["detail"].as_str().unwrap();
    assert!(detail.contains("couldn't complete the grant exchange"));
    assert!(detail.contains("including any issued tokens"), "{detail}");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn an_option_cannot_supply_a_missing_value() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/as", listener.local_addr().unwrap());
    let check = |options: &[&str]| {
        let output = cli()
            .args([
                "lifecycle",
                &endpoint,
                "--allow-loopback-http",
                "--access",
                "read",
            ])
            .args(options)
            .output()
            .unwrap();
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "{options:?} opened a connection"
        );
        assert_eq!(output.status.code(), Some(2), "{options:?}");
        assert!(output.stdout.is_empty(), "{options:?} printed a report");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.starts_with("gnap-conformance: an option needs a value\n"),
            "{options:?}: {error}"
        );
        assert!(!error.contains("SYNTHETIC_SECRET"));
    };
    for flag in [
        "--rotate-key",
        "--json",
        "--allow-loopback-http",
        "--access",
        "--access=SYNTHETIC_SECRET",
        "--resource",
        "--proof",
        "--alg",
        "--wait",
        "--help",
        "--version",
        "-h",
        "-V",
    ] {
        check(&["--access", flag]);
    }
    for option in ["--proof", "--alg", "--resource", "--wait"] {
        check(&[option, "--json"]);
    }
    check(&["--access"]);
    check(&["--access="]);
    check(&["--access", ""]);
}

#[test]
fn literal_access_references_reach_the_grant_unchanged() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/as", listener.local_addr().unwrap());
    let binary = std::thread::spawn(move || {
        cli()
            .args([
                "lifecycle",
                &endpoint,
                "--allow-loopback-http",
                "--json",
                "--access=--rotate-key",
                "--access",
                "--read-only",
                "--access=-V",
                "--access=--access=read",
                "--access",
                "-r",
            ])
            .output()
            .unwrap()
    });
    let mut grant = None;
    let output = serve_while_running(&listener, binary, |stream| {
        assert!(grant.is_none(), "unexpected second request");
        let body = answer_request(
            stream,
            "POST /as",
            "400 Bad Request",
            r#"{"error":"invalid_client"}"#,
        );
        grant = Some(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
    });
    let grant = grant.expect("missing grant request");
    assert_eq!(
        grant["access_token"]["access"],
        serde_json::json!(["--rotate-key", "--read-only", "-V", "--access=read", "-r"])
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["profile"]["rotate_key"], false);
    assert_eq!(report["profile"]["access"], 5);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn an_unknown_command_takes_precedence_over_a_lifecycle_option() {
    let output = cli()
        .args(["lifecyle", "https://as.example/gnap", "--access", "read"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.starts_with("gnap-conformance: unknown command\n"),
        "{error}"
    );
}

/// Check the transport selected by the binary. The ordinary 8 KiB bound
/// would lose both the discovery document and the resource's status.
#[test]
fn lifecycle_uses_the_scenario_transport_for_discovery_and_resource_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let endpoint = format!("{root}/as");
    let discovery = serde_json::json!({
        "grant_request_endpoint": endpoint, "padding": "x".repeat(10_240)
    });
    let large = serde_json::json!({"file": "x".repeat(40_960)}).to_string();
    let token = |value, credential| {
        serde_json::json!({"access_token": {
            "value": value, "access": ["read"],
            "manage": {"uri": format!("{root}/manage"), "access_token": {"value": credential}}
        }})
        .to_string()
    };
    let mut replies = [
        ("OPTIONS /as", "200 OK", discovery.to_string()),
        ("POST /as", "200 OK", token("first", "manage-first")),
        ("GET /file", "200 OK", large.clone()),
        ("POST /manage", "200 OK", token("next", "manage-next")),
        ("GET /file", "200 OK", large.clone()),
        ("DELETE /manage", "204 No Content", String::new()),
        ("GET /file", "401 Unauthorized", large),
    ]
    .into_iter();
    let binary = std::thread::spawn(move || {
        cli()
            .args([
                "lifecycle",
                &endpoint,
                "--allow-loopback-http",
                "--access",
                "read",
                "--rotate-key",
                "--resource",
                &format!("{root}/file"),
                "--wait",
                "0",
                "--json",
            ])
            .output()
            .unwrap()
    });

    let output = serve_while_running(&listener, binary, |stream| {
        let (expected, status, body) = replies.next().expect("unexpected request");
        answer_request(stream, expected, status, &body);
    });
    assert_eq!(replies.len(), 0, "missing lifecycle requests");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let outcome = |id| &findings.iter().find(|f| f["id"] == id).unwrap()["outcome"];
    assert_eq!(outcome("key-rotation"), "skipped");
    assert_eq!(outcome("resource-access"), "passed");
    assert_eq!(outcome("resource-access-before-revocation"), "passed");
    assert_eq!(outcome("revoked-token-refused"), "passed");
    assert_eq!(output.status.code(), Some(0), "{report}");
}

fn serve_while_running(
    listener: &TcpListener,
    binary: std::thread::JoinHandle<Output>,
    mut respond: impl FnMut(TcpStream),
) -> Output {
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    // A command that exits early must not strand the server in accept().
    let deadline = Instant::now() + Duration::from_secs(20);
    while !binary.is_finished() {
        assert!(Instant::now() < deadline, "lifecycle timed out");
        let (stream, _) = match listener.accept() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            result => result.unwrap(),
        };
        respond(stream);
    }
    binary.join().unwrap()
}

fn answer_request(mut stream: TcpStream, expected: &str, status: &str, body: &str) -> Vec<u8> {
    use std::io::{BufRead, BufReader};
    use std::time::Duration;

    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut lines = reader.by_ref().lines();
    assert_eq!(
        lines.next().unwrap().unwrap(),
        format!("{expected} HTTP/1.1")
    );
    let mut length = 0;
    for line in lines {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut request = Vec::new();
    reader.take(length).read_to_end(&mut request).unwrap();
    // A resource read can close the connection after the headers.
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    request
}

#[test]
fn the_profile_reports_requested_reads_even_when_the_grant_exchange_fails() {
    for json in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let binary = std::thread::spawn(move || {
            let mut command = cli();
            command.args([
                "lifecycle",
                &format!("{root}/as"),
                "--allow-loopback-http",
                "--access",
                "read",
                "--resource",
                &format!("{root}/files"),
            ]);
            if json {
                command.arg("--json");
            }
            command.output().unwrap()
        });
        let mut requests = 0;
        let output = serve_while_running(&listener, binary, |stream| {
            requests += 1;
            let _ = answer_request(stream, "POST /as", "503 Service Unavailable", "");
        });
        assert_eq!(requests, 1);
        assert_eq!(output.status.code(), Some(1));
        if json {
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["profile"]["resource"], true);
            let grant = &report["findings"][0];
            assert_eq!(grant["id"], "grant-request");
            assert_eq!(grant["outcome"], "failed");
            assert!(
                grant["detail"]
                    .as_str()
                    .unwrap()
                    .contains("rejected the grant response")
            );
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("resource read requested"), "{text}");
            assert!(text.contains("SKIP  resource-access"));
            assert!(text.contains("rejected the grant response"));
        }
    }
}

#[test]
fn analyze_accepts_no_endpoint_or_network_or_lifecycle_option() {
    refuse_unrelated_options("analyze");
}

#[test]
fn c1_accepts_no_endpoint_or_network_or_lifecycle_option() {
    refuse_unrelated_options("c1");
}

#[test]
fn c2_accepts_no_endpoint_or_network_or_lifecycle_option() {
    refuse_unrelated_options("c2");
}

fn refuse_unrelated_options(profile: &str) {
    for args in [
        vec!["https://as.example/PRIVATE_SENTINEL"],
        vec!["PRIVATE_SENTINEL.json"],
        vec!["--allow-loopback-http"],
        vec!["--access=PRIVATE_SENTINEL"],
        vec!["--wait", "120"],
        vec!["--alg", "PS256"],
        vec!["--proof", "httpsig"],
        vec!["--rotate-key"],
        vec!["--resource", "https://rs.example/PRIVATE_SENTINEL"],
    ] {
        let output = cli().args([profile, "--json"]).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty(), "a usage error printed a report");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(&format!("{profile} runs locally and accepts only --json")));
        if profile == "analyze" {
            assert!(error.contains("standard input"));
            assert!(error.contains("analyze < import.json"));
        } else {
            assert!(!error.contains("import.json"));
        }
        assert!(!error.contains("PRIVATE_SENTINEL"));
    }
}

#[test]
fn c1_reports_both_outcomes_for_both_roles() {
    check_local_profile("c1", &["c1"], "appendix-C.1");
}

#[test]
fn c2_reports_each_start_and_outcome_for_both_roles() {
    check_local_profile("c2", &["c2-user_code", "c2-user_code_uri"], "appendix-C.2");
}

fn check_local_profile(command: &str, prefixes: &[&str], appendix: &str) {
    use std::fmt::Write as _;

    let output = cli().args([command, "--json"]).output().unwrap();
    assert!(output.stderr.is_empty(), "unexpected diagnostic");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "gnap-conformance/1");
    assert_eq!(report["command"], command);
    assert_eq!(report["target"], "local-sdk-in-memory");
    assert!(report.get("profile").is_none());
    let scope = report["scope"].as_str().unwrap();
    assert!(scope.contains("No browser, network, independent peer"));
    let findings = report["findings"].as_array().unwrap();
    let count = prefixes.len() * 36;
    assert_eq!(findings.len(), count);
    // Exact size plus every distinct expected ID rules out duplication,
    // substitution, missing results, and vacuous success.
    for prefix in prefixes {
        for case in ["allow", "deny"] {
            for role in ["as", "client"] {
                for feature in [
                    "start", "finish", "sha256", "httpsig", "jwk", "ps256", "opaque", "id-token",
                    "decision",
                ] {
                    let id = format!("{prefix}-{case}-{role}-{feature}");
                    let finding = findings
                        .iter()
                        .find(|f| f["id"] == id)
                        .unwrap_or_else(|| panic!("missing check {id}"));
                    assert_eq!(finding["outcome"], "passed", "{id}");
                    let clause = match (feature, case) {
                        ("decision", "allow") => "section-3.2.1",
                        ("decision", "deny") => "section-3.6",
                        _ => appendix,
                    };
                    assert_eq!(
                        finding["reference"],
                        format!("https://www.rfc-editor.org/rfc/rfc9635.html#{clause}"),
                        "{id}"
                    );
                    let detail = finding["detail"].as_str().unwrap();
                    assert!(!detail.is_empty(), "{id}");
                    if role == "client" && feature == "start" {
                        assert!(detail.contains("without extra fields"), "{id}: {detail}");
                    }
                    if command == "c2" {
                        assert!(!detail.contains("redirect"), "{id}: {detail}");
                        if feature == "finish" {
                            assert!(detail.contains("push"), "{id}: {detail}");
                            if role == "as" {
                                assert!(
                                    detail.contains("only the hash and the interaction reference"),
                                    "{id}: {detail}"
                                );
                            }
                        }
                    }
                    assert_eq!(finding.as_object().unwrap().len(), 4);
                }
            }
        }
    }
    assert_eq!(
        report["summary"],
        serde_json::json!({"passed":count,"failed":0,"inconclusive":0,"skipped":0,"not_applicable":0})
    );
    assert_eq!(output.status.code(), Some(0));
    // Compare fresh runs in both formats. No per-run credentials or identity
    // values belong in a finding or in the target.
    let text = cli().arg(command).output().unwrap();
    assert_eq!(text.status.code(), Some(0));
    assert!(text.stderr.is_empty(), "unexpected diagnostic");
    let text = String::from_utf8(text.stdout).unwrap();
    let mut expected = format!("{command} local-sdk-in-memory — {scope}\n\n");
    for finding in findings {
        writeln!(
            expected,
            "PASS  {}\n      {}\n      {}",
            finding["id"].as_str().unwrap(),
            finding["detail"].as_str().unwrap(),
            finding["reference"].as_str().unwrap()
        )
        .unwrap();
    }
    writeln!(
        expected,
        "\n{count} passed, 0 failed, 0 inconclusive, 0 skipped, 0 not applicable"
    )
    .unwrap();
    assert!(text == expected, "text and JSON reports differ");
    for stream in [&text, &String::from_utf8(output.stdout).unwrap()] {
        for private in [
            "https://client.example",
            "https://as.example",
            "second-issuer.example",
            "eyJ",
            "GNAP ",
            "interact_ref",
            "PRIVATE KEY",
        ] {
            assert!(!stream.contains(private), "{private}");
        }
    }
}
