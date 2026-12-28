//! Run the offline command with synthetic captures and inspect both streams.

use gnap_conformance::{MAX_MESSAGE, MAX_UPLOAD};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn analyze(input: &[u8], json: bool, code: i32) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gnap-conformance"));
    command.arg("analyze");
    if json {
        command.arg("--json");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    for stream in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(stream).unwrap();
        assert!(!text.contains("SYNTHETIC") && !text.contains('\u{1b}'));
    }
    assert_eq!(output.status.code(), Some(code));
    output
}

fn report(input: &[u8], code: i32) -> Value {
    let result = analyze(input, true, code);
    assert!(
        result.stderr.is_empty(),
        "an import report must leave stderr empty"
    );
    let wire: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(wire["schema_version"], 1);
    assert_eq!(wire["observation"]["source"], "import");
    assert_eq!(
        wire["observation"]["harness_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(wire["certification"], false);
    assert!(wire.get("schema").is_none() && wire.get("findings").is_none());
    wire
}

fn status<'a>(wire: &'a Value, id: &str) -> &'a str {
    let checks = wire["checks"].as_array().unwrap();
    let mut matching = checks.iter().filter(|c| c["id"] == id);
    let check = matching
        .next()
        .unwrap_or_else(|| panic!("missing check {id}"));
    assert!(matching.next().is_none(), "duplicate check {id}");
    check["status"].as_str().unwrap()
}

fn refused(input: &[u8], reason: &str) {
    for json in [true, false] {
        let result = analyze(input, json, 2);
        assert!(
            result.stdout.is_empty(),
            "a refused import must leave stdout empty"
        );
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(
            diagnostic.contains(reason),
            "expected {reason:?} in {diagnostic:?}"
        );
    }
}

#[test]
fn count_envelope_bytes_including_the_final_newline() {
    let mut envelope = br#"  {"kind":"grant_response","body":"{}"}"#.to_vec();
    assert_eq!(MAX_UPLOAD, 65_536);
    envelope.resize(MAX_UPLOAD, b' ');
    assert_eq!(status(&report(&envelope, 0), "message-shape"), "pass");
    envelope.push(b'\n');
    refused(&envelope, "envelope exceeds 65536 bytes");
}

#[test]
fn count_body_bytes_after_unescaping_and_before_parsing() {
    let mut body = r#"{"extra":"é"}"#.to_string();
    assert_eq!(MAX_MESSAGE, 32_768);
    body.push_str(&" ".repeat(MAX_MESSAGE - body.len()));
    let envelope =
        |body: &str| serde_json::to_vec(&json!({"kind":"grant_response", "body":body})).unwrap();
    assert_eq!(
        status(&report(&envelope(&body), 0), "message-shape"),
        "pass"
    );
    body.push(' ');
    assert!(body.chars().count() <= MAX_MESSAGE && envelope(&body).len() < MAX_UPLOAD);
    refused(&envelope(&body), "Message exceeds 32768 UTF-8 bytes");

    // At the limit the malformed body yields a shape report. One byte
    // more must give the size diagnostic before we try to parse it.
    body.replace_range(..1, "[");
    body.pop();
    assert_eq!(body.len(), MAX_MESSAGE);
    assert_eq!(
        status(&report(&envelope(&body), 1), "message-shape"),
        "fail"
    );
    body.push(' ');
    refused(&envelope(&body), "Message exceeds 32768 UTF-8 bytes");
}

#[test]
fn invalid_envelopes_have_no_report_or_parser_diagnostics() {
    for input in [
        b"".as_slice(),
        b"{\xff}",
        br#"{"kind":"SYNTHETIC","body":"{}"}"#,
        b"[]",
        br#"["grant_response",{},null,null,null,null,null]"#,
        br#"{"kind":"grant_response","body":{}}"#,
        br#"{"kind":"grant_response","body":"{}","body":"SYNTHETIC"}"#,
        br#"{"kind":"grant_response","body":"{}","SYNTHETIC":1}"#,
        br#"{"kind":"grant_response","body":"{}","header":[]}"#,
        br#"{"kind":"grant_response","body":"{}","headers":{"X":"SYNTHETIC"}}"#,
        br#"{"kind":"grant_response","body":"{}"} {}"#,
    ] {
        refused(
            input,
            "invalid import envelope. Use a known kind and a body string.",
        );
    }
    for input in [
        br#"{"kind":"rs_error_response","body":"{}","http_status":"400"}"#.as_slice(),
        br#"{"kind":"rs_error_response","body":"{}","http_status":65536}"#,
        br#"{"kind":"rs_error_response","body":"{}","http_status":-1}"#,
    ] {
        refused(
            input,
            "For rs_error_response, put http_status inside rs_context.",
        );
    }
    for input in [
        br#"{"kind":"rs_error_response","body":"{}","rs_context":{"http_status":65536}}"#
            .as_slice(),
        br#"{"kind":"rs_error_response","body":"{}","rs_context":{"http_status":-1}}"#,
        br#"{"kind":"rs_error_response","body":"{}","rs_context":{"http_status":"400"}}"#,
        br#"{"kind":"as_discovery","body":"{}","http_status":"400"}"#,
    ] {
        refused(
            input,
            "Write http_status as an integer from 100 through 599, without quotes.",
        );
    }
    refused(
        br#"{"kind":"introspection_response","body":"{}","rs_context":{"token_binding":"Bound"}}"#,
        r#"Set token_binding to "bound" or "bearer" in lowercase."#,
    );
    for input in [
        br#"{"kind":"introspection_response","body":"{\"active\":false}","token_binding":"bound"}"#
            .as_slice(),
        br#"{"kind":"rs_discovery","body":"{}","grant_request_endpoint":"https://as.example/gnap"}"#,
        br#"{"kind":"rs_discovery","body":"{}","discovery_url":"https://as.example/rs"}"#,
    ] {
        refused(
            input,
            "Put grant_request_endpoint, discovery_url and token_binding inside rs_context.",
        );
    }
    let typo = br#"{"kind":"grant_response","body":"{}","header":[]}"#;
    for hint in [
        "headers as an array of [name, value] pairs",
        "content_digest as a string",
        "top-level queried_endpoint and http_status only for as_discovery",
        "Use rs_context only for rs_discovery, introspection_response or rs_error_response.",
        "unknown or repeated fields",
    ] {
        refused(typo, hint);
    }
    let input = br#"{"kind":"grant_response","body":"{}","queried_endpoint":"SYNTHETIC"}"#;
    refused(input, "only supported for kind as_discovery");
}

#[test]
fn help_lists_the_analyze_kinds_and_their_context_fields() {
    let help = Command::new(env!("CARGO_BIN_EXE_gnap-conformance"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    let (_, kinds) = text
        .split_once("Kinds without extra context fields:")
        .expect("missing kind list");
    let (list, _) = kinds.split_once("For token_exchange,").unwrap();
    let names: Vec<_> = list
        .split_whitespace()
        .map(|name| name.trim_end_matches(','))
        .collect();
    assert_eq!(
        names,
        [
            "grant_request",
            "grant_response",
            "continue_request",
            "introspection_request",
            "resource_registration_request",
            "resource_registration_response",
            "derivation_request",
            "derivation_response",
            "token_exchange",
        ]
    );
    assert!(
        kinds.contains(
            "Only as_discovery accepts queried_endpoint and http_status at the top level."
        )
    );
    let (_, fields) = kinds
        .split_once("Only these kinds accept an optional rs_context object:")
        .expect("missing rs_context fields");
    for (kind, allowed) in [
        (
            "rs_discovery",
            "grant_request_endpoint, discovery_url or both",
        ),
        (
            "introspection_response",
            r#"token_binding ("bound" or "bearer")"#,
        ),
        (
            "rs_error_response",
            "http_status (integer from 100 through 599)",
        ),
    ] {
        assert!(
            fields.lines().any(|line| line
                .trim_start()
                .strip_prefix(kind)
                .is_some_and(|rest| rest.trim() == allowed)),
            "wrong rs_context fields for {kind}"
        );
        let input = json!({"kind":kind, "body":"{}", "rs_context":{}});
        // The envelope is accepted. The empty message fails a check.
        assert_eq!(
            report(&serde_json::to_vec(&input).unwrap(), 1)["kind"],
            kind
        );
    }
    assert!(fields.contains(r#""rs_context":{"http_status":400}"#));
    assert!(
        fields
            .contains("For discover, probe and lifecycle, use an HTTPS URL for <grant-endpoint>.")
    );
    for kind in [
        "introspection_request",
        "resource_registration_request",
        "resource_registration_response",
        "derivation_request",
        "derivation_response",
    ] {
        let input = json!({"kind":kind, "body":"{}", "rs_context":{}});
        refused(
            &serde_json::to_vec(&input).unwrap(),
            "rs_context fields are not applicable to this message kind.",
        );
    }
}

#[test]
fn misplaced_context_points_to_the_fields_for_the_selected_kind() {
    let error = r#"{"error":"invalid_resource_server"}"#;
    for (kind, body, misplaced, hint) in [
        (
            "rs_error_response",
            error,
            json!({"token_binding":"bearer"}),
            "rs_context.http_status (100 through 599)",
        ),
        (
            "introspection_response",
            r#"{"active":false}"#,
            json!({"http_status":400}),
            "rs_context.token_binding",
        ),
        (
            "rs_discovery",
            "{}",
            json!({"http_status":400}),
            "rs_context.grant_request_endpoint and rs_context.discovery_url",
        ),
    ] {
        for input in [
            json!({"kind":kind,"body":body,"http_status":400}),
            // Field placement still depends on the selected kind when a value
            // also exceeds the limit for AS discovery.
            json!({"kind":kind,"body":body,"http_status":600}),
            json!({"kind":kind,"body":body,"http_status":400,"rs_context":{"http_status":600}}),
            json!({"kind":kind,"body":body,"queried_endpoint":"x".repeat(4097)}),
            json!({"kind":kind,"body":body,"rs_context":misplaced}),
        ] {
            refused(&serde_json::to_vec(&input).unwrap(), hint);
        }
    }
    refused(
        br#"{"kind":"as_discovery","body":"{}","rs_context":{"http_status":200}}"#,
        "queried_endpoint and http_status at the top level",
    );

    // Explain where the comparison belongs before checking its value.
    for input in [
        json!({"kind":"as_discovery","body":"{}","http_status":600,"rs_context":{"http_status":200}}),
        json!({"kind":"as_discovery","body":"{}","queried_endpoint":"x".repeat(4097),"rs_context":{}}),
    ] {
        refused(&serde_json::to_vec(&input).unwrap(), "omit rs_context");
    }

    // The status is already in the right place. Drop only the extra field.
    let mut input = json!({
        "kind":"rs_error_response", "body":error,
        "rs_context":{"http_status":400, "token_binding":"bound"}
    });
    refused(
        &serde_json::to_vec(&input).unwrap(),
        "remove all context fields except the optional rs_context.http_status",
    );
    input["rs_context"]
        .as_object_mut()
        .unwrap()
        .remove("token_binding");
    let wire = report(&serde_json::to_vec(&input).unwrap(), 0);
    assert_eq!(status(&wire, "rs-error-http-status"), "pass");
}

#[test]
fn captured_status_limits_are_inclusive_before_profile_checks() {
    let discovery = r#"{"grant_request_endpoint":"https://as.example/gnap"}"#;
    let error = r#"{"error":"invalid_resource_server"}"#;
    for http in [99, 100, 599, 600] {
        for (input, check, advice) in [
            (
                json!({"kind":"as_discovery","body":discovery,"http_status":http}),
                "discovery-http-200",
                "http_status to 100 through 599",
            ),
            (
                json!({"kind":"rs_error_response","body":error,"rs_context":{"http_status":http}}),
                "rs-error-http-status",
                "100 through 599 for rs_context.http_status",
            ),
        ] {
            let bytes = serde_json::to_vec(&input).unwrap();
            if matches!(http, 100 | 599) {
                // Both are valid captures. Neither matches the expected 200 or 400.
                assert_eq!(status(&report(&bytes, 1), check), "fail");
            } else {
                refused(&bytes, advice);
            }
        }
    }
}

#[test]
fn as_discovery_counts_the_queried_endpoint_in_utf8_bytes() {
    let body = r#"{"grant_request_endpoint":"https://as.example/gnap"}"#;
    let input = |url: &str| {
        let envelope = json!({"kind":"as_discovery","body":body,"queried_endpoint":url});
        serde_json::to_vec(&envelope).unwrap()
    };
    let limit = "é".repeat(2048);
    // The comparison runs at the limit, but the strings differ.
    let wire = report(&input(&limit), 1);
    assert_eq!(status(&wire, "discovery-endpoint-match"), "fail");
    refused(
        &input(&format!("{limit}x")),
        "limit queried_endpoint to 4096 UTF-8 bytes",
    );
}

#[test]
fn rs_context_urls_are_limited_in_utf8_bytes() {
    let body = r#"{"grant_request_endpoint":"https://as.example/gnap"}"#;
    let limit = "é".repeat(2048);
    for (field, check) in [
        ("grant_request_endpoint", "rs-discovery-grant-identity"),
        ("discovery_url", "rs-discovery-declared-location"),
    ] {
        let input = |url: &str| {
            let envelope = json!({"kind":"rs_discovery","body":body,"rs_context":{(field):url}});
            serde_json::to_vec(&envelope).unwrap()
        };
        for value in ["x", limit.as_str()] {
            assert_eq!(status(&report(&input(value), 1), check), "fail");
        }
        for value in ["", &format!("{limit}x")] {
            refused(&input(value), "1 through 4096 UTF-8 bytes");
        }
    }
}

#[test]
fn a_reader_limit_can_fail_the_shape_of_valid_json() {
    for (kind, fields) in [
        ("grant_request", r#""client":"example-client","#),
        ("grant_response", ""),
        ("continue_request", ""),
    ] {
        let input = |number: &str| {
            let body = format!(r#"{{{fields}"extra":{number}}}"#);
            serde_json::to_vec(&json!({"kind":kind, "body":body})).unwrap()
        };
        assert_eq!(status(&report(&input("1e300"), 0), "message-shape"), "pass");
        let wire = report(&input("1e309"), 1);
        assert_eq!(status(&wire, "message-shape"), "fail");
        let checks = wire["checks"].as_array().unwrap();
        let shape = checks.iter().find(|c| c["id"] == "message-shape").unwrap();
        assert!(
            shape["remediation"]
                .as_str()
                .unwrap()
                .contains("number range")
        );
    }
}

#[test]
fn rs_error_status_and_code_are_independent() {
    // Both representations in RFC 9767 section 3.5. All inputs are synthetic.
    for (http, code, registry, status_check, exit) in [
        (400, "invalid_resource_server", "pass", "pass", 0),
        (400, "invalid_client", "not_tested", "pass", 2),
        (400, "x", "not_tested", "pass", 2),
        (400, "", "not_tested", "pass", 1),
        (401, "invalid_resource_server", "pass", "fail", 1),
        (401, "invalid_client", "not_tested", "fail", 1),
    ] {
        for error in [json!(code), json!({"code":code})] {
            let input = json!({
                "kind": "rs_error_response",
                "body": json!({"error":error}).to_string(),
                "rs_context": {"http_status":http}
            });
            let wire = report(&serde_json::to_vec(&input).unwrap(), exit);
            assert_eq!(wire["kind"], "rs_error_response");
            assert_eq!(wire["profile"], "gnap-rs-error-import-v1");
            let shape = if code.is_empty() { "fail" } else { "pass" };
            assert_eq!(status(&wire, "rs-error-shape"), shape, "{error}");
            assert_eq!(status(&wire, "rs-error-code"), registry);
            assert_eq!(status(&wire, "rs-error-http-status"), status_check);
            let failures: Vec<_> = wire["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["status"] == "fail")
                .map(|check| check["id"].as_str().unwrap())
                .collect();
            if code.is_empty() {
                assert_eq!(failures, ["rs-error-shape"], "{error}");
            } else if http == 400 {
                assert!(failures.is_empty(), "unexpected failure for HTTP 400");
            } else {
                assert_eq!(failures, ["rs-error-http-status"]);
            }
        }
    }
}

#[test]
fn discovery_skips_the_digest_and_a_token_pair_rejects_http_context() {
    let input = json!({
        "kind":"as_discovery",
        "body":r#"{"grant_request_endpoint":"https://as.example/gnap"}"#,
        "content_digest":"SYNTHETIC"
    });
    let bytes = serde_json::to_vec(&input).unwrap();
    let wire = report(&bytes, 0);
    assert_eq!(status(&wire, "discovery-endpoint"), "pass");
    assert!(
        wire["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != "content-digest")
    );
    let text = analyze(&bytes, false, 0);
    assert!(
        text.stderr.is_empty(),
        "an import report must leave stderr empty"
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("pass  discovery-endpoint\n"));
    assert!(!text.contains("content-digest"));

    let pair = json!({"kind":"token_exchange","body":r#"{"request":{},"response":{}}"#});
    let valid = report(&serde_json::to_vec(&pair).unwrap(), 0);
    assert_eq!(status(&valid, "token-exchange-pair"), "pass");
    for (field, value) in [("headers", json!({})), ("content_digest", json!([]))] {
        let mut input = pair.clone();
        input[field] = value;
        let bytes = serde_json::to_vec(&input).unwrap();
        refused(&bytes, "invalid import envelope.");
        refused(
            &bytes,
            "For token_exchange, omit headers and content_digest.",
        );
    }
    for (field, value) in [
        ("headers", json!([])),
        ("content_digest", json!("SYNTHETIC")),
        ("content_digest", json!("x".repeat(4097))),
        ("headers", json!(vec![["X-Test", "value"]; 65])),
    ] {
        let mut input = pair.clone();
        input[field] = value;
        let bytes = serde_json::to_vec(&input).unwrap();
        refused(&bytes, "invalid import. A token_exchange import is a pair");
        refused(&bytes, "omit headers and content_digest");
        input["body"] = json!(" ".repeat(MAX_MESSAGE + 1));
        refused(
            &serde_json::to_vec(&input).unwrap(),
            "Message exceeds 32768 UTF-8 bytes",
        );
    }

    for (field, value, reason) in [
        (
            "content_digest",
            json!("x".repeat(4097)),
            "Content-Digest exceeds 4096 bytes",
        ),
        (
            "headers",
            json!(vec![["X-Test", "value"]; 65]),
            "At most 64 headers",
        ),
    ] {
        let mut single = json!({"kind":"as_discovery","body":"{}"});
        single[field] = value;
        refused(&serde_json::to_vec(&single).unwrap(), reason);
    }
}

#[test]
fn malformed_message_fails_a_check_and_unobserved_grant_stays_untested() {
    let input = br#"{"kind":"grant_response","body":"{SYNTHETIC\u001b"}"#;
    let wire = report(input, 1);
    assert_eq!(status(&wire, "message-shape"), "fail");
    assert_eq!(status(&wire, "grant-lifecycle"), "not_tested");
    let result = analyze(input, false, 1);
    assert!(
        result.stderr.is_empty(),
        "an import report must leave stderr empty"
    );
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("fail  message-shape"));
    assert!(text.contains("Check the JSON syntax"));
    assert!(text.contains("not_tested  grant-lifecycle"));
    assert!(text.contains("One message cannot establish consent"));
}

#[test]
fn repeated_names_leave_the_shape_undecided_without_hiding_a_header_failure() {
    let mut input = json!({
        "kind":"grant_response",
        "body":r#"{"extension":{"SYNTHETIC":1,"SYNTHETIC":2}}"#,
        "headers":[["Cache-Control","no-store"]]
    });
    let bytes = serde_json::to_vec(&input).unwrap();
    let wire = report(&bytes, 2);
    assert_eq!(status(&wire, "message-shape"), "not_tested");
    assert_eq!(status(&wire, "response-no-store"), "pass");
    let plain = analyze(&bytes, false, 2);
    let text = std::str::from_utf8(&plain.stdout).unwrap();
    assert!(text.contains("not_tested (undecided)  message-shape"));
    assert!(text.contains("Repeated member names"));

    input["headers"] = json!([]);
    let wire = report(&serde_json::to_vec(&input).unwrap(), 1);
    assert_eq!(status(&wire, "message-shape"), "not_tested");
    assert_eq!(status(&wire, "response-no-store"), "fail");

    input["headers"] = Value::Null;
    input["body"] = json!(r#"{"extension":[{"n":1},{"n":2}]}"#);
    let wire = report(&serde_json::to_vec(&input).unwrap(), 0);
    assert_eq!(status(&wire, "message-shape"), "pass");
}

#[test]
fn an_undecided_check_or_no_pass_gives_two_but_failure_has_priority() {
    let example = br#"{"kind":"continue_request","body":"{}"}"#;
    let wire = report(example, 0);
    assert_eq!(status(&wire, "message-shape"), "pass");
    assert_eq!(status(&wire, "request-proof"), "not_tested");
    let plain = analyze(example, false, 0);
    let text = std::str::from_utf8(&plain.stdout).unwrap();
    assert!(text.contains("not_tested  request-proof"));
    assert!(!text.contains("(undecided)"));

    let body = json!({
        "grant_request_endpoint":"https://as.example/gnap",
        "key_proofs_supported":["SYNTHETIC"]
    });
    for (http, code) in [(200, 2), (400, 1)] {
        let input = json!({"kind":"as_discovery","http_status":http,"body":body.to_string()});
        let bytes = serde_json::to_vec(&input).unwrap();
        let wire = report(&bytes, code);
        assert_eq!(status(&wire, "discovery-endpoint"), "pass");
        assert_eq!(status(&wire, "key_proofs_supported"), "not_tested");
        assert_eq!(
            status(&wire, "discovery-http-200"),
            if http == 200 { "pass" } else { "fail" }
        );
        let result = analyze(&bytes, false, code);
        assert!(
            result.stderr.is_empty(),
            "an import report must leave stderr empty"
        );
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains("not_tested (undecided)  key_proofs_supported"));
    }
    let input = br#"{"kind":"token_exchange","body":"{\"extra\":1e309}"}"#;
    let wire = report(input, 2);
    assert_eq!(status(&wire, "token-exchange-json-object"), "not_tested");
    assert!(
        wire["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["status"] == "not_tested")
    );
}

const IP_LITERAL_CASES: &[(&str, i32, &str)] = &[
    ("[2001:db8::1]:443", 0, "pass"),
    ("[v1.future]", 2, "not_tested"),
    ("[::1]:65536", 2, "not_tested"),
    ("[zz]", 1, "fail"),
    ("[::1", 1, "fail"),
    ("[::1]extra", 1, "fail"),
    ("[::1]:text", 1, "fail"),
    ("[v1.]", 1, "fail"),
    ("[v1.future]:text", 1, "fail"),
];

#[test]
fn both_discovery_imports_distinguish_malformed_and_unsupported_ip_literals() {
    for &(authority, code, expected) in IP_LITERAL_CASES {
        let body = json!({"grant_request_endpoint":format!("https://{authority}/gnap")});
        for (kind, id) in [
            ("as_discovery", "discovery-endpoint"),
            ("rs_discovery", "rs-discovery-grant-endpoint"),
        ] {
            let input = json!({"kind":kind, "body":body.to_string()});
            let wire = report(&serde_json::to_vec(&input).unwrap(), code);
            assert_eq!(status(&wire, id), expected, "{kind} {authority}");
        }
    }
}

#[test]
fn rs_discovery_checks_ip_literals_in_optional_endpoints_and_the_declared_location() {
    for (field, id) in [
        (
            "introspection_endpoint",
            "rs-discovery-introspection-endpoint",
        ),
        (
            "resource_registration_endpoint",
            "rs-discovery-registration-endpoint",
        ),
        ("discovery_url", "rs-discovery-declared-location"),
    ] {
        for &(authority, code, expected) in IP_LITERAL_CASES {
            let mut body = json!({"grant_request_endpoint":"https://[2001:db8::1]/gnap"});
            let mut context = json!({});
            if field == "discovery_url" {
                context[field] = json!(format!("https://{authority}/.well-known/gnap-as-rs"));
            } else {
                body[field] = json!(format!("https://{authority}/service"));
            }
            let input =
                json!({"kind":"rs_discovery", "body":body.to_string(), "rs_context":context});
            let wire = report(&serde_json::to_vec(&input).unwrap(), code);
            assert_eq!(status(&wire, id), expected, "{field} {authority}");
        }
    }
}

fn issuer_report(issuer: &str, code: i32) -> Value {
    let body = json!({"active":true, "access":[], "iss":issuer});
    let input = json!({"kind":"introspection_response", "body":body.to_string()});
    report(&serde_json::to_vec(&input).unwrap(), code)
}

#[test]
fn active_introspection_checks_ip_literals_in_the_issuer_url() {
    for &(authority, code, expected) in IP_LITERAL_CASES {
        let wire = issuer_report(&format!("https://{authority}/gnap"), code);
        assert_eq!(
            status(&wire, "introspection-active-issuer"),
            expected,
            "{authority}"
        );
    }
}

#[test]
fn issuer_userinfo_keeps_the_http_recipient_rule() {
    for issuer in ["https://@[::1]/gnap", "https://SYNTHETIC@[zz]/gnap"] {
        let wire = issuer_report(issuer, 1);
        let checks = wire["checks"].as_array().unwrap();
        let check = checks
            .iter()
            .find(|c| c["id"] == "introspection-active-issuer")
            .unwrap();
        assert_eq!(check["status"], "fail");
        assert_eq!(
            check["reference"],
            "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4"
        );
    }
}
