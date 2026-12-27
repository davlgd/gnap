//! Compare the installed reader, the HTTP route and the library on the same bytes.
//! The standalone workbench has no dependency on an installed executable.

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use gnap_conformance::{Import, MAX_MESSAGE, MAX_UPLOAD, analyze};
use gnap_conformance_web::app;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Output, Stdio};
use tower::ServiceExt;

fn installed(input: &[u8], code: i32) -> Output {
    let path = std::env::var_os("GNAP_CONFORMANCE_BIN").expect("set GNAP_CONFORMANCE_BIN");
    let mut child = Command::new(path)
        .args(["analyze", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(code));
    for stream in [&output.stdout, &output.stderr] {
        assert!(!std::str::from_utf8(stream).unwrap().contains("synthetic-"));
    }
    output
}

async fn route(input: &[u8], status: StatusCode) -> Vec<u8> {
    let request = Request::post("/api/analyze")
        .header("content-type", "application/json")
        .body(Body::from(input.to_vec()))
        .unwrap();
    let response = app().oneshot(request).await.unwrap();
    assert_eq!(response.status(), status);
    to_bytes(response.into_body(), MAX_UPLOAD)
        .await
        .unwrap()
        .to_vec()
}

// Each observer takes its own timestamp. Keep all other fields, including
// the order of the checks and the advice for a failed check.
fn stable(mut report: Value) -> Value {
    assert!(
        report["observation"]["observed_at_unix_seconds_utc"]
            .take()
            .is_u64()
    );
    report
}

async fn compare(input: &[u8], code: i32, id: &str, status: &str) -> Value {
    let import = serde_json::from_slice::<Import>(input).unwrap();
    let report = analyze(&import).unwrap();
    let expected = stable(serde_json::to_value(report).unwrap());
    let checks = expected["checks"].as_array().unwrap();
    let check = checks.iter().find(|c| c["id"] == id).unwrap();
    assert_eq!(check["status"], status, "{id}");
    let http = route(input, StatusCode::OK).await;
    let cli = installed(input, code);
    assert!(
        cli.stderr.is_empty(),
        "an import report must leave stderr empty"
    );
    for bytes in [&http, &cli.stdout] {
        assert_eq!(stable(serde_json::from_slice(bytes).unwrap()), expected);
    }
    expected
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn the_reader_and_route_share_the_import_decoder() {
    let object = br#"{"kind":"grant_response","body":"{}"}"#;
    let control = compare(object, 0, "message-shape", "pass").await;
    // Serde also decodes this positional input. Guard against a different
    // CLI parser without making it the format we ask callers to write.
    let positional = br#"["grant_response","{}",null,null,null,null,null]"#;
    assert_eq!(
        compare(positional, 0, "message-shape", "pass").await,
        control
    );

    for invalid in [
        b"[]".as_slice(),
        br#"["grant_response",{},null,null,null,null,null]"#,
    ] {
        assert!(serde_json::from_slice::<Import>(invalid).is_err());
        route(invalid, StatusCode::BAD_REQUEST).await;
        let cli = installed(invalid, 2);
        assert!(
            cli.stdout.is_empty(),
            "a refused import must leave stdout empty"
        );
        assert!(
            std::str::from_utf8(&cli.stderr)
                .unwrap()
                .contains("invalid import envelope")
        );
    }
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn compare_partial_approval_and_unrequested_label() {
    let id = "token-exchange-label-correspondence";
    compare(
        include_bytes!("../fixtures/token-exchange.json"),
        0,
        id,
        "pass",
    )
    .await;
    compare(
        include_bytes!("../fixtures/invalid-token-exchange.json"),
        1,
        id,
        "fail",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn a_matching_digest_cannot_settle_an_undecided_body() {
    for (kind, body, id) in [
        (
            "rs_discovery",
            r#"{"extension":1e309}"#,
            "rs-message-json-object",
        ),
        (
            "grant_request",
            r#"{"client":"example","extra":{"n":1,"n":2}}"#,
            "message-shape",
        ),
        (
            "grant_response",
            r#"{"extra":[{"n":1,"n":2}]}"#,
            "message-shape",
        ),
        (
            "continue_request",
            r#"{"extra":{"n":1,"\u006e":2}}"#,
            "message-shape",
        ),
        (
            "grant_response",
            r#"{"error":{"code":"invalid_request","extra":1e309}}"#,
            "message-shape",
        ),
    ] {
        let digest =
            gnap_crypto::content_digest(body.as_bytes(), gnap_crypto::DigestAlgorithm::Sha256);
        let input = json!({"kind":kind,"body":body,"content_digest":digest});
        let bytes = serde_json::to_vec(&input).unwrap();
        let report = analyze(&serde_json::from_slice(&bytes).unwrap()).unwrap();
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "content-digest" && c.status == gnap_conformance::Status::Pass)
        );
        compare(&bytes, 2, id, "not_tested").await;
    }
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn compare_missing_empty_and_ordered_repeated_headers() {
    let mut input = json!({"kind":"grant_response","body":"{}"});
    let id = "response-no-store";
    compare(&serde_json::to_vec(&input).unwrap(), 0, id, "not_tested").await;
    input["headers"] = json!([]);
    compare(&serde_json::to_vec(&input).unwrap(), 1, id, "fail").await;
    // Repeated fields combine in order. The middle directive is quoted
    // until we move it outside the quoted value.
    input["headers"] = json!([
        ["Cache-Control", "x=\"synthetic-first"],
        ["Cache-Control", "no-store"],
        ["Cache-Control", "last\""]
    ]);
    compare(&serde_json::to_vec(&input).unwrap(), 1, id, "fail").await;
    input["headers"].as_array_mut().unwrap().swap(1, 2);
    compare(&serde_json::to_vec(&input).unwrap(), 0, id, "pass").await;
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn compare_exact_body_bytes_and_both_limits() {
    let mut body = "{\r\n  \"extra\": \"synthetic-é\"\r\n}".to_owned();
    body.push_str(&" ".repeat(MAX_MESSAGE - body.len()));
    let digest = gnap_crypto::content_digest(body.as_bytes(), gnap_crypto::DigestAlgorithm::Sha256);
    let envelope = |body: &str| {
        serde_json::to_vec(&json!({
            "kind":"grant_response", "body":body, "content_digest":digest
        }))
        .unwrap()
    };
    let mut exact = envelope(&body);
    assert!(exact.len() < MAX_UPLOAD);
    exact.resize(MAX_UPLOAD, b' ');
    compare(&exact, 0, "content-digest", "pass").await;
    compare(
        &envelope(&body.replace("\r\n", "\n")),
        1,
        "content-digest",
        "fail",
    )
    .await;

    // The host bounds the envelope. The library bounds the decoded body.
    exact.push(b' ');
    let over_body = envelope(&(body + " "));
    assert!(over_body.len() < MAX_UPLOAD);
    assert!(analyze(&serde_json::from_slice(&over_body).unwrap()).is_err());
    for (input, status, reason) in [
        (exact, StatusCode::PAYLOAD_TOO_LARGE, "envelope exceeds"),
        (over_body, StatusCode::BAD_REQUEST, "Message exceeds"),
    ] {
        route(&input, status).await;
        let cli = installed(&input, 2);
        assert!(
            cli.stdout.is_empty(),
            "a refused import must leave stdout empty"
        );
        assert!(std::str::from_utf8(&cli.stderr).unwrap().contains(reason));
    }
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn compare_user_code_uri_shapes() {
    let uri = "https://as.example/private-marker";
    for (field, code) in [
        (None, 0),
        (Some(json!({"code":"private-code","uri":uri})), 0),
        (Some(Value::Null), 1),
        (Some(json!(uri)), 1),
        (Some(json!(["private-code", uri])), 1),
        (Some(json!({"uri":uri})), 1),
        (Some(json!({"code":42,"uri":uri})), 1),
    ] {
        let mut reply = json!({"interact":{}});
        if let Some(value) = field {
            reply["interact"]["user_code_uri"] = value;
        }
        let input = json!({"kind":"grant_response","body":reply.to_string()});
        let bytes = serde_json::to_vec(&input).unwrap();
        let status = if code == 0 { "pass" } else { "fail" };
        let result = compare(&bytes, code, "message-shape", status).await;
        assert!(!result.to_string().contains("private-"));
        if code == 1 {
            let checks = result["checks"].as_array().unwrap();
            let shape = checks.iter().find(|c| c["id"] == "message-shape").unwrap();
            assert!(
                shape["detail"]
                    .as_str()
                    .unwrap()
                    .contains("interact.user_code_uri")
            );
            assert!(
                shape["remediation"]
                    .as_str()
                    .unwrap()
                    .contains("object with code and uri")
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires GNAP_CONFORMANCE_BIN from the installed CLI check"]
async fn compare_management_shape_and_validation() {
    let uri = "https://as.example/private-marker";
    let issued = "issued-token-constraints";
    let with_flags =
        |flags: Value| Some(json!({"uri":uri,"access_token":{"value":"different","flags":flags}}));
    let array = Some("array of strings");
    for multiple in [false, true] {
        for (manage, id, remedy) in [
            (None, issued, None),
            (Some(json!(uri)), "message-shape", Some("distinct")),
            (Some(Value::Null), "message-shape", Some("distinct")),
            (
                Some(json!([uri,{"value":"different"}])),
                "message-shape",
                Some("distinct"),
            ),
            (with_flags(json!(["durable"])), issued, None),
            (with_flags(json!("durable")), "message-shape", array),
            (with_flags(Value::Null), "message-shape", array),
            (
                with_flags(json!(["private-flag", 42])),
                "message-shape",
                array,
            ),
            (
                with_flags(json!(["durable", "durable"])),
                "message-shape",
                Some("each flag only once"),
            ),
            (
                Some(json!({"uri":uri,"access_token":{"value":"different"}})),
                issued,
                None,
            ),
            (
                Some(json!({"uri":uri,"access_token":{"value":"private-token"}})),
                issued,
                Some("distinct"),
            ),
        ] {
            let mut last = json!({"value":"private-token","access":["read"]});
            if let Some(value) = manage {
                last["manage"] = value;
            }
            let tokens = if multiple {
                last["label"] = json!("two");
                json!([{"label":"one","value":"first","access":["read"]}, last])
            } else {
                last
            };
            let body = json!({"access_token":tokens}).to_string();
            let envelope = json!({"kind":"grant_response","body":body});
            let input = serde_json::to_vec(&envelope).unwrap();
            let (code, status) = if remedy.is_some() {
                (1, "fail")
            } else {
                (0, "pass")
            };
            let result = compare(&input, code, id, status).await;
            assert!(!result.to_string().contains("private-"));
            if let Some(hint) = remedy {
                let checks = result["checks"].as_array().unwrap();
                let failed = checks.iter().find(|c| c["id"] == id).unwrap();
                let advice = failed["remediation"].as_str().unwrap();
                assert!(advice.contains(hint));
                // Longer advice stays in the report but disappears beside Analyze.
                assert!(advice.encode_utf16().count() <= 110, "{advice}");
            }
        }
    }
}
