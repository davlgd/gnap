//! Exercise the public commands with the same response bytes as an import.
use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use gnap_conformance::{
    Import, MessageKind, Status, analyze,
    cli::{
        Outcome,
        Outcome::{Failed, Inconclusive, Passed, Skipped},
        Report, discover, probe,
    },
};

const ENDPOINT: &str = "https://as.example/gnap";

struct Local(&'static str, HttpResponse);

impl HttpTransport for Local {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        assert_eq!(request.url, ENDPOINT);
        assert_eq!(request.method, self.0);
        assert_eq!(
            request.body.as_deref(),
            (self.0 == "POST").then_some(b"{".as_slice())
        );
        Ok(self.1.clone())
    }
}

fn reply(method: &'static str, status: u16, body: &[u8]) -> Local {
    Local(
        method,
        HttpResponse {
            status,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: body.to_vec(),
        },
    )
}

fn expect(report: &Report, id: &str, outcome: Outcome) {
    let finding = report.findings.iter().find(|f| f.id == id).unwrap();
    assert_eq!(finding.outcome, outcome, "{id}");
    assert!(
        !serde_json::to_string(report)
            .unwrap()
            .contains("SYNTHETIC_REPLY")
    );
}

fn refusal(body: &[u8]) -> Report {
    probe(&reply("POST", 400, body), ENDPOINT, 1)
}

fn nested() -> String {
    format!("{}0{}", "[".repeat(130), "]".repeat(130))
}

const ERROR_ONLY: &str = "malformed-request-gnap-error-only";
const ERROR_JSON: &str = "error-response-json";
const CODE: &str = "known-error-code";

#[test]
fn ignored_error_extensions_do_not_change_the_refusal() {
    for value in ["42", "1e309", &nested()] {
        let body = format!(
            r#"{{"err\u006fr":{{"code":"invalid_request","marker":"SYNTHETIC_REPLY","custom":{value}}}}}"#
        );
        let report = refusal(body.as_bytes());
        for id in [ERROR_ONLY, ERROR_JSON, CODE] {
            expect(&report, id, Passed);
        }
        assert_eq!(report.exit_code(), 0);
    }
    let unknown = refusal(br#"{"error":{"code":"synthetic_unknown","custom":1e309}}"#);
    expect(&unknown, ERROR_ONLY, Passed);
    expect(&unknown, CODE, Inconclusive);
    assert_eq!(unknown.exit_code(), 2);
}

#[test]
fn a_continuation_can_accompany_an_error_but_not_null_or_success_fields() {
    let valid = refusal(br#"{"error":"invalid_request","continue":{"uri":"https://as.example/next","access_token":{"value":"SYNTHETIC_REPLY"}}}"#);
    expect(&valid, ERROR_ONLY, Passed);
    assert_eq!(valid.exit_code(), 0);

    for extra in [
        r#""continue":null"#,
        r#""cont\u0069nue":null"#,
        r#""access_token":null"#,
        r#""other":1"#,
    ] {
        let body = format!(r#"{{"error":"invalid_request",{extra}}}"#);
        let report = refusal(body.as_bytes());
        expect(&report, ERROR_ONLY, Failed);
        expect(&report, ERROR_JSON, Passed);
        expect(&report, CODE, Passed);
        assert_eq!(report.exit_code(), 1);
    }
}

#[test]
fn invalid_bytes_or_a_duplicate_error_cannot_pass_as_a_refusal() {
    for body in [
        b"{\"error\":{\"code\":\"invalid_request\",\"extra\":\"\xff\"}}".as_slice(),
        br#"{"error":{"code":"invalid_request","extra":]}"#,
        br#"{"error":"invalid_request","error":"invalid_request"}"#,
    ] {
        let report = refusal(body);
        expect(&report, ERROR_ONLY, Failed);
        expect(&report, ERROR_JSON, Failed);
        expect(&report, CODE, Skipped);
        assert_eq!(report.exit_code(), 1);
    }
}

fn expect_bad_refusal(body: &str) {
    let report = refusal(body.as_bytes());
    expect(&report, ERROR_ONLY, Failed);
    expect(&report, ERROR_JSON, Failed);
    expect(&report, CODE, Skipped);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn an_out_of_range_number_cannot_be_an_error_string() {
    for number in ["42", "1e309"] {
        for error in [
            number.to_owned(),
            format!(r#"{{"code":{number}}}"#),
            format!(r#"{{"code":"invalid_request","description":{number}}}"#),
        ] {
            expect_bad_refusal(&format!(r#"{{"error":{error}}}"#));
        }
    }
}

#[test]
fn a_reader_limit_in_the_continuation_cannot_hide_a_bad_error() {
    let offer = r#""continue":{"uri":"https://as.example/next","access_token":{"value":"SYNTHETIC_REPLY"},"custom":1e309}"#;
    for error in [
        r#""error":{"code":42}"#,
        r#""err\u006fr":{"c\u006fde":1e309}"#,
        r#""error":{"description":"SYNTHETIC_REPLY"}"#,
        r#""error":"invalid_request","error":"invalid_request""#,
    ] {
        expect_bad_refusal(&format!("{{{offer},{error}}}"));
        expect_bad_refusal(&format!("{{{error},{offer}}}"));
    }
}

#[test]
fn the_continuation_must_be_an_object_even_after_a_limit() {
    for number in ["42", "1e309"] {
        expect_bad_refusal(&format!(
            r#"{{"other":{number},"error":"invalid_request","continue":["https://as.example/next",{{"value":"token"}},5]}}"#
        ));
    }
}

#[test]
fn a_reader_limit_cannot_hide_a_malformed_continuation() {
    for offer in [
        "1e309",
        r#"{"uri":1e309,"access_token":{"value":"SYNTHETIC_REPLY"}}"#,
        r#"{"uri":"https://as.example/next","access_token":1e309}"#,
        r#"{"custom":1e309,"access_token":{"value":"SYNTHETIC_REPLY"}}"#,
        r#"{"custom":1e309,"uri":"https://as.example/next"}"#,
        r#"{"custom":1e309,"uri":"https://as.example/next","uri":"https://as.example/other","access_token":{"value":"token"}}"#,
        r#"{"custom":1e309,"uri":"https://as.example/next","access_token":["token"]}"#,
        r#"{"custom":1e309,"uri":"https://as.example/next","access_token":{"value":"token"},"wait":"5"}"#,
        r#"{"wait":1e309,"access_token":{"value":"SYNTHETIC_REPLY"}}"#,
    ] {
        expect_bad_refusal(&format!(
            r#"{{"error":"invalid_request","continue":{offer}}}"#
        ));
    }
}

#[test]
fn a_reader_limit_cannot_hide_an_invalid_continuation_token() {
    for fields in [
        r#""custom":1e309"#,
        r#""value":1e309"#,
        r#""value":"token","flags":[1e309]"#,
        r#""custom":1e309,"value":"bad space""#,
        r#""custom":1e309,"value":"one","value":"two""#,
        r#""custom":1e309,"value":"token","key":null"#,
        r#""custom":1e309,"value":"token","manage":null"#,
        r#""custom":1e309,"value":"token","flags":["bearer"]"#,
        r#""custom":1e309,"value":"token","flags":["durable","durable"]"#,
    ] {
        expect_bad_refusal(&format!(
            r#"{{"error":"invalid_request","continue":{{"uri":"https://as.example/next","access_token":{{{fields}}}}}}}"#
        ));
    }
}

#[test]
fn a_limit_alone_does_not_establish_a_bad_continuation() {
    let delay = "1".to_owned() + &"0".repeat(309);
    for fields in [
        format!(r#""wait":{delay},"access_token":{{"value":"SYNTHETIC_REPLY"}}"#),
        r#""access_token":{"value":"SYNTHETIC_REPLY","flags":["durable"],"custom":1e309}"#.into(),
        format!(
            r#""access_token":{{"value":"SYNTHETIC_REPLY","custom":{}}}"#,
            nested()
        ),
    ] {
        let body = format!(
            r#"{{"continue":{{"uri":"https://as.example/next",{fields}}},"error":{{"code":"invalid_request","ignored":1e309}}}}"#
        );
        let report = refusal(body.as_bytes());
        expect(&report, ERROR_ONLY, Inconclusive);
        expect(&report, ERROR_JSON, Inconclusive);
        expect(&report, CODE, Skipped);
        assert_eq!(report.exit_code(), 2);
    }
}

#[test]
fn retained_extensions_can_exceed_the_reader_but_other_failures_still_count() {
    let body = br#"{"error":"invalid_request","continue":{"uri":"https://as.example/next","access_token":{"value":"SYNTHETIC_REPLY"},"custom":1e309}}"#;
    let mut server = reply("POST", 400, body);
    let limited = probe(&server, ENDPOINT, 1);
    expect(&limited, ERROR_ONLY, Inconclusive);
    expect(&limited, ERROR_JSON, Inconclusive);
    expect(&limited, CODE, Skipped);
    assert_eq!(limited.exit_code(), 2);

    server.1.headers.remove(0);
    let missing_media = probe(&server, ENDPOINT, 1);
    expect(&missing_media, ERROR_ONLY, Inconclusive);
    expect(&missing_media, ERROR_JSON, Failed);
    assert_eq!(missing_media.exit_code(), 1);

    let forbidden = refusal(br#"{"error":"invalid_request","other":1e309}"#);
    expect(&forbidden, ERROR_ONLY, Failed);
    expect(&forbidden, ERROR_JSON, Inconclusive);
    assert_eq!(forbidden.exit_code(), 1);

    let missing = refusal(br#"{"other":1e309}"#);
    expect(&missing, ERROR_JSON, Failed);
    assert_eq!(missing.exit_code(), 1);
}

const OBJECT: &str = "discovery-json-object";

#[test]
fn discovery_distinguishes_reader_limits_from_http_failures() {
    for value in ["1e309", &nested()] {
        let body = format!(
            r#"{{"grant_request_endpoint":"{ENDPOINT}","marker":"SYNTHETIC_REPLY","ext":{value}}}"#
        );
        let mut server = reply("OPTIONS", 200, body.as_bytes());
        let report = discover(&server, ENDPOINT, 1);
        expect(&report, OBJECT, Inconclusive);
        expect(&report, "discovery-duplicate-members", Skipped);
        expect(&report, "discovery-endpoint", Skipped);
        expect(&report, "discovery-endpoint-match", Skipped);
        expect(&report, "discovery-http-200", Passed);
        expect(&report, "discovery-media-type", Passed);
        assert_eq!(report.exit_code(), 2);

        let captured = analyze(&Import {
            kind: MessageKind::AsDiscovery,
            body,
            headers: Some(server.1.headers.clone()),
            http_status: Some(200),
            queried_endpoint: Some(ENDPOINT.into()),
            content_digest: None,
            rs_context: None,
        })
        .unwrap();
        let shape = captured.checks.iter().find(|c| c.id == OBJECT).unwrap();
        assert_eq!(shape.status, Status::NotTested);
        assert!(shape.undecided);
        assert!(shape.remediation.is_none());
        assert!(shape.detail.contains("nesting limit"));
        assert!(
            !serde_json::to_string(&captured)
                .unwrap()
                .contains("SYNTHETIC_REPLY")
        );

        server.1.status = 503;
        server.1.headers.clear();
        let failed = discover(&server, ENDPOINT, 1);
        expect(&failed, OBJECT, Inconclusive);
        expect(&failed, "discovery-http-200", Failed);
        expect(&failed, "discovery-media-type", Failed);
        assert_eq!(failed.exit_code(), 1);
    }
}

#[test]
fn discovery_keeps_the_object_and_unique_name_checks_separate() {
    let valid = discover(
        &reply(
            "OPTIONS",
            200,
            br#"{"grant_request_endpoint":"https://as.example/gnap","ext":42}"#,
        ),
        ENDPOINT,
        1,
    );
    expect(&valid, OBJECT, Passed);
    expect(&valid, "discovery-endpoint-match", Passed);
    assert_eq!(valid.exit_code(), 0);

    for body in ["{", "[]", "false"] {
        let report = discover(&reply("OPTIONS", 200, body.as_bytes()), ENDPOINT, 1);
        expect(&report, OBJECT, Failed);
        assert_eq!(report.exit_code(), 1);
    }
    let duplicate = discover(&reply("OPTIONS", 200, br#"{"ext":1,"ext":2}"#), ENDPOINT, 1);
    expect(&duplicate, OBJECT, Passed);
    expect(&duplicate, "discovery-duplicate-members", Failed);
    expect(&duplicate, "discovery-endpoint", Skipped);
    assert_eq!(duplicate.exit_code(), 1);
}

#[test]
fn syntax_errors_after_a_reader_limit_still_fail() {
    for body in [
        r#"{"x":1e309,}"#,
        r#"{"x":1e309}more"#,
        r#"{"x":1e309,"y":"\q"}"#,
        &"[".repeat(130),
        &format!("{{\"nested\":{}", "[".repeat(130)),
    ] {
        let report = discover(&reply("OPTIONS", 200, body.as_bytes()), ENDPOINT, 1);
        expect(&report, OBJECT, Failed);
        assert_eq!(report.exit_code(), 1);
        for (kind, id) in [
            (MessageKind::AsDiscovery, OBJECT),
            (MessageKind::RsDiscovery, "rs-message-json-object"),
            (MessageKind::TokenExchange, "token-exchange-json-object"),
        ] {
            let captured = analyze(&Import {
                kind,
                body: body.into(),
                headers: None,
                http_status: None,
                queried_endpoint: None,
                content_digest: None,
                rs_context: None,
            })
            .unwrap();
            let shape = captured.checks.iter().find(|c| c.id == id).unwrap();
            assert_eq!(shape.status, Status::Fail, "{id}");
            assert!(!shape.undecided);
        }
    }

    let mut invalid = br#"{"x":1e309,"y":"X"}"#.to_vec();
    let marker = invalid.iter().position(|&b| b == b'X').unwrap();
    invalid[marker] = 0xff;
    let report = discover(&reply("OPTIONS", 200, &invalid), ENDPOINT, 1);
    expect(&report, OBJECT, Failed);
    assert_eq!(report.exit_code(), 1);

    let malformed = refusal(br#"{"error":"invalid_request","continue":{"custom":1e309,}}"#);
    expect(&malformed, ERROR_ONLY, Failed);
    expect(&malformed, ERROR_JSON, Failed);
    assert_eq!(malformed.exit_code(), 1);
}

#[test]
fn an_object_is_still_required_after_a_reader_limit() {
    for value in ["[1e309]", r#"[{"x":1e309}]"#, "1e309", "-1e309", &nested()] {
        let root = format!(" \r\n\t{value} ");
        let report = discover(&reply("OPTIONS", 200, root.as_bytes()), ENDPOINT, 1);
        expect(&report, "discovery-http-200", Passed);
        expect(&report, "discovery-media-type", Passed);
        expect(&report, OBJECT, Failed);
        assert_eq!(report.exit_code(), 1);
        let object = format!(" \r\n\t{{\"extra\":{value}}} ");
        let report = discover(&reply("OPTIONS", 200, object.as_bytes()), ENDPOINT, 1);
        expect(&report, OBJECT, Inconclusive);
        assert_eq!(report.exit_code(), 2);

        for (kind, id) in [
            (MessageKind::AsDiscovery, OBJECT),
            (MessageKind::RsDiscovery, "rs-message-json-object"),
            (MessageKind::TokenExchange, "token-exchange-json-object"),
        ] {
            for (body, expected) in [(&root, Status::Fail), (&object, Status::NotTested)] {
                let report = analyze(&Import {
                    kind,
                    body: body.clone(),
                    headers: None,
                    http_status: None,
                    queried_endpoint: None,
                    content_digest: None,
                    rs_context: None,
                })
                .unwrap();
                let shape = report.checks.iter().find(|c| c.id == id).unwrap();
                assert_eq!(shape.status, expected, "{id}");
                if expected == Status::Fail {
                    assert!(!shape.undecided);
                }
            }
        }
    }
}
