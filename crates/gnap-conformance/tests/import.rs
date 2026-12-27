//! Profile diagnostics for imported grant messages and token pairs.

use gnap_conformance::{Import, MessageKind, Report, Status, analyze};
use serde_json::json;

fn report(kind: MessageKind, body: &serde_json::Value) -> Report {
    raw_report(kind, &body.to_string())
}

fn raw_report(kind: MessageKind, body: &str) -> Report {
    analyze(&Import {
        kind,
        body: body.to_owned(),
        headers: None,
        content_digest: None,
        rs_context: None,
        queried_endpoint: None,
        http_status: None,
    })
    .unwrap()
}

fn not_tested(report: &Report, id: &str, undecided: bool) {
    let check = report.checks.iter().find(|c| c.id == id).unwrap();
    assert_eq!(check.status, Status::NotTested, "{id}");
    assert_eq!(check.undecided, undecided, "{id}");
    let wire = serde_json::to_value(check).unwrap();
    assert_eq!(wire["status"], "not_tested");
    assert!(wire.get("undecided").is_none());
}

#[test]
fn import_limits_and_duplicate_members_leave_different_checks_undecided() {
    for (kind, shape, unique) in [
        (
            MessageKind::RsDiscovery,
            "rs-message-json-object",
            "rs-json-unambiguous",
        ),
        (
            MessageKind::TokenExchange,
            "token-exchange-json-object",
            "token-exchange-json-unambiguous",
        ),
    ] {
        let nested = format!(r#"{{"extension":{}0{}}}"#, "[".repeat(150), "]".repeat(150));
        for body in [r#"{"extension":1e309}"#, &nested] {
            let limited = raw_report(kind, body);
            not_tested(&limited, shape, true);
            not_tested(&limited, unique, false);
        }
        let duplicate = raw_report(kind, r#"{"extension":{"name":1,"name":2}}"#);
        assert!(
            duplicate
                .checks
                .iter()
                .any(|c| c.id == shape && c.status == Status::Pass)
        );
        not_tested(&duplicate, unique, true);
    }
}

#[test]
fn supplied_names_and_urls_can_be_undecided_while_omissions_stay_unobserved() {
    for (kind, field, value, id) in [
        (
            MessageKind::RsDiscovery,
            "token_formats_supported",
            json!(["synthetic-unknown"]),
            "rs-discovery-token-formats",
        ),
        (
            MessageKind::RsDiscovery,
            "key_proofs_supported",
            json!(["synthetic-unknown"]),
            "rs-discovery-key-proofs",
        ),
        (
            MessageKind::RsDiscovery,
            "introspection_endpoint",
            json!("https://as.example:70000/as"),
            "rs-discovery-introspection-endpoint",
        ),
        (
            MessageKind::ResourceRegistrationRequest,
            "token_formats_supported",
            json!(["synthetic-unknown"]),
            "registration-request-token-formats",
        ),
        (
            MessageKind::IntrospectionRequest,
            "proof",
            json!("synthetic-unknown"),
            "introspection-request-proof",
        ),
    ] {
        let mut body = match kind {
            MessageKind::IntrospectionRequest => {
                json!({"access_token":"synthetic-token","resource_server":"synthetic-rs"})
            }
            MessageKind::ResourceRegistrationRequest => {
                json!({"resource_server":"synthetic-rs","access":[]})
            }
            _ => json!({"grant_request_endpoint":"https://as.example/gnap"}),
        };
        not_tested(&report(kind, &body), id, false);
        body[field] = value;
        let supplied = report(kind, &body);
        assert!(supplied.checks.iter().all(|c| c.status != Status::Fail));
        not_tested(&supplied, id, true);
        body[field] = json!(null);
        assert!(
            report(kind, &body)
                .checks
                .iter()
                .any(|c| c.id == id && c.status == Status::Fail && !c.undecided)
        );
    }
    let error = report(
        MessageKind::RsErrorResponse,
        &json!({"error":"synthetic-unknown"}),
    );
    not_tested(&error, "rs-error-code", true);
    not_tested(&error, "rs-error-http-status", false);
    let active = report(
        MessageKind::IntrospectionResponse,
        &json!({"active":true,"access":[],"iss":"https://as.example/gnap"}),
    );
    not_tested(&active, "introspection-key-condition", false);
}

#[test]
fn discovery_needs_a_string_grant_endpoint_to_compare_a_valid_location() {
    let discover = |body: &serde_json::Value, url: &str| {
        let input = json!({
            "kind": "rs_discovery",
            "body": body.to_string(),
            "rs_context": {"discovery_url": url},
        });
        analyze(&serde_json::from_value(input).unwrap()).unwrap()
    };
    let location = "rs-discovery-declared-location";
    let valid = "https://as.example/.well-known/gnap-as-rs";
    let unresolved = "https://as.example:70000/.well-known/gnap-as-rs";
    for body in [
        json!({}),
        json!({"grant_request_endpoint": null}),
        json!({"grant_request_endpoint": 42}),
    ] {
        let missing = discover(&body, valid);
        assert!(missing.checks.iter().any(|c| {
            c.id == "rs-discovery-grant-endpoint" && c.status == Status::Fail && !c.undecided
        }));
        not_tested(&missing, location, false);
        not_tested(&discover(&body, unresolved), location, true);
        let invalid = discover(&body, "http://as.example/.well-known/gnap-as-rs");
        assert!(
            invalid
                .checks
                .iter()
                .any(|c| c.id == location && c.status == Status::Fail && !c.undecided)
        );
    }
    let expected_only = json!({
        "kind": "rs_discovery", "body": "{}",
        "rs_context": {"discovery_url": valid, "grant_request_endpoint": "https://as.example/gnap"}
    });
    let missing = analyze(&serde_json::from_value(expected_only).unwrap()).unwrap();
    not_tested(&missing, location, false);
    let unsupported = json!({"grant_request_endpoint": "https://as.example:70000/gnap"});
    not_tested(&discover(&unsupported, valid), location, true);
}

#[test]
fn private_jwk_members_get_a_repair_without_echoing_key_material() {
    let mut jwk = json!({"kid":"synthetic-id","alg":"PS256","kty":"RSA"});
    let inspect = |key: &serde_json::Value| {
        report(
            MessageKind::GrantRequest,
            &json!({"client":{"key":{"proof":"httpsig","jwk":key}}}),
        )
    };
    let valid = inspect(&jwk);
    let status = |r: &Report, id: &str| r.checks.iter().find(|c| c.id == id).unwrap().status;
    assert_eq!(status(&valid, "key-presentation"), Status::Pass);
    for name in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        jwk[name] = if name == "d" {
            json!(null)
        } else {
            json!("synthetic-private")
        };
        let invalid = inspect(&jwk);
        assert_eq!(status(&invalid, "message-shape"), Status::Pass);
        let check = invalid
            .checks
            .iter()
            .find(|c| c.id == "key-presentation")
            .unwrap();
        assert_eq!(check.status, Status::Fail, "{name}");
        assert!(check.detail.contains("private JWK fields even when null"));
        let advice = check.remediation.unwrap();
        assert!(advice.contains("Remove private fields"));
        assert!(
            !serde_json::to_string(&invalid)
                .unwrap()
                .contains("synthetic-")
        );
        jwk.as_object_mut().unwrap().remove(name);
    }
}

#[test]
fn finish_advice_distinguishes_reserved_query_names_from_ordinary_state() {
    for (name, expected) in [
        ("state", Status::Pass),
        ("hash", Status::Fail),
        ("%68ash", Status::Fail),
        ("interact_ref", Status::Fail),
    ] {
        let uri = format!("https://client.example/cb?{name}=synthetic");
        let result = report(
            MessageKind::GrantRequest,
            &json!({
                "client":"sample", "interact":{"start":["redirect"],
                "finish":{"method":"redirect","uri":uri,"nonce":"synthetic-nonce"}}
            }),
        );
        let check = result
            .checks
            .iter()
            .find(|c| c.id == "interaction-finish")
            .unwrap();
        assert_eq!(check.status, expected);
        if expected == Status::Fail {
            let advice = check.remediation.unwrap();
            assert!(advice.contains("query parameters named hash or interact_ref"));
            assert!(check.detail.contains("absolute"));
            assert!(check.detail.contains("nonempty ASCII nonce"));
            assert!(
                !serde_json::to_string(&result)
                    .unwrap()
                    .contains("synthetic")
            );
        } else {
            assert!(check.remediation.is_none());
        }
    }
}

#[test]
fn empty_token_arrays_fail_the_sdk_profile_only() {
    for (kind, mut message, token) in [
        (
            MessageKind::GrantRequest,
            json!({"client":"client-1"}),
            json!({"label":"a","access":["read"]}),
        ),
        (
            MessageKind::ContinueRequest,
            json!({}),
            json!({"label":"a","access":["read"]}),
        ),
        (
            MessageKind::GrantResponse,
            json!({}),
            json!({"label":"a","value":"ABC","access":["read"]}),
        ),
    ] {
        for (tokens, status) in [(json!([token]), Status::Pass), (json!([]), Status::Fail)] {
            message["access_token"] = tokens;
            let result = report(kind, &message);
            let shape = result
                .checks
                .iter()
                .find(|c| c.id == "message-shape")
                .unwrap();
            assert_eq!(shape.status, status, "{kind:?}");
            if status == Status::Pass {
                assert!(!shape.detail.contains("empty"), "{kind:?}");
                assert!(
                    result.checks.iter().all(|c| c.status != Status::Fail),
                    "{kind:?}"
                );
            } else {
                for text in [shape.detail, shape.remediation.unwrap()] {
                    assert!(text.contains("SDK profile rejects empty"), "{text}");
                    assert!(text.contains("does not explicitly forbid"), "{text}");
                }
            }
        }
    }

    let pair = report(
        MessageKind::TokenExchange,
        &json!({
            "request":{"access_token":[]}, "response":{"access_token":[]}
        }),
    );
    for side in ["request", "response"] {
        let find = |suffix: &str| {
            pair.checks
                .iter()
                .find(|c| c.id == format!("token-exchange-{side}-{suffix}"))
                .unwrap()
        };
        assert_eq!(find("shape").status, Status::Pass);
        assert!(find("shape").detail.contains("nonempty array rule"));
        assert_eq!(find("labels").status, Status::NotTested);
    }
}

#[test]
fn message_shape_explains_misplaced_fields_without_repeating_the_input() {
    for (kind, mut message, field, value, advice) in [
        (
            MessageKind::GrantRequest,
            json!({"client":"client-1"}),
            "interact_ref",
            json!("private-ref"),
            "initial grant request must not carry interact_ref",
        ),
        (
            MessageKind::ContinueRequest,
            json!({"access_token":{"access":["read"]}}),
            "existing_access_token",
            json!("private-token"),
            "continuation must not repeat client or carry existing_access_token",
        ),
        (
            MessageKind::GrantResponse,
            json!({"access_token":{"value":"private-token","access":["read"]}}),
            "error",
            json!(null),
            "Omit error on success instead of sending null",
        ),
    ] {
        let control = report(kind, &message);
        assert!(
            control
                .checks
                .iter()
                .any(|c| c.id == "message-shape" && c.status == Status::Pass)
        );
        message[field] = value;
        let result = report(kind, &message);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert_eq!(shape.status, Status::Fail, "{field}");
        assert!(shape.remediation.unwrap().contains(advice), "{field}");
        assert!(!shape.detail.contains("empty"), "{field}");
        assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
    }
}

#[test]
fn continuation_advice_names_the_field_only_on_the_right_message() {
    let suggestion = "Remove client from the continuation request.";
    for (kind, body, targeted) in [
        (
            MessageKind::ContinueRequest,
            json!({"client":"private-client"}),
            true,
        ),
        (MessageKind::ContinueRequest, json!({"client":null}), true),
        (MessageKind::GrantRequest, json!({"client":null}), false),
        (
            MessageKind::ContinueRequest,
            json!({"access_token":false}),
            false,
        ),
        (
            MessageKind::ContinueRequest,
            json!([{"client":"private-client"}]),
            false,
        ),
    ] {
        let result = report(kind, &body);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert_eq!(shape.status, Status::Fail, "{kind:?}");
        assert!(!shape.detail.contains("empty"), "{kind:?}");
        assert_eq!(
            shape.detail == "The initial request already identifies the client.",
            targeted,
            "{kind:?}"
        );
        assert_eq!(
            shape.remediation.unwrap() == suggestion,
            targeted,
            "{kind:?}"
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-client")
        );
    }
    let valid = report(MessageKind::ContinueRequest, &json!({}));
    let shape = valid
        .checks
        .iter()
        .find(|c| c.id == "message-shape")
        .unwrap();
    assert_eq!(shape.status, Status::Pass);
    assert!(!shape.detail.contains("empty"));
    assert!(!shape.detail.contains("initial request"));
    assert!(shape.remediation.is_none());
}

#[test]
fn an_unrelated_error_does_not_blame_a_valid_token_list() {
    for (kind, member, good, bad) in [
        (
            MessageKind::GrantRequest,
            "client",
            json!("test-client"),
            None,
        ),
        (
            MessageKind::ContinueRequest,
            "interact_ref",
            json!("ref"),
            Some(json!(123)),
        ),
    ] {
        let mut message = json!({"access_token":[{"label":"folder","access":["read"]}]});
        message[member] = good;
        let control = report(kind, &message);
        assert!(
            control
                .checks
                .iter()
                .any(|c| c.id == "message-shape" && c.status == Status::Pass)
        );
        if let Some(bad) = bad {
            message[member] = bad;
        } else {
            message.as_object_mut().unwrap().remove(member);
        }
        let result = report(kind, &message);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert_eq!(shape.status, Status::Fail, "{member}");
        assert!(!shape.detail.contains("token"), "{}", shape.detail);
        let advice = shape.remediation.unwrap();
        assert!(
            !advice.contains("label") && !advice.contains("token"),
            "{advice}"
        );
    }
}

#[test]
fn readable_grant_messages_with_repeated_names_skip_field_checks() {
    use MessageKind::{ContinueRequest, GrantRequest, GrantResponse};

    for (kind, body, dependent) in [
        (
            GrantRequest,
            r#"{"client":{"key":{"proof":"httpsig","jwk":{"kid":"SYNTHETIC","kty":"RSA","alg":"RS256","a\u006cg":"PS256"}}}}"#,
            "key-presentation",
        ),
        (
            GrantRequest,
            r#"{"client":{"key":{"proof":"httpsig","jwk":{"kid":"SYNTHETIC","kty":"RSA","alg":"PS256","alg":"RS256"}}}}"#,
            "key-presentation",
        ),
        (
            GrantRequest,
            r#"{"client":"example","extra":{"n":1,"n":2}}"#,
            "display-uris",
        ),
        (
            GrantResponse,
            r#"{"extra":[{"n":1,"n":2}]}"#,
            "issued-token-constraints",
        ),
        (
            ContinueRequest,
            r#"{"extra":{"n":1,"\u006e":1}}"#,
            "interaction-finish",
        ),
    ] {
        // The typed reader alone could take one member and drop the other.
        let readable = match kind {
            GrantRequest => serde_json::from_str::<gnap_types::GrantRequest>(body).is_ok(),
            GrantResponse => serde_json::from_str::<gnap_types::GrantResponse>(body).is_ok(),
            ContinueRequest => serde_json::from_str::<gnap_types::ContinueRequest>(body).is_ok(),
            _ => unreachable!(),
        };
        assert!(readable);
        let result = raw_report(kind, body);
        not_tested(&result, "message-shape", true);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert!(shape.detail.contains("Repeated member names"));
        assert!(
            shape
                .remediation
                .unwrap()
                .contains("only once per JSON object")
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("SYNTHETIC")
        );
        assert!(!result.checks.iter().any(|c| c.id == dependent));
        not_tested(&result, "content-digest", false);

        // The same decoded value with a single entry per name is readable.
        let control = report(kind, &serde_json::from_str(body).unwrap());
        assert!(
            control
                .checks
                .iter()
                .any(|c| c.id == "message-shape" && c.status == Status::Pass)
        );
        assert!(control.checks.iter().any(|c| c.id == dependent));
    }
}

#[test]
fn a_reader_limit_in_an_ignored_field_does_not_prove_a_duplicate() {
    let body = r#"{"error":{"code":"invalid_request","extra":1e309}}"#;
    assert!(serde_json::from_str::<gnap_types::GrantResponse>(body).is_ok());
    let result = raw_report(MessageKind::GrantResponse, body);
    not_tested(&result, "message-shape", true);
    let shape = result
        .checks
        .iter()
        .find(|c| c.id == "message-shape")
        .unwrap();
    assert!(!shape.detail.contains("Repeated member names"));
    assert!(shape.remediation.unwrap().contains("number range"));
    assert!(
        !result
            .checks
            .iter()
            .any(|c| c.id == "issued-token-constraints")
    );
    let control = raw_report(MessageKind::GrantResponse, &body.replace("1e309", "1e300"));
    assert!(
        control
            .checks
            .iter()
            .any(|c| c.id == "message-shape" && c.status == Status::Pass)
    );
}

#[test]
fn ambiguous_names_do_not_select_a_repair_by_order() {
    for input in [
        r#"{"error":"private-error","error":null}"#,
        r#"{"error":null,"error":"private-error"}"#,
        r#"{"access_token":[],"access_\u0074oken":false}"#,
        r#"{"access_token":false,"access_\u0074oken":[]}"#,
        r#"{"error":null,"extra":{"private-name":1,"private-name":2}}"#,
    ] {
        let result = raw_report(MessageKind::GrantResponse, input);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert_eq!(shape.status, Status::Fail);
        assert!(shape.detail.contains("Repeated member names"));
        let advice = shape.remediation.unwrap();
        assert!(advice.contains("only once per JSON object"));
        assert!(!advice.contains("Omit"));
        assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
    }
}

#[test]
fn unreadable_json_advice_also_covers_number_range() {
    for (input, status) in [
        (r#"{"extra":1e300}"#, Status::Pass),
        (r#"{"extra":1e309}"#, Status::Fail),
        (r#"{"extra":}"#, Status::Fail),
    ] {
        let result = raw_report(MessageKind::ContinueRequest, input);
        let shape = result
            .checks
            .iter()
            .find(|c| c.id == "message-shape")
            .unwrap();
        assert_eq!(shape.status, status);
        if status == Status::Fail {
            let advice = shape.remediation.unwrap();
            for reason in ["syntax", "nesting depth", "number range"] {
                assert!(advice.contains(reason));
            }
        } else {
            assert!(shape.remediation.is_none());
        }
    }
}
