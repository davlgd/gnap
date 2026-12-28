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
        r#"{"access_token":{"value":"V","manage":"private-a","manage":null}}"#,
        r#"{"interact":{"user_code_uri":null,"user_code_uri":"private-a"}}"#,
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

fn management_body(manage: Option<serde_json::Value>, multiple: bool) -> serde_json::Value {
    let mut last = json!({"value":"private-token","access":["read"],"vendor":{"manage":null}});
    if let Some(value) = manage {
        last["manage"] = value;
    }
    let tokens = if multiple {
        last["label"] = json!("two");
        json!([{"label":"one","value":"first","access":["read"]}, last])
    } else {
        last
    };
    json!({"access_token":tokens})
}

fn observed<'a>(result: &'a Report, id: &str) -> &'a gnap_conformance::Check {
    result.checks.iter().find(|c| c.id == id).unwrap()
}

#[test]
fn management_shape_and_credential_checks_answer_different_questions() {
    use serde_json::Value;
    let uri = "https://as.example/private-marker";
    let valid = json!({"uri":uri,"access_token":{"value":"different"}});
    let reused = json!({"uri":uri,"access_token":{"value":"private-token"}});
    for multiple in [false, true] {
        for input in [
            json!(uri),
            Value::Null,
            json!([uri,{"value":"different"}]),
            json!({"uri":uri}),
            json!({"uri":uri,"access_token":{"value":"private-other","flags":["bearer"]}}),
            json!({"uri":uri,"access_token":{"value":"private-other","key":null}}),
            json!({"uri":uri,"access_token":{"value":"private-other","manage":null}}),
        ] {
            let object = input.is_object();
            let body = management_body(Some(input), multiple);
            let result = report(MessageKind::GrantResponse, &body);
            let shape = observed(&result, "message-shape");
            assert_eq!(shape.status, Status::Fail);
            assert!(shape.detail.contains("access_token.manage"));
            let advice = shape.remediation.unwrap();
            if object {
                assert!(advice.contains("manage.access_token.value"));
                assert!(advice.contains("without bearer, key or manage"));
            } else {
                assert!(advice.contains("At initial issuance, omit manage or use"));
                assert!(advice.contains("object with uri and access_token"));
            }
            assert!(advice.contains("distinct"));
            assert!(
                !result
                    .checks
                    .iter()
                    .any(|c| c.id == "issued-token-constraints")
            );
            assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
        }
        for flag in ["durable", "private-flag"] {
            let offer = json!({"uri":uri,"access_token":{"value":"different","flags":[flag]}});
            let control = management_body(Some(offer), multiple);
            let result = report(MessageKind::GrantResponse, &control);
            for id in ["message-shape", "issued-token-constraints"] {
                assert_eq!(observed(&result, id).status, Status::Pass);
            }
        }
        let array = "Set manage.access_token.flags to an array of strings.";
        let duplicate = "Use each flag only once in manage.access_token.flags.";
        for (flags, advice) in [
            (json!("durable"), array),
            (Value::Null, array),
            (json!(["private-flag", 42]), array),
            (json!([false, "durable"]), array),
            (json!(["durable", "durable"]), duplicate),
            (json!(["private-flag", "private-flag"]), duplicate),
        ] {
            let offer = json!({"uri":uri,"access_token":{"value":"different","flags":flags}});
            let body = management_body(Some(offer), multiple);
            let result = report(MessageKind::GrantResponse, &body);
            let shape = observed(&result, "message-shape");
            assert_eq!(shape.status, Status::Fail);
            assert!(shape.detail.contains("access_token.manage"));
            assert_eq!(shape.remediation, Some(advice));
            assert!(
                !result
                    .checks
                    .iter()
                    .any(|c| c.id == "issued-token-constraints")
            );
            assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
        }
        let relative = json!({"uri":"relative","access_token":{"value":"different"}});
        for (input, status, same_value) in [
            (None, Status::Pass, false),
            (Some(valid.clone()), Status::Pass, false),
            (Some(relative), Status::Fail, false),
            (Some(reused.clone()), Status::Fail, true),
        ] {
            let body = management_body(input, multiple);
            let result = report(MessageKind::GrantResponse, &body);
            assert_eq!(observed(&result, "message-shape").status, Status::Pass);
            let issued = observed(&result, "issued-token-constraints");
            assert_eq!(issued.status, status);
            let explanation = "The management token has the same value as the token it manages.";
            if same_value {
                assert_eq!(issued.detail, explanation);
                assert!(issued.remediation.unwrap().contains("distinct"));
            } else {
                assert_ne!(issued.detail, explanation);
                assert!(!issued.remediation.is_some_and(|s| s.contains("distinct")));
            }
            assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
        }
    }
}

#[test]
fn derivation_checks_the_outer_management_type_only() {
    let uri = "https://as.example/private-marker";
    let optional = "derivation-response-token-optionals";
    for multiple in [false, true] {
        for (input, status) in [
            (None, Status::NotTested),
            (Some(json!(null)), Status::Fail),
            (Some(json!(uri)), Status::Fail),
            (Some(json!([uri,{"value":"different"}])), Status::Fail),
            (Some(json!({})), Status::Pass),
            (
                Some(json!({"uri":uri,"access_token":{"value":"different"}})),
                Status::Pass,
            ),
            (
                Some(json!({"uri":uri,"access_token":{"value":"private-token"}})),
                Status::Pass,
            ),
        ] {
            let body = management_body(input, multiple);
            let result = report(MessageKind::DerivationResponse, &body);
            assert_eq!(observed(&result, optional).status, status);
            assert!(
                !result
                    .checks
                    .iter()
                    .any(|c| c.id == "issued-token-constraints")
            );
            assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
        }
    }
}

#[test]
fn the_code_uri_repair_is_specific_to_the_interaction_response() {
    let uri = "https://as.example/private-marker";
    for input in [
        json!(uri),
        json!(null),
        json!(["private-code", uri]),
        json!({"uri":uri}),
    ] {
        let reply = json!({"interact":{"user_code_uri":input}});
        let result = report(MessageKind::GrantResponse, &reply);
        let shape = observed(&result, "message-shape");
        assert_eq!(shape.status, Status::Fail);
        assert!(shape.detail.contains("interact.user_code_uri"));
        assert!(
            shape
                .remediation
                .unwrap()
                .contains("object with code and uri")
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
    }
    let reply = json!({"interact":{"user_code_uri":{"code":"CODE","uri":uri}}});
    assert_eq!(
        observed(&report(MessageKind::GrantResponse, &reply), "message-shape").status,
        Status::Pass
    );
}

#[test]
fn response_object_advice_skips_extensions_other_kinds_and_unrelated_errors() {
    for (kind, body) in [
        (
            MessageKind::GrantResponse,
            json!({"continue":false,"extra":{"access_token":{"manage":null}}}),
        ),
        (
            MessageKind::GrantResponse,
            json!({"continue":false,"interact":{"extra":{"user_code_uri":null}}}),
        ),
        (
            MessageKind::GrantResponse,
            json!({"continue":false,"interact":{
                "user_code_uri":{"code":"CODE","uri":"https://as.example/code"},
                "extra":{"user_code_uri":null}
            }}),
        ),
        (
            MessageKind::GrantResponse,
            json!({"continue":false,"access_token":{"value":"V","manage":{"uri":"https://as.example","access_token":{"value":"T"}}}}),
        ),
        (
            MessageKind::GrantRequest,
            json!({"client":false,"access_token":{"manage":null}}),
        ),
    ] {
        let result = report(kind, &body);
        let shape = observed(&result, "message-shape");
        assert_eq!(shape.status, Status::Fail);
        for term in ["manage", "user_code_uri"] {
            assert!(!shape.detail.contains(term));
            assert!(!shape.remediation.unwrap().contains(term));
        }
    }
    let reply = json!({"access_token":{"value":"v","access":["a"],"manage":{"uri":"relative","access_token":{"value":"other"}}}});
    let invalid = report(MessageKind::GrantResponse, &reply);
    let issued = observed(&invalid, "issued-token-constraints");
    assert_eq!(issued.status, Status::Fail);
    assert!(!issued.remediation.unwrap().contains("distinct"));
}
