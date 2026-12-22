//! Synthetic replies for the signed scenario's independent HTTP checks.
use super::*;
use crate::Status::{Fail, NotTested, Pass};

fn reply(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![
            (
                "Content-Type".into(),
                "Application/JSON; charset=utf-8".into(),
            ),
            ("Cache-Control".into(), "private, no-store".into()),
        ],
        body: body.as_bytes().to_vec(),
    }
}

fn expect(checks: &[Check], expected: &[(&str, crate::Status)]) {
    assert_eq!(checks.len(), expected.len());
    for (check, &(id, status)) in checks.iter().zip(expected) {
        assert_eq!(check.id, id);
        assert_eq!(check.status, status, "{id}");
        assert_eq!(check.undecided, status == NotTested, "{id}");
        if check.undecided {
            if id == "lifecycle-rotation-changes-value" {
                assert!(check.detail.contains("compare"));
            } else {
                assert!(check.detail.contains("nesting limit"));
            }
            assert!(check.remediation.is_none());
        }
    }
    let report = serde_json::to_string(checks).unwrap();
    assert!(!report.contains("synthetic-value"));
}

#[test]
fn denial_is_independent_of_the_client_and_of_cache_headers() {
    for (extra, status) in [
        ("42".to_owned(), Pass),
        ("1e309".to_owned(), NotTested),
        (
            format!("{}0{}", "[".repeat(130), "]".repeat(130)),
            NotTested,
        ),
    ] {
        let mut response = reply(
            400,
            &format!(
                " \t\r\n{{\"error\":{{\"code\":\"user_denied\",\"example\":\"synthetic-value\",\"custom\":{extra}}}}}"
            ),
        );
        for cache in [Pass, Fail] {
            let mut checks = vec![];
            assert_eq!(denied(&response, &mut checks).is_ok(), status == Pass);
            expect(
                &checks,
                &[
                    ("lifecycle-denial-no-store", cache),
                    ("lifecycle-denial-json", status),
                    ("lifecycle-owner-denial-no-token", status),
                ],
            );
            response.headers.pop();
        }
    }
    for message in [
        r#"{"error":"other"}"#,
        r#"{"error":"user_denied","access_token":null}"#,
        r#"{"error":"user_denied","continue":{}}"#,
    ] {
        let mut checks = vec![];
        denied(&reply(400, message), &mut checks).unwrap();
        expect(
            &checks,
            &[
                ("lifecycle-denial-no-store", Pass),
                ("lifecycle-denial-json", Pass),
                ("lifecycle-owner-denial-no-token", Fail),
            ],
        );
    }
}

#[test]
fn only_a_standalone_no_store_directive_counts() {
    for (fields, status) in [
        (&["no-store=1"][..], Fail),
        (&["\u{a0}no-store\u{a0}"], Fail),
        (&[r#"private="A,no-store,B""#], Fail),
        (&[r#"x="a\",no-store,b""#], Fail),
        (&[r#"private="A"#, "no-store", "B\""], Fail),
        (&[r#"private="A,no-store,B", No-Store"#], Pass),
        (&[r#"private="A"#, "no-store", "B\"", "No-Store"], Pass),
        (&["max-age=0", "\tNo-Store "], Pass),
    ] {
        let mut response = reply(400, r#"{"error":"user_denied"}"#);
        response.headers.truncate(1);
        response.headers.extend(
            fields
                .iter()
                .map(|value| ("cache-control".into(), (*value).into())),
        );
        let mut checks = vec![];
        denied(&response, &mut checks).unwrap();
        expect(
            &checks,
            &[
                ("lifecycle-denial-no-store", status),
                ("lifecycle-denial-json", Pass),
                ("lifecycle-owner-denial-no-token", Pass),
            ],
        );
    }
}

#[test]
fn invalid_json_and_wrong_media_types_still_fail() {
    let mut broken = vec![];
    assert!(denied(&reply(400, r#"{"error":]"#), &mut broken).is_err());
    expect(
        &broken,
        &[
            ("lifecycle-denial-no-store", Pass),
            ("lifecycle-denial-json", Fail),
            ("lifecycle-owner-denial-no-token", Fail),
        ],
    );

    let mut response = reply(400, r#"{"error":{"code":"user_denied","extra":1e309}}"#);
    let valid = response.headers.remove(0);
    for types in [
        vec![],
        vec![("Content-Type".into(), "text/plain".into())],
        vec![valid.clone(), valid],
    ] {
        response.headers.truncate(1);
        response.headers.extend(types);
        let mut checks = vec![];
        assert!(denied(&response, &mut checks).is_err());
        expect(
            &checks,
            &[
                ("lifecycle-denial-no-store", Pass),
                ("lifecycle-denial-json", Fail),
                ("lifecycle-owner-denial-no-token", NotTested),
            ],
        );
    }
}

#[test]
fn a_reader_limit_cannot_show_a_missing_token_or_an_unchanged_value() {
    let target = crate::lifecycle::tests::target();
    for (status, profile) in [(200, NotTested), (503, Fail)] {
        let response = reply(status, r#"{"example":"synthetic-value","extra":1e309}"#);
        let mut checks = vec![];
        assert!(!pending(&response, &target, &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-pending-no-store", Pass),
                ("lifecycle-pending-json", NotTested),
                ("lifecycle-manual-consent-required", profile),
            ],
        );
        checks.clear();
        assert!(!token(&response, &target, None, &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-issued-no-store", Pass),
                ("lifecycle-issued-json", NotTested),
                ("lifecycle-issued-token-profile", profile),
            ],
        );
        checks.clear();
        assert!(!token(&response, &target, Some("previous"), &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-rotated-no-store", Pass),
                ("lifecycle-rotated-json", NotTested),
                ("lifecycle-rotated-token-profile", profile),
                ("lifecycle-rotation-changes-value", NotTested),
            ],
        );
    }
}

#[test]
fn comparing_rotation_values_requires_readable_json() {
    let target = crate::lifecycle::tests::target();
    for (extra, media, previous, expected) in [
        ("1e309", "text/plain", "previous", NotTested),
        ("42", "text/plain", "synthetic-value", Fail),
        ("42", "text/plain", "previous", Pass),
        ("42", "application/json", "previous", Pass),
        ("42", "application/json", "synthetic-value", Fail),
    ] {
        let mut response = reply(
            200,
            &format!(r#"{{"access_token":{{"value":"synthetic-value"}},"extra":{extra}}}"#),
        );
        response.headers[0].1 = media.into();
        let mut checks = vec![];
        // The incomplete profile fails separately from the value comparison.
        assert!(!token(&response, &target, Some(previous), &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-rotated-no-store", Pass),
                (
                    "lifecycle-rotated-json",
                    if media == "application/json" {
                        Pass
                    } else {
                        Fail
                    },
                ),
                ("lifecycle-rotated-token-profile", Fail),
                ("lifecycle-rotation-changes-value", expected),
            ],
        );
    }
    for invalid in [
        r#"{}"#,
        r#"{"access_token":{"value":null}}"#,
        r#"{"access_token":{"value":"two words"}}"#,
    ] {
        let captured = Json::capture(&reply(200, invalid));
        expect(
            &[captured.compare_rotation("previous")],
            &[("lifecycle-rotation-changes-value", NotTested)],
        );
    }
}

#[test]
fn resource_reads_stop_on_a_limit_and_preserve_observed_failures() {
    let id = "lifecycle-valid-token-read";
    for (status, extra, expected) in [
        (200, "42", Pass),
        (200, "1e309", NotTested),
        (500, "1e309", Fail),
        (200, "]", Fail),
    ] {
        let response = reply(
            status,
            &format!(
                r#"{{"granted_right":"{RIGHT}","documents":["synthetic-value"],"extra":{extra}}}"#
            ),
        );
        let mut checks = vec![];
        assert_eq!(
            read(&response, id, &mut checks).is_err(),
            expected == NotTested
        );
        expect(&checks, &[(id, expected)]);
    }
}

#[test]
fn a_reader_limit_cannot_hide_a_later_syntax_error() {
    let target = crate::lifecycle::tests::target();
    for body in [
        br#"{"error":{"code":"user_denied","x":1e309},]"#.to_vec(),
        br#"{"x":1e309}more"#.to_vec(),
        b"{\"x\":1e309,\"y\":\"\xff\"}".to_vec(),
        vec![b'['; 130],
        format!("{{\"nested\":{}", "[".repeat(130)).into_bytes(),
    ] {
        let mut response = reply(400, "");
        response.body = body;
        let mut checks = vec![];
        assert!(denied(&response, &mut checks).is_err());
        expect(
            &checks,
            &[
                ("lifecycle-denial-no-store", Pass),
                ("lifecycle-denial-json", Fail),
                ("lifecycle-owner-denial-no-token", Fail),
            ],
        );

        response.status = 200;
        checks.clear();
        assert!(!token(&response, &target, None, &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-issued-no-store", Pass),
                ("lifecycle-issued-json", Fail),
                ("lifecycle-issued-token-profile", Fail),
            ],
        );
        checks.clear();
        let id = "lifecycle-valid-token-read";
        assert!(read(&response, id, &mut checks).is_ok());
        expect(&checks, &[(id, Fail)]);
    }
}

#[test]
fn each_phase_requires_an_object_even_after_a_reader_limit() {
    let target = crate::lifecycle::tests::target();
    let deep = format!("{}0{}", "[".repeat(150), "]".repeat(150));
    for body in [
        "[1e309]",
        r#"[{"x":1e309}]"#,
        " \t1e309\r\n",
        &deep,
        "[42]",
        "null",
    ] {
        let mut response = reply(400, body);
        let mut checks = vec![];
        let _ = denied(&response, &mut checks);
        expect(
            &checks,
            &[
                ("lifecycle-denial-no-store", Pass),
                ("lifecycle-denial-json", Fail),
                ("lifecycle-owner-denial-no-token", Fail),
            ],
        );
        response.status = 200;
        checks.clear();
        assert!(!pending(&response, &target, &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-pending-no-store", Pass),
                ("lifecycle-pending-json", Fail),
                ("lifecycle-manual-consent-required", Fail),
            ],
        );
        checks.clear();
        assert!(!token(&response, &target, None, &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-issued-no-store", Pass),
                ("lifecycle-issued-json", Fail),
                ("lifecycle-issued-token-profile", Fail),
            ],
        );
        checks.clear();
        assert!(!token(&response, &target, Some("previous"), &mut checks));
        expect(
            &checks,
            &[
                ("lifecycle-rotated-no-store", Pass),
                ("lifecycle-rotated-json", Fail),
                ("lifecycle-rotated-token-profile", Fail),
                ("lifecycle-rotation-changes-value", NotTested),
            ],
        );
        checks.clear();
        let id = "lifecycle-valid-token-read";
        assert!(read(&response, id, &mut checks).is_ok());
        expect(&checks, &[(id, Fail)]);
    }
}

#[test]
fn signed_and_discovery_checks_agree_on_json_objects() {
    fn outcome(checks: &[Check], id: &str) -> (crate::Status, bool) {
        let mut matches = checks.iter().filter(|check| check.id == id);
        let check = matches.next().unwrap_or_else(|| panic!("missing {id}"));
        assert!(matches.next().is_none(), "duplicate {id}");
        (check.status, check.undecided)
    }

    // Exercise both readers on the same bytes. With one JSON media type,
    // the signed check and discovery must agree even if serde_json changes.
    let deep = format!("{}0{}", "[".repeat(150), "]".repeat(150));
    let nested = format!(" \r\n{{\"x\":{deep}}}");
    for (body, expected) in [
        (b"{}".as_slice(), Pass),
        (br#"{"x":42}"#, Pass),
        (b" \t{\"x\":1e309}\r\n", NotTested),
        (nested.as_bytes(), NotTested),
        (b"[42]", Fail),
        (br#"[{"x":1e309}]"#, Fail),
        (deep.as_bytes(), Fail),
        (b"1e309", Fail),
        (br#"{"x":1e309"#, Fail),
        (br#"{"x":1e309}null"#, Fail),
        (b"{\"x\":1e309,\"y\":\"\xff\"}", Fail),
        (nested.trim_end_matches('}').as_bytes(), Fail),
    ] {
        let mut response = reply(200, "");
        response.body = body.to_vec();
        let discovery = crate::discovery::checks(
            &response.body,
            Some(&response.headers),
            Some(response.status),
            None,
        );
        let mut signed = vec![];
        headers(&response, &mut signed, Phase::Pending);
        let object = outcome(&discovery, "discovery-json-object");
        let pending = outcome(&signed, "lifecycle-pending-json");
        assert_eq!(pending, object, "readers disagree on {body:?}");
        assert_eq!(object, (expected, expected == NotTested), "{body:?}");
    }
}
