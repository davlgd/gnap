//! Change one field only after the in-memory AS has processed the request.

use super::{GRANT, live_tokens, outcome, plan, run_with, server};
use gnap_conformance::cli::{Outcome, Report};
use serde_json::{Value, json};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Grant,
    Poll,
    TokenRotation,
    KeyRotation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Object,
    Null,
    Pair,
}

fn report_with_management(reply: Reply, shape: Shape) -> Report {
    let server = server(reply == Reply::Poll, false);
    let seen = Cell::new(false);
    let (report, sent) = run_with(
        &server,
        &plan("httpsig", "EdDSA", false, reply == Reply::KeyRotation),
        &|message| {
            let handle = message.rsplit('/').next().unwrap();
            server.complete_interaction(handle, 1_700_000_000).unwrap();
        },
        live_tokens,
        &|request, forward| {
            let mut response = forward();
            let target = match reply {
                Reply::Grant => request.url == GRANT,
                Reply::Poll => request.url == "https://as.example/continue",
                Reply::TokenRotation | Reply::KeyRotation => {
                    request.url.contains("/manage/")
                        && request.body.is_some() == (reply == Reply::KeyRotation)
                }
            };
            if request.method == "POST" && target {
                assert!(!seen.replace(true));
                assert_eq!(response.status, 200);
                let mut body: Value = serde_json::from_slice(&response.body).unwrap();
                let field = &mut body["access_token"]["manage"];
                assert!(field["uri"].is_string() && field["access_token"].is_object());
                match shape {
                    Shape::Object => return response,
                    Shape::Null => *field = Value::Null,
                    Shape::Pair => *field = json!([field["uri"], field["access_token"]]),
                }
                response.body = serde_json::to_vec(&body).unwrap();
            }
            response
        },
    );
    assert!(seen.get());
    if shape != Shape::Object && matches!(reply, Reply::Grant | Reply::Poll) {
        assert!(sent.iter().all(|(_, uri, _)| !uri.contains("/manage/")));
    }
    report
}

fn check_issuance(reply: Reply) {
    let control = report_with_management(reply, Shape::Object);
    assert_eq!(outcome(&control, "grant-request"), Some(Outcome::Passed));
    if reply == Reply::Grant {
        assert_eq!(outcome(&control, "grant-revocation"), Some(Outcome::Passed));
    }
    assert_eq!(outcome(&control, "token-issued"), Some(Outcome::Passed));
    assert!(
        control
            .findings
            .iter()
            .all(|f| !f.detail.contains("token may remain active"))
    );
    assert_eq!(control.exit_code(), 0);
    for shape in [Shape::Null, Shape::Pair] {
        let report = report_with_management(reply, shape);
        let (id, advice) = if reply == Reply::Poll {
            assert_eq!(outcome(&report, "grant-request"), Some(Outcome::Passed));
            ("interaction-outcome", "Check its status at the AS")
        } else {
            assert_eq!(outcome(&report, "interaction-outcome"), None);
            assert_eq!(outcome(&report, "grant-revocation"), None);
            (
                "grant-request",
                "Check the grant status at the AS, including any issued tokens",
            )
        };
        assert_eq!(outcome(&report, id), Some(Outcome::Failed));
        let warning = report.findings.iter().find(|f| f.id == id).unwrap();
        assert!(
            warning.detail.contains("token may remain active"),
            "{shape:?} {id}"
        );
        assert!(warning.detail.contains(advice), "{shape:?} {id}");
        for id in ["token-issued", "token-rotation", "token-revocation"] {
            assert_eq!(
                outcome(&report, id),
                Some(Outcome::Skipped),
                "{shape:?} {id}"
            );
        }
        assert_eq!(report.exit_code(), 1);
    }
}

#[test]
fn an_unreadable_management_offer_fails_the_initial_grant() {
    check_issuance(Reply::Grant);
}

#[test]
fn an_unreadable_management_offer_after_polling_fails_the_interaction() {
    check_issuance(Reply::Poll);
}

fn check_rotation(reply: Reply, id: &str) {
    let control = report_with_management(reply, Shape::Object);
    assert_eq!(outcome(&control, id), Some(Outcome::Passed));
    assert_eq!(control.exit_code(), 0);
    for shape in [Shape::Null, Shape::Pair] {
        let report = report_with_management(reply, shape);
        assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
        if reply == Reply::KeyRotation {
            assert_eq!(outcome(&report, "token-rotation"), Some(Outcome::Passed));
        }
        let rotation = report.findings.iter().find(|f| f.id == id).unwrap();
        assert_eq!(rotation.outcome, Outcome::Failed, "{shape:?} {id}");
        assert!(
            rotation
                .detail
                .contains("replacement token may remain active")
        );
        assert_eq!(report.exit_code(), 1);
    }
}

#[test]
fn value_rotation_requires_a_management_object() {
    check_rotation(Reply::TokenRotation, "token-rotation");
}

#[test]
fn key_rotation_requires_a_management_object() {
    check_rotation(Reply::KeyRotation, "key-rotation");
}

#[test]
fn a_null_user_code_uri_stops_the_grant_before_the_redirect_prompt() {
    for null in [false, true] {
        let server = server(true, false);
        let prompted = Cell::new(false);
        let (report, _) = run_with(
            &server,
            &plan("httpsig", "EdDSA", false, false),
            &|message| {
                prompted.set(true);
                let handle = message.rsplit('/').next().unwrap();
                server.complete_interaction(handle, 1_700_000_000).unwrap();
            },
            live_tokens,
            &|request, forward| {
                let mut response = forward();
                if request.method == "POST" && request.url == GRANT && null {
                    let mut body: Value = serde_json::from_slice(&response.body).unwrap();
                    assert_eq!(response.status, 200);
                    assert!(body["interact"]["redirect"].is_string());
                    assert!(body["interact"].get("user_code_uri").is_none());
                    body["interact"]["user_code_uri"] = Value::Null;
                    response.body = serde_json::to_vec(&body).unwrap();
                }
                response
            },
        );
        assert_eq!(prompted.get(), !null);
        assert_eq!(report.exit_code(), u8::from(null));
        if null {
            assert_eq!(outcome(&report, "grant-request"), Some(Outcome::Failed));
            assert_eq!(outcome(&report, "interaction-outcome"), None);
            assert_eq!(outcome(&report, "grant-revocation"), None);
            assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Skipped));
        }
    }
}
