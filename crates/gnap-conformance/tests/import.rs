//! Profile diagnostics for imported grant messages and token pairs.

use gnap_conformance::{Import, MessageKind, Report, Status, analyze};
use serde_json::json;

fn report(kind: MessageKind, body: &serde_json::Value) -> Report {
    analyze(&Import {
        kind,
        body: body.to_string(),
        headers: None,
        content_digest: None,
        rs_context: None,
        queried_endpoint: None,
        http_status: None,
    })
    .unwrap()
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
