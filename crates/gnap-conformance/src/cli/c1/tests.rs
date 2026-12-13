use super::*;

fn outcome(report: &Report, id: &str) -> Outcome {
    report.findings.iter().find(|f| f.id == id).unwrap().outcome
}

fn change(reply: &mut HttpResponse, edit: impl FnOnce(&mut Value)) {
    let mut data = serde_json::from_slice(&reply.body).unwrap();
    edit(&mut data);
    reply.body = serde_json::to_vec(&data).unwrap();
}

#[test]
fn unavailable_keys_cannot_produce_a_pass() {
    let report = run_cases(42, None, |_| {});
    assert_eq!(report.summary.inconclusive, 36);
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn failures_are_specific_to_the_observations_and_redacted() {
    let keys = (
        Ps256Signer::generate(KEY_BITS, "client").unwrap(),
        Ps256Signer::generate(KEY_BITS, "issuer").unwrap(),
    );
    let run = |adjust| run_cases(42, Some(&keys), adjust);

    // A syntactically valid ID Token with a damaged signature still parses.
    let report = run(|reply| {
        change(reply, |data| {
            if let Some(subject) = data.get_mut("subject") {
                let value = &mut subject["assertions"][0]["value"];
                let mut jwt = value.as_str().unwrap().to_owned();
                let start = jwt.rfind('.').unwrap() + 1;
                let replace = if jwt[start..].starts_with('A') {
                    "B"
                } else {
                    "A"
                };
                jwt.replace_range(start..=start, replace);
                *value = json!(jwt);
            }
        });
    });
    assert_eq!(report.exit_code(), 1);
    for id in ["c1-allow-as-id-token", "c1-allow-client-id-token"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(report.summary.failed, 2);
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Passed
    );

    // The signed identity doesn't authenticate an opaque identifier.
    let report = run(|reply| {
        change(reply, |data| {
            if let Some(subject) = data.get_mut("subject") {
                subject["sub_ids"][0]["id"] = json!("PRIVATE_SENTINEL");
            }
            if data.get("error").is_some() {
                data["error"] =
                    json!({"code":"invalid_client","description":"user_denied PRIVATE_SENTINEL"});
            }
        });
    });
    for id in [
        "c1-allow-as-opaque",
        "c1-allow-client-opaque",
        "c1-deny-as-decision",
        "c1-deny-client-decision",
    ] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(report.summary.failed, 4);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Passed
    );
    assert!(!report.text().contains("PRIVATE_SENTINEL"));
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_SENTINEL")
    );

    let report = run(|reply| {
        if reply.status == 400 {
            reply.status = 500;
        }
    });
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
    assert_eq!(report.exit_code(), 1);

    let report = run(|reply| {
        change(reply, |data| {
            if let Some(interact) = data.get_mut("interact") {
                interact["finish"] = json!("differentAsNonce");
            }
        });
    });
    assert_eq!(report.exit_code(), 1);
    for id in ["c1-allow-as-sha256", "c1-deny-as-sha256"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Inconclusive
    );
}

#[test]
fn approval_needs_a_presentation_key_and_denial_distinguishes_identifiers_from_assertions() {
    let keys = (
        Ps256Signer::generate(KEY_BITS, "client").unwrap(),
        Ps256Signer::generate(KEY_BITS, "issuer").unwrap(),
    );
    let report = run_cases(42, Some(&keys), |reply| {
        change(reply, |data| {
            if let Some(token) = data.get_mut("access_token") {
                token["key"] = json!("other-key");
            }
            if data.get("error").is_some() {
                data["subject"] = json!({"sub_ids":[{"format":"opaque", "id":"other-owner"}]});
            }
        });
    });
    assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Passed);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Passed
    );
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Failed
    );
    assert_eq!(outcome(&report, "c1-deny-as-opaque"), Outcome::Failed);
    assert_eq!(outcome(&report, "c1-deny-as-id-token"), Outcome::Passed);
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
    assert_eq!(report.exit_code(), 1);
}
