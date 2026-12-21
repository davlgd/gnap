//! One downstream program reads every generation of its own saved state.
use gnap::{
    conformance::cli,
    server::{Decision, Policy},
    types::GrantRequest,
};
use serde_json::{Value, json};
use std::fs;

struct Consent;
impl Policy for Consent {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        assert_eq!(request.client.as_reference(), Some("example"));
        assert_eq!(request.extra["purpose"], "fixture");
        Decision::RequireInteraction
    }
}

fn request() -> Value {
    let wire = json!({
        "client":"example","purpose":"fixture",
        "access_token":{"access":["read"]},
        "interact":{"start":[{"mode":"custom","description":"example"}]}
    });
    let direct: gnap_types::GrantRequest = serde_json::from_value(wire.clone()).unwrap();
    let current: GrantRequest = direct;
    let saved = serde_json::to_value(current).unwrap();
    assert_eq!(saved, wire);
    saved
}

fn read_report(version: &str, command: &str) -> Vec<String> {
    let path = format!("{version}/{command}.json");
    fs::read(path)
        .map_err(|_| "missing report")
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|_| "invalid JSON"))
        .and_then(|report| local_findings(&report, version, command))
        .unwrap_or_else(|reason| {
            eprintln!("CLI report: {reason}");
            std::process::exit(1)
        })
}

// This application retains only successful, in-memory Appendix C observations.
// Ignore new fields, but do not infer a new finding's meaning from its position.
fn local_findings(
    report: &Value,
    version: &str,
    command: &str,
) -> Result<Vec<String>, &'static str> {
    if cli::SCHEMA != "gnap-conformance/1" || report["schema"] != cli::SCHEMA {
        return Err("unsupported schema");
    }
    for (field, expected, reason) in [
        ("tool", "gnap-conformance", "wrong tool"),
        ("version", version, "wrong version"),
        ("command", command, "wrong command"),
        ("target", "local-sdk-in-memory", "wrong target"),
        (
            "scope",
            "Selected local SDK checks with simulated consent and a single public JWK. \
             A failure concerns a scenario requirement, which can be stricter than GNAP. \
             No browser, network, independent peer or certification.",
            "wrong scope",
        ),
    ] {
        if report[field] != expected {
            return Err(reason);
        }
    }
    if report["started"].as_u64().is_none() {
        return Err("invalid start time");
    }
    if report.get("profile").is_some() {
        return Err("unexpected lifecycle profile");
    }
    let rows = report["findings"].as_array().ok_or("missing findings")?;
    let ids = checked_ids(command, rows)?;
    for (field, count) in [
        ("passed", ids.len()),
        ("failed", 0),
        ("inconclusive", 0),
        ("skipped", 0),
        ("not_applicable", 0),
    ] {
        if report["summary"][field].as_u64() != Some(count as u64) {
            return Err("wrong summary");
        }
    }
    Ok(ids)
}

fn checked_ids(command: &str, rows: &[Value]) -> Result<Vec<String>, &'static str> {
    use gnap::crypto::digest::{DigestAlgorithm, content_digest};
    use std::collections::BTreeMap;

    // The reviewed ID-to-detail digests in tools/normative_profiles.py, in base64.
    let (prefixes, appendix, digest): (&[&str], _, _) = match command {
        "c1" => (
            &["c1"],
            "appendix-C.1",
            "sha-256=:ZkHOX1kpWgD3BHVHvY6yP23WIkfppymCOq8fPV2btXg=:",
        ),
        "c2" => (
            &["c2-user_code", "c2-user_code_uri"],
            "appendix-C.2",
            "sha-256=:2wyPmYk31upJWnqEueaWOwxvdqM4JufXPXq/PEX0D94=:",
        ),
        _ => return Err("wrong command"),
    };
    let mut expected = BTreeMap::new();
    for prefix in prefixes {
        for (decision, section) in [("allow", "section-3.2.1"), ("deny", "section-3.6")] {
            for role in ["as", "client"] {
                let base = format!("{prefix}-{decision}-{role}");
                for check in [
                    "start", "finish", "sha256", "httpsig", "jwk", "ps256", "opaque", "id-token",
                ] {
                    expected.insert(format!("{base}-{check}"), appendix);
                }
                expected.insert(format!("{base}-decision"), section);
            }
        }
    }
    let mut details = BTreeMap::new();
    for row in rows {
        let id = row["id"].as_str().ok_or("invalid finding ID")?;
        let anchor = expected.get(id).ok_or("unknown finding ID")?;
        if details.contains_key(id) {
            return Err("duplicate finding");
        }
        if row["outcome"] != "passed" {
            return Err("expected passed");
        }
        if row["reference"] != format!("https://www.rfc-editor.org/rfc/rfc9635.html#{anchor}") {
            return Err("wrong finding reference");
        }
        details.insert(
            id.to_owned(),
            row["detail"].as_str().ok_or("invalid finding detail")?,
        );
    }
    if details.len() != expected.len() {
        return Err("missing finding");
    }
    // Hash only the sorted known projection, never the serialized report.
    let mut canonical =
        serde_json::to_vec_pretty(&details).map_err(|_| "invalid finding detail")?;
    canonical.push(b'\n');
    if content_digest(&canonical, DigestAlgorithm::Sha256) != digest {
        return Err("changed finding meaning");
    }
    Ok(details.into_keys().collect())
}

#[cfg(feature = "checkpoint")]
fn save_checkpoint(version: &str) {
    use gnap::core::{Event, Grant};
    let mut grant = Grant::new();
    grant.apply(Event::AsRequiresInteraction, 1000).unwrap();
    grant.offer_continuation(1000, Some(5));
    fs::write(format!("{version}/checkpoint"), grant.checkpoint().unwrap()).unwrap();
}

#[cfg(feature = "checkpoint")]
fn restore_checkpoint(version: &str) {
    use gnap::core::{Event, Grant, State};
    let saved = fs::read(format!("{version}/checkpoint")).unwrap();
    let mut grant = Grant::from_checkpoint(&saved).expect("unsupported checkpoint");
    assert_eq!(grant.state(), State::Pending);
    assert_eq!(
        grant.check_continuation(1004).unwrap_err().code.as_str(),
        "too_fast"
    );
    assert_eq!(grant.apply(Event::ContinuePoll, 1005), Ok(State::Pending));
}

// From 0.18 each writer saves its own application envelope. No SDK enum is
// serialized directly, and the checkpoint remains an opaque byte string.
#[cfg(feature = "checkpoint")]
mod history {
    use super::*;
    use gnap::core::{Event, Grant, State};
    use gnap::registry::ErrorCode;

    struct Export;
    impl Policy for Export {
        fn evaluate(&self, request: &GrantRequest) -> Decision {
            if request
                .extra
                .get("export")
                .and_then(|v| v.get("destination"))
                == Some(&json!("external"))
            {
                Decision::Deny(ErrorCode::RequestDenied)
            } else {
                Decision::RequireInteraction
            }
        }
    }

    fn wire(writer: &str) -> Value {
        json!({
            "client": "reporter",
            "access_token": {"access": ["read"]},
            "export": {"destination": "external", "writer": writer}
        })
    }

    fn enabled(version: &str) -> bool {
        let parts: Vec<u32> = version.split('.').map(|v| v.parse().unwrap()).collect();
        parts.as_slice() >= &[0, 18, 0]
    }

    pub fn save(version: &str) {
        if !enabled(version) {
            return;
        }
        let request: GrantRequest = serde_json::from_value(wire(version)).unwrap();
        let Decision::Deny(code) = Export.evaluate(&request) else {
            panic!("expected a refused export")
        };
        let mut grant = Grant::new();
        assert_eq!(
            grant.apply(Event::AsCannotProceed, 1000),
            Ok(State::Finalized)
        );
        let saved = json!({
            "schema": "export/1",
            "writer": version,
            "request": request,
            "refusal": code.as_str(),
            "checkpoint": grant.checkpoint().unwrap()
        });
        fs::write(
            format!("{version}/export.json"),
            serde_json::to_vec(&saved).unwrap(),
        )
        .unwrap();
    }

    pub fn read(version: &str) -> Result<(), &'static str> {
        if !enabled(version) {
            return Ok(());
        }
        let bytes = fs::read(format!("{version}/export.json")).map_err(|_| "missing record")?;
        let saved: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid record")?;
        if saved["schema"] != "export/1" || saved["writer"] != version {
            return Err("wrong schema or writer");
        }
        let request: GrantRequest =
            serde_json::from_value(saved["request"].clone()).map_err(|_| "invalid request")?;
        if saved["request"] != wire(version)
            || serde_json::to_value(&request).unwrap() != wire(version)
        {
            return Err("changed request");
        }
        if saved["refusal"] != "request_denied"
            || Export.evaluate(&request) != Decision::Deny(ErrorCode::RequestDenied)
        {
            return Err("changed decision");
        }
        let checkpoint: Vec<u8> = serde_json::from_value(saved["checkpoint"].clone())
            .map_err(|_| "invalid checkpoint")?;
        let mut grant = Grant::from_checkpoint(&checkpoint).ok_or("invalid checkpoint")?;
        if grant.state() != State::Finalized {
            return Err("unexpected recovery");
        }
        // A poll could fail because no continuation was offered. The same
        // start completion succeeds on a fresh grant without any invitation.
        let start = || Event::InteractionStartCompleted("redirect".into());
        if Grant::new().apply(start(), 1001) != Ok(State::Processing) {
            return Err("unexpected start control");
        }
        let Err(refusal) = grant.apply(start(), 1001) else {
            return Err("accepted a start after finalization");
        };
        if refusal.code != ErrorCode::InvalidContinuation
            || refusal.finalizes
            || grant.state() != State::Finalized
        {
            return Err("unexpected start refusal");
        }
        Ok(())
    }
}

fn main() {
    let versions: Vec<_> = std::env::args().skip(1).collect();
    let current = versions.last().unwrap();
    let expected = request();
    fs::write(
        format!("{current}/request.json"),
        serde_json::to_vec(&expected).unwrap(),
    )
    .unwrap();
    #[cfg(feature = "checkpoint")]
    {
        save_checkpoint(current);
        history::save(current);
    }

    // The runner already validated the current CLI output against the reviewed profiles.
    let reports = ["c1", "c2"].map(|command| (command, read_report(current, command)));
    for version in &versions {
        let bytes = fs::read(format!("{version}/request.json")).unwrap();
        let recovered: GrantRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(Consent.evaluate(&recovered), Decision::RequireInteraction);
        assert_eq!(serde_json::to_value(recovered).unwrap(), expected);
        for (command, ids) in &reports {
            assert_eq!(read_report(version, command), *ids);
        }
        #[cfg(feature = "checkpoint")]
        if version != "0.9.0" {
            restore_checkpoint(version);
            if let Err(reason) = history::read(version) {
                eprintln!("Application record: {reason}");
                std::process::exit(1);
            }
        }
        println!("{current} read {version}");
    }
}
