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

fn read_report(version: &str, expected: &cli::Report) {
    let path = format!("{version}/{}.json", expected.command);
    let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(value["schema"], cli::SCHEMA);
    assert_eq!(value["version"], version);
    assert_eq!(value["command"], expected.command);
    let rows = value["findings"].as_array().unwrap();
    assert_eq!(rows.len(), expected.findings.len());
    for finding in &expected.findings {
        let mut matches = rows.iter().filter(|row| row["id"] == finding.id);
        assert_eq!(matches.next().unwrap()["outcome"], "passed");
        assert!(matches.next().is_none());
    }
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
    save_checkpoint(current);

    let reports = [cli::c1(0), cli::c2(0)];
    for report in &reports {
        assert_eq!(report.version, current);
        assert_eq!(report.summary.passed, report.findings.len());
    }
    for version in &versions {
        let bytes = fs::read(format!("{version}/request.json")).unwrap();
        let recovered: GrantRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(Consent.evaluate(&recovered), Decision::RequireInteraction);
        assert_eq!(serde_json::to_value(recovered).unwrap(), expected);
        for report in &reports {
            read_report(version, report);
        }
        #[cfg(feature = "checkpoint")]
        if version != "0.9.0" {
            restore_checkpoint(version);
        }
        println!("{current} read {version}");
    }
}
