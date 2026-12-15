//! Compile in a project that depends on both gnap and gnap-types.
use gnap::types::interact::StartMode;
use gnap_types::polymorphic::MethodOrObject;
use serde::Serialize;
use serde_json::{from_value, json, to_value};

#[derive(Serialize)]
struct Local(String);

impl From<String> for Local {
    fn from(value: String) -> Self {
        Self(value)
    }
}

#[cfg(feature = "migrated")]
impl gnap_types::polymorphic::NameField for Local {
    const FIELD: &'static str = "method";
}

fn main() {
    // A type from the direct crate must pass into the facade without conversion.
    let original: gnap_types::interact::StartMode = StartMode::Detailed {
        method: "custom".into(),
        params: serde_json::Map::new(),
    };
    let current: StartMode = original;
    let legacy = json!({"method":"custom"});
    let modern = json!({"mode":"custom"});
    let (expected, rejected) = if cfg!(feature = "migrated") {
        (modern, legacy)
    } else {
        (legacy, modern)
    };
    assert_eq!(to_value(&current).unwrap(), expected);
    assert_eq!(from_value::<StartMode>(expected).unwrap(), current);
    assert!(from_value::<StartMode>(rejected).is_err());
    let local: MethodOrObject<Local> = from_value(json!({"method":"mine"})).unwrap();
    assert_eq!(to_value(local).unwrap(), json!({"method":"mine"}));
    let report = gnap::conformance::cli::c1(0);
    for id in ["c1-deny-as-decision", "c1-deny-client-decision"] {
        let mut decisions = report.findings.iter().filter(|f| f.id == id);
        let decision = decisions.next().expect("missing denial");
        assert_eq!(decision.outcome, gnap::conformance::cli::Outcome::Passed);
        assert!(decisions.next().is_none());
    }
    println!("consumer passed including both C.1 denial decisions");
}
