//! Runs the vector corpus from `vectors/deserialization.json`.
//!
//! Each vector names the requirements it attests.

use gnap_types::message::{GrantRequest, GrantResponse};
use serde_json::Value;

const CORPUS: &str = include_str!("fixtures/deserialization.json");

struct Vector {
    id: String,
    kind: String,
    expect: String,
    description: String,
    input: Value,
    expect_error_contains: Vec<String>,
}

fn load() -> Vec<Vector> {
    let doc: Value = serde_json::from_str(CORPUS).expect("unreadable corpus");
    doc["vectors"]
        .as_array()
        .expect("`vectors` must be an array")
        .iter()
        .map(|v| Vector {
            id: v["id"].as_str().unwrap().to_owned(),
            kind: v["type"].as_str().unwrap().to_owned(),
            expect: v["expect"].as_str().unwrap().to_owned(),
            description: v["description"].as_str().unwrap().to_owned(),
            input: v["input"].clone(),
            expect_error_contains: v["expect_error_contains"]
                .as_array()
                .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
                .unwrap_or_default(),
        })
        .collect()
}

/// Deserializes as the declared type and returns any error message.
fn run(v: &Vector) -> Result<(), String> {
    match v.kind.as_str() {
        "GrantRequest" => serde_json::from_value::<GrantRequest>(v.input.clone())
            .map(|_| ())
            .map_err(|e| e.to_string()),
        "GrantResponse" => serde_json::from_value::<GrantResponse>(v.input.clone())
            .map(|_| ())
            .map_err(|e| e.to_string()),
        other => panic!("{}: type `{other}` is unknown to the harness", v.id),
    }
}

#[test]
fn deserialization_corpus() {
    let vectors = load();
    assert!(!vectors.is_empty(), "empty corpus");
    let mut accepted = 0;
    let mut rejected = 0;

    for v in &vectors {
        let outcome = run(v);
        match (v.expect.as_str(), &outcome) {
            ("accept", Ok(())) => {
                accepted += 1;
                println!("  {} accepted — {}", v.id, v.description);
            }
            ("accept", Err(e)) => panic!(
                "{} should have been accepted — {}\n  error: {e}",
                v.id, v.description
            ),
            ("reject", Ok(())) => panic!("{} should have been rejected — {}", v.id, v.description),
            ("reject", Err(e)) => {
                // Rejecting is not enough: the diagnostic has to be usable.
                for needle in &v.expect_error_contains {
                    assert!(
                        e.contains(needle.as_str()),
                        "{}: the message should contain `{needle}`\n  message: {e}",
                        v.id
                    );
                }
                rejected += 1;
                println!("  {} rejected — {}", v.id, v.description);
            }
            (other, _) => panic!("{}: unknown expectation `{other}`", v.id),
        }
    }

    assert_eq!((accepted, rejected), (6, 8));
    println!(
        "\n  {accepted} accepted, {rejected} rejected, {} total",
        vectors.len()
    );
}

/// The corpus must stay consistent with the requirements base.
#[test]
fn cited_requirement_ids_are_well_formed() {
    let doc: Value = serde_json::from_str(CORPUS).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        for r in v["requirements"]
            .as_array()
            .expect("`requirements` is required")
        {
            let id = r.as_str().unwrap();
            assert!(
                id.starts_with("GNAP-9635-§") || id.starts_with("GNAP-9767-§"),
                "{}: malformed requirement id: {id}",
                v["id"]
            );
        }
    }
}

#[test]
fn extensions_round_trip_on_every_accepted_vector() {
    let mut cases = 0;
    for vector in load().into_iter().filter(|v| v.expect == "accept") {
        let object = serde_json::json!({"text": "é/%2F", "flags": [true, null]});
        for extension in [Value::Null, object] {
            for depth in 0..=4 {
                let mut input = vector.input.clone();
                let mut value = extension.clone();
                for _ in 0..depth {
                    value = Value::Array(vec![value]);
                }
                input["example_extension"] = value;
                let wire = serde_json::to_vec(&input).unwrap();
                let result = match vector.kind.as_str() {
                    "GrantRequest" => {
                        serde_json::to_value(serde_json::from_slice::<GrantRequest>(&wire).unwrap())
                    }
                    "GrantResponse" => serde_json::to_value(
                        serde_json::from_slice::<GrantResponse>(&wire).unwrap(),
                    ),
                    _ => panic!("missing round trip for {}", vector.kind),
                };
                assert_eq!(result.unwrap(), input, "{} at depth {depth}", vector.id);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 60);
}

#[test]
fn request_decoding_rejects_duplicate_clients_and_misplaced_references() {
    for (wire, reason) in [
        (r#"{"client":"c","client":"d"}"#, "duplicate field `client`"),
        (
            r#"{"client":"c","interact_ref":"other"}"#,
            "interact_ref belongs on a continuation request",
        ),
    ] {
        let error = serde_json::from_str::<GrantRequest>(wire).expect_err("invalid request");
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn extension_arrays_include_the_request_object_in_the_decoder_depth() {
    // Pin the behavior of the locked JSON decoder, including the outer object.
    for depth in [125, 126, 127, 128] {
        let wire = format!(
            r#"{{"client":"c","example_extension":{}0{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let result = serde_json::from_str::<GrantRequest>(&wire);
        if depth <= 126 {
            let request = result.expect("extension at an accepted depth");
            assert_eq!(serde_json::to_string(&request).unwrap(), wire);
        } else {
            let error = result.expect_err("container limit");
            assert!(
                error.to_string().contains("recursion limit exceeded"),
                "depth {depth}: {error}"
            );
        }
    }
}

#[test]
fn duplicate_extension_handling_depends_on_the_message() {
    use gnap_types::message::AsDiscovery;

    // Decode raw JSON directly so an intermediate Value cannot collapse duplicates.
    let grant = r#"{"client":"c","x":1,"x":2}"#;
    let request = serde_json::from_str::<GrantRequest>(grant).unwrap();
    assert_eq!(request.extra["x"], 2);

    let single = r#"{"grant_request_endpoint":"https://as.example/gnap","x":1}"#;
    let discovery = serde_json::from_str::<AsDiscovery>(single).unwrap();
    assert_eq!(discovery.extra["x"], 1);
    let duplicate = r#"{"grant_request_endpoint":"https://as.example/gnap","x":1,"x":2}"#;
    let error = serde_json::from_str::<AsDiscovery>(duplicate).unwrap_err();
    assert!(
        error.to_string().contains("duplicate discovery field"),
        "{error}"
    );
}
