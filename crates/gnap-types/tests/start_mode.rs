//! RFC 9635 §2.5.1 distinguishes the name of a start from a proof or finish method.

use gnap_types::interact::{InteractRequest, StartMode};
use gnap_types::key::Proof;
use serde_json::{from_value, json, to_value};

#[test]
fn mixed_starts_preserve_the_mode_and_extension_parameters() {
    let input = json!({
        "start": ["redirect", "app", "user_code", "user_code_uri",
                  {"mode":"example", "method":"extension", "parameters":[1,2]}],
        "finish": {"method":"redirect", "uri":"https://client.example/done", "nonce":"sample"}
    });
    let interaction: InteractRequest = from_value(input.clone()).unwrap();
    let mode = &interaction.start[4];
    assert_eq!(mode.method().as_str(), "example");
    assert_eq!(mode.param("method"), Some(&json!("extension")));
    assert_eq!(
        interaction.finish.as_ref().unwrap().method.as_str(),
        "redirect"
    );
    assert_eq!(to_value(interaction).unwrap(), input);

    let input = json!({"method":"httpsig","mode":"extension"});
    let proof: Proof = from_value(input.clone()).unwrap();
    assert_eq!(proof.method().as_str(), "httpsig");
    assert_eq!(to_value(proof).unwrap(), input);
}

#[test]
fn a_start_object_requires_one_string_mode() {
    for (input, message) in [
        (r#"{"method":"example"}"#, "the `mode` field is required"),
        (r#"{"mode":1}"#, "`mode`: expected a string"),
        ("1", "a name or an object containing `mode`"),
        (
            r#"{"mode":"x","mode":"y"}"#,
            "a mode object repeats a field",
        ),
        (
            r#"{"mode":"x","p":1,"p":2}"#,
            "a mode object repeats a field",
        ),
    ] {
        let error = serde_json::from_str::<StartMode>(input).unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }
    let start: StartMode = from_value(json!({"mode":"example"})).unwrap();
    assert_eq!(start.method().as_str(), "example");
}

#[test]
fn constructed_parameters_cannot_replace_the_start_mode() {
    let mut start = StartMode::Detailed {
        method: String::from("example").into(),
        params: serde_json::Map::new(),
    };
    assert_eq!(to_value(&start).unwrap(), json!({"mode":"example"}));
    let StartMode::Detailed { params, .. } = &mut start else {
        unreachable!()
    };
    params.insert("mode".into(), "another".into());
    let error = to_value(start).unwrap_err();
    assert!(
        error.to_string().contains("duplicate mode field"),
        "{error}"
    );
}

#[test]
fn string_method_names_keep_their_encoding() {
    use gnap_types::polymorphic::MethodOrObject;
    let input = json!({"method":"example"});
    let owned: MethodOrObject<String> = from_value(input.clone()).unwrap();
    let borrowed = MethodOrObject::Detailed {
        method: "example",
        params: serde_json::Map::new(),
    };
    assert_eq!(to_value(owned).unwrap(), input);
    assert_eq!(to_value(borrowed).unwrap(), input);
}

#[test]
fn a_local_name_type_can_select_its_own_field() {
    use gnap_types::polymorphic::{MethodOrObject, NameField};

    #[derive(serde::Serialize)]
    struct CustomName(String);

    impl From<String> for CustomName {
        fn from(name: String) -> Self {
            Self(name)
        }
    }

    impl NameField for CustomName {
        const FIELD: &'static str = "name";
    }

    let input = json!({"name":"example","method":"parameter","mode":7});
    let object: MethodOrObject<CustomName> = from_value(input.clone()).unwrap();
    assert_eq!(object.method().0, "example");
    assert_eq!(to_value(object).unwrap(), input);
}
