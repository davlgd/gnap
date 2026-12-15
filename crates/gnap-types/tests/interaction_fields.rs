//! Synthetic interaction requests at the boundary between the model and policy.
use gnap_types::interact::{FinishError, InteractFinish, InteractRequest};
use serde_json::{from_value, json, to_value};

#[test]
fn start_is_emitted_even_when_hints_and_launchers_are_absent() {
    let omitted: InteractRequest = from_value(json!({})).unwrap();
    let empty: InteractRequest = from_value(json!({"start":[]})).unwrap();
    assert_eq!(omitted, empty);
    assert_eq!(to_value(omitted).unwrap(), json!({"start":[]}));
    for hints in [
        json!({"ui_locales":["fr-CA","en"],"example":true}),
        json!({"example":true}),
    ] {
        let input = json!({"start":["redirect"],"hints":hints});
        let request: InteractRequest = from_value(input.clone()).unwrap();
        assert_eq!(to_value(request).unwrap(), input);
    }
}

#[test]
fn finish_requires_method_nonce_and_usable_destination() {
    for method in ["redirect", "push"] {
        let input =
            json!({"method":method,"uri":"https://client.example/return","nonce":"example"});
        let mut finish: InteractFinish = from_value(input.clone()).unwrap();
        assert_eq!(finish.validate(), Ok(()));
        assert_eq!(to_value(&finish).unwrap(), input);
        for field in ["method", "nonce"] {
            let mut incomplete = input.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            let error = from_value::<InteractFinish>(incomplete).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("missing field `{field}`"))
            );
        }
        finish.uri = Some("/return".into());
        assert_eq!(finish.validate(), Err(FinishError::Relative));
        finish.uri = None;
        assert_eq!(finish.validate(), Err(FinishError::MissingUri));
    }
}
