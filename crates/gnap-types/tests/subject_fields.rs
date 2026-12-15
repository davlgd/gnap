//! Synthetic user hints are independent of the formats requested for release.
use gnap_types::{
    message::GrantRequest,
    user::{Assertion, User},
};
use serde_json::{from_value, json, to_value};

#[test]
fn hints_and_output_formats_round_trip_separately() {
    let ids = json!([{"format":"opaque","id":"example"},
                     {"format":"iss_sub","iss":"https://as.example","sub":"example"}]);
    let assertions = json!([{"format":"id_token","value":"synthetic"}]);
    let base = json!({"client":"example","access_token":{"access":["files"]}});
    let grant: GrantRequest = from_value(base.clone()).unwrap();
    assert_eq!(to_value(grant).unwrap(), base);
    for subject in [
        json!({"sub_id_formats":["opaque","iss_sub"]}),
        json!({"sub_id_formats":["opaque","iss_sub"],"assertion_formats":["id_token"]}),
        json!({"sub_ids":ids}),
    ] {
        for user in [
            None,
            Some(json!("example%20reader")),
            Some(json!({})),
            Some(json!({"sub_ids":ids})),
            Some(json!({"assertions":assertions})),
        ] {
            let mut input = base.clone();
            input["subject"] = subject.clone();
            if let Some(hint) = user {
                input["user"] = hint;
            }
            let request: GrantRequest = from_value(input.clone()).unwrap();
            match request.user.as_ref() {
                Some(User::ByValue(_)) => assert!(input["user"].is_object()),
                Some(User::ByReference(reference)) => assert_eq!(reference, "example%20reader"),
                None => assert!(input.get("user").is_none()),
            }
            assert_eq!(to_value(request).unwrap(), input);
        }
    }
}

#[test]
fn malformed_hints_fail_at_the_field_under_test() {
    let empty = from_value::<User>(json!("")).unwrap_err();
    assert!(empty.to_string().contains("a reference cannot be empty"));
    let absent = from_value::<Assertion>(json!({"value":"synthetic"})).unwrap_err();
    assert!(absent.to_string().contains("missing field `format`"));
    let object = json!({"format":"id_token","value":{}});
    let invalid = from_value::<Assertion>(object.clone()).unwrap_err();
    assert!(invalid.to_string().contains("expected a string"));
    let invalid = from_value::<User>(json!({"assertions":[object]})).unwrap_err();
    assert!(invalid.to_string().contains("expected a string"));
}
