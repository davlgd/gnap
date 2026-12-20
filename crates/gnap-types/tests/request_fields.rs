//! Request and response fields at the public JSON boundary, before policy.
use gnap_types::{GnapError, GrantRequest, access::AccessItem, token::AccessTokenRequest};
use serde_json::{Value, from_value, json, to_value};

fn round_trip(value: &Value) -> Value {
    let request: GrantRequest = from_value(value.clone()).unwrap();
    let encoded = to_value(request).unwrap();
    assert_eq!(&encoded, value);
    encoded
}

#[test]
fn structured_right_types_are_strings() {
    let wire = json!({"type":"files","actions":["read"]});
    let item: AccessItem = from_value(wire.clone()).expect("valid structured right");
    assert_eq!(item.kind(), Some("files"));
    assert_eq!(to_value(item).unwrap(), wire);
    let mut numeric = wire;
    numeric["type"] = json!(17);
    let error = from_value::<AccessItem>(numeric).unwrap_err();
    assert!(error.to_string().contains("expected a string"), "{error}");
    let missing = from_value::<AccessItem>(json!({"actions":["read"]})).unwrap_err();
    assert!(missing.to_string().contains("missing field `type`"));
}

#[test]
fn references_preserve_the_decoded_text() {
    let reference = "read \"café\"";
    let item: AccessItem = from_value(json!(reference)).unwrap();
    assert_eq!(to_value(&item).unwrap(), reference);
    assert_ne!(item, AccessItem::Reference("read \"cafe\"".into()));
}

#[test]
fn user_and_client_fields_remain_independent() {
    let named = json!({"name":"Example","uri":"https://client.example/about"});
    let request = json!({"client":{"key":"known","class_id":"app","display":named},"user":"owner"});
    let wire = round_trip(&request);
    assert_eq!(wire["user"], "owner");
    assert_eq!(wire["client"]["class_id"], "app");
    assert_eq!(wire["client"]["display"], named);
    assert!(wire["client"]["display"].get("logo_uri").is_none());
    let mut image = request.clone();
    image["client"]["display"]["logo_uri"] = json!("https://client.example/logo");
    assert_eq!(
        round_trip(&image)["client"]["display"]["logo_uri"],
        "https://client.example/logo"
    );
    let plain = round_trip(&json!({"client":{"key":"known"}}));
    assert!(plain.get("user").is_none());
    assert!(plain["client"].get("class_id").is_none());
    assert!(plain["client"].get("display").is_none());
    assert_eq!(plain["client"]["key"], "known");
    let mut no_key = request.clone();
    no_key["client"].as_object_mut().unwrap().remove("key");
    assert!(from_value::<GrantRequest>(no_key).is_err());
    let mut malformed = request;
    malformed["client"]["display"] = json!("Example");
    assert!(from_value::<GrantRequest>(malformed).is_err());
}

#[test]
fn token_requests_keep_their_own_rights_flags_and_labels() {
    let read = json!({"access":["read"]});
    let mut single = json!({"client":"example","access_token":read});
    let wire = round_trip(&single);
    assert_eq!(wire["access_token"]["access"], json!(["read"]));
    assert!(wire["access_token"].get("flags").is_none());
    single["access_token"]["flags"] = json!(["bearer"]);
    assert_eq!(
        round_trip(&single)["access_token"]["flags"],
        json!(["bearer"])
    );
    let labelled = json!({"label":"a","access":["read"]});
    single["access_token"] = labelled.clone();
    assert_eq!(round_trip(&single)["access_token"], labelled);
    let invalid = from_value::<AccessTokenRequest>(json!({"label":"a"})).unwrap_err();
    assert!(invalid.to_string().contains("access"));
    let unlabelled = from_value::<AccessTokenRequest>(json!([read])).unwrap_err();
    assert!(unlabelled.to_string().contains("label"));
    let pair = json!([labelled, {"label":"b","access":["write"]}]);
    let decoded: AccessTokenRequest = from_value(pair.clone()).unwrap();
    assert_eq!(decoded.tokens[0].label.as_deref(), Some("a"));
    assert_eq!(decoded.tokens[1].label.as_deref(), Some("b"));
    for count in [1, 2] {
        let mut array = decoded.clone();
        array.tokens.truncate(count);
        let encoded = to_value(&array).unwrap();
        assert_eq!(
            encoded.as_array().unwrap(),
            &pair.as_array().unwrap()[..count]
        );
        for (index, item) in encoded.as_array().unwrap().iter().enumerate() {
            assert_eq!(item["label"], ["a", "b"][index]);
            let mut missing = array.clone();
            missing.tokens[index].label = None;
            let error = to_value(missing).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("access_token[{index}]: `label` is required")),
                "{error}"
            );
        }
    }
    assert_eq!(to_value(decoded).unwrap(), pair);
}

#[test]
fn an_error_description_requires_a_code() {
    let wire = json!({"code":"user_denied","description":"declined"});
    let error: GnapError = from_value(wire.clone()).unwrap();
    assert_eq!(error.code.as_str(), "user_denied");
    assert!(!gnap_registry::ErrorCode::from("fictional_error").is_registered());
    assert_eq!(to_value(error).unwrap(), wire);
    let bare: GnapError = from_value(json!({"code":"user_denied"})).unwrap();
    assert_eq!(to_value(bare).unwrap(), "user_denied");
    assert!(from_value::<GnapError>(json!({"description":"declined"})).is_err());
}
