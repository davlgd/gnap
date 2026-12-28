//! Compile as an independent consumer of both direct and facade imports.

use gnap::client::ClientError;
use gnap::types::{GnapError, GrantRequest, interact::StartMode};
use gnap_registry::{ErrorCode, InteractionStartMode};
use gnap_types::polymorphic::{MethodOrObject, NameField};
use serde::Serialize;
use serde_json::{Value, from_value, json, to_value};

#[test]
fn direct_and_facade_share_identity_and_extension_data() {
    let source = json!({
        "client": "example",
        "interact": {"start":["redirect",{"mode":"future","x":[null,{"a":1}]}]},
        "x-extra":{"v":null}
    });
    let direct: gnap_types::message::GrantRequest = from_value(source.clone()).unwrap();
    let facade: GrantRequest = direct;
    assert_eq!(facade.extra["x-extra"], json!({"v":null}));
    let interaction = facade.interact.as_ref().unwrap();
    let detailed: &StartMode = &interaction.start[1];
    let name: &gnap::registry::InteractionStartMode = detailed.method();
    assert_eq!(name, &InteractionStartMode::Unregistered("future".into()));
    assert_eq!(to_value(facade).unwrap(), source);
    let absent: GrantRequest = from_value(json!({"client":"example","subject":null})).unwrap();
    assert!(absent.subject.is_none());
    assert_eq!(to_value(absent).unwrap(), json!({"client":"example"}));
}

#[test]
fn detailed_start_has_an_independent_wire_oracle() {
    let start = StartMode::Detailed {
        method: "future".into(),
        params: serde_json::Map::new(),
    };
    let encoded = to_value(&start).unwrap();
    assert_eq!(from_value::<StartMode>(encoded.clone()).unwrap(), start);
    assert_eq!(
        encoded,
        json!({"mode":"future"}),
        "detailed start wire name"
    );
    let proof: gnap::types::key::Proof = from_value(json!({"method":"httpsig","x":1})).unwrap();
    assert_eq!(to_value(proof).unwrap(), json!({"method":"httpsig","x":1}));
}

#[test]
fn malformed_forms_are_distinct_from_unknown_values() {
    for value in [json!({"method":"custom"}), json!({"mode":false})] {
        assert!(from_value::<StartMode>(value).is_err());
    }
    assert!(serde_json::from_str::<StartMode>(r#"{"mode":"x","mode":"x"}"#).is_err());
    for value in [
        json!({}),
        json!({"description":"missing"}),
        json!({"code":false}),
    ] {
        assert!(from_value::<GnapError>(value).is_err());
    }
    assert!(
        from_value::<GrantRequest>(json!({"client":"example","existing_access_token":null}))
            .is_err()
    );
}

#[test]
fn typed_errors_keep_codes_and_canonicalize_descriptions() {
    for wire in [
        json!("user_denied"),
        json!("custom"),
        json!({"code":"custom","description":"reason"}),
    ] {
        let direct: gnap_types::error::GnapError = from_value(wire.clone()).unwrap();
        let error: GnapError = direct;
        let expected = if wire == json!("user_denied") {
            ErrorCode::UserDenied
        } else {
            ErrorCode::Unregistered("custom".into())
        };
        assert_eq!(error.code, expected);
        let wrapped: gnap_client::ClientError = ClientError::Server(error);
        match wrapped {
            ClientError::Server(e) => assert_eq!(to_value(e).unwrap(), wire),
            _ => panic!("expected a server error"),
        }
    }
    let code = GnapError::new(ErrorCode::UserDenied);
    let detailed: GnapError = from_value(json!({"code":"user_denied","extra":42})).unwrap();
    assert_eq!(code, detailed);
    assert_eq!(to_value(detailed).unwrap(), json!("user_denied"));
}

#[derive(Debug, PartialEq, Serialize)]
struct Local(String);

impl From<String> for Local {
    fn from(name: String) -> Self {
        Self(name)
    }
}

impl NameField for Local {
    const FIELD: &'static str = "method";
}

#[test]
fn local_name_type_preserves_method() {
    let wire: Value = json!({"method":"custom","extension":null});
    let item: MethodOrObject<Local> = from_value(wire.clone()).unwrap();
    assert_eq!(item.method(), &Local("custom".to_owned()));
    assert_eq!(to_value(item).unwrap(), wire);
}

// Compare the same bytes across releases. Inspect the encoded reply as well
// as the parse result so the old reader's normalization stays visible.
fn check_response_fields() {
    let url = "https://as.example/offer";
    for (absent, parent, field, object, pair) in [
        (
            json!({"access_token":{"value":"read","access":["read"]}}),
            "access_token",
            "manage",
            json!({"uri":url,"access_token":{"value":"manage"}}),
            json!([url,{"value":"manage"}]),
        ),
        (
            json!({"interact":{}}),
            "interact",
            "user_code_uri",
            json!({"code":"ABCD","uri":url}),
            json!(["ABCD", url]),
        ),
    ] {
        let decode = |input: &Value| {
            let bytes = serde_json::to_vec(input).unwrap();
            serde_json::from_slice::<gnap::types::GrantResponse>(&bytes)
                .map(|reply| to_value(reply).unwrap())
        };
        let with_field = |value: Value| {
            let mut input = absent.clone();
            input[parent][field] = value;
            input
        };
        let named = with_field(object);
        assert_eq!(decode(&absent).unwrap(), absent);
        assert_eq!(decode(&named).unwrap(), named);
        assert!(decode(&with_field(json!(url))).is_err());
        for (supplied, normalized) in [(pair, &named), (Value::Null, &absent)] {
            let result = decode(&with_field(supplied));
            if cfg!(feature = "wire-024") {
                assert_eq!(&result.unwrap(), normalized);
            } else {
                assert!(result.is_err(), "expected an object for {field}");
            }
        }
    }
}

#[cfg(feature = "wire-024")]
#[test]
fn the_024_reader_normalizes_non_object_fields() {
    check_response_fields();
}

#[cfg(not(feature = "wire-024"))]
#[test]
fn present_response_fields_require_objects() {
    check_response_fields();
}
