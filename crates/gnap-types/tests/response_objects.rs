//! Distinguish an omitted member, the wrong JSON type and invalid object contents.

use gnap_types::{
    GrantResponse,
    interact::UserCodeUri,
    token::{AccessTokenError, TokenManage},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, from_slice, from_str, from_value, json, to_value, to_vec};

const URI: &str = "https://as.example/private-marker";

fn refused<T: DeserializeOwned>(input: &Value, field: &str) {
    let bytes = to_vec(input).unwrap();
    for result in [from_slice::<T>(&bytes), from_value::<T>(input.clone())] {
        let Err(error) = result else {
            panic!("accepted a non-object for {field}");
        };
        let detail = error.to_string();
        assert!(detail.contains(field), "missing field name");
        assert!(
            !detail.contains("private-marker"),
            "repeated an input value"
        );
    }
}

fn grant(management: Option<&Value>, multiple: bool) -> Value {
    let mut last = json!({"value":"second","access":["read"],"vendor":{"manage":null}});
    if let Some(value) = management {
        last["manage"] = value.clone();
    }
    let issued = if multiple {
        last["label"] = json!("two");
        json!([{"label":"one","value":"first","access":["write"]}, last])
    } else {
        last
    };
    json!({"access_token":issued, "app":{"user_code_uri":["a","b"]}})
}

#[test]
fn management_needs_an_object_even_inside_a_labelled_list() {
    for input in [
        json!([URI,{"value":"different"}]),
        Value::Null,
        json!(URI),
        json!(false),
        json!(1),
        json!(-1),
        json!(0.5),
    ] {
        refused::<TokenManage>(&input, "manage");
        for multiple in [false, true] {
            refused::<GrantResponse>(&grant(Some(&input), multiple), "manage");
        }
    }
}

#[test]
fn an_absent_management_field_and_a_distinct_credential_both_work() {
    let manage = json!({"uri":URI,"access_token":{"value":"different","example":true}});
    for multiple in [false, true] {
        for value in [None, Some(&manage)] {
            let input = grant(value, multiple);
            let reply: GrantResponse = from_slice(&to_vec(&input).unwrap()).unwrap();
            let tokens = reply.access_token.as_ref().unwrap();
            tokens.validate().unwrap();
            assert_eq!(
                tokens.tokens.last().unwrap().manage.is_some(),
                value.is_some()
            );
            assert_eq!(to_value(reply).unwrap(), input);
        }
        let reused = json!({"uri":URI,"access_token":{"value":"second"}});
        let reply: GrantResponse = from_value(grant(Some(&reused), multiple)).unwrap();
        assert!(matches!(
            reply.access_token.unwrap().validate(),
            Err(AccessTokenError::ManageTokenIsTheManagedToken)
        ));
    }
}

#[test]
fn user_code_uri_needs_an_object_only_at_its_declared_location() {
    for input in [
        json!(["code", URI]),
        Value::Null,
        json!(URI),
        json!(false),
        json!(1),
        json!(-1),
        json!(0.5),
    ] {
        refused::<UserCodeUri>(&input, "user_code_uri");
        refused::<GrantResponse>(
            &json!({"interact":{"user_code_uri":input}}),
            "user_code_uri",
        );
    }
    let mut reply = json!({"interact":{"other":{"user_code_uri":null}}});
    for present in [false, true] {
        if present {
            reply["interact"]["user_code_uri"] = json!({"code":"CODE","uri":URI});
        }
        let parsed: GrantResponse = from_value(reply.clone()).unwrap();
        assert_eq!(
            parsed.interact.as_ref().unwrap().user_code_uri.is_some(),
            present
        );
        assert_eq!(to_value(parsed).unwrap(), reply);
    }
}

#[test]
fn object_decoding_keeps_duplicate_checks_and_ignores_unknown_members() {
    let management = r#"{"uri":"https://as.example/manage","access_token":{"value":"distinct"}"#;
    let entry = r#"{"code":"CODE","uri":"https://as.example/code""#;
    assert!(from_str::<TokenManage>(&format!(r#"{management},"uri":"twice"}}"#)).is_err());
    assert!(from_str::<UserCodeUri>(&format!(r#"{entry},"code":"twice"}}"#)).is_err());
    // Both models ignore unknown members. Preserve that behavior without
    // converting their contents through a JSON number.
    for extra in [
        r#""unrelated":[null,1e400]"#,
        r#""unrelated":{"manage":false}"#,
    ] {
        let parsed: TokenManage = from_str(&format!("{management},{extra}}}")).unwrap();
        assert_eq!(parsed.uri, "https://as.example/manage");
        let code: UserCodeUri = from_str(&format!("{entry},{extra}}}")).unwrap();
        assert_eq!(code.code, "CODE");
    }
}

fn check_unfinished(bytes: &[u8]) {
    use serde_json::error::Category;
    use std::io::{self, Read};

    struct Stopped;
    impl Read for Stopped {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("synthetic read stop"))
        }
    }

    let offset = bytes.len();
    let truncated = from_slice::<GrantResponse>(bytes).unwrap_err();
    assert_eq!(truncated.classify(), Category::Eof, "prefix {offset}");
    let interrupted =
        serde_json::from_reader::<_, GrantResponse>(bytes.chain(Stopped)).unwrap_err();
    assert_eq!(interrupted.classify(), Category::Io, "prefix {offset}");
}

#[test]
fn the_object_reader_preserves_transport_and_json_error_categories() {
    use serde_json::error::Category;

    let manage = r#""uri":"https://as.example/api","access_token":{"value":"other"}"#;
    for (prefix, fields, end) in [
        (
            r#"{"access_token":{"value":"read","access":["read"],"manage":{"#,
            manage,
            "}}}",
        ),
        (
            r#"{"access_token":[{"value":"first","label":"A","access":["read"]},{"value":"second","label":"B","access":["write"],"manage":{"#,
            manage,
            "}}]}",
        ),
        (
            r#"{"interact":{"user_code_uri":{"#,
            r#""code":"CODE","uri":"https://as.example/entry""#,
            "}}}",
        ),
    ] {
        let start = format!("{prefix}{fields}");
        let complete = format!("{start}{end}");
        from_str::<GrantResponse>(&complete).unwrap();
        for offset in 0..complete.len() {
            check_unfinished(&complete.as_bytes()[..offset]);
        }
        let malformed = from_str::<GrantResponse>(&format!("{start}!{end}")).unwrap_err();
        assert_eq!(malformed.classify(), Category::Syntax);
        let incomplete = from_str::<GrantResponse>(&format!("{prefix}{end}")).unwrap_err();
        assert_eq!(incomplete.classify(), Category::Data);
    }
}

#[test]
fn an_unfinished_array_reports_the_read_error_before_the_wrong_type() {
    use serde_json::error::Category;

    for (prefix, end, field) in [
        (
            r#"{"access_token":{"value":"v","manage":"#,
            "}}",
            "access_token.manage",
        ),
        (
            r#"{"access_token":[{"value":"v"},{"value":"w","manage":"#,
            "}]}",
            "access_token.manage",
        ),
        (
            r#"{"interact":{"user_code_uri":"#,
            "}}",
            "interact.user_code_uri",
        ),
    ] {
        let start = format!(r#"{prefix}["https://as.example",{{"value":"other"}} "#);
        for offset in prefix.len() + 1..=start.len() {
            check_unfinished(&start.as_bytes()[..offset]);
        }
        // A complete array establishes the wrong type even if the outer
        // message ends immediately after it.
        for suffix in ["", end] {
            let input = format!("{start}]{suffix}");
            let wrong_type = from_str::<GrantResponse>(&input).unwrap_err();
            assert_eq!(wrong_type.classify(), Category::Data);
            assert!(wrong_type.to_string().contains(field));
        }
        for array in ["[1 2]", "[1,]", r#"["a",{"n":}]"#] {
            let input = format!("{prefix}{array}{end}");
            let malformed = from_str::<GrantResponse>(&input).unwrap_err();
            assert_eq!(malformed.classify(), Category::Syntax);
        }
    }
}
