//! Public JSON diagnostics for GNAP errors and malformed input.
use gnap_types::{GnapError, GrantResponse};
use serde_json::{from_value, json, to_value};

#[test]
fn malformed_error_objects_name_only_the_field_to_fix() {
    for (error, reason) in [
        (json!({"description":"PRIVATE"}), "error.code is required"),
        (json!({"code":987_654}), "error.code must be a string"),
        (json!({"code":-987_654}), "error.code must be a string"),
        (json!({"code":123.5}), "error.code must be a string"),
        (json!({"code":true}), "error.code must be a string"),
        (json!({"code":["PRIVATE"]}), "error.code must be a string"),
        (json!({"code":{}}), "error.code must be a string"),
        (json!({"code":null}), "error.code must be a string"),
        (
            json!({"code":"invalid_request","description":987_654}),
            "error.description must be a string when set",
        ),
    ] {
        let message = from_value::<GrantResponse>(json!({"error":error})).unwrap_err();
        assert_eq!(message.to_string(), format!("{reason} (RFC 9635 §3.6)"));
    }

    for (object, field) in [
        (r#"{"code":"x","code":"y"}"#, "code"),
        (
            r#"{"code":"x","description":null,"description":"y"}"#,
            "description",
        ),
    ] {
        let error = serde_json::from_str::<GnapError>(object).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with(&format!("duplicate field `{field}`"))
        );
    }
}

#[test]
fn incomplete_error_strings_keep_the_parser_location() {
    for input in [
        r#"{"error":{"code":"PRIVATE"#,
        r#"{"error":{"code":"user_denied","description":"PRIVATE"#,
    ] {
        let error = serde_json::from_str::<GrantResponse>(input).unwrap_err();
        assert!(error.is_eof(), "{error}");
        assert_eq!((error.line(), error.column()), (1, input.len()));
        assert!(!error.to_string().contains("PRIVATE"));
    }

    let bad_escape = r#"{"error":{"code":"PRIVATE\q"}}"#;
    let error = serde_json::from_str::<GrantResponse>(bad_escape).unwrap_err();
    assert!(error.is_syntax(), "{error}");
    assert!(!error.to_string().contains("PRIVATE"));
}

#[test]
fn an_error_keeps_unknown_codes_but_drops_unmodeled_members() {
    for (wire, expected) in [
        (json!("x-error"), json!("x-error")),
        (
            json!({"code":"x-error","description":null}),
            json!("x-error"),
        ),
        (
            json!({"code":"x-error","description":"reason","extra":{"x":1}}),
            json!({"code":"x-error","description":"reason"}),
        ),
    ] {
        let response: GrantResponse = from_value(json!({"error":wire})).unwrap();
        assert_eq!(to_value(response).unwrap(), json!({"error":expected}));
    }
}
