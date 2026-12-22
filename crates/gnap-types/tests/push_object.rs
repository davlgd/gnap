//! A push is a JSON object with named fields, including any extensions.
use gnap_types::interact::{CallbackError, InteractCallback};

#[test]
fn push_requires_named_fields_and_preserves_extension_handling() {
    let push = br#"
        { "extra": ["ignored"], "interact_ref":"sample-ref", "hash":"sample-hash" }
    "#;
    let callback = InteractCallback::from_push(push).unwrap();
    assert_eq!(callback.interact_ref, "sample-ref");
    assert_eq!(callback.hash, "sample-hash");
    for body in [
        r#"["sample-hash","sample-ref"]"#,
        r#"  ["sample-hash","sample-ref"]"#,
        r#""sample-hash""#,
        "null",
        "false",
        "0",
        "",
        r#"{"hash":"sample-hash","hash":"same","interact_ref":"sample-ref"}"#,
        r#"{"hash":"sample-hash","interact_ref":"sample-ref","interact_ref":"same"}"#,
        r#"{"hash":"sample-hash","interact_ref":"sample-ref"} []"#,
    ] {
        assert!(
            matches!(
                InteractCallback::from_push(body.as_bytes()),
                Err(CallbackError::Malformed(_))
            ),
            "accepted malformed push: {body}"
        );
    }
}
