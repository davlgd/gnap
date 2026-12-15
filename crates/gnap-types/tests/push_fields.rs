//! Decoding a push body is separate from checking the digest on receipt.
use gnap_types::interact::{CallbackError, InteractCallback};

#[test]
fn push_requires_a_reference_even_with_a_hash() {
    let both = br#"{"hash":"synthetic","interact_ref":"example"}"#;
    let callback = InteractCallback::from_push(both).unwrap();
    assert_eq!(callback.interact_ref, "example");
    let incomplete = br#"{"hash":"synthetic"}"#;
    let Err(CallbackError::Malformed(message)) = InteractCallback::from_push(incomplete) else {
        panic!("missing reference must fail decoding");
    };
    assert!(message.contains("missing field `interact_ref`"));
}
