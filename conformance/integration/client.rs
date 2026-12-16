//! Two calls from a client outside the SDK workspace.
use gnap_crypto::httpsig::fresh_nonce;
use gnap_types::interact::InteractFinish;

fn callback() -> InteractFinish {
    serde_json::from_value(serde_json::json!({
        "method": "redirect",
        "uri": "https://client.example/return",
        "nonce": fresh_nonce().unwrap()
    }))
    .unwrap()
}

#[test]
fn the_client_allocates_a_nonce_per_request() {
    let first = callback();
    let next = callback();
    first.validate().unwrap();
    next.validate().unwrap();
    assert!(first.nonce.is_ascii() && next.nonce.is_ascii());
    assert_ne!(first.nonce, next.nonce);

    // Validation alone cannot tell whether an application reused a nonce.
    let mut reused = next;
    reused.nonce.clone_from(&first.nonce);
    reused.validate().unwrap();
    assert_eq!(first.nonce, reused.nonce);
}
