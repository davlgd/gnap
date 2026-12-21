//! Follow a grant through consent, a recoverable refusal and token selection.
mod consent;
mod continuation;
mod labels;

use gnap::{client::HttpResponse, crypto::Ed25519Signer};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const GRANT: &str = "https://as.example/gnap";
const READ: &str = "files:read";
const NOW: u64 = 1_700_000_000;
const KEY_ID: &str = "example-client";

fn main() -> std::result::Result<(), &'static str> {
    // Don't print raw errors, which can include data from a response.
    let key = Ed25519Signer::generate(KEY_ID).map_err(|_| "could not generate client key")?;
    consent::run(&key).map_err(|_| "unexpected consent outcome")?;
    continuation::run(&key).map_err(|_| "unexpected continuation outcome")?;
    labels::run(&key).map_err(|_| "unexpected token selection")
}

fn reply(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Cache-Control".into(), "no-store".into()),
        ],
        body: body.to_string().into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_decisions_and_callbacks_follow_their_grants() {
        let key = Ed25519Signer::generate(KEY_ID).unwrap();
        assert!(consent::run(&key).is_ok());
    }

    #[test]
    fn replacement_waits_from_receipt_and_lost_replies_stop() {
        let key = Ed25519Signer::generate(KEY_ID).unwrap();
        assert!(continuation::run(&key).is_ok());
    }

    #[test]
    fn files_never_falls_back_to_reports() {
        let key = Ed25519Signer::generate(KEY_ID).unwrap();
        assert!(labels::run(&key).is_ok());
    }
}
