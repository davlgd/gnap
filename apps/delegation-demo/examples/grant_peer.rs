//! Send one synthetic grant and three refusal controls to a local process.
//! The private key never leaves this process. No endpoint receives the request.
use gnap_client::{HttpRequest, sign_request_with_key};
use gnap_crypto::{Ed25519Signer, Expectations, SignedRequest, VerifyError, verify_request};
use gnap_types::{key::KeyObject, message::GrantRequest};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::Cell;
use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FIXTURE_BYTES: u64 = 4096;
const ENDPOINT: &str = "https://as.example/transaction";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    endpoint: String,
    access: Value,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    io::stdin()
        .take(MAX_FIXTURE_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_FIXTURE_BYTES {
        return Err("oversized fixture".into());
    }
    let recipe: Recipe = serde_json::from_slice(&input)?;
    if recipe.endpoint != ENDPOINT {
        return Err("unexpected synthetic endpoint".into());
    }
    let signer = Ed25519Signer::generate("reader")?;
    let key: KeyObject = serde_json::from_value(json!({
        "proof": "httpsig", "jwk": signer.public_jwk()?
    }))?;
    let input = json!({
        "client": {"key": key}, "access_token": {"access": recipe.access}
    });
    let grant: GrantRequest = serde_json::from_value(input.clone())?;
    let body = serde_json::to_string(&grant)?;
    assert_eq!(serde_json::from_str::<Value>(&body)?, input);
    let mut post = HttpRequest::new("POST", ENDPOINT).header("Content-Type", "application/json");
    post.body = Some(body.as_bytes().to_vec());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let signed = sign_request_with_key(post, &signer, &key, None, now)?;
    assert_eq!(signed.body.as_deref(), Some(body.as_bytes()));

    let mut bare = signed.clone();
    bare.headers.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("signature") && !name.eq_ignore_ascii_case("signature-input")
    });
    let reservations = Cell::new(0);
    let verify = |http: &HttpRequest| {
        verify_request(
            &SignedRequest {
                method: &http.method,
                target_uri: &http.url,
                headers: &http.headers,
                body: http.body.as_deref(),
            },
            &signer.verifier(),
            &Expectations {
                now,
                max_clock_skew: 0,
                key_id: Some("reader"),
            },
            &|_: &str, _: u64| {
                reservations.set(reservations.get() + 1);
                true
            },
        )
    };
    assert!(verify(&signed).is_ok(), "signed grant control");
    assert_eq!(reservations.get(), 1, "signed request");
    assert_eq!(verify(&bare), Err(VerifyError::Unsigned));
    assert_eq!(reservations.get(), 1, "unsigned request reserved a nonce");

    let mut missing = input.clone();
    missing.as_object_mut().unwrap().remove("client").unwrap();
    let mut scalar = input;
    scalar["access_token"]["access"][0]["actions"] = json!("read");
    let controls = [missing, scalar].map(|case| {
        let accepted = serde_json::from_value::<GrantRequest>(case.clone()).is_ok();
        json!({"request": case, "accepted": accepted})
    });
    // The driver sends this frame over a pipe. Reports contain only decisions.
    println!(
        "{}",
        json!({
            "method": signed.method, "url": signed.url, "headers": signed.headers,
            "body": body, "controls": controls, "unsigned": bare.headers
        })
    );
    Ok(())
}
