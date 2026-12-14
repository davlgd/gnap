//! Inspect file operations at the RS, without the browser client's summaries.
use super::{launch, resource_call, role_config};
use gnap_biscuit::{Error, LiveDecision, RequestContext, VerifiedToken};
use gnap_biscuit_files::{
    SKEW,
    config::{self, Config},
    http::{self, Network},
    now,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{Ps256Signer, Signer};
use gnap_types::token::TokenValue;

const KEY_BITS: usize = 2048;
const WINDOW: u64 = 120;

fn request(
    key: &Ps256Signer,
    token: &TokenValue,
    rs: &str,
    method: &str,
    file: &str,
) -> HttpRequest {
    let mut request = HttpRequest::new(method, format!("{rs}/files/{file}"));
    if method == "PUT" {
        request = request.header("content-type", "text/plain");
        request.body = Some(b"synthetic revision".to_vec());
    }
    sign_request(request, key, Some(token), now().unwrap()).unwrap()
}

fn compare(
    client: &reqwest::blocking::Client,
    config: &Config,
    holder: &Ps256Signer,
    parent: &TokenValue,
    child: &TokenValue,
) {
    let rs = config.rs_origin.value.as_str();
    let call = |key, token, method, file| {
        resource_call(client, &request(key, token, rs, method, file), rs, &rs[7..])
    };
    for (generation, token, write) in [("parent", parent, 200), ("child", child, 403)] {
        for (method, file, status) in [
            ("GET", "notes", 200),
            ("PUT", "draft", write),
            ("PUT", "notes", 403),
            ("GET", "draft", 403),
        ] {
            assert_eq!(
                call(holder, token, method, file),
                status,
                "{generation} {method} {file}"
            );
        }
    }
    let read = request(holder, parent, rs, "GET", "notes");
    let response = super::resource_response(client, &read, rs, &rs[7..]);
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().unwrap()).unwrap();
    assert_eq!(
        body["content"], "Synthetic notes: local attenuation preserves the client's key.\n",
        "refused writes must preserve the original notes"
    );

    let other = Ps256Signer::generate(KEY_BITS, holder.key_id()).unwrap();
    assert_ne!(other.thumbprint(), holder.thumbprint());
    assert_eq!(call(&other, child, "GET", "notes"), 403);
    assert_eq!(call(holder, child, "GET", "notes"), 200);

    let verified = VerifiedToken::from_token(parent, &config.roots().unwrap()).unwrap();
    let cutoff = now().unwrap();
    let future = verified.attenuate(None, Some(cutoff + WINDOW)).unwrap();
    let expired = verified.attenuate(None, Some(cutoff)).unwrap();
    assert_eq!(call(holder, &future, "GET", "notes"), 200);
    assert_eq!(call(holder, &expired, "GET", "notes"), 403);
    assert_eq!(call(holder, parent, "GET", "notes"), 200);

    // Keep the issued token, public origin, target and signed bytes fixed.
    // Only the verifier's local trust context varies between these checks.
    let issuer = format!("{}/gnap", config.as_origin.value);
    let read = request(holder, parent, rs, "GET", "notes");
    let timestamp = now().unwrap();
    for (expected_issuer, audience, result) in [
        ("https://other.example/gnap", rs, Err(Error::Denied)),
        (issuer.as_str(), "https://other.example", Err(Error::Denied)),
        (issuer.as_str(), rs, Ok(())),
    ] {
        let context = RequestContext {
            issuer: expected_issuer,
            audience,
            max_clock_skew: SKEW,
        };
        let mut consulted = false;
        let decision = verified.authorize(
            &http::signed(&read),
            &context,
            &|_: &str, _: u64| true,
            &mut || Some(timestamp),
            &mut |_, _| {
                consulted = true;
                LiveDecision::Allowed
            },
        );
        assert_eq!(decision, result);
        assert_eq!(consulted, result.is_ok());
    }
}

fn retired(
    client: &reqwest::blocking::Client,
    rs: &str,
    key: &Ps256Signer,
    parent: &TokenValue,
    child: &TokenValue,
) {
    for token in [parent, child] {
        let read = request(key, token, rs, "GET", "notes");
        assert_eq!(resource_call(client, &read, rs, &rs[7..]), 403);
    }
}

#[test]
fn direct_file_rights_and_retirement() {
    let (processes, _, origins, client) = launch(2);
    let config = role_config(&processes, &origins, config::Role::Client);
    let network = Network::new(config.as_origin.clone()).unwrap();
    let client_key = config.signer("client").unwrap();
    let mut active =
        gnap_client::Session::new(&network, &client_key, format!("{}/gnap", origins[0]));
    let issued = active
        .start(
            &gnap_biscuit_files::client::grant(&client_key, &origins[1]).unwrap(),
            gnap_biscuit_files::now().unwrap(),
        )
        .unwrap();
    let value = &issued.response().access_token.as_ref().unwrap().tokens[0].value;
    let narrowed = gnap_biscuit::VerifiedToken::from_token(value, &config.roots().unwrap())
        .unwrap()
        .attenuate(Some(&format!("{}/files/notes", origins[1])), None)
        .unwrap();
    compare(&client, &config, &client_key, value, &narrowed);
    active
        .revoke_token(None, gnap_biscuit_files::now().unwrap())
        .unwrap();
    retired(&client, &origins[1], &client_key, value, &narrowed);
}
