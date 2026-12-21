//! Scripted batch responses, including a partial approval.
use crate::{GRANT, NOW, READ, Result, reply};
use gnap::{
    client::{
        ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request_with_key,
    },
    crypto::Ed25519Signer,
    types::{GrantRequest, access::AccessItem, key::KeyObject},
};
use serde_json::json;
use std::cell::Cell;

const FILES: &str = "files";
const FILE: &str = "https://files.example/notes";
const FILE_TOKEN: &str = "fixture-files";

struct Script {
    include_files: bool,
    reports_key: Option<&'static str>,
    calls: Cell<u32>,
}

impl HttpTransport for Script {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        match (request.method.as_str(), request.url.as_str()) {
            ("POST", GRANT) => {
                let body = request.body.as_deref().ok_or("missing grant body")?;
                let grant: serde_json::Value =
                    serde_json::from_slice(body).map_err(|_| "invalid grant body")?;
                assert!(
                    grant["access_token"]
                        == json!([
                            {"label": "files", "access": ["files:read"]},
                            {"label": "reports", "access": ["reports:read"]}
                        ]),
                    "expected files then reports with their requested rights"
                );
                let mut tokens = vec![json!({
                    "label": "reports", "value": "fixture-reports",
                    "access": ["reports:read"], "expires_in": 2
                })];
                if let Some(reference) = self.reports_key {
                    tokens[0]["key"] = json!(reference);
                }
                if self.include_files {
                    tokens.push(json!({
                        "label": FILES, "value": FILE_TOKEN, "access": [READ], "expires_in": 1
                    }));
                }
                Ok(reply(200, &json!({"access_token": tokens})))
            }
            ("GET", FILE) => {
                assert!(
                    request
                        .header_values("Authorization")
                        .eq([format!("GNAP {FILE_TOKEN}")])
                );
                assert_eq!(request.header_values("Signature").count(), 1);
                Ok(reply(200, &json!({"document": "notes"})))
            }
            _ => Err("unexpected request"),
        }
    }
}

fn read_files(
    session: &Session<&Script, &Ed25519Signer>,
    script: &Script,
    key: &KeyObject,
    now: u64,
) -> Result<bool> {
    let Some(token) = session
        .usable_tokens(now)
        .unwrap_or_default()
        .into_iter()
        .find(|token| token.label.as_deref() == Some(FILES))
    else {
        return Ok(false);
    };
    assert!(
        token.access.as_deref() == Some(&[AccessItem::Reference(READ.into())]),
        "selected a sibling right"
    );
    let signed = sign_request_with_key(
        HttpRequest::new("GET", FILE),
        session.signer_for(token.label.as_deref())?,
        key,
        Some(&token.value),
        now,
    )?;
    let response = script.send(signed)?;
    assert_eq!(response.status, 200);
    Ok(true)
}

/// Read files with a reversed batch and repeat with a partial approval.
pub fn run(key: &Ed25519Signer) -> Result<()> {
    let request: GrantRequest = serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": key.public_jwk()?}},
        "access_token": [
            {"label": FILES, "access": [READ]},
            {"label": "reports", "access": ["reports:read"]}
        ]
    }))?;
    let public = request
        .client
        .as_value()
        .and_then(|client| client.key.as_value())
        .ok_or("expected an inline public key")?;
    for (include_files, reports_key) in [
        (true, None),
        (false, None),
        (true, Some("separate-reports-key")),
    ] {
        let script = Script {
            include_files,
            reports_key,
            calls: Cell::new(0),
        };
        let mut session = Session::new(&script, key, GRANT);
        assert!(matches!(session.start(&request, NOW)?, Step::Approved(_)));
        let live = session.usable_tokens(NOW).ok_or("expected reports")?;
        assert_eq!(script.calls.get(), 1);
        let expected = if include_files {
            &["reports", FILES][..]
        } else {
            &["reports"][..]
        };
        assert!(
            live.iter()
                .map(|t| t.label.as_deref())
                .eq(expected.iter().copied().map(Some))
        );
        // Distinguish the signers in a separate run. An explicit key reference
        // needs a resolver, so this session can present only the files token.
        if reports_key.is_some() {
            assert!(matches!(
                session.signer_for(Some("reports")),
                Err(ClientError::Usage(_))
            ));
            assert!(session.signer_for(Some(FILES)).is_ok());
            assert!(
                matches!(read_files(&session, &script, public, NOW), Ok(true)),
                "the files credential needs its own signer"
            );
            assert_eq!(script.calls.get(), 2);
            continue;
        }
        assert_eq!(read_files(&session, &script, public, NOW)?, include_files);
        assert_eq!(script.calls.get(), 1 + u32::from(include_files));

        if include_files {
            // The session holds both tokens even after one expires.
            let later = NOW + 1;
            let live = session.usable_tokens(later).ok_or("expected reports")?;
            assert!(matches!(live.as_slice(), [t] if t.label.as_deref() == Some("reports")));
            assert!(matches!(
                session.signer_for(None),
                Err(ClientError::Usage(_))
            ));
            assert!(!read_files(&session, &script, public, later)?);
            assert_eq!(script.calls.get(), 2, "extra request after expiry");
            println!("Script | reversed labels | signed files GET, no GET after expiry");
        } else {
            // Implicit selection could sign for reports. Files still has no grant.
            assert!(session.signer_for(None).is_ok());
            println!("Script | files omitted | no GET despite a live reports token");
        }
    }
    Ok(())
}
