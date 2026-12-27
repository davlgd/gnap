//! Verify client knowledge separately from the durable AS state and the actual resource bytes.

use crate::{Case, NOW, READ, Result, WRITE, process::Worker, storage};
use durable_tls::{
    checkpoint::Store,
    transport::{LOST, Wire},
};
use gnap::{
    client::{ClientError, HttpRequest, HttpTransport, Session, Step, sign_request},
    crypto::{Ed25519Signer, Signer},
    registry::ErrorCode,
    server::{GrantId, GrantSelector, GrantStore},
    types::{GrantRequest, key::Key, token::TokenValue},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn key(signer: &Ed25519Signer) -> Key {
    serde_json::from_value(json!({"proof":"httpsig","jwk":signer.public_jwk().unwrap()})).unwrap()
}

fn grant<'a>(
    wire: &'a Wire,
    signer: &'a Ed25519Signer,
    right: &str,
) -> Session<&'a Wire, &'a Ed25519Signer> {
    let request: GrantRequest = serde_json::from_value(json!({
        "client":{"key": key(signer)}, "access_token":{"access":[right]}
    }))
    .unwrap();
    let mut session = Session::new(wire, signer, format!("{}/gnap", wire.origin()));
    assert!(matches!(
        session.start(&request, NOW),
        Ok(Step::Approved(_))
    ));
    assert!(
        session
            .usable_token(None, NOW + crate::LIFETIME - 1)
            .is_some()
    );
    assert!(session.usable_token(None, NOW + crate::LIFETIME).is_none());
    session
}

// Private test observation. No management credential or unknown token is returned to the client.
fn committed(previous: &TokenValue, next: &Key, changed: bool) {
    let db = Store::open();
    let snapshot = db.lookup(GrantSelector::Id(GrantId(1))).unwrap().unwrap();
    assert_eq!(snapshot.revision.0, u64::from(changed));
    assert_eq!(snapshot.aggregate.tokens.len(), 1);
    let current = &snapshot.aggregate.tokens.values().next().unwrap().token;
    assert_eq!(&current.value != previous, changed);
    assert!(current.key.as_ref() == changed.then_some(next));
    assert_eq!(
        db.lookup(GrantSelector::AccessToken(previous.as_str()))
            .unwrap()
            .is_none(),
        changed
    );
    assert!(
        db.lookup(GrantSelector::AccessToken(current.value.as_str()))
            .unwrap()
            .is_some()
    );
}

pub fn exercise(
    mode: Case,
    authority: Wire,
    files: Wire,
    worker: Arc<Mutex<Worker>>,
    observed: Arc<crate::Observations>,
) -> Result<()> {
    let discovery = authority.send(HttpRequest::new(
        "OPTIONS",
        format!("{}/gnap", authority.origin()),
    ))?;
    let document: Value = serde_json::from_slice(&discovery.body).unwrap();
    assert_eq!(discovery.status, 200);
    assert_eq!(
        document["key_rotation_supported"].as_bool(),
        Some(mode != Case::Disabled)
    );
    let before_pid = worker.lock().unwrap().pid();
    let original = Ed25519Signer::generate("reader").unwrap();
    let second = Ed25519Signer::generate("writer").unwrap();
    let new = Arc::new(Ed25519Signer::generate("replacement").unwrap());
    let binding = key(&new);
    let mut reader = grant(&authority, &original, READ);
    let mut writer = grant(&authority, &second, WRITE);
    let old = reader.usable_token(None, NOW).unwrap().value.clone();
    let write = writer.usable_token(None, NOW).unwrap().value.clone();
    assert!(old != write);
    committed(&old, &binding, false);

    let send = |input: Option<&[u8]>,
                value: &TokenValue,
                signer: &dyn Signer,
                active: bool,
                status: u16,
                body: &[u8]| {
        let n = observed.active.lock().unwrap().len();
        let method = if input.is_some() { "PUT" } else { "GET" };
        let mut r = HttpRequest::new(method, format!("{}/notes", files.origin()));
        if let Some(bytes) = input {
            r = r.json_body(bytes.to_vec());
        }
        let prior = observed.note.lock().unwrap().clone();
        let signed = sign_request(r, signer, Some(value), NOW).unwrap();
        let reply = files.send(signed).unwrap();
        assert_eq!(
            &observed.active.lock().unwrap()[n..],
            &[active],
            "one introspection"
        );
        assert_eq!(reply.status, status, "resource status");
        assert!(reply.body == body, "exact response bytes");
        let expected = if status == 204 {
            input.unwrap()
        } else {
            prior.as_slice()
        };
        assert!(
            *observed.note.lock().unwrap() == expected,
            "exact stored bytes"
        );
    };
    send(None, &old, &original, true, 200, b"first");
    send(Some(b"99"), &old, &original, false, 403, b"");
    send(None, &old, &original, true, 200, b"first");
    send(None, &write, &second, false, 403, b"");
    send(Some(b"42"), &write, &second, true, 204, b"");
    send(None, &old, &original, true, 200, b"42");
    let before = storage::count();
    let result = reader.rotate_key(None, new.clone(), &binding, NOW);
    let success = mode == Case::Allowed;
    let changed = matches!(mode, Case::Allowed | Case::RestartAfter | Case::ReopenAfter);
    match mode {
        Case::Disabled | Case::Refused => {
            assert!(
                matches!(result,Err(ClientError::Server(e)) if e.code==ErrorCode::KeyRotationNotSupported),
                "expected policy refusal"
            );
        }
        Case::Allowed => {
            let rotated = result.expect("rotation");
            assert!(rotated.value != old && rotated.key.as_ref() == Some(&binding));
        }
        _ => assert!(
            matches!(result, Err(ClientError::Transport(e)) if e==LOST),
            "lost HTTPS reply"
        ),
    }
    assert_eq!(
        storage::count() - before,
        if mode == Case::Disabled { 0 } else { 2 },
        "paired reservation"
    );
    assert_eq!(
        worker.lock().unwrap().pid() != before_pid,
        mode.interrupt().is_some(),
        "process boundary"
    );
    assert_eq!(
        worker.lock().unwrap().dropped,
        matches!(
            mode,
            Case::ReopenAfter | Case::ReopenBefore | Case::RestartBefore | Case::RestartAfter
        ),
        "controlled interruption"
    );
    committed(&old, &binding, changed);
    let local = reader.usable_token(None, NOW).unwrap().value.clone();
    assert_eq!(local != old, success, "local adoption only after a reply");
    send(
        None,
        &old,
        &original,
        !changed,
        if changed { 403 } else { 200 },
        if changed { b"" } else { b"42" },
    );
    if success {
        send(None, &local, &original, true, 403, b"");
        send(None, &local, &*new, true, 200, b"42");
    }
    send(Some(b"73"), &write, &second, true, 204, b"");
    writer.revoke_token(None, NOW).expect("retire writer");
    assert!(writer.usable_token(None, NOW).is_none());
    send(Some(b"99"), &write, &second, false, 403, b"");
    if !changed || success {
        let current = reader.signer_for(None).unwrap();
        send(None, &local, current, true, 200, b"73");
        reader.revoke_token(None, NOW).expect("retire reader");
        assert!(reader.usable_token(None, NOW).is_none());
        send(
            None,
            &local,
            if success { &*new } else { &original },
            false,
            403,
            b"",
        );
    }
    Ok(())
}
