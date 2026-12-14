//! Local interoperability check with the independent Node.js test AS.
//! No network, browser or external user. A line on the pipe carries a
//! provisioning message, a simulated interaction or an HTTP message.
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_crypto::{Ps256Signer, Ps256Verifier, httpsig::fresh_nonce};
use gnap_registry::ErrorCode;
use gnap_subject::{AssertionError, Trust};
use gnap_types::interact::InteractCallback;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

const GRANT: &str = "https://as.example/tx";
const CALLBACK: &str = "https://client.example/finish";
const ISSUERS: [&str; 2] = ["https://one.example", "https://two.example"];
const KEY_BITS: usize = 2048;

struct Peer {
    input: RefCell<ChildStdin>,
    output: RefCell<BufReader<ChildStdout>>,
}

impl Peer {
    fn read(&self) -> Value {
        let mut line = String::new();
        self.output.borrow_mut().read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("expected a reply from the local test peer")
    }

    fn exchange(&self, message: &Value) -> Value {
        writeln!(self.input.borrow_mut(), "{message}").unwrap();
        self.read()
    }
}

impl HttpTransport for Peer {
    type Error = String;

    fn send(&self, req: HttpRequest) -> Result<HttpResponse, String> {
        let body = String::from_utf8(req.body.unwrap()).unwrap();
        let reply = self.exchange(&json!({
            "method": req.method, "url": req.url, "headers": req.headers, "body": body
        }));
        Ok(HttpResponse {
            status: serde_json::from_value(reply["status"].clone()).unwrap(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: serde_json::to_vec(&reply["body"]).unwrap(),
        })
    }
}

fn exercise(
    peer: &Peer,
    keys: &[Ps256Verifier; 2],
    signer: &Ps256Signer,
    owner: &str,
    issuer: usize,
    decision: &str,
) {
    let trust = Trust {
        as_endpoint: GRANT,
        issuer: ISSUERS[issuer],
        key: &keys[issuer],
        max_age: 120,
        clock_skew: 0,
    };
    let grant = serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": signer.public_jwk().unwrap()}},
        "interact": {"start":["redirect"], "finish":{
            "method":"redirect", "uri": CALLBACK, "nonce":fresh_nonce().unwrap()}},
        "subject":{"sub_id_formats":["opaque"], "assertion_formats":["id_token"]}
    }))
    .unwrap();
    let mut session = Session::new(peer, signer, GRANT);
    let Step::Pending(pending) = session.start(&grant, 1000).unwrap() else {
        panic!("expected interaction")
    };
    assert!(pending.subject.is_none() && pending.access_token.is_none());
    interact(
        peer,
        &mut session,
        &pending.interact.unwrap().redirect.unwrap(),
        owner,
        issuer,
        decision,
    );
    let result = session.continue_grant(1010);
    if decision == "deny" {
        assert!(matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::UserDenied));
        assert!(session.subject().is_none() && session.usable_tokens(1010).is_none());
        return;
    }
    assert!(matches!(result, Ok(Step::Approved(_))));
    let checked = session.verify_subject(&trust, 1010);
    match decision {
        "wrong-nonce" => assert_eq!(checked.err(), Some(AssertionError::Nonce)),
        "wrong-audience" => assert_eq!(checked.err(), Some(AssertionError::Recipient)),
        "allow" => {
            let identity = checked.unwrap().identity;
            assert_eq!(identity.issuer(), trust.issuer);
            assert_eq!(identity.subject(), owner);
            // The opaque value is AS policy. The signed subject alone cannot authenticate it.
            let ids = session
                .subject()
                .unwrap()
                .subject
                .sub_ids
                .as_deref()
                .unwrap();
            assert!(matches!(ids, [id] if id.format == "opaque" && id.value["id"] == owner));
            let other = 1 - issuer;
            assert_eq!(
                session
                    .verify_subject(
                        &Trust {
                            issuer: ISSUERS[other],
                            ..trust
                        },
                        1010
                    )
                    .err(),
                Some(AssertionError::Recipient)
            );
            assert_eq!(
                session
                    .verify_subject(
                        &Trust {
                            key: &keys[other],
                            ..trust
                        },
                        1010
                    )
                    .err(),
                Some(AssertionError::Signature)
            );
            assert!(session.verify_subject(&trust, 1069).is_ok());
            assert_eq!(
                session.verify_subject(&trust, 1070).err(),
                Some(AssertionError::Time)
            );
        }
        _ => unreachable!(),
    }
}

fn main() {
    let mut child = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/c1_peer.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start local Node.js peer");
    let peer = Peer {
        input: RefCell::new(child.stdin.take().unwrap()),
        output: RefCell::new(BufReader::new(child.stdout.take().unwrap())),
    };
    let pins: [String; 2] = serde_json::from_value(peer.read()).unwrap();
    let keys = pins.map(|pem| Ps256Verifier::from_public_key_pem(&pem).unwrap());
    let first = Ps256Signer::generate(KEY_BITS, "first").unwrap();
    let second = Ps256Signer::generate(KEY_BITS, "second").unwrap();
    assert_ne!(first.thumbprint(), second.thumbprint());
    let exchanges = [
        (&first, "alice", 0, "allow"),
        (&first, "bob", 0, "allow"),
        (&second, "alice", 0, "allow"),
        (&second, "alice", 1, "allow"),
        (&second, "alice", 1, "wrong-audience"),
        (&second, "alice", 1, "wrong-nonce"),
        (&first, "bob", 0, "deny"),
    ];
    for (signer, owner, issuer, decision) in exchanges {
        exercise(&peer, &keys, signer, owner, issuer, decision);
        let client = if signer.thumbprint() == first.thumbprint() {
            1
        } else {
            2
        };
        println!(
            "PASS client-{client} {owner} issuer-{} {decision}",
            issuer + 1
        );
    }
    drop(peer);
    assert!(child.wait().unwrap().success());
    println!(
        "Rust client / local Node.js AS: {} synthetic exchanges passed",
        exchanges.len()
    );
}
fn interact(
    peer: &Peer,
    session: &mut Session<&Peer, &Ps256Signer>,
    redirect: &str,
    owner: &str,
    issuer: usize,
    decision: &str,
) {
    let location = peer.exchange(
        &json!({"redirect":redirect, "owner":owner, "issuer":issuer, "decision":decision}),
    );
    let uri = location.as_str().unwrap();
    assert!(
        uri.split_once('?')
            .is_some_and(|(path, _)| path == CALLBACK)
    );
    let callback = InteractCallback::from_redirect(uri).unwrap();
    let mut changed = callback.clone();
    changed.hash.replace_range(
        ..1,
        if callback.hash.starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    assert!(matches!(
        session.accept_callback(&changed, 1005),
        Err(ClientError::Interaction(_))
    ));
    session
        .accept_callback(&callback, 1005)
        .expect("independent SHA-256 callback");
    assert!(matches!(
        session.accept_callback(&callback, 1005),
        Err(ClientError::Interaction(_))
    ));
}
