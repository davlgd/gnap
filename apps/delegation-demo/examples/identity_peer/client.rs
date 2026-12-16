//! Rust C.2 client. Run a trusted local AS adapter on private pipes.
use super::{CONTINUE, DECIDE, GRANT, KEY_BITS, LIFETIME, NEXT, OWNER, Result, START};
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_crypto::{Ps256Signer, Ps256Verifier, Verifier, httpsig::fresh_nonce};
use gnap_registry::ErrorCode;
use gnap_subject::Trust;
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

const CODE_LENGTH: usize = 8;
const FRAME: u64 = 32768;
const ENTRY: &str = "https://as.example/code";

struct Adapter {
    input: RefCell<ChildStdin>,
    output: RefCell<BufReader<ChildStdout>>,
}

impl Adapter {
    fn read<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        let mut line = Vec::new();
        (&mut *self.output.borrow_mut())
            .take(FRAME)
            .read_until(b'\n', &mut line)
            .map_err(|_| "read adapter")?;
        if line.last() != Some(&b'\n') {
            return Err("incomplete frame");
        }
        serde_json::from_slice(&line).map_err(|_| "invalid frame")
    }

    fn exchange<T: serde::de::DeserializeOwned>(&self, message: &Value) -> Result<T> {
        writeln!(self.input.borrow_mut(), "{message}").map_err(|_| "send adapter")?;
        self.read()
    }
}

#[derive(Deserialize)]
struct Reply {
    status: u16,
    body: String,
}

impl HttpTransport for Adapter {
    type Error = &'static str;

    fn send(&self, req: HttpRequest) -> Result<HttpResponse> {
        if req.method != "POST" || !matches!(req.url.as_str(), GRANT | NEXT) {
            return Err("expected profile POST");
        }
        let body = String::from_utf8(req.body.ok_or("empty POST")?).map_err(|_| "encoding")?;
        let reply: Reply = self.exchange(&json!({
            "kind":"post", "url":req.url, "headers":req.headers, "body":body
        }))?;
        let data: Value = serde_json::from_str(&reply.body).map_err(|_| "response JSON")?;
        let fields = data.as_object().ok_or("response object")?;
        match (req.url.as_str(), reply.status) {
            (GRANT, 200)
                if fields.len() == 2
                    && fields.contains_key("interact")
                    && data["continue"]["uri"] == NEXT
                    && data["continue"]["wait"] == DECIDE - START => {}
            (NEXT, 200) if fields.len() == 1 && fields.contains_key("subject") => {}
            (NEXT, 400) if fields.len() == 1 && fields.contains_key("error") => {}
            _ => return Err("unexpected response"),
        }
        Ok(HttpResponse {
            status: reply.status,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: reply.body.into_bytes(),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Push {
    uri: String,
    body: String,
}

fn exercise(
    peer: &Adapter,
    pin: &Ps256Verifier,
    key: &Ps256Signer,
    mode: &str,
    allow: bool,
) -> Result<()> {
    let finish = format!(
        "https://client.example/finish/{}",
        fresh_nonce().map_err(|_| "finish")?
    );
    let grant = serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":key.public_jwk().map_err(|_|"public key")?}},
        "interact":{"start":[mode], "finish":{"method":"push","uri":finish,"nonce":fresh_nonce().map_err(|_|"nonce")?}},
        "subject":{"sub_id_formats":["opaque"],"assertion_formats":["id_token"]}
    })).map_err(|_|"request")?;
    let mut session = Session::new(peer, key, GRANT);
    let Ok(Step::Pending(pending)) = session.start(&grant, START) else {
        return Err("pending grant");
    };
    let offer = pending.interact.ok_or("no interaction")?;
    let code = match (mode, offer.redirect, offer.user_code, offer.user_code_uri) {
        ("user_code", None, Some(code), None) => code,
        ("user_code_uri", None, None, Some(pair)) if pair.uri == ENTRY => pair.code,
        _ => return Err("wrong start"),
    };
    if code.len() != CODE_LENGTH || gnap_as::normalize_user_code(&code).as_ref() != Some(&code) {
        return Err("expected canonical code");
    }
    let push: Push =
        peer.exchange(&json!({"kind":"consent","start":{"code":code},"allow":allow}))?;
    if push.uri != finish {
        return Err("push address");
    }
    let callback: Value = serde_json::from_str(&push.body).map_err(|_| "push JSON")?;
    if !matches!(callback.as_object(), Some(object) if object.len()==2 && object.contains_key("hash") && object.contains_key("interact_ref"))
    {
        return Err("push shape");
    }
    session
        .accept_push(push.body.as_bytes(), DECIDE)
        .map_err(|_| "push receipt")?;
    let result = session.continue_grant(CONTINUE);
    if session.usable_tokens(CONTINUE).is_some() {
        return Err("unexpected access");
    }
    if allow {
        if !matches!(result, Ok(Step::Approved(_))) {
            return Err("approval");
        }
        let trust = Trust {
            as_endpoint: GRANT,
            issuer: "https://as.example",
            key: pin,
            max_age: 120,
            clock_skew: 0,
        };
        let identity = session
            .verify_subject(&trust, CONTINUE)
            .map_err(|_| "verify assertion")?
            .identity;
        let subject = &session.subject().ok_or("missing subject")?.subject;
        if identity.subject() != OWNER
            || identity.issuer() != trust.issuer
            || identity.authenticated_at() != DECIDE
            || identity.issued_at() != CONTINUE
            || identity.expires_at() != CONTINUE + LIFETIME
            || !matches!(subject.sub_ids.as_deref(),Some([id]) if id.format=="opaque" && id.value["id"]==OWNER)
            || !matches!(subject.assertions.as_deref(),Some([a]) if a.format==gnap_registry::AssertionFormat::IdToken)
            || session
                .verify_subject(&trust, CONTINUE + LIFETIME - 1)
                .is_err()
            || !matches!(
                session.verify_subject(&trust, CONTINUE + LIFETIME),
                Err(gnap_subject::AssertionError::Time)
            )
        {
            return Err("identity profile");
        }
    } else if !matches!(result,Err(ClientError::Server(e)) if e.code==ErrorCode::UserDenied)
        || session.subject().is_some()
    {
        return Err("denial");
    }
    Ok(())
}

fn scenarios(peer: &Adapter) -> Result<()> {
    let issuer = peer.read()?;
    let pin = Ps256Verifier::from_public_jwk(&issuer).map_err(|_| "issuer pin")?;
    if pin.expected_key_id() != Some("issuer") {
        return Err("issuer key identifier");
    }
    let key = Ps256Signer::generate(KEY_BITS, "client").map_err(|_| "client key")?;
    for mode in ["user_code", "user_code_uri"] {
        for (allow, decision) in [(true, "identity"), (false, "user_denied")] {
            exercise(peer, &pin, &key, mode, allow)?;
            println!("PASS {mode} push {decision}");
        }
    }
    Ok(())
}

pub(super) fn run() -> Result<()> {
    let program = match std::env::args_os().nth(2) {
        Some(path) => path,
        None => std::env::current_exe()
            .map_err(|_| "executable")?
            .into_os_string(),
    };
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "AS process")?;
    let result = scenarios(&Adapter {
        input: RefCell::new(child.stdin.take().unwrap()),
        output: RefCell::new(BufReader::new(child.stdout.take().unwrap())),
    });
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "AS exit")?;
    result?;
    if !status.success() {
        return Err("AS failed");
    }
    Ok(())
}
