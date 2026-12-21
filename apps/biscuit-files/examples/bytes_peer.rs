//! Private input and output for the local Biscuit comparison. Never print a token.
use base64::{Engine, engine::general_purpose::URL_SAFE};
use biscuit_auth::PrivateKey;
use gnap_biscuit::{
    Error, FileAction, FileRight, Issuer, LiveDecision, RequestContext, VerifiedToken,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{Expectations, Ps256Signer, SignedRequest, verify_request_with_policy};
use serde::Deserialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    io::{self, Read, Write},
};

const MAX_RECIPE: u64 = 4096;
const MAX_FRAME: usize = 72 * 1024;
const KEY_BITS: usize = 2048;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    profile: String,
    recipe: Recipe,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    issuer: String,
    audience: String,
    now: u64,
    issued: u64,
    expires: u64,
    clock_skew: u64,
    root_key_id: u32,
    method: String,
    proof: String,
    rights: [[String; 2]; 2],
    restrict: Restriction,
    notes_only: Restriction,
    check_at: [u64; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restriction {
    resource: String,
    before: Option<u64>,
}

struct Reader<'a> {
    signer: Ps256Signer,
    context: RequestContext<'a>,
    proofs: RefCell<HashSet<String>>,
    nonces: RefCell<HashSet<String>>,
}

impl Reader<'_> {
    fn decide(&self, token: &VerifiedToken, resource: &str, now: u64) -> Result<&'static str> {
        let http = sign_request(
            HttpRequest::new("GET", resource),
            &self.signer,
            Some(token.value()),
            now,
        )?;
        let request = SignedRequest {
            method: &http.method,
            target_uri: &http.url,
            headers: &http.headers,
            body: http.body.as_deref(),
        };
        // Prove that even a request rejected before its proof has a valid signature.
        verify_request_with_policy(
            &request,
            &self.signer.verifier(),
            &Expectations {
                now,
                max_clock_skew: self.context.max_clock_skew,
                key_id: None,
            },
            &|nonce: &str, _: u64| self.proofs.borrow_mut().insert(nonce.to_owned()),
            &|params| params.nonce.is_some(),
        )
        .map_err(|_| "control proof")?;
        let before = self.nonces.borrow().len();
        let mut consulted = false;
        let result = token.authorize(
            &request,
            &self.context,
            &|nonce: &str, _: u64| self.nonces.borrow_mut().insert(nonce.to_owned()),
            &mut || Some(now),
            &mut |_, _| {
                consulted = true;
                LiveDecision::Allowed
            },
        );
        match (result, consulted, self.nonces.borrow().len() - before) {
            (Ok(()), true, 1) => Ok("allow"),
            (Err(Error::Denied), false, 1) => Ok("resource"),
            (Err(Error::Denied), false, 0) => Ok("time"),
            _ => Err("unexpected local decision".into()),
        }
    }
}

fn issue(input: &Input) -> Result<Vec<u8>> {
    let r = &input.recipe;
    if input.profile != "gnap-biscuit-bytes/1"
        || r.method != "GET"
        || r.proof != "httpsig PS256"
        || r.rights.iter().any(|right| right[1] != "read")
        || r.restrict.before.is_none()
        || r.notes_only.before.is_some()
    {
        return Err("unsupported input".into());
    }
    let root = PrivateKey::new();
    let public = root.public();
    let roots = BTreeMap::from([(r.root_key_id, public)]);
    let issuer = Issuer::new(root, r.root_key_id, r.issuer.clone(), r.audience.clone())?;
    let reader = Reader {
        signer: Ps256Signer::generate(KEY_BITS, "reader")?,
        context: RequestContext {
            issuer: &r.issuer,
            audience: &r.audience,
            max_clock_skew: r.clock_skew,
        },
        proofs: RefCell::default(),
        nonces: RefCell::default(),
    };
    let notes = &r.rights[0][0];
    let photo = &r.rights[1][0];
    let rights = [
        FileRight::new(notes.clone(), FileAction::Read)?,
        FileRight::new(photo.clone(), FileAction::Read)?,
    ];
    let original = issuer.mint(&rights, &reader.signer.public_jwk()?, r.issued, r.expires)?;
    let parent = VerifiedToken::from_token(&original, &roots)?;
    let restrict = |rule: &Restriction| {
        let value = parent.attenuate(Some(&rule.resource), rule.before)?;
        VerifiedToken::from_token(&value, &roots)
    };
    let limited = restrict(&r.restrict)?;
    let notes_only = restrict(&r.notes_only)?;
    let mut decisions = BTreeMap::new();
    for (name, token, resource, now) in [
        ("original-notes", &parent, notes, r.now),
        ("original-photo", &parent, photo, r.now),
        ("restricted-notes", &limited, notes, r.now),
        ("restricted-photo", &limited, photo, r.now),
        ("before-cutoff", &limited, notes, r.check_at[0]),
        ("at-cutoff", &limited, notes, r.check_at[1]),
        ("no-shorter-deadline", &notes_only, notes, r.check_at[1]),
    ] {
        decisions.insert(name, reader.decide(token, resource, now)?);
    }
    Ok(serde_json::to_vec(&serde_json::json!({
        "root": URL_SAFE.encode(public.to_bytes()),
        "tokens": {
            "parent": parent.value().as_str(),
            "restricted": limited.value().as_str(),
            "notes-only": notes_only.value().as_str(),
        },
        "local": decisions
    }))?)
}

#[cfg(unix)]
fn pipes() -> io::Result<bool> {
    use std::{
        fs::File,
        os::{fd::AsFd, unix::fs::FileTypeExt},
    };
    for stream in [io::stdin().as_fd(), io::stdout().as_fd()] {
        if !File::from(stream.try_clone_to_owned()?)
            .metadata()?
            .file_type()
            .is_fifo()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(not(unix))]
fn pipes() -> io::Result<bool> {
    Ok(false)
}

fn main() -> Result<()> {
    if !pipes()? {
        return Err("private pipes required".into());
    }
    let mut data = Vec::new();
    io::stdin().take(MAX_RECIPE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_RECIPE {
        return Err("oversized recipe".into());
    }
    let input = serde_json::from_slice(&data).map_err(|_| "invalid recipe")?;
    let frame = issue(&input).map_err(|_| "Biscuit control failed")?;
    if frame.len() > MAX_FRAME {
        return Err("oversized output".into());
    }
    io::stdout().write_all(&frame)?;
    Ok(())
}
