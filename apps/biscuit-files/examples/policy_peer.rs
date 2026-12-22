//! Fixed-time local policy control. The portable input is the recipe, never a credential.
use biscuit_auth::PrivateKey;
use gnap_biscuit::{
    Error, FileAction, FileRight, Issuer, LiveDecision, RequestContext, VerifiedToken,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{Expectations, Ps256Signer, SignedRequest, verify_request_with_policy};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};

const NOW: u64 = 1_700_000_000;
const CUTOFF: u64 = NOW + 120;
const EXPIRES: u64 = NOW + 300;
const ROOT: u32 = 1;
const METHOD: &str = "GET";
const KEY_BITS: usize = 2048;
const NOTES: &str = "https://files.example/notes";
const PHOTO: &str = "https://files.example/photo";

enum Outcome {
    Allow,
    WrongFile,
    Expired,
    Retired,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = RequestContext {
        issuer: "https://as.example/tx",
        audience: "https://files.example",
        max_clock_skew: 0,
    };
    let root = PrivateKey::new();
    let roots = BTreeMap::from([(ROOT, root.public())]);
    let client = Ps256Signer::generate(KEY_BITS, "reader")?;
    let issuer = Issuer::new(root, ROOT, context.issuer.into(), context.audience.into())?;
    let rights = [
        FileRight::new(NOTES.into(), FileAction::Read)?,
        FileRight::new(PHOTO.into(), FileAction::Read)?,
    ];
    if std::env::args().nth(1).as_deref() == Some("--recipe") {
        print_recipe(&context, &rights);
    }
    let original = issuer.mint(&rights, &client.public_jwk()?, NOW, EXPIRES)?;
    let parent = VerifiedToken::from_token(&original, &roots)?;
    let restricted = parent.attenuate(Some(NOTES), Some(CUTOFF))?;
    let notes_only = parent.attenuate(Some(NOTES), None)?;
    let parent_id = &parent.revocation_identifiers()[0];
    let control = RefCell::new(HashSet::new());
    let nonces = RefCell::new(HashSet::new());
    let mut central = HashSet::new();
    let mut retired = HashSet::new();

    use Outcome::{Allow, Expired, Retired, WrongFile};
    for (name, token, resource, now, expected) in [
        ("original notes", &original, NOTES, NOW, Allow),
        ("original photo", &original, PHOTO, NOW, Allow),
        ("restricted notes", &restricted, NOTES, NOW, Allow),
        ("restricted photo", &restricted, PHOTO, NOW, WrongFile),
        ("before cutoff", &restricted, NOTES, CUTOFF - 1, Allow),
        ("at cutoff", &restricted, NOTES, CUTOFF, Expired),
        ("no shorter deadline", &notes_only, NOTES, CUTOFF, Allow),
        ("retired notes", &notes_only, NOTES, CUTOFF, Retired),
    ] {
        if matches!(expected, Retired) {
            retired.insert(parent_id.clone());
        }
        let presented = VerifiedToken::from_token(token, &roots)?;
        let http = sign_request(
            HttpRequest::new(METHOD, resource),
            &client,
            Some(token),
            now,
        )?;
        let request = SignedRequest {
            method: &http.method,
            target_uri: &http.url,
            headers: &http.headers,
            body: http.body.as_deref(),
        };
        // The service checks the deadline before the proof. Verify every
        // signature separately, including the one it must never consume.
        verify_request_with_policy(
            &request,
            &client.verifier(),
            &Expectations {
                now,
                max_clock_skew: 0,
                key_id: None,
            },
            &|nonce: &str, _: u64| control.borrow_mut().insert(nonce.to_owned()),
            &|params| params.nonce.is_some(),
        )
        .unwrap_or_else(|_| panic!("{name} invalid control proof"));
        let before = nonces.borrow().len();
        let mut observed = None;
        let result = presented.authorize(
            &request,
            &context,
            &|nonce: &str, _: u64| nonces.borrow_mut().insert(nonce.to_owned()),
            &mut || Some(now),
            &mut |ids, params| {
                assert!(observed.is_none());
                assert!(ids.contains(parent_id));
                assert!(central.insert(params.nonce.clone()));
                let decision = if ids.iter().any(|id| retired.contains(id)) {
                    LiveDecision::Denied
                } else {
                    LiveDecision::Allowed
                };
                observed = Some(decision);
                decision
            },
        );
        let outcome = match expected {
            Allow => (Ok(()), Some(LiveDecision::Allowed)),
            WrongFile | Expired => (Err(Error::Denied), None),
            Retired => (Err(Error::Denied), Some(LiveDecision::Denied)),
        };
        if (result, observed) != outcome {
            return Err(decision_mismatch(name, result, observed).into());
        }
        let consumed = nonces.borrow().len() - before;
        assert_eq!(
            consumed,
            usize::from(!matches!(expected, Expired)),
            "{name} proof"
        );
        let decision = match observed {
            Some(LiveDecision::Allowed) => "proof allow live",
            Some(LiveDecision::Denied) => "proof allow retired",
            None if consumed == 0 => "expired before proof no-live",
            None => "proof deny no-live",
            _ => unreachable!(),
        };
        println!("PASS {now} {name} {decision}");
    }
    Ok(())
}

// Keep the refusal distinct from the optional live decision. The driver
// accepts only these fixed labels for the next expected local case.
fn decision_mismatch(name: &str, result: Result<(), Error>, live: Option<LiveDecision>) -> String {
    let decision = match result {
        Ok(()) => "allowed",
        Err(Error::Denied) => "denied",
        Err(Error::Unavailable) => "unavailable",
        Err(Error::Crypto) => "verification-error",
        Err(Error::Profile) => "profile-error",
    };
    let observation = match live {
        Some(LiveDecision::Allowed) => "live-allowed",
        Some(LiveDecision::Denied) => "live-denied",
        Some(LiveDecision::Unavailable) => "live-unavailable",
        None => "no-live",
    };
    format!("policy mismatch {name} {decision} {observation}")
}

// Emit the inputs of this run so the comparison driver can check the
// reviewed fixture before passing it to a second policy engine.
fn print_recipe(context: &RequestContext<'_>, rights: &[FileRight]) {
    let facts: Vec<_> = rights
        .iter()
        .map(|r| [r.resource(), r.action().as_str()])
        .collect();
    let recipe = serde_json::json!({
        "profile": "gnap-biscuit-policy/1",
        "recipe": {
            "audience": context.audience, "issuer": context.issuer,
            "clock_skew": context.max_clock_skew, "root_key_id": ROOT,
            "now": NOW, "issued": NOW, "expires": EXPIRES,
            "method": METHOD, "proof": "httpsig PS256", "rights": facts,
            "restrict": {"resource": NOTES, "before": CUTOFF},
            "notes_only": {"resource": NOTES}, "check_at": [CUTOFF - 1, CUTOFF],
        }
    });
    println!("{recipe}");
}
