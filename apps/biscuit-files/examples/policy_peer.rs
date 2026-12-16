//! Fixed-time local policy control. The portable input is the recipe, never a credential.
use biscuit_auth::PrivateKey;
use gnap_biscuit::{
    Error, FileAction, FileRight, Issuer, LiveDecision, RequestContext, VerifiedToken,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{Ps256Signer, SignedRequest};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};

const NOW: u64 = 1_700_000_000;
const ROOT: u32 = 1;
const KEY_BITS: usize = 2048;
const NOTES: &str = "https://files.example/notes";
const PHOTO: &str = "https://files.example/photo";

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
    let original = issuer.mint(
        &[
            FileRight::new(NOTES.into(), FileAction::Read)?,
            FileRight::new(PHOTO.into(), FileAction::Read)?,
        ],
        &client.public_jwk()?,
        NOW,
        NOW + 300,
    )?;
    let parent = VerifiedToken::from_token(&original, &roots)?;
    let restricted = parent.attenuate(Some(NOTES), Some(NOW + 120))?;
    let parent_id = &parent.revocation_identifiers()[0];
    let nonces = RefCell::new(HashSet::new());
    let mut central = HashSet::new();

    for (name, token, resource, revoked, expected, callback) in [
        (
            "original notes",
            &original,
            NOTES,
            false,
            Ok(()),
            Some(LiveDecision::Allowed),
        ),
        (
            "original photo",
            &original,
            PHOTO,
            false,
            Ok(()),
            Some(LiveDecision::Allowed),
        ),
        (
            "restricted notes",
            &restricted,
            NOTES,
            false,
            Ok(()),
            Some(LiveDecision::Allowed),
        ),
        (
            "restricted photo",
            &restricted,
            PHOTO,
            false,
            Err(Error::Denied),
            None,
        ),
        (
            "retired notes",
            &restricted,
            NOTES,
            true,
            Err(Error::Denied),
            Some(LiveDecision::Denied),
        ),
    ] {
        let presented = VerifiedToken::from_token(token, &roots)?;
        let http = sign_request(HttpRequest::new("GET", resource), &client, Some(token), NOW)?;
        let request = SignedRequest {
            method: &http.method,
            target_uri: &http.url,
            headers: &http.headers,
            body: http.body.as_deref(),
        };
        let before = nonces.borrow().len();
        let mut observed = None;
        let result = presented.authorize(
            &request,
            &context,
            &|nonce: &str, _: u64| nonces.borrow_mut().insert(nonce.to_owned()),
            &mut || Some(NOW),
            &mut |ids, params| {
                assert!(observed.is_none());
                assert!(ids.contains(parent_id));
                assert!(central.insert(params.nonce.clone()));
                let decision = if revoked {
                    LiveDecision::Denied
                } else {
                    LiveDecision::Allowed
                };
                observed = Some(decision);
                decision
            },
        );
        // A refusal before proof verification cannot establish a policy decision.
        assert_eq!(nonces.borrow().len(), before + 1, "{name} proof");
        assert_eq!((result, observed), (expected, callback), "{name}");
        let decision = match observed {
            Some(LiveDecision::Allowed) => "allow live",
            Some(LiveDecision::Denied) => "allow retired",
            None => "deny no-live",
            _ => unreachable!(),
        };
        println!("PASS {name} proof {decision}");
    }
    Ok(())
}
