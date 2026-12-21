//! Two simultaneous grants, one client key, two independent owner choices.
use crate::{GRANT, NOW, READ, Result};
use gnap::{
    client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step},
    crypto::{Ed25519Signer, Verifier},
    registry::ErrorCode,
    server::{
        AuthorizationServer, Decision, Endpoints, EvaluationContext, Finish, GrantId,
        GrantSelector, GrantStore, KeyResolver, MemoryStorage, Nonces, OsNonces, Policy,
    },
    types::{GrantRequest, access::AccessItem, client::Client},
};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    num::NonZeroU64,
};

const INTERACTION: &str = "https://as.example/interact";
const CALLBACK: &str = "https://client.example/finish";
const LIFETIME: u64 = 60;
const FINISH_TIMEOUT: u64 = 120;

enum Choice {
    Allow,
    Refuse,
}

#[derive(Default)]
struct Choices(RefCell<HashMap<GrantId, Choice>>);

impl Policy for &Choices {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        let slots = request.access_token.as_ref().map(|t| t.tokens.as_slice());
        if matches!(slots, Some([slot]) if slot.access == [AccessItem::Reference(READ.into())]) {
            Decision::RequireInteraction
        } else {
            Decision::Deny(ErrorCode::RequestDenied)
        }
    }

    fn evaluate_context(&self, request: &GrantRequest, context: EvaluationContext<'_>) -> Decision {
        let EvaluationContext::AfterInteraction(grant) = context else {
            return self.evaluate(request);
        };
        match self.0.borrow().get(&grant.id) {
            Some(Choice::Allow) if self.evaluate(request) == Decision::RequireInteraction => {
                Decision::Approve {
                    access: vec![AccessItem::Reference(READ.into())],
                    subject: None,
                }
            }
            Some(Choice::Refuse) => Decision::Deny(ErrorCode::UserDenied),
            _ => Decision::Deny(ErrorCode::RequestDenied),
        }
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(LIFETIME)
    }
}

struct PresentedKey;

impl KeyResolver for PresentedKey {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(self.resolve_token_key(client, None)?.verifier)
    }
}

struct Local<'a> {
    server: AuthorizationServer<&'a Choices, PresentedKey, MemoryStorage, OsNonces>,
    now: Cell<u64>,
}

impl HttpTransport for Local<'_> {
    type Error = std::convert::Infallible;

    fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, Self::Error> {
        Ok(self.server.handle(&request, self.now.get()))
    }
}

fn start(session: &mut Session<&Local, &Ed25519Signer>, key: &Ed25519Signer) -> Result<String> {
    let request = serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": key.public_jwk()?}},
        "access_token": {"access": [READ]},
        "interact": {"start": ["redirect"], "finish": {
            "method": "redirect", "uri": CALLBACK, "nonce": OsNonces.next()?
        }}
    }))?;
    let Step::Pending(pending) = session.start(&request, NOW)? else {
        return Err("expected pending interaction".into());
    };
    assert!(session.usable_tokens(NOW).is_none());
    pending
        .interact
        .and_then(|i| i.redirect)
        .ok_or_else(|| "missing redirect".into())
}

fn choose(local: &Local, choices: &Choices, redirect: &str, choice: Choice) -> Result<String> {
    let handle = redirect
        .strip_prefix(INTERACTION)
        .and_then(|path| path.strip_prefix('/'))
        .ok_or("unexpected interaction URI")?;
    let grant = local
        .server
        .storage()
        .lookup(GrantSelector::Interaction(handle))?
        .ok_or("unknown interaction")?;
    assert!(grant.aggregate.tokens.is_empty());
    let previous = choices.0.borrow_mut().insert(grant.id, choice);
    assert!(
        previous.is_none(),
        "expected a distinct grant for each choice"
    );
    let Finish::Redirect { uri } = local.server.complete_interaction(handle, local.now.get())?
    else {
        return Err("expected a redirect callback".into());
    };
    assert!(
        uri.split_once('?')
            .is_some_and(|(path, _)| path == CALLBACK)
    );
    Ok(uri)
}

/// Drive two independent owner choices through the same authorization server.
pub fn run(key: &Ed25519Signer) -> Result<()> {
    let choices = Choices::default();
    let local = Local {
        server: AuthorizationServer::new(
            &choices,
            PresentedKey,
            MemoryStorage::new(),
            OsNonces,
            Endpoints {
                grant: GRANT.into(),
                interaction: INTERACTION.into(),
                continuation: "https://as.example/continue".into(),
                token_management: "https://as.example/token".into(),
            },
        ),
        now: Cell::new(NOW),
    };
    let session = || {
        Session::new(&local, key, GRANT)
            .supporting(&["redirect"])
            .with_finish_timeout(NonZeroU64::new(FINISH_TIMEOUT).unwrap())
    };
    let (mut first, mut second) = (session(), session());
    let a = start(&mut first, key)?;
    let b = start(&mut second, key)?;
    local.now.set(NOW + 1);
    let allowed = choose(&local, &choices, &a, Choice::Allow)?;
    let refused = choose(&local, &choices, &b, Choice::Refuse)?;

    // The wrong callback must fail while the first interaction is still open.
    assert!(matches!(
        first.accept_redirect(&refused, local.now.get()),
        Err(ClientError::Interaction(_))
    ));
    first.accept_redirect(&allowed, local.now.get())?;
    second.accept_redirect(&refused, local.now.get())?;

    // Both responses arrived at NOW. Honor both waits before continuing.
    let wait = |s: &Session<&Local, &Ed25519Signer>| s.continuation().unwrap().effective_wait();
    local.now.set(NOW + 1 + wait(&first).max(wait(&second)));
    let now = local.now.get();
    assert!(matches!(first.continue_grant(now)?, Step::Approved(_)));
    let tokens = first.usable_tokens(now).ok_or("expected access")?;
    assert!(
        matches!(tokens.as_slice(), [t] if t.expires_in == Some(LIFETIME)
        && t.access.as_deref() == Some(&[AccessItem::Reference(READ.into())]))
    );
    assert!(matches!(second.continue_grant(now),
        Err(ClientError::Server(error)) if error.code == ErrorCode::UserDenied));
    assert!(second.continuation().is_none() && second.usable_tokens(now).is_none());
    println!("SDK client | two pending grants | crossed callback refused");
    println!("SDK AS | first approved | second user_denied, no continuation");
    Ok(())
}
