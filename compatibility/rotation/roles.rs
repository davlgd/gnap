//! Grant and introspection routes in the AS worker. The resource uses HTTPS for both lookups.

use crate::{
    Case, FILES, LIFETIME, NOW, READ, Result, WRITE,
    storage::{self, State},
};
use durable_tls::{checkpoint::Store, transport::Wire};
use gnap::{
    client::{HttpRequest, HttpResponse},
    crypto::{Ed25519Signer, Verifier},
    registry::ErrorCode,
    rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs},
    server::{
        AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
        KeyResolver, OsNonces, Policy, ResolvedResourceServer, ResourceServerResolver, RsId,
        TokenRecord,
    },
    types::{GrantRequest, access::AccessItem, client::Client, key::KeyObject, rs::ResourceServer},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn right(name: &str) -> AccessItem {
    AccessItem::Reference(name.into())
}

struct Inline;

impl KeyResolver for Inline {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(self.resolve_token_key(client, None)?.verifier)
    }
}

impl Policy for Case {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        if let Some([one]) = request.access_token.as_ref().map(|t| t.tokens.as_slice())
            && one.flags.is_empty()
            && (one.access == [right(READ)] || one.access == [right(WRITE)])
        {
            return Decision::Approve {
                access: one.access.clone(),
                subject: None,
            };
        }
        Decision::Deny(ErrorCode::RequestDenied)
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<std::num::NonZeroU64> {
        std::num::NonZeroU64::new(LIFETIME)
    }

    fn may_rotate_key(&self, token: &TokenRecord, _: &KeyObject) -> bool {
        !matches!(self, Self::Refused) && token.token.access.as_deref() == Some(&[right(READ)])
    }
}

struct Registration(KeyObject);

impl ResourceServerResolver for Registration {
    fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
        (rs.as_reference() == Some(FILES)).then(|| ResolvedResourceServer {
            id: RsId(FILES.into()),
            key: self.0.clone(),
        })
    }
}

impl IntrospectionPolicy for Registration {
    fn evaluate(
        &self,
        rs: &ResourceServer,
        record: &TokenRecord,
        required: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let rights = record.token.access.as_deref().unwrap_or_default();
        if rs.as_reference() != Some(FILES) || required != Some(rights) || rights.is_empty() {
            return IntrospectionDecision::Inactive;
        }
        // The grant keeps the original client even when this token changes keys.
        let key = record
            .token
            .key
            .as_ref()
            .or_else(|| record.client.as_value().map(|c| &c.key))
            .and_then(|key| key.as_value())
            .cloned();
        IntrospectionDecision::Active {
            access: rights.to_vec(),
            key,
        }
    }
}

pub fn handle(
    origin: &str,
    registered: KeyObject,
    mode: Case,
    request: &HttpRequest,
) -> Option<HttpResponse> {
    let endpoints = Endpoints {
        grant: format!("{origin}/gnap"),
        continuation: format!("{origin}/continue"),
        interaction: format!("{origin}/interact"),
        token_management: format!("{origin}/token"),
    };
    let introspect = format!("{origin}/introspect");
    let mut store = Store::open();
    let vetoed = Arc::new(AtomicBool::new(false));
    let rotating = request.method == "POST" && request.url.starts_with(&format!("{origin}/token/"));
    if rotating {
        store.interrupt = mode.interrupt();
        if mode == Case::ReopenBefore {
            let ran = vetoed.clone();
            store
                .db
                .commit_hook(Some(move || {
                    ran.store(true, Ordering::SeqCst);
                    true
                }))
                .expect("install the test commit hook");
        }
    }
    let server = AuthorizationServer::new(mode, Inline, State(store), OsNonces, endpoints)
        .with_key_rotation(mode != Case::Disabled);
    if request.url == introspect || request.url == format!("{origin}/.well-known/gnap-as-rs") {
        let registration = Registration(registered);
        let api = server
            .resource_server_api(&registration, &registration, server.storage(), &introspect)
            .expect("test endpoints");
        return Some(api.handle(request, NOW));
    }
    let response = server.handle(request, NOW);
    if rotating && mode == Case::ReopenBefore {
        assert!(vetoed.load(Ordering::SeqCst) && response.status >= 500);
        return None;
    }
    if rotating && mode == Case::ReopenAfter {
        assert_eq!(response.status, 200);
        return None;
    }
    Some(response)
}

pub fn files(
    url: String,
    trusted: TrustedAs,
    upstream: Wire,
    signer: Ed25519Signer,
    observed: Arc<crate::Observations>,
) -> impl Fn(HttpRequest) -> Result<HttpResponse> {
    let identity = ResourceServer::ByReference(FILES.into());
    move |request| {
        if request.url != url {
            return Err("wrong path");
        }
        let required = match request.method.as_str() {
            "GET" => READ,
            "PUT" => WRITE,
            _ => return Err("unexpected method"),
        };
        let policy = |t: &TokenInfo<'_>| {
            if t.access == [right(required)] {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        };
        let verifier = Authorizer::new(
            &trusted,
            &identity,
            &upstream,
            &signer,
            &storage::resource,
            &AudiencePolicy::IntrospectionContext,
        );
        let (status, body) = match verifier.authorize(&request, &[right(required)], &policy, || NOW)
        {
            Ok(allowed) if request.method == "PUT" => {
                *observed.note.lock().unwrap() = allowed.into_content();
                (204, vec![])
            }
            Ok(_) => (200, observed.note.lock().unwrap().clone()),
            Err(AuthorizationError::Denied) => (403, vec![]),
            Err(AuthorizationError::Unavailable) => (503, vec![]),
        };
        Ok(HttpResponse {
            status,
            headers: vec![],
            body,
        })
    }
}
