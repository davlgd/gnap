//! Two independent handlers. Only the AS can read the grant store.
use crate::{LIFETIME, NOW, READ, Result, https::Wire};
use gnap::{
    client::{HttpRequest, HttpResponse},
    crypto::{Ed25519Signer, Verifier},
    registry::ErrorCode,
    rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs},
    server::{
        AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, IntrospectionDecision,
        IntrospectionPolicy, KeyResolver, MemoryStorage, NonceStore, OsNonces, Policy,
        ResolvedResourceServer, ResourceServerResolver, RsId, TokenRecord,
    },
    types::{
        GrantRequest, GrantResponse, access::AccessItem, client::Client, key::KeyObject,
        rs::ResourceServer,
    },
};
use std::{
    num::NonZeroU64,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const FILES: &str = "registered-files-rs";
const MAX_EVENTS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    GrantPost,
    Stored,
    Discovery,
    Active,
    Inactive,
    Interrupted,
    Read,
    Write,
    Denied,
    Unavailable,
    Revoked,
    Dropped,
}

/// Local test controls and observations. No request or credential is retained.
#[derive(Default)]
pub struct Probe {
    pub interrupt: AtomicBool,
    pub lose_reply: AtomicBool,
    pub events: Mutex<Vec<Event>>,
}

impl Probe {
    fn record(&self, event: Event) -> Result<()> {
        let mut events = self.events.lock().map_err(|_| "observations unavailable")?;
        if events.len() >= MAX_EVENTS {
            return Err("too many events");
        }
        events.push(event);
        drop(events);
        Ok(())
    }
}

fn right(name: &str) -> AccessItem {
    AccessItem::Reference(name.into())
}

struct Inline;
impl KeyResolver for Inline {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(self.resolve_token_key(client, None)?.verifier)
    }
}

// This synthetic document is readable with any proven inline client key.
struct ReadOnly;
impl Policy for ReadOnly {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        match request.access_token.as_ref().map(|t| t.tokens.as_slice()) {
            Some([t]) if t.flags.is_empty() && t.access == [right(READ)] => Decision::Approve {
                access: t.access.clone(),
                subject: None,
            },
            _ => Decision::Deny(ErrorCode::RequestDenied),
        }
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(LIFETIME)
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
        if rs.as_reference() != Some(FILES) || rights != [right(READ)] || required != Some(rights) {
            return IntrospectionDecision::Inactive;
        }
        IntrospectionDecision::Active {
            access: rights.to_vec(),
            key: record
                .client
                .as_value()
                .and_then(|c| c.key.as_value())
                .cloned(),
        }
    }
}

fn reply(status: u16, body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![],
        body: body.to_vec(),
    }
}

pub fn authority(
    origin: &str,
    registered: KeyObject,
    probe: Arc<Probe>,
) -> impl Fn(HttpRequest) -> Result<HttpResponse> + use<> {
    authority_with_nonces(origin, registered, probe, MemoryStorage::new())
}

/// This store verifies introspection proofs. The AS still holds grants in memory.
pub fn authority_with_nonces<N: NonceStore>(
    origin: &str,
    registered: KeyObject,
    probe: Arc<Probe>,
    nonces: N,
) -> impl Fn(HttpRequest) -> Result<HttpResponse> + use<N> {
    let endpoints = Endpoints {
        grant: format!("{origin}/gnap"),
        continuation: format!("{origin}/continue"),
        interaction: format!("{origin}/interact"),
        token_management: format!("{origin}/token"),
    };
    let grant = endpoints.grant.clone();
    let server =
        AuthorizationServer::new(ReadOnly, Inline, MemoryStorage::new(), OsNonces, endpoints);
    let discovery = format!("{origin}/.well-known/gnap-as-rs");
    let introspect = format!("{origin}/introspect");
    let registration = Registration(registered);
    move |request| {
        if request.url == discovery || request.url == introspect {
            if request.url == introspect && probe.interrupt.load(Ordering::SeqCst) {
                probe.record(Event::Interrupted)?;
                return Ok(reply(503, b""));
            }
            let api = server
                .resource_server_api(&registration, &registration, &nonces, &introspect)
                .map_err(|_| "introspection configuration")?;
            let response = api.handle(&request, NOW);
            if request.url == discovery && request.method == "GET" && response.status == 200 {
                probe.record(Event::Discovery)?;
            }
            if request.url == introspect && response.status == 200 {
                let body: serde_json::Value =
                    serde_json::from_slice(&response.body).map_err(|_| "introspection")?;
                match body["active"].as_bool() {
                    Some(true) => probe.record(Event::Active)?,
                    Some(false) => probe.record(Event::Inactive)?,
                    None => return Err("introspection status"),
                }
            }
            return Ok(response);
        }
        let starting = request.url == grant && request.method == "POST";
        if starting {
            probe.record(Event::GrantPost)?;
        }
        let response = server.handle(&request, NOW);
        if request.method == "DELETE" && response.status == 204 {
            probe.record(Event::Revoked)?;
        }
        if starting && response.status == 200 {
            let body: GrantResponse =
                serde_json::from_slice(&response.body).map_err(|_| "grant response")?;
            let issued = body.access_token.ok_or("missing token")?;
            let [token] = issued.tokens.as_slice() else {
                return Err("token count");
            };
            server
                .storage()
                .lookup(GrantSelector::AccessToken(token.value.as_str()))
                .map_err(|_| "store unavailable")?
                .ok_or("grant not stored")?;
            probe.record(Event::Stored)?;
            if probe.lose_reply.load(Ordering::SeqCst) {
                probe.record(Event::Dropped)?;
                return Err("controlled loss after commit");
            }
        }
        Ok(response)
    }
}

pub fn resource(
    url: String,
    trusted: TrustedAs,
    upstream: Wire,
    signer: Ed25519Signer,
    probe: Arc<Probe>,
) -> impl Fn(HttpRequest) -> Result<HttpResponse> {
    resource_with_nonces(url, trusted, upstream, signer, probe, MemoryStorage::new())
}

/// The RS keeps client proofs in its own reservation domain.
pub fn resource_with_nonces(
    url: String,
    trusted: TrustedAs,
    upstream: Wire,
    signer: Ed25519Signer,
    probe: Arc<Probe>,
    nonces: impl NonceStore,
) -> impl Fn(HttpRequest) -> Result<HttpResponse> {
    let identity = ResourceServer::ByReference(FILES.into());
    let document = Mutex::new(b"original".to_vec());

    move |request| {
        if request.url != url {
            return Ok(reply(404, b""));
        }
        let required = match request.method.as_str() {
            "GET" => READ,
            "PUT" => "files:write",
            _ => return Ok(reply(405, b"")),
        };
        let remember = |nonce: &str, now: u64| nonces.remember_nonce(nonce, now);
        let policy = |token: &TokenInfo<'_>| {
            if token.access == [right(READ)] {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        };
        let authorizer = Authorizer::new(
            &trusted,
            &identity,
            &upstream,
            &signer,
            &remember,
            &AudiencePolicy::IntrospectionContext,
        );
        let result = authorizer.authorize(&request, &[right(required)], &policy, || NOW);
        match result {
            Ok(approved) if request.method == "PUT" => {
                *document.lock().map_err(|_| "document")? = approved.into_content();
                probe.record(Event::Write)?;
                Ok(reply(204, b""))
            }
            Ok(_) => {
                let content = document.lock().map_err(|_| "document")?;
                probe.record(Event::Read)?;
                Ok(reply(200, &content))
            }
            Err(AuthorizationError::Denied) => {
                probe.record(Event::Denied)?;
                Ok(reply(403, b""))
            }
            Err(AuthorizationError::Unavailable) => {
                probe.record(Event::Unavailable)?;
                Ok(reply(503, b""))
            }
        }
    }
}
