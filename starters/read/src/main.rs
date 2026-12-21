//! One signed read, entirely in memory. All roles use the same synthetic clock.
use gnap::{
    client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request},
    crypto::{Ed25519Signer, Verifier},
    registry::ErrorCode,
    rs::{AccessPolicy, AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs},
    server::{
        AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
        KeyResolver, MemoryStorage, NonceStore, OsNonces, Policy, ResolvedResourceServer,
        ResourceServerResolver, RsId, TokenRecord,
    },
    types::{GrantRequest, access::AccessItem, client::Client, key::KeyObject, rs::ResourceServer},
};
use serde_json::{Value, json};
use std::{cell::Cell, num::NonZeroU64};

type Error = Box<dyn std::error::Error>;
const NOW: u64 = 1_700_000_000;
const LIFETIME: u64 = 60;
const GRANT: &str = "https://as.example/gnap";
const DISCOVERY: &str = "https://as.example/.well-known/gnap-as-rs";
const INTROSPECT: &str = "https://as.example/introspect";
const RS: &str = "registered-files-rs";
const FILE: &str = "https://files.example/notes";
const READ: &str = "files:read";
const WRITE: &str = "files:write";

fn right(name: &str) -> AccessItem {
    AccessItem::Reference(name.into())
}

fn request(client: &Ed25519Signer, name: &str) -> Result<GrantRequest, Error> {
    Ok(serde_json::from_value(json!({
        "client": {"key": {"proof": "httpsig", "jwk": client.public_jwk()?}},
        "access_token": {"access": [name]}
    }))?)
}

fn main() -> Result<(), Error> {
    let client = Ed25519Signer::generate("reader")?;
    let mut files = Files::new()?;
    let link = Local::new(Permit(READ), &files.signer)?;
    let mut session = Session::new(&link, &client, GRANT);
    let read = request(&client, READ)?;
    let result = session.start(&read, NOW);
    assert!(
        !matches!(&result, Err(ClientError::Server(e)) if e.code == ErrorCode::RequestDenied),
        "AS denied the signed read grant"
    );
    assert!(matches!(result?, Step::Approved(_)));
    let live = session.usable_tokens(NOW).ok_or("no live token")?;
    let [token] = live.as_slice() else {
        return Err("expected one token".into());
    };
    assert_eq!(token.access, Some(vec![right(READ)]));
    assert_eq!(token.expires_in, Some(LIFETIME));
    println!("AS approved {READ} for {LIFETIME} seconds");

    let write = request(&client, WRITE)?;
    let result = Session::new(&link, &client, GRANT).start(&write, NOW);
    assert!(matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::RequestDenied));
    println!("AS denied {WRITE} for the same key");

    // Retain a copy only for the final check. Each call signs a new request.
    let value = token.value.clone();
    let mut visit = |method: &str, expected: u16| -> Result<(), Error> {
        let mut req = HttpRequest::new(method, FILE);
        if method == "PUT" {
            req = req.json_body(b"42".to_vec());
        }
        let signed = sign_request(req, &client, Some(&value), NOW)?;
        let (status, body) = files.serve(&link, &signed);
        assert_eq!(status, expected);
        assert_eq!(link.active.take(), Some(status == 200));
        let detail = match (method, status) {
            ("GET", 200) => {
                assert_eq!(body, b"original");
                " (original)"
            }
            ("GET", 403) => " (inactive)",
            _ => "",
        };
        println!("{method} /notes -> {status}{detail}");
        Ok(())
    };
    visit("GET", 200)?;
    visit("PUT", 403)?;
    visit("GET", 200)?;
    session.revoke_token(None, NOW)?;
    println!("AS revoked the token");
    visit("GET", 403)
}

// AS. Resolve the presented key separately from the decision to grant a right.
struct Inline;
impl KeyResolver for Inline {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(self.resolve_token_key(client, None)?.verifier)
    }
}

struct Permit(&'static str);
impl Policy for Permit {
    fn evaluate(&self, req: &GrantRequest) -> Decision {
        match req.access_token.as_ref().map(|t| t.tokens.as_slice()) {
            Some([t]) if t.access == [right(self.0)] => Decision::Approve {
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

// In-process transport. Register Files by reference with its own public key.
struct Local<P> {
    server: AuthorizationServer<P, Inline, MemoryStorage, OsNonces>,
    registered: KeyObject,
    nonces: MemoryStorage,
    active: Cell<Option<bool>>,
}

impl<P: Policy> Local<P> {
    fn new(policy: P, rs: &Ed25519Signer) -> Result<Self, Error> {
        let endpoints = Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        };
        Ok(Self {
            server: AuthorizationServer::new(
                policy,
                Inline,
                MemoryStorage::new(),
                OsNonces,
                endpoints,
            ),
            registered: serde_json::from_value(json!({"proof":"httpsig","jwk":rs.public_jwk()?}))?,
            nonces: MemoryStorage::new(),
            active: Cell::new(None),
        })
    }
}

impl<P> ResourceServerResolver for Local<P> {
    fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
        (rs.as_reference() == Some(RS)).then(|| ResolvedResourceServer {
            id: RsId(RS.into()),
            key: self.registered.clone(),
        })
    }
}

impl<P> IntrospectionPolicy for Local<P> {
    fn evaluate(
        &self,
        rs: &ResourceServer,
        record: &TokenRecord,
        requested: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let granted = record.token.access.as_deref().unwrap_or_default();
        if rs.as_reference() != Some(RS)
            || (granted != [right(READ)] && granted != [right(WRITE)])
            || requested != Some(granted)
        {
            return IntrospectionDecision::Inactive;
        }
        IntrospectionDecision::Active {
            access: granted.to_vec(),
            key: record
                .client
                .as_value()
                .and_then(|c| c.key.as_value())
                .cloned(),
        }
    }
}

impl<P: Policy> HttpTransport for Local<P> {
    type Error = &'static str;

    fn send(&self, req: HttpRequest) -> Result<HttpResponse, Self::Error> {
        if req.url != DISCOVERY && req.url != INTROSPECT {
            return Ok(self.server.handle(&req, NOW));
        }
        let api = self
            .server
            .resource_server_api(self, self, &self.nonces, INTROSPECT)
            .map_err(|_| "invalid RS configuration")?;
        let reply = api.handle(&req, NOW);
        if req.url == INTROSPECT {
            // Observe just this flag for the demo. The RS checks the actual response.
            let fields: Value = serde_json::from_slice(&reply.body).map_err(|_| "invalid JSON")?;
            self.active.set(fields["active"].as_bool());
        }
        Ok(reply)
    }
}

// RS. Check the requested operation first, then use the authenticated content.
struct Files {
    signer: Ed25519Signer,
    trusted: TrustedAs,
    nonces: MemoryStorage,
    note: Vec<u8>,
}

impl Files {
    fn new() -> Result<Self, Error> {
        Ok(Self {
            signer: Ed25519Signer::generate("files")?,
            trusted: TrustedAs::new(GRANT, INTROSPECT)?,
            nonces: MemoryStorage::new(),
            note: b"original".to_vec(),
        })
    }

    fn authorize(
        &self,
        link: &impl HttpTransport,
        req: &HttpRequest,
        required: &str,
        policy: &impl AccessPolicy,
    ) -> Result<Vec<u8>, AuthorizationError> {
        let identity = ResourceServer::ByReference(RS.into());
        let remember = |nonce: &str, now: u64| self.nonces.remember_nonce(nonce, now);
        Authorizer::new(
            &self.trusted,
            &identity,
            link,
            &self.signer,
            &remember,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(req, &[right(required)], policy, || NOW)
        .map(gnap::rs::Authorized::into_content)
    }

    fn serve(&mut self, link: &impl HttpTransport, req: &HttpRequest) -> (u16, Vec<u8>) {
        if req.url != FILE {
            return (404, vec![]);
        }
        let required = match req.method.as_str() {
            "GET" => READ,
            "PUT" => WRITE,
            _ => return (405, vec![]),
        };
        let policy = |token: &TokenInfo<'_>| check_right(token, required);
        match self.authorize(link, req, required, &policy) {
            Ok(content) if req.method == "PUT" => {
                self.note = content;
                (204, vec![])
            }
            Ok(_) => (200, self.note.clone()),
            Err(AuthorizationError::Denied) => (403, vec![]),
            Err(AuthorizationError::Unavailable) => (503, vec![]),
        }
    }
}

fn check_right(token: &TokenInfo<'_>, required: &str) -> Result<(), AuthorizationError> {
    if token.access == [right(required)] {
        Ok(())
    } else {
        Err(AuthorizationError::Denied)
    }
}

#[cfg(test)]
mod tests;
