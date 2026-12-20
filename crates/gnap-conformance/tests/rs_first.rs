//! Two simulated HTTPS origins, real SDK handlers, local consent and storage.
//! No external server or independently implemented peer participates.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, Finish, IntrospectionDecision, IntrospectionPolicy,
    KeyResolver, MemoryResourceSetStore, MemoryStorage, OsNonces, Policy, ResolvedResourceServer,
    ResourceRegistrationPolicy, ResourceServerResolver, ResourceSetLimits, ResourceSetStore, RsId,
    TokenRecord,
};
use gnap_client::{
    HttpRequest, HttpResponse, HttpTransport, Session, Step, challenge::ResourceChallenge,
    discover, sign_request,
};
use gnap_crypto::{Ed25519Signer, PublicKey, Verifier};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{
    access::AccessItem,
    client::Client,
    message::GrantRequest,
    rs::{ResourceRegistrationResponse, ResourceServer},
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    rc::Rc,
};

const GRANT: &str = "https://as.example/gnap";
const INTROSPECT: &str = "https://as.example/introspect";
const REGISTER: &str = "https://as.example/resources";
const DISCOVERY: &str = "https://as.example/.well-known/gnap-as-rs";
const FILE: &str = "https://files.example/documents/1?view=%2F";
const READ: &str = "documents:read";

fn right(value: &str) -> AccessItem {
    AccessItem::Reference(value.into())
}

struct Consent(Rc<MemoryResourceSetStore>);

impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        let tokens = &request.access_token.as_ref().unwrap().tokens;
        assert_eq!(tokens.len(), 1);
        let [AccessItem::Reference(reference)] = tokens[0].access.as_slice() else {
            panic!("expected one reference")
        };
        let approved = self.0.lookup(reference).unwrap().unwrap();
        assert_eq!(approved.owner, RsId("files".into()));
        assert_eq!(approved.access, [right(READ)]);
        Decision::Approve {
            access: approved.access,
            subject: None,
        }
    }
    fn token_lifetime(&self, _: &GrantRequest) -> Option<std::num::NonZeroU64> {
        std::num::NonZeroU64::new(60)
    }
    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
}

struct ClientKeys;
impl KeyResolver for ClientKeys {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
        Some(Box::new(PublicKey::for_httpsig(jwk).ok()?))
    }
}

struct Exchange {
    server: AuthorizationServer<Consent, ClientKeys, MemoryStorage, OsNonces>,
    store: Rc<MemoryResourceSetStore>,
    service: Ed25519Signer,
    nonces: MemoryStorage,
    replay: RefCell<HashSet<String>>,
    now: Cell<u64>,
    offline: Cell<bool>,
    omit_proof_list_once: Cell<bool>,
    calls: RefCell<Vec<HttpRequest>>,
}

impl ResourceServerResolver for Exchange {
    fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
        (rs.as_reference() == Some("files")).then(|| ResolvedResourceServer {
            id: RsId("files".into()),
            key: serde_json::from_value(
                json!({"proof":"httpsig","jwk":self.service.public_jwk().unwrap()}),
            )
            .unwrap(),
        })
    }
}

impl ResourceRegistrationPolicy for Exchange {
    fn authorize(&self, rs: &ResolvedResourceServer, access: &[AccessItem]) -> bool {
        rs.id.0 == "files" && access == [right(READ)]
    }
}

impl IntrospectionPolicy for Exchange {
    fn evaluate(
        &self,
        rs: &ResourceServer,
        token: &TokenRecord,
        access: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let granted = token.token.access.as_deref().unwrap();
        if rs.as_reference() != Some("files") || granted != [right(READ)] || access != Some(granted)
        {
            return IntrospectionDecision::Inactive;
        }
        IntrospectionDecision::Active {
            access: granted.to_vec(),
            key: token.client.as_value().unwrap().key.as_value().cloned(),
        }
    }
}

impl HttpTransport for Exchange {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        self.calls.borrow_mut().push(request.clone());
        let now = self.now.get();
        if request.url == INTROSPECT && self.offline.get() {
            return Err("offline");
        }
        if matches!(request.url.as_str(), DISCOVERY | REGISTER | INTROSPECT) {
            let api = self
                .server
                .resource_server_api(self, self, &self.nonces, INTROSPECT)
                .unwrap()
                .with_resource_registration(REGISTER, self, self.store.as_ref(), &OsNonces)
                .unwrap();
            let mut response = api.handle(&request, now);
            if request.url == DISCOVERY && self.omit_proof_list_once.replace(false) {
                assert_eq!(response.status, 200);
                let mut document: Value = serde_json::from_slice(&response.body).unwrap();
                assert_eq!(
                    document
                        .as_object_mut()
                        .unwrap()
                        .remove("key_proofs_supported"),
                    Some(json!(["httpsig"]))
                );
                response.body = serde_json::to_vec(&document).unwrap();
            }
            Ok(response)
        } else {
            Ok(self.server.handle(&request, now))
        }
    }
}

impl Exchange {
    fn new() -> Self {
        let store = Rc::new(MemoryResourceSetStore::new(ResourceSetLimits::default()));
        Self {
            server: AuthorizationServer::new(
                Consent(store.clone()),
                ClientKeys,
                MemoryStorage::new(),
                OsNonces,
                Endpoints {
                    grant: GRANT.into(),
                    continuation: "https://as.example/continue".into(),
                    interaction: "https://as.example/interact".into(),
                    token_management: "https://as.example/token".into(),
                },
            ),
            service: Ed25519Signer::generate("files").unwrap(),
            store,
            nonces: MemoryStorage::new(),
            now: Cell::new(1000),
            offline: Cell::new(false),
            omit_proof_list_once: Cell::new(false),
            calls: RefCell::default(),
            replay: RefCell::default(),
        }
    }
    fn register(&self) -> String {
        let body =
            json!({"resource_server":"files","access":[READ],"token_introspection_required":true});
        let request =
            HttpRequest::new("POST", REGISTER).json_body(serde_json::to_vec(&body).unwrap());
        let signed = sign_request(request, &self.service, None, self.now.get()).unwrap();
        let response = self.send(signed).unwrap();
        assert_eq!(response.status, 200);
        let registered: ResourceRegistrationResponse =
            serde_json::from_slice(&response.body).unwrap();
        registered.resource_reference
    }
    fn resource(&self, request: &HttpRequest, reference: &str, detailed: bool) -> HttpResponse {
        assert_eq!(request.url, FILE);
        let mut response = HttpResponse {
            status: 401,
            headers: Vec::new(),
            body: vec![],
        };
        let required = if request.method == "GET" {
            READ
        } else {
            "documents:write"
        };
        let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
        let identity = ResourceServer::ByReference("files".into());
        let replay = |nonce: &str, _: u64| self.replay.borrow_mut().insert(nonce.into());
        let result = Authorizer::new(
            &trusted,
            &identity,
            self,
            &self.service,
            &replay,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(
            request,
            &[right(required)],
            &|_: &TokenInfo<'_>| Ok(()),
            || self.now.get(),
        );
        match result {
            Ok(_) => {
                response.status = 200;
                response.body = b"document".to_vec();
            }
            Err(AuthorizationError::Unavailable) => response.status = 503,
            // The route, not the SDK, chooses which denials invite a new grant.
            Err(AuthorizationError::Denied)
                if required != READ && request.header_value("authorization").is_some() =>
            {
                response.status = 403;
            }
            Err(AuthorizationError::Denied) => {
                let field = if detailed
                    && required == READ
                    && request.header_value("authorization").is_none()
                {
                    format!(r#"GNAP as_uri="{GRANT}", access="{reference}", referrer="{FILE}""#)
                } else {
                    "GNAP".into()
                };
                response.headers.push(("WWW-Authenticate".into(), field));
            }
        }
        response
    }
}

fn check_binding(exchange: &Exchange, reference: &str, token: &gnap_types::token::TokenValue) {
    let other = Ed25519Signer::generate("reader").unwrap();
    let wrong = sign_request(
        HttpRequest::new("GET", FILE),
        &other,
        Some(token),
        exchange.now.get(),
    )
    .unwrap();
    let refused = exchange.resource(&wrong, reference, true);
    assert_eq!(refused.status, 401);
    assert_eq!(refused.header_value("www-authenticate"), Some("GNAP"));
    assert_eq!(refused.body, b"");
    assert!(exchange.replay.borrow().is_empty());
}

fn check_revocation(
    exchange: &Exchange,
    reference: &str,
    detailed: bool,
    read: &HttpRequest,
    write: &HttpRequest,
) {
    // The example cannot distinguish revoked credentials from insufficient
    // rights on writes. Both are Denied by the authorizer.
    for (request, status, challenge) in [(read, 401, Some("GNAP")), (write, 403, None)] {
        let before = exchange.calls.borrow().len();
        let revoked = exchange.resource(request, reference, detailed);
        assert_eq!(revoked.status, status);
        assert_eq!(revoked.header_value("www-authenticate"), challenge);
        assert_eq!(revoked.body, b"");
        let calls = exchange.calls.borrow();
        assert!(calls.len() > before);
        assert_eq!(calls.last().unwrap().url, INTROSPECT);
    }
}

fn discover_for_read(exchange: &Exchange, reference: &str, detailed: bool) -> ResourceChallenge {
    let resource = HttpRequest::new("GET", FILE);
    let response = exchange.resource(&resource, reference, detailed);
    assert_eq!(response.status, 401);
    assert_eq!(response.body, b"");
    let challenge = ResourceChallenge::parse(&response, FILE, GRANT).unwrap();
    assert_eq!(challenge.access(), detailed.then_some(reference));
    assert_eq!(challenge.referrer(), detailed.then_some(FILE));
    let metadata = discover(exchange, challenge.grant_endpoint()).unwrap();
    assert!(
        metadata
            .key_proofs_supported
            .unwrap()
            .iter()
            .any(|proof| proof.as_str() == "httpsig")
    );
    challenge
}

fn journey(detailed: bool) {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let challenge = discover_for_read(&exchange, &reference, detailed);
    let key = Ed25519Signer::generate("reader").unwrap();
    let message: GrantRequest = serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":key.public_jwk().unwrap()}},
        "access_token":{"access":[challenge.access().unwrap_or(&reference)]},
        "interact":{"start":["redirect"]}
    }))
    .unwrap();
    let mut session = Session::new(&exchange, &key, GRANT);
    let pending = session
        .start_from_challenge(&challenge, &message, 1000)
        .unwrap();
    assert!(matches!(pending, Step::Pending(_)));
    assert!(session.usable_tokens(1000).is_none());
    {
        let calls = exchange.calls.borrow();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[1], HttpRequest::new("OPTIONS", GRANT));
        assert_eq!(calls[2].header_value("referer"), detailed.then_some(FILE));
        let body: Value = serde_json::from_slice(calls[2].body.as_ref().unwrap()).unwrap();
        assert_eq!(body["access_token"]["access"], json!([reference]));
    }
    let redirect = pending
        .response()
        .interact
        .as_ref()
        .unwrap()
        .redirect
        .as_ref()
        .unwrap();
    let handle = redirect.rsplit('/').next().unwrap();
    assert!(matches!(
        exchange.server.complete_interaction(handle, 1001).unwrap(),
        Finish::SendTheUserBack
    ));
    exchange.now.set(1005);
    assert!(matches!(
        session.continue_grant(1005),
        Ok(Step::Approved(_))
    ));
    let token = session.usable_tokens(1005).unwrap()[0].value.clone();
    let signed = |method| {
        sign_request(
            HttpRequest::new(method, FILE),
            &key,
            Some(&token),
            exchange.now.get(),
        )
        .unwrap()
    };
    check_binding(&exchange, &reference, &token);
    let read = exchange.resource(&signed("GET"), &reference, detailed);
    assert_eq!(read.status, 200);
    assert_eq!(read.body, b"document");
    // Keep the issued token and endpoints. Omit only the AS's optional proof list.
    exchange.omit_proof_list_once.set(true);
    let omitted = exchange.resource(&signed("GET"), &reference, detailed);
    assert!(!exchange.omit_proof_list_once.get());
    assert_eq!(omitted, read);
    let refused = exchange.resource(&signed("PUT"), &reference, detailed);
    assert_eq!(refused.status, 403);
    assert_eq!(refused.body, b"");
    exchange.offline.set(true);
    let outage = exchange.resource(&signed("GET"), &reference, detailed);
    assert_eq!(outage.status, 503);
    assert_eq!(outage.body, b"");
    assert!(outage.header_value("www-authenticate").is_none());
    exchange.offline.set(false);
    assert_eq!(
        exchange
            .resource(&signed("GET"), &reference, detailed)
            .status,
        200
    );
    exchange.now.set(1010);
    session.revoke_grant(1010).unwrap();
    assert!(session.usable_tokens(1010).is_none());
    check_revocation(
        &exchange,
        &reference,
        detailed,
        &signed("GET"),
        &signed("PUT"),
    );
    let calls = exchange.calls.borrow();
    assert!(
        calls[3..]
            .iter()
            .all(|request| request.header_value("referer").is_none())
    );
}

#[test]
fn verified_challenge_leads_to_one_approved_read_right_until_revocation() {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let read = HttpRequest::new("GET", FILE);
    let detailed = format!(r#"GNAP as_uri="{GRANT}", access="{reference}", referrer="{FILE}""#);
    for (enabled, expected) in [(true, detailed.as_str()), (false, "GNAP")] {
        let response = exchange.resource(&read, &reference, enabled);
        assert_eq!(response.status, 401);
        assert_eq!(response.header_value("www-authenticate"), Some(expected));
        let parsed = ResourceChallenge::parse(&response, FILE, GRANT).unwrap();
        assert_eq!(parsed.grant_endpoint(), GRANT);
        assert_eq!(parsed.access(), enabled.then_some(reference.as_str()));
        assert_eq!(parsed.referrer(), enabled.then_some(FILE));
    }
    journey(true);
}

#[test]
fn bare_challenge_uses_the_configured_endpoint_and_resource_reference() {
    journey(false);
}

#[test]
fn the_client_never_contacts_an_as_on_a_conflicting_challenge() {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let response = exchange.resource(&HttpRequest::new("GET", FILE), &reference, true);
    let before = exchange.calls.borrow().len();
    assert_eq!(before, 1);
    assert_eq!(exchange.calls.borrow()[0].url, REGISTER);
    let resolve = |response: &HttpResponse| {
        let challenge = ResourceChallenge::parse(response, FILE, GRANT)?;
        assert_eq!(challenge.referrer(), Some(FILE));
        assert_eq!(exchange.calls.borrow().len(), before);
        discover(&exchange, challenge.grant_endpoint())
    };
    for (expected, substituted, reason) in [
        (FILE, "https://files.example/documents/2", "referrer"),
        (
            FILE,
            "https://files.example/documents/2?view=%2F",
            "referrer",
        ),
        (
            FILE,
            "https://Files.example/documents/1?view=%2F",
            "referrer",
        ),
        (
            FILE,
            "https://files.example/documents/1?view=%2f",
            "referrer",
        ),
        (
            FILE,
            "https://files.example/documents/1?view=%30",
            "referrer",
        ),
        (FILE, "https://files.example/documents/1", "referrer"),
        (GRANT, "https://foreign.example/gnap", "grant endpoint"),
        (GRANT, "https://as.example/other", "grant endpoint"),
    ] {
        let mut conflicting = response.clone();
        let field = &mut conflicting.headers[0].1;
        *field = field.replace(expected, substituted);
        assert_ne!(conflicting.headers, response.headers);
        let error = resolve(&conflicting).unwrap_err();
        assert!(matches!(error,gnap_client::ClientError::Parse(msg) if msg.contains(reason)));
        assert_eq!(exchange.calls.borrow().len(), 1);
    }
    assert_eq!(resolve(&response).unwrap().grant_request_endpoint, GRANT);
    assert_eq!(exchange.calls.borrow().len(), 2);
    assert_eq!(
        exchange.calls.borrow()[1],
        HttpRequest::new("OPTIONS", GRANT)
    );
}

#[test]
fn challenge_binding_is_checked_before_the_grant_post() {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let response = exchange.resource(&HttpRequest::new("GET", FILE), &reference, true);
    let challenge = ResourceChallenge::parse(&response, FILE, GRANT).unwrap();
    let key = Ed25519Signer::generate("reader").unwrap();
    let grant = |access: Value| -> GrantRequest {
        serde_json::from_value(json!({
            "client":{"key":{"proof":"httpsig","jwk":key.public_jwk().unwrap()}},
            "access_token":access,
            "interact":{"start":["redirect"]}
        }))
        .unwrap()
    };
    let exact = grant(json!({"access":[reference]}));
    let mut other = Session::new(&exchange, &key, "https://as.example/other");
    let err = other
        .start_from_challenge(&challenge, &exact, 1000)
        .unwrap_err();
    assert!(
        matches!(err,gnap_client::ClientError::Usage(msg) if msg.contains("different grant endpoint"))
    );
    let mut session = Session::new(&exchange, &key, GRANT);
    for access in [
        json!({"access":["other"]}),
        json!({"access":[reference,reference]}),
        json!([{"label":"first","access":[reference]},{"label":"second","access":[reference]}]),
    ] {
        let err = session
            .start_from_challenge(&challenge, &grant(access), 1000)
            .unwrap_err();
        assert!(matches!(err,gnap_client::ClientError::Usage(msg) if msg.contains("exactly once")));
        assert_eq!(exchange.calls.borrow().len(), 1);
    }
    assert!(matches!(
        session.start_from_challenge(&challenge, &exact, 1000),
        Ok(Step::Pending(_))
    ));
    assert_eq!(exchange.calls.borrow().len(), 2);
}

// The example route chooses which reference to offer. The SDK leaves
// this policy to the resource server.
#[test]
fn the_example_route_offers_no_read_reference_for_a_write() {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let response = exchange.resource(&HttpRequest::new("PUT", FILE), &reference, true);
    assert_eq!(response.status, 401);
    assert_eq!(response.header_value("www-authenticate"), Some("GNAP"));
    assert_eq!(response.body, b"");

    // The route emits a bare challenge for a write. Exercise the receiver
    // separately with every subset of the three read hints.
    let parameters = [
        format!(r#"as_uri="{GRANT}""#),
        format!(r#"access="{reference}""#),
        format!(r#"referrer="{FILE}""#),
    ];
    let mut fields = HashSet::new();
    for mask in 0..8 {
        let hints = parameters
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .map(|(_, hint)| hint.as_str())
            .collect::<Vec<_>>();
        let mut candidate = response.clone();
        if !hints.is_empty() {
            candidate.headers[0].1 = format!("GNAP {}", hints.join(", "));
        }
        fields.insert(candidate.headers[0].1.clone());
        let parsed = ResourceChallenge::parse(&candidate, FILE, GRANT).unwrap();
        assert_eq!(parsed.grant_endpoint(), GRANT);
        assert_eq!(
            parsed.access(),
            (mask & 2 != 0).then_some(reference.as_str())
        );
        assert_eq!(parsed.referrer(), (mask & 4 != 0).then_some(FILE));
    }
    assert_eq!(fields.len(), 8);
}

#[test]
fn the_challenged_reference_can_share_a_request_with_another_right() {
    let exchange = Exchange::new();
    let reference = exchange.register();
    let challenge = discover_for_read(&exchange, &reference, true);
    let key = Ed25519Signer::generate("reader").unwrap();
    let rights = json!([reference, "other-right"]);
    let message: GrantRequest = serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":key.public_jwk().unwrap()}},
        "access_token":{"access":rights},
        "interact":{"start":["redirect"]}
    }))
    .unwrap();
    let mut session = Session::new(&exchange, &key, GRANT);
    // Inspect the initial request independently of the AS policy for the added right.
    let _outcome = session.start_from_challenge(&challenge, &message, 1000);
    let calls = exchange.calls.borrow();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].url, GRANT);
    assert_eq!(calls[2].method, "POST");
    let posted: Value = serde_json::from_slice(calls[2].body.as_ref().unwrap()).unwrap();
    assert_eq!(posted["access_token"]["access"], rights);
}
