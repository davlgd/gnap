//! Two services receive separate rights from one grant. All requests use local SDK
//! transports and in-memory state, including the third service for derived access.

use gnap_as::{
    AuthorizationServer, Decision, DerivationPolicy, DerivedAccess, Endpoints, GrantSnapshot,
    IntrospectionDecision, IntrospectionPolicy, KeyResolver, MemoryStorage, OsNonces, Policy,
    ResolvedResourceServer, ResourceServerResolver, RsId, TokenApproval, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request};
use gnap_crypto::{Ed25519Signer, Verifier};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{
    access::AccessItem,
    client::Client,
    key::KeyObject,
    message::{GrantRequest, GrantResponse},
    rs::ResourceServer,
    token::AccessToken,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    num::NonZeroU64,
    rc::Rc,
};

const GRANT: &str = "https://as.example/gnap";
const CONTINUE: &str = "https://as.example/continue";
const INTROSPECT: &str = "https://as.example/introspect";
const DISCOVERY: &str = "https://as.example/.well-known/gnap-as-rs";
const SERVICES: [&str; 2] = ["files", "reports"];

struct Access;

impl Policy for Access {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        Decision::ApproveTokens {
            // Decisions also arrive out of order. Correlation must follow labels.
            tokens: request
                .access_token
                .as_ref()
                .unwrap()
                .tokens
                .iter()
                .rev()
                .map(|requested| TokenApproval {
                    requested_label: requested.label.clone(),
                    access: requested.access.clone(),
                })
                .collect(),
            subject: None,
        }
    }

    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(600)
    }
}

impl DerivationPolicy for Access {
    fn evaluate(
        &self,
        request: &GrantRequest,
        service: &ResolvedResourceServer,
        _: &GrantSnapshot,
        parent: &TokenRecord,
    ) -> Option<DerivedAccess> {
        let access = vec![AccessItem::Reference("metadata:read".into())];
        (service.id.0 == "files"
            && parent.token.label.as_deref() == Some("files")
            && parent
                .token
                .access
                .as_ref()?
                .contains(&AccessItem::Reference("files:read".into()))
            && request.access_token.as_ref()?.tokens[0].access == access)
            .then(|| DerivedAccess {
                access,
                audience: RsId("metadata".into()),
            })
    }
}

#[derive(Clone)]
struct Keys(Rc<HashMap<&'static str, Ed25519Signer>>);

fn public(key: &Ed25519Signer) -> KeyObject {
    serde_json::from_value(json!({"proof":"httpsig","jwk":key.public_jwk().unwrap()})).unwrap()
}

impl KeyResolver for Keys {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        Some(Box::new(self.0.get(client.as_reference()?)?.verifier()))
    }
}

impl ResourceServerResolver for Keys {
    fn resolve(&self, identity: &ResourceServer) -> Option<ResolvedResourceServer> {
        let name = identity.as_reference()?;
        Some(ResolvedResourceServer {
            id: RsId(name.into()),
            key: public(self.0.get(name)?),
        })
    }
}

impl IntrospectionPolicy for Keys {
    fn evaluate(
        &self,
        service: &ResourceServer,
        record: &TokenRecord,
        requested: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let token = &record.token;
        let granted = token.access.as_ref().unwrap();
        let target = token.label.as_deref().unwrap_or("metadata");
        if service.as_reference() != Some(target)
            || !requested.is_some_and(|rights| rights.iter().all(|right| granted.contains(right)))
        {
            return IntrospectionDecision::Inactive;
        }
        let presenter = &self.0[record.client.as_reference().unwrap()];
        IntrospectionDecision::Active {
            access: granted.clone(),
            key: Some(public(presenter)),
        }
    }
}

struct Lab {
    server: AuthorizationServer<Access, Keys, MemoryStorage, OsNonces>,
    keys: Keys,
    now: Cell<u64>,
    nonces: MemoryStorage,
    replay: RefCell<HashSet<String>>,
    last: RefCell<Option<(HttpRequest, HttpResponse)>>,
}

impl HttpTransport for Lab {
    type Error = &'static str;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let now = self.now.get();
        let response = if matches!(request.url.as_str(), DISCOVERY | INTROSPECT) {
            self.server
                .resource_server_api(&self.keys, &self.keys, &self.nonces, INTROSPECT)
                .unwrap()
                .handle(&request, now)
        } else {
            self.server.handle(&request, now)
        };
        self.last.replace(Some((request, response.clone())));
        Ok(response)
    }
}

type Reader<'a> = Session<&'a Lab, &'a Ed25519Signer>;

impl Lab {
    fn new() -> Self {
        let keys = Keys(Rc::new(
            ["reader", "files", "reports", "metadata"]
                .into_iter()
                .map(|name| (name, Ed25519Signer::generate(name).unwrap()))
                .collect(),
        ));
        let endpoints = Endpoints {
            grant: GRANT.into(),
            continuation: CONTINUE.into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        };
        Self {
            server: AuthorizationServer::new(
                Access,
                keys.clone(),
                MemoryStorage::new(),
                OsNonces,
                endpoints,
            ),
            keys,
            now: Cell::new(1_000),
            nonces: MemoryStorage::new(),
            replay: RefCell::default(),
            last: RefCell::default(),
        }
    }

    fn start(&self) -> Reader<'_> {
        let mut reader = Session::new(self, &self.keys.0["reader"], GRANT);
        let batch = json!({"client":"reader", "access_token":[
            {"label":"files", "access":["files:read","files:write"]},
            {"label":"reports", "access":["reports:read","reports:write"]}
        ]});
        let request = serde_json::from_value(batch.clone()).unwrap();
        assert!(matches!(
            reader.start(&request, self.now.get()),
            Ok(Step::Approved(_))
        ));
        self.check_batch(&reader, &batch, "POST", GRANT);
        reader
    }

    fn check_batch(&self, reader: &Reader<'_>, expected: &Value, method: &str, url: &str) {
        let (request, response) = self.last.take().unwrap();
        assert_eq!(request.method, method);
        assert_eq!(request.url, url);
        let sent: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
        assert_eq!(sent, *expected);
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        let issued = body["access_token"].as_array().unwrap();
        assert_eq!(issued.len(), 2);
        let held = reader.usable_tokens(self.now.get()).unwrap();
        assert_eq!(held.len(), 2);
        assert_ne!(held[0].value, held[1].value);
        for slot in expected["access_token"].as_array().unwrap() {
            let item = issued
                .iter()
                .find(|token| token["label"] == slot["label"])
                .unwrap();
            assert_eq!(item["access"], slot["access"]);
            let label = slot["label"].as_str().unwrap();
            let saved = held
                .iter()
                .find(|token| token.label.as_deref() == Some(label))
                .unwrap();
            assert_eq!(serde_json::to_value(saved).unwrap(), *item);
        }
    }

    fn deleted(&self, url: &str) {
        let (request, response) = self.last.take().unwrap();
        assert_eq!(request.method, "DELETE");
        assert_eq!(request.url, url);
        assert_eq!(response.status, 204);
        assert_eq!(response.body, [] as [u8; 0]);
    }

    fn derive(&self, parent: &AccessToken) -> AccessToken {
        let body = json!({"client":"files","existing_access_token":parent.value,
            "access_token":{"access":["metadata:read"]}});
        let request = sign_request(
            HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&body).unwrap()),
            &self.keys.0["files"],
            None,
            self.now.get(),
        )
        .unwrap();
        let response = self.server.handle_grant_with_derivation(
            &request,
            &self.keys,
            &Access,
            &self.nonces,
            &|| self.now.get(),
        );
        assert_eq!(response.status, 200);
        let reply: GrantResponse = serde_json::from_slice(&response.body).unwrap();
        reply.access_token.unwrap().tokens.remove(0)
    }

    fn resource(&self, token: &AccessToken, service: &str, operation: &str, allowed: bool) {
        let presenter = if service == "metadata" {
            "files"
        } else {
            "reader"
        };
        let method = if operation == "read" { "GET" } else { "PUT" };
        let request = sign_request(
            HttpRequest::new(method, format!("https://{service}.example/documents/1")),
            &self.keys.0[presenter],
            Some(&token.value),
            self.now.get(),
        )
        .unwrap();
        let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
        let identity = ResourceServer::ByReference(service.into());
        let reserve = |nonce: &str, _: u64| self.replay.borrow_mut().insert(nonce.into());
        let right = format!("{service}:{operation}");
        let result = Authorizer::new(
            &trusted,
            &identity,
            self,
            &self.keys.0[service],
            &reserve,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(
            &request,
            &[AccessItem::Reference(right.clone())],
            &|_: &TokenInfo<'_>| Ok(()),
            || self.now.get(),
        );
        let (check, reply) = self.last.take().unwrap();
        assert_eq!(check.url, INTROSPECT);
        let context: Value = serde_json::from_slice(check.body.as_ref().unwrap()).unwrap();
        assert_eq!(
            context,
            json!({"resource_server":service, "access_token":token.value,
            "proof":"httpsig", "access":[right]})
        );
        assert_eq!(reply.status, 200);
        let response: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(response["active"], allowed, "{right}");
        if allowed {
            assert_eq!(result.unwrap().content(), b"");
        } else {
            assert_eq!(result.err(), Some(AuthorizationError::Denied));
        }
    }
}

fn pair(reader: &Reader<'_>, now: u64) -> [AccessToken; 2] {
    let held = reader.usable_tokens(now).unwrap();
    SERVICES.map(|service| {
        held.iter()
            .copied()
            .find(|token| token.label.as_deref() == Some(service))
            .unwrap()
            .clone()
    })
}

#[test]
fn a_reversed_patch_replaces_each_label_with_only_its_reduced_rights() {
    let lab = Lab::new();
    let mut reader = lab.start();
    let old = pair(&reader, 1_000);
    for (service, token) in SERVICES.into_iter().zip(&old) {
        lab.resource(token, service, "read", true);
        lab.resource(token, service, "write", true);
    }
    let change = json!({"access_token":[
        {"label":"reports","access":["reports:read"]},
        {"label":"files","access":["files:read"]}
    ]});
    lab.now.set(1_005);
    let request = serde_json::from_value(change.clone()).unwrap();
    assert!(matches!(
        reader.modify_grant(&request, 1_005),
        Ok(Step::Approved(_))
    ));
    lab.check_batch(&reader, &change, "PATCH", CONTINUE);
    let new = pair(&reader, 1_005);
    for ((service, previous), fresh) in SERVICES.into_iter().zip(&old).zip(&new) {
        assert_ne!(fresh.value, previous.value);
        assert!(old.iter().all(|token| token.value != fresh.value));
        lab.resource(previous, service, "read", false);
        lab.resource(fresh, service, "read", true);
        lab.resource(fresh, service, "write", false);
    }
}

#[test]
fn deleting_a_grant_retires_both_issued_tokens_at_their_resources() {
    let lab = Lab::new();
    let mut reader = lab.start();
    let pair = pair(&reader, 1_000);
    let [first, second] = pair.each_ref().map(|token| token.manage.as_ref().unwrap());
    assert_ne!(first.uri, second.uri);
    assert_ne!(first.access_token.value, second.access_token.value);
    for (service, token) in SERVICES.into_iter().zip(&pair) {
        let offer = token.manage.as_ref().unwrap();
        assert_ne!(offer.uri, "");
        assert_ne!(offer.access_token.value.as_str(), "");
        lab.resource(token, service, "read", true);
    }
    lab.now.set(1_005);
    reader.revoke_grant(1_005).unwrap();
    lab.deleted(CONTINUE);
    assert!(reader.usable_tokens(1_005).is_none());
    for (service, token) in SERVICES.into_iter().zip(&pair) {
        lab.resource(token, service, "read", false);
    }
}

#[test]
fn deleting_a_sibling_preserves_the_parent_and_each_child_at_their_resources() {
    let lab = Lab::new();
    let mut reader = lab.start();
    let [parent, sibling] = pair(&reader, 1_000);
    let children = [lab.derive(&parent), lab.derive(&parent)];
    assert_ne!(children[0].value, children[1].value);
    let family = |allowed| {
        lab.resource(&parent, "files", "read", allowed);
        for child in &children {
            lab.resource(child, "metadata", "read", allowed);
        }
    };
    family(true);
    lab.resource(&sibling, "reports", "read", true);
    lab.now.set(1_001);
    reader.revoke_token(Some("reports"), 1_001).unwrap();
    lab.deleted(&sibling.manage.as_ref().unwrap().uri);
    lab.resource(&sibling, "reports", "read", false);
    family(true);
    lab.now.set(1_002);
    reader.revoke_token(Some("files"), 1_002).unwrap();
    lab.deleted(&parent.manage.as_ref().unwrap().uri);
    family(false);
}
