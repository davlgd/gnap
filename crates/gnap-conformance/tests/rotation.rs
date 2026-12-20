//! Client-selected keys at an introspecting RS, with one AS and no network.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
    KeyResolver, MemoryStorage, OsNonces, Policy, ResolvedResourceServer, ResourceServerResolver,
    RsId, TokenApproval, TokenRecord,
};
use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request,
};
use gnap_crypto::{Ed25519Signer, Es256Signer, JwkSigner, PublicKey, Signer, Verifier};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{
    access::AccessItem,
    client::Client,
    key::{Key, KeyObject},
    message::GrantRequest,
    rs::ResourceServer,
    token::AccessToken,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    num::NonZeroU64,
    sync::Arc,
};

const GRANT: &str = "https://as.example/gnap";
const INTROSPECT: &str = "https://as.example/introspect";
const DISCOVERY: &str = "https://as.example/.well-known/gnap-as-rs";
const FILE: &str = "https://files.example/documents/1";
const ED: &str = "ed25519";
const EC: &str = "ecdsa-p256-sha256";

fn declaration(alg: &str) -> Value {
    json!({"method":"httpsig","alg":alg,"content-digest-alg":"sha-256"})
}

fn key(signer: &dyn JwkSigner, proof: &Value) -> KeyObject {
    serde_json::from_value(json!({"proof":proof, "jwk":signer.public_jwk().unwrap()})).unwrap()
}

fn grant(signer: &Ed25519Signer, proof: &Value) -> GrantRequest {
    serde_json::from_value(json!({
        "client":{"key": key(signer, proof)},
        "access_token":[
            {"label":"documents","access":["read"]},
            {"label":"reports","access":["read"]}
        ]
    }))
    .unwrap()
}

struct Grants;
impl KeyResolver for Grants {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let presented = client.as_value()?.key.as_value()?;
        Some(Box::new(
            PublicKey::for_httpsig(presented.jwk.as_ref()?).ok()?,
        ))
    }
}
impl Policy for Grants {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        Decision::ApproveTokens {
            tokens: request
                .access_token
                .as_ref()
                .unwrap()
                .tokens
                .iter()
                .map(|t| TokenApproval {
                    requested_label: t.label.clone(),
                    access: t.access.clone(),
                })
                .collect(),
            subject: None,
        }
    }
    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(60)
    }
    fn may_rotate(&self, _: &AccessToken) -> bool {
        true
    }
    fn may_rotate_key(&self, _: &TokenRecord, _: &KeyObject) -> bool {
        true
    }
}

struct Files(Es256Signer);
impl Files {
    fn identity(&self, proof: &Value) -> ResourceServer {
        serde_json::from_value(json!({"key":key(&self.0,proof)})).unwrap()
    }
}
impl ResourceServerResolver for Files {
    fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
        let proof = declaration(EC);
        (rs == &self.identity(&proof)).then(|| ResolvedResourceServer {
            id: RsId("files".into()),
            key: key(&self.0, &proof),
        })
    }
}
impl IntrospectionPolicy for Files {
    fn evaluate(
        &self,
        rs: &ResourceServer,
        record: &TokenRecord,
        required: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        let access = record.token.access.as_deref().unwrap();
        if self.resolve(rs).is_none() || required != Some(access) {
            return IntrospectionDecision::Inactive;
        }
        let current = record
            .token
            .key
            .as_ref()
            .unwrap_or_else(|| &record.client.as_value().unwrap().key);
        IntrospectionDecision::Active {
            access: access.to_vec(),
            key: Some(current.as_value().unwrap().clone()),
        }
    }
}

struct Lab {
    server: AuthorizationServer<Grants, Grants, MemoryStorage, OsNonces>,
    service: Files,
    now: Cell<u64>,
    nonces: MemoryStorage,
    replay: RefCell<HashSet<String>>,
    last: RefCell<Option<(HttpRequest, HttpResponse)>>,
}
impl HttpTransport for Lab {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let now = self.now.get();
        let reply = if matches!(request.url.as_str(), DISCOVERY | INTROSPECT) {
            self.server
                .resource_server_api(&self.service, &self.service, &self.nonces, INTROSPECT)
                .unwrap()
                .handle(&request, now)
        } else {
            self.server.handle(&request, now)
        };
        self.last.replace(Some((request, reply.clone())));
        Ok(reply)
    }
}
impl Lab {
    fn new() -> Self {
        let endpoints = Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        };
        Self {
            server: AuthorizationServer::new(
                Grants,
                Grants,
                MemoryStorage::new(),
                OsNonces,
                endpoints,
            )
            .with_key_rotation(true),
            service: Files(Es256Signer::generate("files").unwrap()),
            now: Cell::new(1_000),
            nonces: MemoryStorage::new(),
            replay: RefCell::default(),
            last: RefCell::default(),
        }
    }

    fn authorize(
        &self,
        request: &HttpRequest,
        identity: &ResourceServer,
    ) -> Result<(), AuthorizationError> {
        let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
        let reserve = |nonce: &str, _: u64| self.replay.borrow_mut().insert(nonce.to_owned());
        let reached = Cell::new(false);
        let clock_reads = Cell::new(0);
        let result = Authorizer::new(
            &trusted,
            identity,
            self,
            &self.service.0,
            &reserve,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(
            request,
            &[AccessItem::Reference("read".into())],
            &|_: &TokenInfo<'_>| {
                reached.set(true);
                Ok(())
            },
            || {
                clock_reads.set(clock_reads.get() + 1);
                self.now.get()
            },
        );
        assert_eq!(
            reached.get(),
            result.as_ref().err() != Some(&AuthorizationError::Unavailable)
        );
        // The second clock reading follows the rights check. The third
        // follows proof verification, before the RS authorizes the GET.
        let expected = match result {
            Ok(_) => 3,
            Err(AuthorizationError::Denied) => 2,
            Err(AuthorizationError::Unavailable) => 1,
        };
        assert_eq!(clock_reads.get(), expected);
        result.map(|authorized| assert_eq!(authorized.content(), b""))
    }

    fn read(
        &self,
        token: &AccessToken,
        signer: &dyn Signer,
        expected: &KeyObject,
    ) -> Result<(), AuthorizationError> {
        let identity = self.service.identity(&declaration(EC));
        let request = sign_request(
            HttpRequest::new("GET", FILE),
            signer,
            Some(&token.value),
            self.now.get(),
        )
        .unwrap();
        let raw = request.header_value("signature-input").unwrap();
        let params =
            gnap_crypto::httpsig::parse_signature_params(raw.strip_prefix("sig1=").unwrap())
                .unwrap();
        let nonce = params.nonce.unwrap();
        assert!(!self.replay.borrow().contains(&nonce));
        let before = self.replay.borrow().len();
        let result = self.authorize(&request, &identity);
        let (query, reply) = self.last.take().unwrap();
        assert_eq!(query.url, INTROSPECT);
        let context: Value = serde_json::from_slice(query.body.as_ref().unwrap()).unwrap();
        assert_eq!(
            context,
            json!({"resource_server":identity,"access_token":token.value,
            "proof":"httpsig","access":["read"]})
        );
        assert_eq!(reply.status, 200);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["active"], true);
        assert_eq!(body["access"], json!(["read"]));
        assert_eq!(body["key"], json!(expected));
        assert_eq!(self.replay.borrow().contains(&nonce), result.is_ok());
        assert_eq!(
            self.replay.borrow().len(),
            before + usize::from(result.is_ok())
        );
        result
    }
}

#[test]
fn the_rs_accepts_only_the_current_signer_for_each_held_token() {
    let lab = Lab::new();
    let original = Ed25519Signer::generate("reader").unwrap();
    let next = Arc::new(Ed25519Signer::generate("reader").unwrap());
    assert_eq!(original.key_id(), next.key_id());
    let proof = json!("httpsig");
    let previous = key(&original, &proof);
    let current = key(&next, &proof);
    assert_ne!(previous.jwk, current.jwk);
    let mut client = Session::new(&lab, &original, GRANT);
    assert!(matches!(
        client.start(&grant(&original, &proof), 1_000),
        Ok(Step::Approved(_))
    ));
    let documents = Some("documents");
    let reports = Some("reports");
    let held = client.usable_tokens(1_000).unwrap();
    assert_eq!(held.len(), 2);
    let initial = held
        .iter()
        .find(|t| t.label.as_deref() == documents)
        .unwrap();
    let sibling = held.iter().find(|t| t.label.as_deref() == reports).unwrap();
    let (initial, sibling) = ((*initial).clone(), (*sibling).clone());
    assert_eq!(
        lab.read(&initial, client.signer_for(documents).unwrap(), &previous),
        Ok(())
    );

    lab.now.set(1_001);
    let proposed = Key::ByValue(Box::new(current.clone()));
    let rotated = client
        .rotate_key(documents, next, &proposed, 1_001)
        .unwrap();
    assert_ne!(rotated.value, initial.value);
    assert_eq!(rotated.key, Some(proposed));
    let held = client.usable_tokens(1_001).unwrap();
    assert!(held.contains(&&rotated));
    assert!(held.contains(&&sibling));
    let selected = client.signer_for(documents).unwrap();
    assert_eq!(lab.read(&rotated, selected, &current), Ok(()));
    assert_eq!(
        lab.read(&rotated, &original, &current),
        Err(AuthorizationError::Denied)
    );
    lab.read(&rotated, selected, &current)
        .expect("the same token still works with its current signer");
    assert_eq!(
        lab.read(&sibling, client.signer_for(reports).unwrap(), &previous),
        Ok(())
    );
}

#[test]
fn the_client_as_and_rs_check_their_own_explicit_algorithms() {
    let lab = Lab::new();
    let signer = Ed25519Signer::generate("reader").unwrap();
    let missing = json!({"method":"httpsig","content-digest-alg":"sha-256"});
    for proof in [&missing, &declaration(EC)] {
        let request = grant(&signer, proof);
        let result = Session::new(&lab, &signer, GRANT).start(&request, 1_000);
        assert!(matches!(result, Err(ClientError::Usage(reason))
            if reason.contains("httpsig parameters")));
        assert!(lab.last.borrow().is_none());
        let raw = HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&request).unwrap());
        let message = sign_request(raw, &signer, None, 1_000).unwrap();
        let reply = lab.server.handle(&message, 1_000);
        assert_eq!(reply.status, 400);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"]["code"], "invalid_client");
        assert!(
            body["error"]["description"]
                .as_str()
                .unwrap()
                .contains("httpsig parameters")
        );
        assert!(body.get("access_token").is_none());
    }
    let mut client = Session::new(&lab, &signer, GRANT);
    let proof = declaration(ED);
    assert!(matches!(
        client.start(&grant(&signer, &proof), 1_000),
        Ok(Step::Approved(_))
    ));
    assert_eq!(lab.last.take().unwrap().1.status, 200);
    let token = client.usable_tokens(1_000).unwrap()[0];
    let request = sign_request(
        HttpRequest::new("GET", FILE),
        &signer,
        Some(&token.value),
        1_000,
    )
    .unwrap();
    for invalid in [&missing, &proof] {
        let identity = lab.service.identity(invalid);
        assert_eq!(
            lab.authorize(&request, &identity),
            Err(AuthorizationError::Unavailable)
        );
        assert!(lab.last.borrow().is_none());
        assert!(lab.replay.borrow().is_empty());
    }
    let valid = lab.service.identity(&declaration(EC));
    assert_eq!(lab.authorize(&request, &valid), Ok(()));
    assert_eq!(lab.replay.borrow().len(), 1);
}
