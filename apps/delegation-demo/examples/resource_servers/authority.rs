//! Only this process holds the grant store and authenticates both RS identities.
use super::{
    Network, Role,
    discovery::{Fixture, WELL_KNOWN},
    now,
    wire::reply,
};
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
    KeyResolver, MemoryStorage, OsNonces, Policy, ResolvedResourceServer, ResourceServerResolver,
    RsId, TokenRecord,
};
use gnap_as::{Finish, ResourceSetStore};
use gnap_as::{
    GrantSelector, GrantStore, MemoryResourceSetStore, ResourceRegistrationPolicy,
    ResourceSetLimits,
};
use gnap_client::{HttpRequest, HttpResponse};
use gnap_crypto::Verifier;
use gnap_registry::ErrorCode;
use gnap_types::{access::AccessItem, client::Client, message::GrantRequest, rs::ResourceServer};
use serde_json::json;
use std::{cell::Cell, rc::Rc};

struct Consent(Rc<MemoryResourceSetStore>);

impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        let refused = Decision::Deny(ErrorCode::RequestDenied);
        let Some([item]) = request.access_token.as_ref().map(|t| t.tokens.as_slice()) else {
            return refused;
        };
        let [AccessItem::Reference(reference)] = item.access.as_slice() else {
            return refused;
        };
        let Ok(Some(set)) = self.0.lookup(reference) else {
            return refused;
        };
        if set.reference != *reference
            || ![Role::Files, Role::Metadata].iter().any(|role| {
                set.owner.0 == role.name()
                    && set.access == [AccessItem::Reference(role.right().into())]
            })
        {
            return refused;
        }
        Decision::Approve {
            access: set.access,
            subject: None,
        }
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<std::num::NonZeroU64> {
        std::num::NonZeroU64::new(super::registration::LIFETIME)
    }
    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
}

struct Rules<'a>(&'a Network);

impl KeyResolver for Rules<'_> {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = match client.as_reference() {
            Some(id) => {
                &[&self.0.files, &self.0.metadata]
                    .into_iter()
                    .find(|peer| peer.role.name() == id)?
                    .jwk
            }
            None => client.as_value()?.key.as_value()?.jwk.as_ref()?,
        };
        Some(Box::new(gnap_crypto::PublicKey::for_httpsig(jwk).ok()?))
    }
}

pub struct Server<'a> {
    peers: &'a Network,
    server: AuthorizationServer<Consent, Rules<'a>, super::store::Store, OsNonces>,
    mapping: super::delegation::Mapping,
    nonces: MemoryStorage,
    sets: Rc<MemoryResourceSetStore>,
    posts: Cell<usize>,
    deletes: Cell<[usize; 2]>,
    evaluations: Cell<usize>,
    headers: super::journey::Headers,
    observations: super::access::Observations,
}

impl ResourceServerResolver for Server<'_> {
    fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
        let id = rs.as_reference()?;
        let peer = [&self.peers.files, &self.peers.metadata]
            .into_iter()
            .find(|p| p.role.name() == id)?;
        Some(ResolvedResourceServer {
            id: RsId(id.to_owned()),
            key: serde_json::from_value(json!({"proof":"httpsig","jwk":peer.jwk})).ok()?,
        })
    }
}

impl ResourceRegistrationPolicy for Server<'_> {
    fn authorize(&self, rs: &ResolvedResourceServer, access: &[AccessItem]) -> bool {
        [Role::Files, Role::Metadata].iter().any(|role| {
            !(super::settings().files_offline && *role == Role::Files)
                && rs.id.0 == role.name()
                && access == [AccessItem::Reference(role.right().into())]
        })
    }
}

impl IntrospectionPolicy for Server<'_> {
    fn evaluate(
        &self,
        rs: &ResourceServer,
        record: &TokenRecord,
        requested: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        self.evaluations.set(self.evaluations.get() + 1);
        let Some(access) = record.token.access.as_ref() else {
            return IntrospectionDecision::Inactive;
        };
        if super::settings().request_files_read {
            assert!(
                matches!(requested, Some([AccessItem::Reference(r)]) if r == "documents:read"),
                "unexpected requested right"
            );
        }
        if requested.is_some_and(|rights| rights.iter().any(|right| !access.contains(right))) {
            return IntrospectionDecision::Inactive;
        }
        if ![Role::Files, Role::Metadata].iter().any(|role| {
            rs.as_reference() == Some(role.name())
                && access == &[AccessItem::Reference(role.right().into())]
        }) {
            return IntrospectionDecision::Inactive;
        }
        let key = record
            .token
            .key
            .as_ref()
            .and_then(|k| k.as_value())
            .or_else(|| record.client.as_value()?.key.as_value());
        IntrospectionDecision::Active {
            access: access.clone(),
            key: key.cloned(),
        }
    }
}

impl<'a> Server<'a> {
    pub fn new(peers: &'a Network) -> Self {
        let origin = &peers.authority;
        let endpoints = Endpoints {
            grant: origin.url("/gnap"),
            continuation: origin.url("/continue"),
            interaction: origin.url("/interact"),
            token_management: origin.url("/token"),
        };
        let sets = Rc::new(MemoryResourceSetStore::new(ResourceSetLimits::default()));
        Self {
            peers,
            server: AuthorizationServer::new(
                Consent(sets.clone()),
                Rules(peers),
                Default::default(),
                OsNonces,
                endpoints,
            ),
            nonces: MemoryStorage::new(),
            sets,
            posts: Cell::new(0),
            deletes: Default::default(),
            evaluations: Cell::new(0),
            mapping: Default::default(),
            headers: Default::default(),
            observations: Default::default(),
        }
    }

    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let a = &self.peers.authority;
        self.headers.observe(self.peers, &request);
        if request.method == "GET" && request.url == a.url("/deletes") {
            let [grants, tokens] = self.deletes.get();
            return reply(
                200,
                &serde_json::to_vec(&[grants, tokens, self.server.storage().continuations()])
                    .unwrap(),
            );
        }
        if request.method == "GET" && request.url == a.url("/evaluations") {
            return reply(200, self.evaluations.get().to_string().as_bytes());
        }
        if request.method == "DELETE" {
            let mut calls = self.deletes.get();
            if request.url == a.url("/continue") {
                calls[0] += 1
            }
            if request.url.starts_with(&a.url("/token/")) {
                calls[1] += 1
            }
            self.deletes.set(calls);
        }
        if request.method == "GET" && request.url == a.url("/headers") {
            return self.headers.report();
        }
        if request.method == "POST"
            || request.header_value("authorization").is_some()
            || request.header_value("signature").is_some()
        {
            self.posts.set(self.posts.get() + 1);
        }
        if request.method == "GET" && request.url == a.url("/posts") {
            return reply(200, self.posts.get().to_string().as_bytes());
        }
        if request.method == "GET"
            && let Some(handle) = request.url.strip_prefix(&a.url("/interact/"))
        {
            return match self
                .server
                .storage()
                .lookup(GrantSelector::Interaction(handle))
            {
                Ok(Some(g)) if g.aggregate.record.interact_expires_at > Some(now()) => {
                    reply(200, b"consent required")
                }
                Ok(_) => reply(404, b""),
                Err(_) => reply(503, b""),
            };
        }
        if request.method == "POST"
            && let Some(handle) = request.url.strip_prefix(&a.url("/interact/"))
        {
            return match self.server.complete_interaction(handle, now()) {
                Ok(Finish::SendTheUserBack) => reply(204, b""),
                _ => reply(400, b""),
            };
        }
        if request.method == "GET" && request.url == a.url("/observations") {
            return self.observations.report();
        }
        let introspect = a.url("/introspect");
        let register = a.url("/resources");
        let fixture = self.peers.fixture;
        if request.url == a.url(WELL_KNOWN) || request.url == register || request.url == introspect
        {
            let observation = super::registration::Observation::new(&self.nonces);
            let mut api = self
                .server
                .resource_server_api(self, self, &observation, &introspect)
                .expect("local endpoints");
            if fixture != Fixture::NoRegistration {
                api = api
                    .with_resource_registration(&register, self, self.sets.as_ref(), &OsNonces)
                    .expect("local registration");
            }
            let response = api.handle(&request, now());
            if request.url == register
                && let Some(control) = super::settings().registration
            {
                return observation.check(control, response, a);
            }
            if request.url == introspect {
                return self.observations.record(&request, response, self.peers);
            }
            if request.url == a.url(WELL_KNOWN) && response.status == 200 {
                return fixture.respond(a, false, response);
            }
            return response;
        }
        if request.method == "GET" && request.url == a.url("/derivations") {
            return self.mapping.report(self.server.storage());
        }
        if super::settings().no_derivation {
            return self.server.handle(&request, now());
        }
        let response = self.server.handle_grant_with_derivation(
            &request,
            self,
            &self.mapping,
            &self.nonces,
            &now,
        );
        self.mapping.check_parent(self.server.storage());

        if request.method == "OPTIONS" && response.status == 200 {
            return fixture.respond(a, true, response);
        }
        response
    }
}
