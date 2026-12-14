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
use gnap_as::{
    GrantSelector, GrantStore, MemoryResourceSetStore, ResourceRegistrationPolicy,
    ResourceSetLimits,
};
use gnap_client::{HttpRequest, HttpResponse};
use gnap_crypto::Verifier;
use gnap_types::{access::AccessItem, client::Client, message::GrantRequest, rs::ResourceServer};
use serde_json::json;
use std::cell::Cell;

struct Rules;

impl Policy for Rules {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
}

impl KeyResolver for Rules {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let jwk = client.as_value()?.key.as_value()?.jwk.as_ref()?;
        Some(Box::new(gnap_crypto::PublicKey::for_httpsig(jwk).ok()?))
    }
}

pub struct Server<'a> {
    peers: &'a Network,
    server: AuthorizationServer<Rules, Rules, MemoryStorage, OsNonces>,
    nonces: MemoryStorage,
    sets: MemoryResourceSetStore,
    posts: Cell<usize>,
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
            rs.id.0 == role.name() && access == [AccessItem::Reference(role.right().into())]
        })
    }
}

impl IntrospectionPolicy for Server<'_> {
    fn evaluate(
        &self,
        _: &ResourceServer,
        _: &TokenRecord,
        _: Option<&[AccessItem]>,
    ) -> IntrospectionDecision {
        IntrospectionDecision::Inactive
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
        Self {
            peers,
            server: AuthorizationServer::new(
                Rules,
                Rules,
                MemoryStorage::new(),
                OsNonces,
                endpoints,
            ),
            nonces: MemoryStorage::new(),
            sets: MemoryResourceSetStore::new(ResourceSetLimits::default()),
            posts: Cell::new(0),
        }
    }

    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let a = &self.peers.authority;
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
                Ok(Some(_)) => reply(200, b"consent required"),
                Ok(None) => reply(404, b""),
                Err(_) => reply(503, b""),
            };
        }
        let introspect = a.url("/introspect");
        let register = a.url("/resources");
        let fixture = self.peers.fixture;
        if request.url == a.url(WELL_KNOWN) || request.url == register || request.url == introspect
        {
            let mut api = self
                .server
                .resource_server_api(self, self, &self.nonces, &introspect)
                .expect("local endpoints");
            if fixture != Fixture::NoRegistration {
                api = api
                    .with_resource_registration(&register, self, &self.sets, &OsNonces)
                    .expect("local registration");
            }
            let response = api.handle(&request, now());
            if request.url == a.url(WELL_KNOWN) && response.status == 200 {
                return fixture.respond(a, false, response);
            }
            return response;
        }
        let response = self.server.handle(&request, now());
        if request.method == "OPTIONS" && response.status == 200 {
            return fixture.respond(a, true, response);
        }
        response
    }
}
