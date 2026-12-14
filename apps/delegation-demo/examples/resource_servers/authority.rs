//! Only this process holds the grant store and authenticates both RS identities.
use super::{Network, now};
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
    KeyResolver, MemoryStorage, OsNonces, Policy, ResolvedResourceServer, ResourceServerResolver,
    RsId, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse};
use gnap_crypto::Verifier;
use gnap_types::{access::AccessItem, client::Client, message::GrantRequest, rs::ResourceServer};
use serde_json::json;

struct Rules;

impl Policy for Rules {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::Deny(gnap_registry::ErrorCode::RequestDenied)
    }
}

impl KeyResolver for Rules {
    fn resolve(&self, _: &Client) -> Option<Box<dyn Verifier>> {
        None
    }
}

pub struct Server<'a> {
    peers: &'a Network,
    server: AuthorizationServer<Rules, Rules, MemoryStorage, OsNonces>,
    nonces: MemoryStorage,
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
        }
    }

    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let introspect = self.peers.authority.url("/introspect");
        self.server
            .resource_server_api(self, self, &self.nonces, &introspect)
            .expect("local endpoints")
            .handle(&request, now())
    }
}
