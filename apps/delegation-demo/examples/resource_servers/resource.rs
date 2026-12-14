//! A resource server knows only its own signer and provisioned public peers.
use super::{Network, Role, discovery::REFUSED, now, wire::reply};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, sign_request};
use gnap_crypto::Ed25519Signer;
use serde_json::{Value, json};

pub struct Service<'a> {
    peers: &'a Network,
    role: Role,
    signer: Ed25519Signer,
}

impl<'a> Service<'a> {
    pub fn new(peers: &'a Network, role: Role, signer: Ed25519Signer) -> Self {
        Self {
            peers,
            role,
            signer,
        }
    }

    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let own = self.peers.endpoint(self.role);
        if request.method == "POST"
            && let Some(path) = request.url.strip_prefix(&own.origin())
        {
            return super::registration::register(
                &self.peers.authority,
                self.role,
                &self.signer,
                path,
            );
        }
        if request.method != "GET" || request.url != own.url("/check") {
            return reply(404, b"");
        }
        let a = &self.peers.authority;
        let profile = match a.rs_profile() {
            Ok(p) => p,
            Err(REFUSED) => return reply(502, REFUSED.as_bytes()),
            Err(_) => return reply(503, b""),
        };
        // The AS authenticates the RS before answering about this absent value.
        let body = json!({"resource_server":self.role.name(),"access_token":"synthetic-absent","proof":"httpsig"});
        let req = HttpRequest::new(
            "POST",
            profile.introspection_endpoint.expect("validated endpoint"),
        )
        .json_body(serde_json::to_vec(&body).unwrap());
        let signed = sign_request(req, &self.signer, None, now()).expect("sign introspection");
        match self.peers.authority.send(signed) {
            Ok(r)
                if r.status == 200
                    && r.has_json_content_type()
                    && serde_json::from_slice::<Value>(&r.body).ok()
                        == Some(json!({"active":false})) =>
            {
                reply(200, b"inactive")
            }
            Ok(r)
                if r.status == 400
                    && r.has_json_content_type()
                    && serde_json::from_slice::<Value>(&r.body).ok()
                        == Some(json!({"error":"invalid_resource_server"})) =>
            {
                reply(400, b"invalid_resource_server")
            }
            Ok(_) => reply(502, b""),
            Err(_) => reply(503, b""),
        }
    }
}
