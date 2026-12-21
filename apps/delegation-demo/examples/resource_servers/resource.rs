//! Each resource server signs requests with its own local key.
use super::delegation::Driver;
use super::{Network, Role, now, wire::reply};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, sign_request};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{access::AccessItem, rs::ResourceServer};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
};

pub struct Service<'a> {
    peers: &'a Network,
    role: Role,
    driver: Driver,
    seen: RefCell<HashSet<String>>,
    reference: RefCell<Option<String>>,
}

impl<'a> Service<'a> {
    pub fn new(peers: &'a Network, role: Role, driver: Driver) -> Self {
        Self {
            peers,
            role,
            driver,
            seen: Default::default(),
            reference: Default::default(),
        }
    }

    fn read(&self, request: &HttpRequest) -> HttpResponse {
        let a = &self.peers.authority;
        let upstream = match a.operation() {
            Ok(io) => io,
            Err(reason) => return super::wire::upstream_failure(reason),
        };
        let trusted =
            TrustedAs::new(a.url("/gnap"), a.url("/introspect")).expect("configured endpoints");
        let identity = ResourceServer::ByReference(self.role.name().into());
        let replay = |nonce: &str, _: u64| self.seen.borrow_mut().insert(nonce.to_owned());
        let audience = AudiencePolicy::Exact(self.peers.endpoint(self.role).origin());
        let right = AccessItem::Reference(
            if request.method != "GET" {
                "documents:write"
            } else if super::settings().request_files_read {
                Role::Files.right()
            } else {
                self.role.right()
            }
            .into(),
        );
        let insufficient = Cell::new(false);
        let policy = |info: &TokenInfo<'_>| {
            if !info.access.contains(&right) {
                insufficient.set(true);
                return Err(AuthorizationError::Denied);
            }
            Ok(())
        };
        let outcome = Authorizer::new(
            &trusted,
            &identity,
            &upstream,
            self.driver.key.as_ref(),
            &replay,
            &audience,
        )
        .authorize(request, std::slice::from_ref(&right), &policy, now);
        match outcome {
            Ok(_)
                if self.role == Role::Files
                    && request.method == "GET"
                    && super::settings().issue =>
            {
                match self.driver.issue(self.peers, &upstream, request) {
                    Ok(()) => reply(201, b""),
                    Err(super::delegation::DENIED) => reply(502, b"request_denied"),
                    Err(reason) => {
                        eprintln!("{} derivation: {reason}", self.role.name());
                        reply(502, b"")
                    }
                }
            }
            Ok(_) if request.method == "GET" => reply(200, self.role.name().as_bytes()),
            Ok(_) => reply(204, b""),
            Err(AuthorizationError::Unavailable) => reply(503, b""),
            Err(AuthorizationError::Denied)
                if insufficient.get()
                    || (request.method == "PUT"
                        && request.header_value("authorization").is_some()) =>
            {
                reply(403, b"")
            }
            Err(AuthorizationError::Denied) => {
                let detailed = super::settings().detailed
                    && self.role == Role::Files
                    && request.method == "GET"
                    && request.header_value("authorization").is_none();
                super::journey::challenge(
                    self.peers,
                    self.reference.borrow().as_deref().filter(|_| detailed),
                )
            }
        }
    }

    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let own = self.peers.endpoint(self.role);
        if request.url == own.resource()
            && (request.method == "GET" || (request.method == "PUT" && self.role == Role::Files))
        {
            return self.read(&request);
        }
        if request.method == "POST"
            && let Some(path) = request.url.strip_prefix(&own.origin())
        {
            let response = super::registration::register(
                &self.peers.authority,
                self.role,
                self.driver.key.as_ref(),
                path,
            );
            if response.status == 200 {
                *self.reference.borrow_mut() = String::from_utf8(response.body.clone()).ok();
            }
            return response;
        }
        if request.method != "GET" || request.url != own.url("/check") {
            return reply(404, b"");
        }
        let a = match self.peers.authority.operation() {
            Ok(io) => io,
            Err(reason) => return super::wire::upstream_failure(reason),
        };
        let profile = match a.rs_profile() {
            Ok(p) => p,
            Err(reason) => return super::wire::upstream_failure(reason),
        };
        // The AS authenticates the RS before answering about this absent value.
        let body = json!({"resource_server":self.role.name(),"access_token":"synthetic-absent","proof":"httpsig"});
        let req = HttpRequest::new(
            "POST",
            profile.introspection_endpoint.expect("validated endpoint"),
        )
        .json_body(serde_json::to_vec(&body).unwrap());
        let signed =
            sign_request(req, self.driver.key.as_ref(), None, now()).expect("sign introspection");
        match a.send(signed) {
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
            Err(reason) => super::wire::upstream_failure(reason),
        }
    }
}
