//! This closed fixture knows the complete profiles of its three peers.
//! Discovery checks the configuration and never expands the trust list.
use super::{Cluster, Endpoint, Result, check, now, transport::Wire};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, discover};
use gnap_crypto::Ed25519Signer;
use gnap_registry::{InteractionStartMode, KeyProofingMethod};
use gnap_types::rs::RsDiscovery;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const WELL_KNOWN: &str = "/.well-known/gnap-as-rs";
pub const REFUSED: &str = "incompatible metadata";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fixture {
    Standard,
    DropReply,
    NoRegistration,
    ClientGrant,
    ClientProof,
    ClientStart,
    InvalidDocument,
    RsGrant,
    Introspection,
    Registration,
    Proof,
    Format,
    Mixed,
}
impl Fixture {
    // Change a single field of the real SDK response in the AS process.
    pub fn respond(
        self,
        authority: &Endpoint,
        client: bool,
        mut response: HttpResponse,
    ) -> HttpResponse {
        let other = json!(authority.url("/unconfigured"));
        let (field, value) = match (client, self) {
            (true, Self::ClientGrant) | (false, Self::RsGrant) => ("grant_request_endpoint", other),
            (true, Self::ClientProof) | (false, Self::Proof) => {
                ("key_proofs_supported", json!(["mtls"]))
            }
            (true, Self::ClientStart) => {
                ("interaction_start_modes_supported", json!(["user_code"]))
            }
            (false, Self::InvalidDocument) => {
                response.body = b"{".to_vec();
                return response;
            }
            (false, Self::Introspection) => ("introspection_endpoint", other),
            (false, Self::Registration) => ("resource_registration_endpoint", other),
            (false, Self::Format) => ("token_formats_supported", json!(["biscuit"])),
            (false, Self::Mixed) => ("interaction_start_modes_supported", json!(["redirect"])),
            _ => return response,
        };
        let mut body: Value = serde_json::from_slice(&response.body).expect("SDK metadata");
        body[field] = value;
        response.body = serde_json::to_vec(&body).unwrap();
        response
    }
}

impl Endpoint {
    pub fn post(&self, path: &str) -> Result<HttpResponse> {
        self.send(HttpRequest::new("POST", self.url(path)))
    }

    pub fn posts(&self) -> Result<usize> {
        let r = self.get("/posts")?;
        if r.status != 200 {
            return Err("missing receiver observations");
        }
        serde_json::from_slice(&r.body).map_err(|_| "invalid receiver count")
    }
}

impl Wire {
    pub fn client_profile(&self) -> Result<String> {
        let grant = self.url("/gnap");
        let profile = discover(self, &grant).map_err(|e| match e {
            gnap_client::ClientError::Protocol(reason)
                if reason == gnap_types::message::DiscoveryError::EndpointMismatch.to_string() =>
            {
                "grant mismatch"
            }
            _ => "client discovery failed",
        })?;
        if profile.key_proofs_supported != Some(vec![KeyProofingMethod::Httpsig]) {
            return Err("client proof mismatch");
        }
        if profile.interaction_start_modes_supported != Some(vec![InteractionStartMode::Redirect])
            || profile.key_rotation_supported != Some(false)
            || profile.interaction_finish_methods_supported.is_some()
            || profile.sub_id_formats_supported.is_some()
            || profile.assertion_formats_supported.is_some()
            || !profile.extra.is_empty()
        {
            return Err(REFUSED);
        }
        Ok(grant)
    }

    pub fn rs_profile(&self) -> Result<RsDiscovery> {
        let response = self.send(HttpRequest::new("GET", self.url(WELL_KNOWN)))?;
        if response.status != 200 || !response.has_json_content_type() {
            return Err("RS discovery failed");
        }
        let profile: RsDiscovery =
            serde_json::from_slice(&response.body).map_err(|_| "invalid discovery")?;
        if profile.discovery_url().ok() != Some(self.url(WELL_KNOWN))
            || profile.grant_request_endpoint != self.url("/gnap")
            || profile.introspection_endpoint != Some(self.url("/introspect"))
            || profile
                .resource_registration_endpoint
                .as_ref()
                .is_some_and(|url| url != &self.url("/resources"))
            || profile.key_proofs_supported != Some(vec![KeyProofingMethod::Httpsig])
            || profile.token_formats_supported.is_some()
            || !profile.extra.is_empty()
        {
            return Err(REFUSED);
        }
        Ok(profile)
    }

    fn pending(&self) -> Result<String> {
        let grant = self.client_profile()?;
        let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
        let message = super::registration::message(&key, super::Role::Files.right());
        let mut session = Session::new(self, &key, &grant);
        let step = session.start(&message, now()).map_err(|_| "grant failed")?;
        let redirect = step
            .response()
            .interact
            .as_ref()
            .and_then(|i| i.redirect.as_deref());
        if !matches!(step, Step::Pending(_)) {
            return Err("expected redirect interaction");
        }
        let redirect = redirect.ok_or("missing redirect")?;
        self.visit(redirect)?;
        Ok(redirect.to_owned())
    }

    pub fn visit(&self, url: &str) -> Result<()> {
        if !url.starts_with(&self.url("/interact/")) {
            return Err("unexpected interaction endpoint");
        }
        let r = self.send(HttpRequest::new("GET", url))?;
        if r.status != 200 || r.body != b"consent required" {
            return Err("interaction unavailable");
        }
        Ok(())
    }
}

pub fn scenarios() -> Result<()> {
    use Fixture::*;
    for mode in [
        Standard,
        DropReply,
        NoRegistration,
        ClientGrant,
        ClientProof,
        ClientStart,
        InvalidDocument,
        RsGrant,
        Introspection,
        Registration,
        Proof,
        Format,
        Mixed,
    ] {
        let mut cluster = Cluster::start(|as_config| as_config.fixture = mode)?;
        let p = &cluster.peers;
        let a = &p.authority;
        match mode {
            Standard | NoRegistration => {
                let profiles = a.operation()?;
                let profile = profiles.rs_profile()?;
                if profile.grant_request_endpoint != profiles.client_profile()?
                    || profile.resource_registration_endpoint.is_some() != (mode == Standard)
                {
                    return Err("discovery disagreement");
                }
                let redirect = a.operation()?.pending()?;
                check(&p.files)?;
                let r = p.files.post("/register")?;
                if mode == Standard {
                    if r.status != 200 || !r.body.starts_with(b"rsr_") || a.posts()? != 3 {
                        return Err("advertised registration unavailable");
                    }
                } else if r.status != 404 || a.posts()? != 2 || a.post("/resources")?.status != 404
                {
                    return Err("unexpected registration");
                }
                let a = a.clone();
                cluster.configure(|s| s.instant += gnap_as::INTERACTION_LIFETIME - 1)?;
                a.operation()?.visit(&redirect)?;
                cluster.configure(|s| s.instant += 1)?;
                if a.send(HttpRequest::new("GET", &redirect))?.status != 404
                    || a.send(HttpRequest::new("POST", &redirect))?.status != 400
                {
                    return Err("expired interaction accepted");
                }
            }
            DropReply => {
                if p.files.get("/check")?.status != 503
                    || a.posts()? != 1
                    || p.metadata.post("/register")?.status != 503
                    || a.posts()? != 2
                {
                    return Err("expected loss after signed POST");
                }
            }
            InvalidDocument => {
                if !matches!(a.operation()?.rs_profile(), Err("invalid discovery"))
                    || p.files.get("/check")?.status != 502
                    || p.metadata.post("/register")?.status != 502
                    || a.posts()? != 0
                {
                    return Err("malformed discovery control failed");
                }
            }
            ClientGrant | ClientProof | ClientStart => {
                let reason = match mode {
                    ClientGrant => "grant mismatch",
                    ClientProof => "client proof mismatch",
                    ClientStart => REFUSED,
                    _ => unreachable!(),
                };
                if a.operation()?.pending() != Err(reason) || a.posts()? != 0 {
                    return Err("client discovery control failed");
                }
            }
            _ => {
                // Check the exact input independently of the field the AS modified.
                let mut expected = json!({"grant_request_endpoint":a.url("/gnap"),"introspection_endpoint":a.url("/introspect"),"resource_registration_endpoint":a.url("/resources"),"key_proofs_supported":["httpsig"]});
                let other = json!(a.url("/unconfigured"));
                match mode {
                    RsGrant => expected["grant_request_endpoint"] = other,
                    Introspection => expected["introspection_endpoint"] = other,
                    Registration => expected["resource_registration_endpoint"] = other,
                    Proof => expected["key_proofs_supported"] = json!(["mtls"]),
                    Format => expected["token_formats_supported"] = json!(["biscuit"]),
                    Mixed => expected["interaction_start_modes_supported"] = json!(["redirect"]),
                    _ => unreachable!(),
                }
                let raw = a.get(WELL_KNOWN)?;
                if raw.status != 200
                    || !raw.has_json_content_type()
                    || serde_json::from_slice::<Value>(&raw.body).ok() != Some(expected)
                {
                    return Err("wrong RS discovery input");
                }
                let r = if mode == Registration {
                    p.files.post("/register")?
                } else {
                    p.files.get("/check")?
                };
                if r.status != 502 || r.body != REFUSED.as_bytes() || a.posts()? != 0 {
                    return Err("RS discovery control failed");
                }
                if mode == Introspection {
                    // The resource route uses TrustedAs, independently of /check.
                    let reader = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
                    let absent = gnap_types::token::TokenValue::new("synthetic-absent")
                        .map_err(|_| "test value")?;
                    let read = p.files.send(p.files.signed(&reader, &absent)?)?;
                    if read.status != 503 || !read.body.is_empty() || a.posts()? != 0 {
                        return Err("resource discovery control failed");
                    }
                }
            }
        }
        cluster.shutdown()?;
    }
    println!("PASS OPTIONS and RS discovery, optional registration and zero POSTs on mismatch");
    Ok(())
}
