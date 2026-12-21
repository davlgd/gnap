//! Opaque registrations are immutable, with one authorized right per owner.
use super::{Cluster, Endpoint, Result, Role, now, settings, transport::Wire, wire::reply};
use gnap_as::NonceStore;
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request};
use gnap_crypto::{Ed25519Signer, Signer};
use gnap_types::{
    access::AccessItem,
    message::GrantRequest,
    rs::{ResourceRegistrationRequest, ResourceRegistrationResponse},
};
use serde_json::{Value, json};
use std::cell::Cell;

pub const LIFETIME: u64 = 120;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Control {
    MissingAccess,
    EmptyAccess,
    OtherEndpoint,
}

// Only a verified proof reaches the AS nonce store. Keep the same store across
// requests and observe each call without retaining the nonce.
pub struct Observation<'a> {
    store: &'a dyn NonceStore,
    fresh: Cell<Option<bool>>,
}

impl NonceStore for Observation<'_> {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        let fresh = self.store.remember_nonce(nonce, now);
        self.fresh.set(Some(fresh));
        fresh
    }
}

impl<'a> Observation<'a> {
    pub fn new(store: &'a dyn NonceStore) -> Self {
        Self {
            store,
            fresh: Cell::new(None),
        }
    }

    pub fn check(
        &self,
        control: Control,
        mut response: HttpResponse,
        a: &Endpoint,
    ) -> HttpResponse {
        match control {
            Control::MissingAccess if self.fresh.get().is_none() => (),
            Control::EmptyAccess if self.fresh.get() == Some(true) => (),
            Control::MissingAccess | Control::EmptyAccess => return reply(500, b""),
            Control::OtherEndpoint => {
                assert!(
                    accepted(&response, a).is_some(),
                    "expected valid registration"
                );
                let mut body: ResourceRegistrationResponse =
                    serde_json::from_slice(&response.body).unwrap();
                body.introspection_endpoint = Some(a.url("/different"));
                response.body = serde_json::to_vec(&body).unwrap();
            }
        }
        response
    }
}

fn inspect(signed: &HttpRequest, role: Role, signer: &Ed25519Signer) {
    let bytes = signed.body.as_deref().unwrap();
    let raw: Value = serde_json::from_slice(bytes).unwrap();
    assert!(
        raw["resource_server"] == signer.key_id() && signer.key_id() == role.name(),
        "wrong registration signer"
    );
    assert!(
        raw.get("token_formats_supported").is_none(),
        "unexpected format preference"
    );
    let decoded = || serde_json::from_slice::<ResourceRegistrationRequest>(bytes);
    match settings().registration {
        Some(Control::MissingAccess) => {
            assert!(raw.get("access").is_none(), "expected omitted access");
            assert!(decoded().is_err(), "omitting access must fail decoding");
        }
        Some(Control::EmptyAccess) => {
            assert!(raw["access"] == json!([]), "expected empty access");
            assert!(
                decoded().is_ok_and(|r| r.access.is_empty()),
                "empty access must decode"
            );
        }
        _ => {
            let expected = match role {
                Role::Files => "documents:read",
                Role::Metadata => "metadata:read",
                Role::As => unreachable!("no AS registration"),
            };
            assert!(
                raw["access"] == json!([expected]),
                "wrong registration rights"
            );
        }
    }
    let mut fields = raw;
    fields.as_object_mut().unwrap().remove("access");
    assert_eq!(
        fields,
        json!({"resource_server":role.name(),"token_introspection_required":true})
    );
}

fn accepted(response: &HttpResponse, a: &Endpoint) -> Option<String> {
    if response.status != 200 || !response.has_json_content_type() {
        return None;
    }
    let info: ResourceRegistrationResponse = serde_json::from_slice(&response.body).ok()?;
    (info.introspection_endpoint == Some(a.url("/introspect"))
        && info.resource_reference.starts_with("rsr_")
        && info.resource_reference.len() > 4
        && info.instance_id.is_none()
        && info.extra.is_empty())
    .then_some(info.resource_reference)
}

const LOST: &str = "response lost";

fn submit(
    request: &HttpRequest,
    signer: &Ed25519Signer,
    mut send: impl FnMut(HttpRequest) -> Result<HttpResponse>,
) -> Result<HttpResponse> {
    let sign =
        || sign_request(request.clone(), signer, None, now()).map_err(|_| "registration signing");
    match send(sign()?) {
        Err(LOST) => send(sign()?),
        result => result,
    }
}

// Called inside the RS. The supervisor never receives a signing key.
pub fn register(a: &Endpoint, role: Role, signer: &Ed25519Signer, path: &str) -> HttpResponse {
    let mut body = json!({"resource_server":role.name(),"access":[role.right()],"token_introspection_required":true});
    match path {
        "/register" if settings().registration == Some(Control::MissingAccess) => {
            body.as_object_mut().unwrap().remove("access");
        }
        "/register" if settings().registration == Some(Control::EmptyAccess) => {
            body["access"] = json!([]);
        }
        "/register" | "/retry" => (),
        "/format" => body["token_formats_supported"] = json!(["biscuit"]),
        "/conflict" if role == Role::Metadata => body["access"] = json!([Role::Files.right()]),
        _ => return reply(404, b""),
    }
    let upstream = match a.operation() {
        Ok(io) => io,
        Err(reason) => return super::wire::upstream_failure(reason),
    };
    let profile = match upstream.rs_profile() {
        Ok(p) => p,
        Err(reason) => return super::wire::upstream_failure(reason),
    };
    let Some(url) = profile.resource_registration_endpoint else {
        return reply(404, b"");
    };
    let request = HttpRequest::new("POST", url).json_body(serde_json::to_vec(&body).unwrap());
    let mut observed = None;
    let mut first_proof = None;
    let delivery = submit(&request, signer, |signed| {
        if signed.body != request.body {
            return Err("changed registration");
        }
        if matches!(path, "/register" | "/retry") {
            inspect(&signed, role, signer);
        }
        let proof = signed
            .header_value("Signature-Input")
            .ok_or("missing proof")?
            .to_owned();
        if path == "/retry" && observed.is_none() {
            // Only the transport observer sees this committed response.
            let first = upstream.send(signed)?;
            observed = Some(accepted(&first, a).ok_or("initial registration failed")?);
            first_proof = Some(proof);
            return Err(LOST);
        }
        if first_proof.as_ref() == Some(&proof) {
            return Err("reused proof");
        }
        upstream.send(signed)
    });
    let r = match delivery {
        Ok(r) => r,
        Err(reason) => return super::wire::upstream_failure(reason),
    };
    if let Some(reference) = accepted(&r, a)
        && (path != "/retry" || observed.as_ref() == Some(&reference))
    {
        return reply(200, reference.as_bytes());
    }
    for code in [
        "invalid_request",
        "invalid_access",
        "invalid_resource_server",
    ] {
        if r.status == 400
            && r.has_json_content_type()
            && serde_json::from_slice::<Value>(&r.body).ok() == Some(json!({"error":code}))
        {
            return reply(400, code.as_bytes());
        }
    }
    reply(502, b"")
}

impl Endpoint {
    pub fn register(&self, path: &str) -> Result<String> {
        let r = self.post(path)?;
        if r.status != 200 || !r.body.starts_with(b"rsr_") {
            return Err("registration failed");
        }
        String::from_utf8(r.body).map_err(|_| "invalid reference")
    }
}

pub fn message(key: &Ed25519Signer, reference: &str) -> GrantRequest {
    serde_json::from_value(json!({
        "client":{"key":{"proof":"httpsig","jwk":key.public_jwk().unwrap()}},
        "access_token":{"access":[reference]},
        "interact":{"start":["redirect"]}
    }))
    .unwrap()
}

pub struct Grant<'k> {
    pub session: Session<Wire, &'k Ed25519Signer>,
    pub continuation: gnap_types::message::Continue,
}

impl Cluster {
    fn interact(&mut self, a: &Wire, pending: &Step) -> Result<()> {
        let r = pending.response();
        let redirect = r
            .interact
            .as_ref()
            .and_then(|i| i.redirect.as_deref())
            .ok_or("missing redirect")?;
        let offer = r.r#continue.as_ref().ok_or("missing offer")?;
        if offer.uri != a.url("/continue") {
            return Err("unexpected continuation");
        }
        a.visit(redirect)?;
        if a.send(HttpRequest::new("POST", redirect))?.status != 204 {
            return Err("interaction failed");
        }
        self.configure(|s| s.instant += offer.effective_wait())?;
        Ok(())
    }

    fn unknown_reference(&mut self) -> Result<()> {
        let a = self.peers.authority.operation()?;
        let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
        let mut session = Session::new(a.clone(), &key, a.client_profile()?);
        let pending = session
            .start(&message(&key, "rsr_unknown"), now())
            .map_err(|_| "unknown reference failed before consent")?;
        if !matches!(pending, Step::Pending(_)) || session.usable_tokens(now()).is_some() {
            return Err("expected pending reference");
        }
        self.interact(&a, &pending)?;
        if !matches!(session.continue_grant(now()), Err(gnap_client::ClientError::Server(e)) if e.code == gnap_registry::ErrorCode::RequestDenied)
            || session.usable_tokens(now()).is_some()
        {
            return Err("expected denial for unknown reference");
        }
        Ok(())
    }

    pub fn consent<'k>(
        &mut self,
        key: &'k Ed25519Signer,
        reference: &str,
        role: Role,
    ) -> Result<Grant<'k>> {
        self.approve(key, reference, role, None)
    }
    pub fn approve<'k>(
        &mut self,
        key: &'k Ed25519Signer,
        reference: &str,
        role: Role,
        challenge: Option<&gnap_client::challenge::ResourceChallenge>,
    ) -> Result<Grant<'k>> {
        let a = self.peers.authority.operation()?;
        let mut session = Session::new(a.clone(), key, a.client_profile()?);
        let request = message(key, reference);
        let pending = match challenge {
            Some(parsed) => session.start_from_challenge(parsed, &request, now()),
            None => session.start(&request, now()),
        }
        .map_err(|_| "grant failed")?;
        if !matches!(pending, Step::Pending(_)) || session.usable_tokens(now()).is_some() {
            return Err("expected pending grant");
        }
        self.interact(&a, &pending)?;
        let Ok(Step::Approved(approved)) = session.continue_grant(now()) else {
            return Err("consent refused");
        };
        let continuation = approved
            .r#continue
            .as_ref()
            .ok_or("expected open grant")?
            .clone();
        if continuation.uri != a.url("/continue") {
            return Err("unexpected approved continuation");
        }
        let tokens = session.usable_tokens(now()).ok_or("missing token")?;
        if tokens.len() != 1
            || tokens[0].access
                != Some(vec![AccessItem::Reference(
                    match role {
                        Role::Files => "documents:read",
                        Role::Metadata => "metadata:read",
                        Role::As => return Err("unexpected owner"),
                    }
                    .into(),
                )])
            || tokens[0].expires_in != Some(LIFETIME)
        {
            return Err("incorrect rights or lifetime");
        }
        Ok(Grant {
            session,
            continuation,
        })
    }
}

fn check_reference(cluster: &Cluster, expected: Option<&str>) -> Result<()> {
    let p = &cluster.peers;
    let file = p.files.resource();
    let r = p.files.send(HttpRequest::new("GET", &file))?;
    let challenge =
        gnap_client::challenge::ResourceChallenge::parse(&r, &file, &p.authority.url("/gnap"))
            .map_err(|_| "invalid Files challenge")?;
    if r.status != 401 || challenge.access() != expected {
        return Err("wrong reference in Files challenge");
    }
    Ok(())
}

fn controls() -> Result<()> {
    let mut cluster = Cluster::start(|_| {})?;
    for control in [Control::MissingAccess, Control::EmptyAccess] {
        cluster.configure(|s| s.registration = Some(control))?;
        let before = cluster.peers.authority.posts()?;
        let response = cluster.peers.files.post("/register")?;
        if response.status != 400
            || response.body != b"invalid_request"
            || cluster.peers.authority.posts()? != before + 1
        {
            return Err("wrong registration access refusal");
        }
    }
    // Use a fresh Files service with detailed challenges enabled. A cached
    // reference would be visible to the next unauthenticated reader.
    cluster.configure(|s| {
        s.detailed = true;
        s.registration = Some(Control::OtherEndpoint);
    })?;
    let before = cluster.peers.authority.posts()?;
    let response = cluster.peers.files.post("/register")?;
    if response.status != 502
        || !response.body.is_empty()
        || cluster.peers.authority.posts()? != before + 1
    {
        return Err("expected refusal of a different introspection endpoint");
    }
    check_reference(&cluster, None)?;
    cluster.configure(|s| s.registration = None)?;
    let reference = cluster.peers.files.register("/register")?;
    check_reference(&cluster, Some(&reference))?;
    cluster.shutdown()
}

pub fn scenarios() -> Result<()> {
    controls()?;
    let mut cluster = Cluster::start(|_| {})?;
    let p = &cluster.peers;
    let files = p.files.register("/retry")?;
    let metadata = p.metadata.register("/retry")?;
    if files == metadata || p.authority.posts()? != 4 {
        return Err("expected two distinct registrations with retries");
    }
    for (rs, path, error) in [
        (&p.files, "/format", "invalid_request"),
        (&p.metadata, "/conflict", "invalid_access"),
    ] {
        let r = rs.post(path)?;
        if r.status != 400 || r.body != error.as_bytes() {
            return Err("wrong registration refusal");
        }
    }
    cluster.configure(|s| s.files_offline = true)?;
    let unavailable = cluster.peers.files.post("/register")?;
    if cluster.peers.files.post("/retry")?.status != 502 {
        return Err("initial refusal misreported");
    }
    if unavailable.status != 400
        || unavailable.body != b"invalid_access"
        || cluster.peers.metadata.register("/register")? != metadata
    {
        return Err("introspection eligibility control failed");
    }
    cluster.configure(|s| s.files_offline = false)?;
    cluster.unknown_reference()?;
    for (role, reference) in [(Role::Files, files), (Role::Metadata, metadata)] {
        if cluster.peers.endpoint(role).register("/register")? != reference {
            return Err("registration changed");
        }
        let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
        cluster.consent(&key, &reference, role)?;
    }
    cluster.shutdown()?;
    println!(
        "PASS registrations, fresh retries, owner and service refusals, exact rights after consent"
    );
    Ok(())
}
