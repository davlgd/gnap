//! Opaque registrations are immutable, with one authorized right per owner.
use super::{Cluster, Endpoint, Result, Role, now, wire::reply};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request};
use gnap_crypto::Ed25519Signer;
use gnap_types::{access::AccessItem, message::GrantRequest, rs::ResourceRegistrationResponse};
use serde_json::{Value, json};

pub const LIFETIME: u64 = 120;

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
        "/register" | "/retry" => (),
        "/format" => body["token_formats_supported"] = json!(["biscuit"]),
        "/conflict" if role == Role::Metadata => body["access"] = json!([Role::Files.right()]),
        _ => return reply(404, b""),
    }
    let profile = match a.rs_profile() {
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
        let proof = signed
            .header_value("Signature-Input")
            .ok_or("missing proof")?
            .to_owned();
        if path == "/retry" && observed.is_none() {
            // Only the transport observer sees this committed response.
            let first = a.send(signed)?;
            observed = Some(accepted(&first, a).ok_or("initial registration failed")?);
            first_proof = Some(proof);
            return Err(LOST);
        }
        if first_proof.as_ref() == Some(&proof) {
            return Err("reused proof");
        }
        a.send(signed)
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
    pub session: Session<Endpoint, &'k Ed25519Signer>,
    pub continuation: gnap_types::message::Continue,
}

impl Cluster {
    fn interact(&mut self, a: &Endpoint, pending: &Step) -> Result<()> {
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
        let a = self.peers.authority.clone();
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
        let a = self.peers.authority.clone();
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

pub fn scenarios() -> Result<()> {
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
