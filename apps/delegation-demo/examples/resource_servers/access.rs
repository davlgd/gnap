//! Resource requests and independent, value-free observations from the AS.
use super::{
    Cluster, Endpoint, Network, Result, Role, now, registration::LIFETIME, settings, wire::reply,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, sign_request};
use gnap_crypto::Ed25519Signer;
use gnap_types::token::TokenValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    Active,
    Inactive,
    MissingRight,
    OtherAudience,
    OtherIssuer,
    Malformed,
    Offline,
    Capture,
    Stale,
}

#[derive(Default)]
pub struct Observations {
    last: Cell<(usize, Option<Answer>)>,
    captured: Cell<Option<(TokenValue, HttpResponse)>>,
}

impl Observations {
    pub fn report(&self) -> HttpResponse {
        reply(200, &serde_json::to_vec(&self.last.get()).unwrap())
    }

    pub fn record(
        &self,
        request: &HttpRequest,
        mut response: HttpResponse,
        p: &Network,
    ) -> HttpResponse {
        use Answer::*;
        if response.status != 200 || !response.has_json_content_type() {
            return response;
        }
        let mut body: Value = serde_json::from_slice(&response.body).expect("AS introspection");
        let presented = || {
            serde_json::from_slice::<gnap_types::rs::IntrospectionRequest>(
                request.body.as_deref().unwrap(),
            )
            .expect("validated introspection")
            .access_token
        };
        let answer = if settings().answer == Offline {
            response = reply(503, b"");
            Offline
        } else if body == json!({"active":false}) {
            if settings().answer == Stale {
                let (value, earlier) = self
                    .captured
                    .take()
                    .expect("expected earlier active answer");
                assert_eq!(presented(), value);
                response = earlier;
                Stale
            } else {
                Inactive
            }
        } else {
            // The test deployment adds an explicit audience to SDK active responses.
            assert_eq!(body["active"], true);
            let rs = if body["access"] == json!(["documents:read"]) {
                &p.files
            } else {
                assert_eq!(body["access"], json!(["metadata:read"]));
                &p.metadata
            };
            body["aud"] = json!(rs.origin());
            match settings().answer {
                MissingRight => body["access"] = json!([]),
                OtherAudience => body["aud"] = json!(p.metadata.origin()),
                OtherIssuer => body["iss"] = json!(p.authority.url("/other")),
                Malformed => body["active"] = json!("yes"),
                _ => (),
            }
            response.body = serde_json::to_vec(&body).unwrap();
            if body["active"] != true {
                Malformed
            } else if body["access"] == json!([]) {
                MissingRight
            } else if body["iss"] != p.authority.url("/gnap") {
                OtherIssuer
            } else if body["aud"] != rs.origin() {
                OtherAudience
            } else {
                if settings().answer == Capture {
                    self.captured.set(Some((presented(), response.clone())))
                }
                Active
            }
        };
        self.last.set((self.last.get().0 + 1, Some(answer)));
        response
    }
}

impl Endpoint {
    pub fn resource(&self) -> String {
        self.url(match self.role {
            Role::Files => "/documents/1",
            Role::Metadata => "/metadata/1",
            Role::As => unreachable!(),
        })
    }
    pub fn signed(&self, key: &Ed25519Signer, value: &TokenValue) -> Result<HttpRequest> {
        sign_request(
            HttpRequest::new("GET", self.resource()),
            key,
            Some(value),
            now(),
        )
        .map_err(|_| "resource signature")
    }
    pub fn observation(&self) -> Result<(usize, Option<Answer>)> {
        let r = self.get("/observations")?;
        if r.status != 200 {
            return Err("missing observation");
        }
        serde_json::from_slice(&r.body).map_err(|_| "invalid observation")
    }
}

impl Network {
    pub fn expect(
        &self,
        rs: &Endpoint,
        request: HttpRequest,
        status: u16,
        answer: Answer,
    ) -> Result<()> {
        let posts = self.authority.posts()?;
        let before = self.authority.observation()?.0;
        let r = rs.send(request)?;
        if self.authority.posts()? != posts + 1
            || self.authority.observation()? != (before + 1, Some(answer))
        {
            return Err("unexpected introspection evidence");
        }
        if !r
            .header_values("www-authenticate")
            .eq((status == 401).then_some("GNAP"))
        {
            return Err("unexpected challenge on protected request");
        }
        if r.status != status
            || r.body
                != if status == 200 {
                    rs.role.name().as_bytes()
                } else {
                    b""
                }
        {
            return Err("unexpected resource decision");
        }
        Ok(())
    }
}

pub fn scenarios() -> Result<()> {
    use Answer::*;
    let mut cluster = Cluster::start(|_| {})?;
    let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let metadata = cluster.peers.metadata.register("/register")?;
    let metadata_grant = cluster.consent(&key, &metadata, Role::Metadata)?;
    let metadata_value = &metadata_grant
        .session
        .usable_tokens(now())
        .ok_or("no metadata access")?[0]
        .value;
    let reference = cluster.peers.files.register("/register")?;
    let grant = cluster.consent(&key, &reference, Role::Files)?;
    let token = grant.session.usable_tokens(now()).ok_or("no access")?[0].clone();
    let value = &token.value;
    let p = &cluster.peers;
    let rs = p.files.clone();
    let read = || rs.signed(&key, value);
    let initial = read()?;
    p.expect(&rs, initial.clone(), 200, Active)?;
    p.expect(&rs, initial, 401, Active)?;
    p.expect(&rs, read()?, 200, Active)?;
    let other = Ed25519Signer::generate("reader").map_err(|_| "second client key")?;
    p.expect(&rs, rs.signed(&other, value)?, 401, Active)?;
    p.expect(
        &p.metadata,
        p.metadata.signed(&key, metadata_value)?,
        200,
        Active,
    )?;
    p.expect(&rs, rs.signed(&key, metadata_value)?, 401, Inactive)?;
    p.expect(&p.metadata, p.metadata.signed(&key, value)?, 401, Inactive)?;
    let mut another_target = p.metadata.signed(&key, value)?;
    another_target.url = rs.resource();
    p.expect(&rs, another_target, 401, Active)?;
    let manage = &token
        .manage
        .as_ref()
        .ok_or("no management")?
        .access_token
        .value;
    for non_access in [&grant.continuation.access_token.value, manage] {
        p.expect(&rs, rs.signed(&key, non_access)?, 401, Inactive)?;
    }
    // Hold the token and the requested right fixed while changing the RS.
    cluster.configure(|s| s.request_files_read = true)?;
    let p = &cluster.peers;
    p.expect(&rs, read()?, 200, Active)?;
    p.expect(&p.metadata, p.metadata.signed(&key, value)?, 401, Inactive)?;
    cluster.configure(|s| s.request_files_read = false)?;
    for (answer, status) in [
        (MissingRight, 403),
        (OtherAudience, 401),
        (OtherIssuer, 503),
        (Malformed, 503),
        (Offline, 503),
        (Active, 200),
    ] {
        cluster.configure(|s| s.answer = answer)?;
        cluster.peers.expect(&rs, read()?, status, answer)?;
    }
    cluster.configure(|s| s.instant += LIFETIME - 1)?;
    cluster.peers.expect(&rs, read()?, 200, Active)?;
    cluster.configure(|s| s.instant += 1)?;
    cluster.peers.expect(&rs, read()?, 401, Inactive)?;
    cluster.shutdown()?;
    println!(
        "PASS Files read, request binding, distinct token roles, rights, issuer, audience, outage and expiry"
    );
    Ok(())
}
