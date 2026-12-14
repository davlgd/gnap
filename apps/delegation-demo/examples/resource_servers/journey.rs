//! The client starts at the configured resource and follows a verified challenge.
use super::{
    Cluster, Network, Result, Role, access::Answer, now, registration::Grant, wire::reply,
};
use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, challenge::ResourceChallenge,
    sign_request,
};
use gnap_crypto::Ed25519Signer;
use std::cell::Cell;

#[derive(Default)]
pub struct Headers {
    grants: Cell<usize>,
    correct: Cell<usize>,
    unexpected: Cell<usize>,
}
impl Headers {
    pub fn observe(&self, p: &Network, r: &HttpRequest) {
        let start = r.method == "POST" && r.url == p.authority.url("/gnap");
        if start {
            self.grants.set(self.grants.get() + 1)
        }
        for referer in r.header_values("referer") {
            if start && referer == p.files.resource() {
                self.correct.set(self.correct.get() + 1)
            } else {
                self.unexpected.set(self.unexpected.get() + 1)
            }
        }
    }
    pub fn report(&self) -> HttpResponse {
        let counts = [self.grants.get(), self.correct.get(), self.unexpected.get()];
        reply(200, &serde_json::to_vec(&counts).unwrap())
    }
}

pub fn challenge(p: &Network, reference: Option<&str>) -> HttpResponse {
    let mut r = reply(401, b"");
    let field = match reference {
        Some(id) => format!(
            r#"GNAP as_uri="{}", access="{id}", referrer="{}""#,
            p.authority.url("/gnap"),
            p.files.resource()
        ),
        None => "GNAP".into(),
    };
    r.headers.push(("WWW-Authenticate".into(), field));
    r
}

pub(super) fn follow<'k>(
    c: &mut Cluster,
    key: &'k Ed25519Signer,
    response: &HttpResponse,
    configured: &str,
    detailed: bool,
) -> Result<Grant<'k>> {
    let p = &c.peers;
    let file = p.files.resource();
    let grant = p.authority.url("/gnap");
    let parsed =
        ResourceChallenge::parse(response, &file, &grant).map_err(|error| match error {
            ClientError::Parse(reason) if reason.contains("grant endpoint") => {
                "conflicting endpoint"
            }
            ClientError::Parse(reason) if reason.contains("referrer") => "conflicting resource",
            _ => "invalid challenge",
        })?;
    if parsed.referrer() != detailed.then_some(file.as_str())
        || parsed.access() != detailed.then_some(configured)
        || parsed.grant_endpoint() != grant
    {
        return Err("wrong challenge fields");
    }
    let reference = parsed.access().unwrap_or(configured);
    c.approve(key, reference, Role::Files, Some(&parsed))
}

fn first(c: &mut Cluster, key: &Ed25519Signer, detailed: bool) -> Result<()> {
    let a = c.peers.authority.clone();
    let files = c.peers.files.clone();
    let reference = files.register("/register")?;
    let request = HttpRequest::new("GET", files.resource());
    let response = files.send(request)?;
    if response.status != 401 || !response.body.is_empty() || a.observation()?.0 != 0 {
        return Err("unexpected first read");
    }
    if detailed {
        let metadata = &c.peers.metadata;
        metadata.register("/register")?;
        let posts = a.posts()?;
        let unsigned = HttpRequest::new("PUT", metadata.resource());
        let absent =
            gnap_types::token::TokenValue::new("synthetic-absent").map_err(|_| "test value")?;
        let signed = sign_request(unsigned.clone(), key, Some(&absent), now())
            .map_err(|_| "Metadata write proof")?;
        for request in [signed, unsigned] {
            let unsupported = metadata.send(request)?;
            if a.posts()? != posts {
                return Err("unsupported write reached the AS");
            }
            if unsupported.status != 404
                || !unsupported.body.is_empty()
                || unsupported
                    .header_values("www-authenticate")
                    .next()
                    .is_some()
            {
                return Err("unexpected Metadata write route");
            }
        }
        for (method, peer) in [("PUT", &files), ("GET", metadata)] {
            let r = peer.send(HttpRequest::new(method, peer.resource()))?;
            if r.status != 401
                || !r.body.is_empty()
                || !r.header_values("www-authenticate").eq(["GNAP"])
                || a.posts()? != posts
            {
                return Err("unexpected challenge outside Files read");
            }
        }
        for (original, substitute, reason) in [
            (
                a.origin(),
                c.peers.metadata.origin(),
                "conflicting endpoint",
            ),
            (
                files.resource(),
                files.url("/documents/2"),
                "conflicting resource",
            ),
        ] {
            let mut changed = response.clone();
            let field = changed
                .headers
                .iter_mut()
                .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                .ok_or("missing challenge")?;
            field.1 = field.1.replace(&original, &substitute);
            let before = a.posts()?;
            if !matches!(follow(c,key,&changed,&reference,true),Err(error) if error==reason)
                || a.posts()? != before
            {
                return Err("challenge refusal failed");
            }
        }
    } else if response.header_value("www-authenticate") != Some("GNAP") {
        return Err("expected bare challenge");
    }
    let mut grant = follow(c, key, &response, &reference, detailed)?;
    let value = grant.session.usable_tokens(now()).ok_or("missing grant")?[0]
        .value
        .clone();
    let read = || files.signed(key, &value);
    c.peers.expect(&files, read()?, 200, Answer::Active)?;
    let write = sign_request(
        HttpRequest::new("PUT", files.resource()),
        key,
        Some(&value),
        now(),
    )
    .map_err(|_| "write proof")?;
    c.peers.expect(&files, write, 403, Answer::Inactive)?;
    c.configure(|s| s.answer = Answer::Offline)?;
    c.peers.expect(&files, read()?, 503, Answer::Offline)?;
    c.configure(|s| s.answer = Answer::Active)?;
    c.configure(|s| s.instant += grant.continuation.effective_wait())?;
    let before = read()?;
    c.peers
        .expect(&files, before.clone(), 200, Answer::Active)?;
    grant
        .session
        .revoke_grant(now())
        .map_err(|_| "grant revocation")?;
    let after = read()?;
    if grant.session.usable_tokens(now()).is_some()
        || before.url != after.url
        || before.header_value("authorization") != after.header_value("authorization")
        || !matches!((before.header_value("signature-input"),after.header_value("signature-input")),(Some(x),Some(y)) if x!=y)
    {
        return Err("expected fresh proof after revocation");
    }
    c.peers.expect(&files, after, 401, Answer::Inactive)?;
    let r = a.get("/headers")?;
    if r.status != 200
        || serde_json::from_slice::<[usize; 3]>(&r.body).ok() != Some([1, usize::from(detailed), 0])
    {
        return Err("unexpected Referer at AS");
    }
    Ok(())
}

pub fn scenarios() -> Result<()> {
    for detailed in [true, false] {
        let mut cluster = Cluster::start(|_| {})?;
        cluster.configure(|s| s.detailed = detailed)?;
        let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
        first(&mut cluster, &key, detailed)?;
        cluster.shutdown()?;
        let kind = if detailed { "detailed" } else { "bare" };
        println!(
            "PASS {kind} challenge, Referer check, read only, outage, recovery and grant revocation"
        );
    }
    Ok(())
}
