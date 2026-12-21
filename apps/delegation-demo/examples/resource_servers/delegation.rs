//! The AS admits both RSs as clients. Only Files may exchange a document
//! read for a metadata read. Grant changes stay inside the AS process.
use super::{
    Cluster, Endpoint, Network, Result, Role, Settings, access::Answer, now, store::Store,
    transport::Wire,
};
use gnap_as::{
    DerivationPolicy, DerivedAccess, GrantId, GrantSelector, GrantSnapshot, GrantStore,
    ResolvedResourceServer, Revision, RsId, TokenRecord,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, sign_request};
use gnap_crypto::Ed25519Signer;
use gnap_registry::ErrorCode;
use gnap_types::{
    access::AccessItem,
    message::{GrantRequest, GrantResponse},
    token::{AccessToken, TokenValue},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    cell::Cell,
    sync::{Arc, Mutex},
};

pub const DENIED: &str = "derivation denied";
pub const STALE_ACTIVE: &str = "retired child reported active";
pub const MAX_CHILD: u64 = 60;
const READ: &str = "metadata:read";
const EXCESS: &str = "metadata:write";
fn right(name: &str) -> AccessItem {
    AccessItem::Reference(name.into())
}

#[derive(Default)]
pub struct Mapping {
    checked: Cell<Option<(GrantId, Revision)>>,
    calls: Cell<[usize; 2]>,
    approvals: Cell<usize>,
}

impl DerivationPolicy for Mapping {
    fn evaluate(
        &self,
        request: &GrantRequest,
        rs: &ResolvedResourceServer,
        parent: &GrantSnapshot,
        token: &TokenRecord,
    ) -> Option<DerivedAccess> {
        let mut calls = self.calls.get();
        let index = match rs.id.0.as_str() {
            "files" => 0,
            "metadata" => 1,
            _ => return None,
        };
        calls[index] += 1;
        self.calls.set(calls);
        self.checked.set(Some((parent.id, parent.revision)));
        let [item] = request.access_token.as_ref()?.tokens.as_slice() else {
            return None;
        };
        if rs.id.0 != "files"
            || token.token.access.as_deref() != Some(&[right("documents:read")])
            || item.access != [right(READ)]
        {
            return None;
        }
        self.approvals.set(self.approvals.get() + 1);
        Some(DerivedAccess {
            access: vec![right(READ)],
            audience: RsId("metadata".into()),
        })
    }
}

impl Mapping {
    pub fn check_parent(&self, store: &Store) {
        if let Some((id, revision)) = self.checked.take() {
            let parent = store
                .lookup(GrantSelector::Id(id))
                .expect("parent store")
                .expect("parent grant");
            assert_eq!(parent.revision, revision);
            assert!(!parent.aggregate.revoked);
        }
    }
    pub fn report(&self, store: &Store) -> HttpResponse {
        let [files, metadata] = self.calls.get();
        super::wire::reply(
            200,
            &serde_json::to_vec(&[
                files,
                metadata,
                self.approvals.get(),
                store.children.get(),
                store.limits.get(),
            ])
            .unwrap(),
        )
    }
}

// Only the private supervisor pipe can drive the actor checks. Protocol
// messages still travel to the actual endpoints over HTTPS.
#[derive(Serialize, Deserialize)]
pub enum Control {
    Configure(Settings),
    Exercise(Action),
}

#[derive(Serialize, Deserialize)]
pub enum Action {
    Ineligible(TokenValue),
    OtherParent(TokenValue),
    Excessive(TokenValue),
    SecondHop,
    Child(usize),
    OtherKey,
    WrongAudience,
    RotateChild,
    DeleteChild,
    Inspect,
    Lifetime(usize),
}

#[derive(Serialize, Deserialize)]
pub enum Report {
    Configured(Settings),
    Checked(u16),
    Binding(TokenValue),
    Lifetime(u64),
    Failed,
}

#[derive(Clone)]
pub struct Driver {
    pub key: Arc<Ed25519Signer>,
    children: Arc<Mutex<Vec<AccessToken>>>,
}
// Only called after Authorizer has checked this exact request on Files.
// Match the separator handling of gnap-rs and the in-process lab.
fn parent_value(request: &HttpRequest) -> Result<TokenValue> {
    let (_, value) = request
        .header_value("authorization")
        .and_then(|v| v.split_once(' '))
        .ok_or("missing parent")?;
    TokenValue::new(value.trim_start_matches(' ')).map_err(|_| "parent presentation")
}

#[test]
fn parent_value_trims_separator_spaces() {
    for field in ["GNAP synthetic", "GNAP  synthetic", "GNAP   synthetic"] {
        let request = HttpRequest::new("GET", "https://files.example/documents/1")
            .header("Authorization", field);
        assert_eq!(parent_value(&request).unwrap().as_str(), "synthetic");
    }
}

impl Driver {
    pub fn new(key: Ed25519Signer) -> Self {
        Self {
            key: Arc::new(key),
            children: Default::default(),
        }
    }

    fn request(
        &self,
        a: &Wire,
        role: Role,
        parent: &TokenValue,
        access: &str,
    ) -> Result<HttpResponse> {
        let body = json!({"client":role.name(),"existing_access_token":parent,"access_token":{"access":[access]}});
        let request = HttpRequest::new("POST", a.client_profile()?)
            .json_body(serde_json::to_vec(&body).unwrap());
        a.send(
            sign_request(request, self.key.as_ref(), None, now())
                .map_err(|_| "derivation signing")?,
        )
    }

    pub fn issue(&self, p: &Network, upstream: &Wire, request: &HttpRequest) -> Result<()> {
        let parent = parent_value(request)?;
        let r = self.request(upstream, Role::Files, &parent, READ)?;
        let grant = decode(&r)?;
        if refused(&r, &grant) {
            return Err(DENIED);
        }
        if r.status != 200
            || grant.error.is_some()
            || grant.r#continue.is_some()
            || grant.interact.is_some()
            || grant.subject.is_some()
            || grant.instance_id.is_some()
            || !grant.extra.is_empty()
        {
            return Err("unexpected derived grant");
        }
        let tokens = grant.access_token.ok_or("no child")?;
        if tokens.tokens.len() != 1 || tokens.cardinality != gnap_types::Cardinality::Single {
            return Err("child cardinality");
        }
        let child = tokens.tokens.into_iter().next().unwrap();
        let key = child
            .key
            .as_ref()
            .and_then(|k| k.as_value())
            .ok_or("child key")?;
        let management = child.manage.as_ref().ok_or("missing child management")?;
        if child.value == parent
            || child.access != Some(vec![right(READ)])
            || key.jwk.as_ref() != Some(&p.files.jwk)
            || !child.flags.is_empty()
            || !child.extra.is_empty()
            || !child.expires_in.is_some_and(|s| s > 0 && s <= MAX_CHILD)
            || !management.uri.starts_with(&p.authority.url("/token/"))
        {
            return Err("wrong child binding");
        }
        let mut children = self.children.lock().unwrap();
        if children
            .iter()
            .any(|other| other.value == child.value || other.manage == child.manage)
        {
            return Err("duplicate child");
        }
        children.push(child);
        Ok(())
    }

    fn denied(&self, p: &Network, role: Role, value: &TokenValue, access: &str) -> Result<Report> {
        let response = self.request(&p.authority.operation()?, role, value, access)?;
        let grant = decode(&response)?;
        if !refused(&response, &grant) {
            return Err("expected derivation refusal");
        }
        Ok(Report::Checked(400))
    }

    pub fn exercise(&self, p: &Network, role: Role, action: Action) -> Result<Report> {
        use Action::*;
        let child = |i: usize| {
            self.children
                .lock()
                .unwrap()
                .get(i)
                .cloned()
                .ok_or("missing child")
        };
        match action {
            Ineligible(parent) | OtherParent(parent) => self.denied(p, role, &parent, READ),
            Excessive(parent) => self.denied(p, role, &parent, EXCESS),
            SecondHop => self.denied(p, role, &child(0)?.value, READ),
            Lifetime(i) => Ok(Report::Lifetime(
                child(i)?.expires_in.ok_or("missing lifetime")?,
            )),
            RotateChild | DeleteChild => {
                let manage = child(0)?.manage.ok_or("child management")?;
                let method = if matches!(action, RotateChild) {
                    "POST"
                } else {
                    "DELETE"
                };
                let req = sign_request(
                    HttpRequest::new(method, manage.uri),
                    self.key.as_ref(),
                    Some(&manage.access_token.value),
                    now(),
                )
                .map_err(|_| "management proof")?;
                let r = p.authority.send(req)?;
                if method == "POST" {
                    let grant = decode(&r)?;
                    if r.status != 400
                        || grant.error.map(|e| e.code) != Some(ErrorCode::InvalidRotation)
                        || grant.access_token.is_some()
                    {
                        return Err("unexpected child rotation");
                    }
                } else if r.status != 204 || !r.body.is_empty() {
                    return Err("unconfirmed child retirement");
                }
                Ok(Report::Checked(r.status))
            }
            Inspect => Ok(Report::Binding(child(0)?.value)),
            Child(_) | OtherKey | WrongAudience => {
                let (rs, index) = match action {
                    Child(i) => (&p.metadata, i),
                    OtherKey => (&p.metadata, 0),
                    _ => (&p.files, 0),
                };
                let alternate;
                let signer = if matches!(action, OtherKey) {
                    // Keep the identifier fixed while varying only the key.
                    alternate = Ed25519Signer::generate(role.name()).map_err(|_| "test key")?;
                    let public = alternate.public_jwk().map_err(|_| "test public key")?;
                    if public["kid"] != p.files.jwk["kid"] || public["x"] == p.files.jwk["x"] {
                        return Err("expected distinct keys with the same identifier");
                    }
                    &alternate
                } else {
                    self.key.as_ref()
                };
                let r = rs.send(rs.signed(signer, &child(index)?.value)?)?;
                if r.body
                    != if r.status == 200 {
                        rs.role.name().as_bytes()
                    } else {
                        b""
                    }
                {
                    return Err("unexpected downstream body");
                }
                Ok(Report::Checked(r.status))
            }
        }
    }
}

fn refused(response: &HttpResponse, grant: &GrantResponse) -> bool {
    response.status == 400
        && grant
            .error
            .as_ref()
            .is_some_and(|e| e.code == ErrorCode::RequestDenied)
        && grant.access_token.is_none()
        && grant.r#continue.is_none()
        && grant.interact.is_none()
        && grant.subject.is_none()
        && grant.instance_id.is_none()
        && grant.extra.is_empty()
}

fn decode(response: &HttpResponse) -> Result<GrantResponse> {
    if !response.has_json_content_type() {
        return Err("grant media type");
    }
    serde_json::from_slice(&response.body).map_err(|_| "grant decoding")
}

impl Cluster {
    pub fn exercise_status(&mut self, action: Action, status: u16) -> Result<()> {
        if !matches!(self.exercise(action)?,Report::Checked(got) if got==status) {
            return Err("unexpected worker decision");
        }
        Ok(())
    }

    pub fn derived_read(&mut self, action: Action, status: u16, answer: Answer) -> Result<()> {
        let a = self.peers.authority.clone();
        let before = a.observation()?.0;
        let posts = a.posts()?;
        let report = self.exercise(action)?;
        let observed = a.observation()?;
        if a.posts()? != posts + 1 {
            return Err("unexpected downstream call count");
        }
        if answer == Answer::Inactive
            && observed == (before + 1, Some(Answer::Stale))
            && matches!(report, Report::Checked(200))
        {
            return Err(STALE_ACTIVE);
        }
        if observed != (before + 1, Some(answer))
            || !matches!(report,Report::Checked(got) if got==status)
        {
            return Err("unexpected downstream introspection");
        }
        Ok(())
    }
    pub fn lifetime(&mut self, index: usize, seconds: u64) -> Result<()> {
        if !matches!(self.exercise(Action::Lifetime(index))?,Report::Lifetime(got) if got==seconds)
        {
            return Err("unexpected child lifetime");
        }
        Ok(())
    }

    fn counters(&self, expected: [usize; 5]) -> Result<()> {
        let r = self.peers.authority.get("/derivations")?;
        if r.status != 200 || serde_json::from_slice::<[usize; 5]>(&r.body).ok() != Some(expected) {
            return Err("unexpected mapping or issuance");
        }
        Ok(())
    }

    pub fn derive(&mut self, key: &Ed25519Signer, parent: &TokenValue, status: u16) -> Result<()> {
        self.derive_request(self.peers.files.signed(key, parent)?, status)
    }

    fn derive_request(&mut self, request: HttpRequest, status: u16) -> Result<()> {
        self.configure(|s| s.issue = true)?;
        let p = &self.peers;
        let before = p.authority.observation()?.0;
        let r = p.files.send(request)?;
        // A transport or decoding error also gives 502, with no error code.
        let expected: &[u8] = if status == 502 {
            b"request_denied"
        } else {
            b""
        };
        if r.status != status
            || r.body != expected
            || p.authority.observation()? != (before + 1, Some(Answer::Active))
        {
            return Err("unexpected parent authorization or derivation");
        }
        self.configure(|s| s.issue = false)
    }
}

// sign_request formats a single space. Sign the two-space fixture as sent.
fn spaced_read(files: &Endpoint, key: &Ed25519Signer, parent: &TokenValue) -> Result<HttpRequest> {
    use gnap_crypto::httpsig::{Component, Message, SignatureInput, Tag, fresh_nonce, sign};
    use gnap_crypto::proof::Signer;
    let url = files.resource();
    let field = format!("GNAP  {}", parent.as_str());
    let message = Message {
        method: "GET",
        target_uri: &url,
        content_digest: None,
        authorization: Some(&field),
        other: Vec::new(),
    };
    let input = SignatureInput {
        components: vec![
            Component::Method,
            Component::TargetUri,
            Component::Authorization,
        ],
        created: now(),
        keyid: key.key_id().to_owned(),
        nonce: Some(fresh_nonce().map_err(|_| "read nonce")?),
        tag: Tag::Gnap,
    };
    let (params, signature) = sign(&message, &input, key, "sig").map_err(|_| "spaced read")?;
    Ok(HttpRequest::new("GET", url)
        .header("Authorization", field)
        .header("Signature-Input", params)
        .header("Signature", signature))
}

pub fn scenarios() -> Result<()> {
    use Action::*;
    let mut c = Cluster::start(|_| {})?;
    let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let reference = c.peers.files.register("/register")?;
    let grant = c.consent(&key, &reference, Role::Files)?;
    let parent = grant.session.usable_tokens(now()).ok_or("missing parent")?[0]
        .value
        .clone();
    let other = Ed25519Signer::generate("reader").map_err(|_| "other key")?;
    c.derive(&other, &parent, 401)?;
    c.counters([0, 0, 0, 0, 0])?;
    c.exercise_status(Ineligible(parent.clone()), 400)?;
    c.counters([0, 1, 0, 0, 0])?;
    c.exercise_status(Excessive(parent.clone()), 400)?;
    c.counters([1, 1, 0, 0, 0])?;
    let metadata = c.peers.metadata.register("/register")?;
    let foreign = c.consent(&key, &metadata, Role::Metadata)?;
    let other_parent = foreign
        .session
        .usable_tokens(now())
        .ok_or("missing Metadata grant")?[0]
        .value
        .clone();
    c.exercise_status(OtherParent(other_parent), 400)?;
    c.counters([2, 1, 0, 0, 0])?;
    c.derive_request(spaced_read(&c.peers.files, &key, &parent)?, 201)?;
    c.lifetime(0, MAX_CHILD)?;
    c.counters([3, 1, 1, 1, 0])?;
    let a = c.peers.authority.clone();
    let evaluations = || -> Result<usize> {
        let r = a.get("/evaluations")?;
        if r.status != 200 {
            return Err("missing evaluation count");
        }
        serde_json::from_slice(&r.body).map_err(|_| "invalid evaluation count")
    };
    let before = evaluations()?;
    c.derived_read(Child(0), 200, Answer::Active)?;
    if evaluations()? != before + 1 {
        return Err("expected Metadata policy evaluation");
    }
    c.derived_read(WrongAudience, 401, Answer::Inactive)?;
    if evaluations()? != before + 1 {
        return Err("wrong audience reached policy");
    }
    let Report::Binding(value) = c.exercise(Inspect)? else {
        return Err("missing child binding");
    };
    let rs = &c.peers.metadata;
    c.peers
        .expect(rs, rs.signed(&key, &value)?, 401, Answer::Active)?;
    c.derived_read(OtherKey, 401, Answer::Active)?;
    c.derived_read(Child(0), 200, Answer::Active)?;
    c.exercise_status(SecondHop, 400)?;
    c.counters([3, 1, 1, 1, 0])?;
    c.configure(|s| s.instant += MAX_CHILD - 1)?;
    c.derived_read(Child(0), 200, Answer::Active)?;
    c.configure(|s| s.instant += 1)?;
    c.derived_read(Child(0), 401, Answer::Inactive)?;
    let files = &c.peers.files;
    c.peers
        .expect(files, files.signed(&key, &parent)?, 200, Answer::Active)?;
    // Child zero has expired. Only live children consume the store budget.
    const LIVE: usize = gnap_as::derivation::MAX_DERIVED_CHILDREN;
    for _ in 0..LIVE {
        c.derive(&key, &parent, 201)?;
    }
    c.counters([3 + LIVE, 1, 1 + LIVE, 1 + LIVE, 0])?;
    c.derive(&key, &parent, 502)?;
    c.counters([4 + LIVE, 1, 2 + LIVE, 1 + LIVE, 1])?;
    c.derived_read(Child(LIVE), 200, Answer::Active)?;
    c.shutdown()?;
    println!(
        "PASS signed Files delegation, parent eligibility, Metadata binding, one hop and child lifetime"
    );
    Ok(())
}
