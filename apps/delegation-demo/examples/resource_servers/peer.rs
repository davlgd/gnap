//! Private transport for the Node Files peer. Each frame has one allowed
//! destination. The receiving SDK verifies the peer's signed request.
use super::{
    Cluster, Result,
    access::Answer,
    journey, now,
    process::{receive, send},
    transport::Wire,
    wire::reply,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use gnap_crypto::Ed25519Signer;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{stdin, stdout};

#[derive(Deserialize)]
struct Message {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

fn relay(peer: &Wire, method: &str, path: &str) -> Result<HttpResponse> {
    let incoming: Message = receive(stdin())?;
    peer.send(request_for(incoming, method, &peer.url(path))?)
}

fn request_for(incoming: Message, method: &str, expected: &str) -> Result<HttpRequest> {
    if incoming.method != method || incoming.url != expected {
        return Err("peer relay destination mismatch");
    }
    Ok(HttpRequest {
        method: incoming.method,
        url: incoming.url,
        headers: incoming.headers,
        body: incoming.body.map(String::into_bytes),
    })
}

fn respond(response: HttpResponse) -> Result<()> {
    send(
        stdout(),
        &json!({
            "status":response.status, "headers":response.headers,
            "body":std::str::from_utf8(&response.body).map_err(|_| "peer response encoding")?,
        }),
    )
}

pub fn run() -> Result<()> {
    let key = receive(stdin())?;
    // The Rust Files listener only supplies its origin. The AS recognizes
    // the Node signing key instead, so no Rust Files proof can stand in for it.
    let mut cluster = Cluster::start(|trusted| trusted.files.jwk = key)?;
    let p = &cluster.peers;
    let a = p.authority.clone();
    send(
        stdout(),
        &json!({
            "authority":a.origin(), "files":p.files.origin(),
            "metadata":p.metadata.origin(), "now":now(),
        }),
    )?;
    let registration = a.operation()?;
    respond(relay(&registration, "GET", super::discovery::WELL_KNOWN)?)?;
    respond(relay(&registration, "POST", "/resources")?)?;
    respond(relay(&registration, "POST", "/resources")?)?;

    let reader = Ed25519Signer::generate("reader").map_err(|_| "peer client key")?;
    let [reference, wrong, valid]: [String; 3] = receive(stdin())?;
    let challenge = |field| {
        let mut r = reply(401, b"");
        r.headers.push(("WWW-Authenticate".into(), field));
        r
    };
    let before = a.posts()?;
    if !matches!(
        journey::follow(&mut cluster, &reader, &challenge(wrong), &reference, true),
        Err("conflicting resource")
    ) || before != a.posts()?
    {
        return Err("client.challenge: conflicting resource");
    }
    let grant = journey::follow(&mut cluster, &reader, &challenge(valid), &reference, true)?;
    let token = &grant
        .session
        .usable_tokens(now())
        .ok_or("client.challenge: missing grant")?[0];
    let files = &cluster.peers.files;
    let read = files.signed(&reader, &token.value)?;
    send(
        stdout(),
        &json!({"now":now(),"method":read.method,"url":read.url,"headers":read.headers}),
    )?;

    let introspection = "files.introspection: AS observation";
    let validation = "files.validation: AS observation";
    for (fixture, expected, diagnostic) in [
        (Answer::Active, Answer::Inactive, introspection),
        (Answer::MissingRight, Answer::MissingRight, introspection),
        (Answer::Active, Answer::Active, introspection),
        (Answer::Offline, Answer::Offline, validation),
        (Answer::Active, Answer::Active, validation),
    ] {
        let before = a.observation()?.0;
        cluster.configure(|s| s.answer = fixture)?;
        let response = relay(&a.operation()?, "POST", "/introspect")?;
        if a.observation()? != (before + 1, Some(expected)) {
            return Err(diagnostic);
        }
        respond(response)?;
    }
    cluster.configure(|s| s.no_derivation = true)?;
    respond(relay(&a.operation()?, "POST", "/gnap")?)?;
    cluster.configure(|s| s.no_derivation = false)?;
    respond(relay(&a.operation()?, "POST", "/gnap")?)?;
    let child = relay(&a.operation()?, "POST", "/gnap")?;
    let counters = a.get("/derivations")?;
    if counters.status != 200
        || serde_json::from_slice::<Value>(&counters.body).ok() != Some(json!([2, 0, 1, 1, 0]))
    {
        return Err("as.derivation: policy and issuance");
    }
    respond(child)?;
    // The same live child is presented under two distinct keys.
    for _ in 0..2 {
        let before = a.observation()?.0;
        let response = relay(&cluster.peers.metadata.operation()?, "GET", "/metadata/1")?;
        if a.observation()? != (before + 1, Some(Answer::Active)) {
            return Err("metadata.read: AS observation");
        }
        respond(response)?;
    }
    cluster.shutdown()
}

#[test]
fn relay_requires_the_exact_destination() {
    let peer = super::Endpoint {
        role: super::Role::As,
        port: 8443,
        certificate: Vec::new(),
        jwk: serde_json::Map::new(),
    };
    let frame = |method: &str, url: &str| {
        let message = Message {
            method: method.into(),
            url: url.into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some("{}".into()),
        };
        request_for(message, "POST", &peer.url("/resources"))
    };
    let target = "https://127.0.0.1:8443/resources";
    let request = frame("POST", target).unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.url, target);
    assert_eq!(
        request.headers,
        [("Content-Type".into(), "application/json".into())]
    );
    assert_eq!(request.body, Some(b"{}".to_vec()));
    for (method, url) in [
        ("GET", target),
        ("POST", "https://127.0.0.1:8443/introspect"),
        ("POST", "https://127.0.0.1:8444/resources"),
    ] {
        assert_eq!(
            frame(method, url).err(),
            Some("peer relay destination mismatch"),
            "{method} {url}"
        );
    }
}
