//! Drive discovery through a local process. Only public, unsigned discovery
//! requests cross this boundary. The caller retains decisions, not the frames.
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, discover};
use gnap_crypto::digest::{DigestAlgorithm, content_digest};
use gnap_types::message::DiscoveryError;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_FRAME: u64 = 16 * 1024;
const GRANT: &str = "https://as.example/grants";
const QUERY: &str = "https://as.example/grants?test=1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn read(stream: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream
        .take(MAX_FRAME + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read frame")?;
    if bytes.len() as u64 > MAX_FRAME {
        return Err("oversized frame");
    }
    Ok(bytes)
}

// The supervisor owns the timeout and process group, including this child.
fn exchange(path: &Path, req: &HttpRequest) -> Result<HttpResponse> {
    let frame = json!({"method":req.method,"url":req.url,"headers":req.headers,"body":req.body});
    let mut child = Command::new(path)
        .env_clear()
        .current_dir(path.parent().ok_or("adapter directory")?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "start router")?;
    let mut transfer = || {
        let mut stdin = child.stdin.take().ok_or("router input")?;
        serde_json::to_writer(&mut stdin, &frame).map_err(|_| "write request")?;
        drop(stdin);
        read(child.stdout.take().ok_or("router output")?)
    };
    let bytes = transfer();
    if bytes.is_err() {
        let _ = child.kill();
    }
    if !child.wait().map_err(|_| "wait for router")?.success() {
        return Err("router failed");
    }
    let reply: Reply = serde_json::from_slice(&bytes?).map_err(|_| "router reply")?;
    Ok(HttpResponse {
        status: reply.status,
        headers: reply.headers,
        body: reply.body.into_bytes(),
    })
}

struct Router {
    binary: PathBuf,
    trace: RefCell<Vec<Value>>,
    last: RefCell<Option<HttpResponse>>,
}
impl HttpTransport for Router {
    type Error = &'static str;
    fn send(&self, req: HttpRequest) -> Result<HttpResponse> {
        let mut trace = self.trace.borrow_mut();
        // Keep failed or unexpected attempts visible, including an extra POST.
        trace.push(Value::Null);
        let allowed = matches!(
            (req.method.as_str(), req.url.as_str()),
            ("OPTIONS", GRANT | QUERY) | ("GET", reference::DISCOVERY)
        );
        if !allowed || !req.headers.is_empty() || req.body.is_some() {
            return Err("unexpected discovery request");
        }
        let response = exchange(&self.binary, &req)?;
        let media: Vec<_> = response
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v)
            .collect();
        *trace.last_mut().ok_or("missing request")? = json!({
            "method":req.method,"url":req.url,"status":response.status,"media":media,
            "digest":content_digest(&response.body,DigestAlgorithm::Sha256)
        });
        *self.last.borrow_mut() = Some(response.clone());
        Ok(response)
    }
}

fn metadata(transport: &impl HttpTransport, endpoint: &str) -> Value {
    match discover(transport, endpoint) {
        Ok(doc) => json!({"accepted":doc,"extensions":doc.extra}),
        Err(ClientError::Protocol(e)) if e == DiscoveryError::EndpointMismatch.to_string() => {
            json!("endpoint mismatch")
        }
        Err(ClientError::Protocol(_)) => json!("protocol"),
        Err(ClientError::Parse(_)) => json!("parse"),
        Err(ClientError::Transport(_)) => json!("transport"),
        Err(_) => json!("other refusal"),
    }
}

// Both controls start with the actual response for the query. They run in Rust
// only, so neither can produce an upstream receipt.
struct Control(HttpResponse);
impl HttpTransport for Control {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        if request != HttpRequest::new("OPTIONS", QUERY) {
            return Err("unexpected control request");
        }
        Ok(self.0.clone())
    }
}

fn client(router: &Router) -> Result<Value> {
    let request = |url| {
        let sdk = metadata(router, url);
        let response = router.last.take().ok_or("missing discovery response")?;
        let wire: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        Ok::<_, &'static str>((json!({"wire":wire,"sdk":sdk}), response))
    };
    let (plain, _) = request(GRANT)?;
    let (query, response) = request(QUERY)?;
    let control = |name: &str, value: Value| {
        let mut doc = query["wire"].clone();
        let Some(map) = doc.as_object_mut() else {
            return Value::Null;
        };
        map.insert(name.into(), value);
        let reply = HttpResponse {
            body: doc.to_string().into_bytes(),
            ..response.clone()
        };
        metadata(&Control(reply), QUERY)
    };
    Ok(json!({
        "plain":plain,"query":query,
        "extension":control("fixture_extension",json!(17)),
        "different":control("grant_request_endpoint",json!(GRANT)),
    }))
}

// The same signed resource request goes through one Authorizer configuration
// twice. The second transport is a live local AS, never a Go observation.
mod reference {
    use super::{GRANT, Result, Router};
    use gnap_as::{
        AuthorizationServer, Decision, Endpoints, IntrospectionDecision, IntrospectionPolicy,
        KeyResolver, MemoryStorage, NonceStore, OsNonces, Policy, ResolvedResourceServer,
        ResourceServerResolver, RsId, TokenRecord,
    };
    use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request};
    use gnap_crypto::{Ed25519Signer, Verifier};
    use gnap_registry::ErrorCode;
    use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
    use gnap_types::{
        access::AccessItem, client::Client, key::KeyObject, message::GrantRequest,
        rs::ResourceServer,
    };
    use serde_json::{Value, json};
    use std::{cell::RefCell, num::NonZeroU64};

    pub const DISCOVERY: &str = "https://as.example/.well-known/gnap-as-rs";
    const INTROSPECT: &str = "https://as.example/introspect";
    const FILE: &str = "https://files.example/notes";
    const READ: &str = "files:read";
    const NOW: u64 = 1_700_000_000;
    const LIFETIME: u64 = 60;
    const RS: &str = "files";

    pub fn recipe() -> Value {
        json!({"grant":GRANT,"introspect":INTROSPECT,"resource":FILE,"right":READ,"now":NOW})
    }

    fn right() -> AccessItem {
        AccessItem::Reference(READ.into())
    }

    struct ReadOnly;
    impl Policy for ReadOnly {
        fn evaluate(&self, req: &GrantRequest) -> Decision {
            match req.access_token.as_ref().map(|t| t.tokens.as_slice()) {
                Some([t]) if t.access == [right()] => Decision::Approve {
                    access: t.access.clone(),
                    subject: None,
                },
                _ => Decision::Deny(ErrorCode::RequestDenied),
            }
        }
        fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
            NonZeroU64::new(LIFETIME)
        }
    }
    impl KeyResolver for ReadOnly {
        fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
            Some(self.resolve_token_key(client, None)?.verifier)
        }
    }

    struct Local {
        server: AuthorizationServer<ReadOnly, ReadOnly, MemoryStorage, OsNonces>,
        files: KeyObject,
        nonces: MemoryStorage,
        calls: RefCell<Vec<Value>>,
    }
    impl ResourceServerResolver for Local {
        fn resolve(&self, rs: &ResourceServer) -> Option<ResolvedResourceServer> {
            (rs.as_reference() == Some(RS)).then(|| ResolvedResourceServer {
                id: RsId(RS.into()),
                key: self.files.clone(),
            })
        }
    }
    impl IntrospectionPolicy for Local {
        fn evaluate(
            &self,
            rs: &ResourceServer,
            record: &TokenRecord,
            access: Option<&[AccessItem]>,
        ) -> IntrospectionDecision {
            let granted = record.token.access.as_deref().unwrap_or_default();
            if rs.as_reference() != Some(RS) || granted != [right()] || access != Some(granted) {
                return IntrospectionDecision::Inactive;
            }
            IntrospectionDecision::Active {
                access: granted.to_vec(),
                key: record
                    .client
                    .as_value()
                    .and_then(|c| c.key.as_value())
                    .cloned(),
            }
        }
    }
    impl HttpTransport for Local {
        type Error = &'static str;
        fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
            let reply = if request.url == GRANT {
                self.server.handle(&request, NOW)
            } else {
                self.server
                    .resource_server_api(self, self, &self.nonces, INTROSPECT)
                    .map_err(|_| "reference AS configuration")?
                    .handle(&request, NOW)
            };
            let active = if request.url == INTROSPECT {
                let body: Value =
                    serde_json::from_slice(&reply.body).map_err(|_| "introspection document")?;
                body["active"].as_bool()
            } else {
                None
            };
            self.calls.borrow_mut().push(json!({
                "method":request.method,"url":request.url,"status":reply.status,"active":active
            }));
            Ok(reply)
        }
    }

    fn signed_read(local: &Local) -> Result<HttpRequest> {
        let client = Ed25519Signer::generate("reader").map_err(|_| "reader key")?;
        let key = client.public_jwk().map_err(|_| "reader JWK")?;
        let grant = serde_json::from_value(json!({
            "client":{"key":{"proof":"httpsig","jwk":key}},"access_token":{"access":[READ]}
        }))
        .map_err(|_| "grant fixture")?;
        let mut session = Session::new(local, &client, GRANT);
        if !matches!(session.start(&grant, NOW), Ok(Step::Approved(_))) {
            return Err("reference grant refused");
        }
        let tokens = session.usable_tokens(NOW).ok_or("no usable token")?;
        let [token] = tokens.as_slice() else {
            return Err("expected one token");
        };
        sign_request(
            HttpRequest::new("GET", FILE),
            &client,
            Some(&token.value),
            NOW,
        )
        .map_err(|_| "sign read")
    }

    pub fn compare(router: &Router) -> Result<Value> {
        let files = Ed25519Signer::generate(RS).map_err(|_| "Files key")?;
        let jwk = files.public_jwk().map_err(|_| "Files JWK")?;
        let endpoints = Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        };
        let local = Local {
            server: AuthorizationServer::new(
                ReadOnly,
                ReadOnly,
                MemoryStorage::new(),
                OsNonces,
                endpoints,
            ),
            files: serde_json::from_value(json!({"proof":"httpsig","jwk":jwk}))
                .map_err(|_| "Files registration")?,
            nonces: MemoryStorage::new(),
            calls: RefCell::default(),
        };
        let request = signed_read(&local)?;
        // Grant setup belongs to neither discovery trace.
        if local.calls.take() != [json!({"method":"POST","url":GRANT,"status":200,"active":null})] {
            return Err("unexpected reference grant sequence");
        }
        let trusted = TrustedAs::new(GRANT, INTROSPECT).map_err(|_| "reference endpoints")?;
        let identity = ResourceServer::ByReference(RS.into());
        let nonces = MemoryStorage::new();
        let remember = |value: &str, now| nonces.remember_nonce(value, now);
        let policy = |token: &TokenInfo<'_>| {
            if token.access == [right()] {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        };
        let check = |transport: &dyn HttpTransport<Error = &'static str>| match Authorizer::new(
            &trusted,
            &identity,
            transport,
            &files,
            &remember,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(&request, &[right()], &policy, || NOW)
        {
            Ok(_) => "Authorized",
            Err(AuthorizationError::Unavailable) => "Unavailable",
            Err(AuthorizationError::Denied) => "Denied",
        };
        let external = check(router);
        let control = check(&local);
        Ok(json!({"authorization":external,"reference":control,"calls":local.calls}))
    }
}

fn main() -> Result<()> {
    let data: Value =
        serde_json::from_slice(&read(io::stdin())?).map_err(|_| "invalid discovery recipe")?;
    let binary = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("expected router path")?;
    let router = Router {
        binary,
        trace: RefCell::default(),
        last: RefCell::default(),
    };
    let result = if data == json!({"grant":GRANT,"query":QUERY}) {
        client(&router)?
    } else if data == reference::recipe() {
        reference::compare(&router)?
    } else {
        return Err("unexpected discovery recipe");
    };
    let report = json!({"trace":router.trace,"result":result});
    let output = serde_json::to_vec(&report).map_err(|_| "invalid observation")?;
    if output.len() as u64 > MAX_FRAME {
        return Err("oversized observation");
    }
    io::stdout()
        .write_all(&output)
        .map_err(|_| "write observations")
}
