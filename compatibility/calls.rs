//! Compile downstream calls under their public bounds, with no concrete HTTP dependency.
use gnap::client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap::crypto::Signer;
use gnap::rs::{AccessPolicy, AuthorizationError, Authorized, Authorizer};
use gnap::server::{GrantSelector, GrantSnapshot, GrantStore, StoreError};
use gnap::types::{GrantRequest, GrantResponse, access::AccessItem};
use std::num::NonZeroU64;

// Generic bodies type-check even without instantiation. An extra bound on the
// enclosing impl must fail here, even if a particular adapter satisfies it.
pub fn start<T: HttpTransport, S: Signer>(
    transport: T,
    signer: S,
    request: &GrantRequest,
    timeout: NonZeroU64,
) -> Result<Step, ClientError> {
    Session::new(transport, signer, "https://as.example/tx")
        .with_finish_timeout(timeout)
        .start(request, 0)
}

pub fn send<T: HttpTransport + ?Sized>(
    transport: &T,
    request: HttpRequest,
) -> Result<HttpResponse, T::Error> {
    <&T as HttpTransport>::send(&transport, request)
}

pub fn lookup<T: GrantStore + ?Sized>(
    store: &T,
    selector: GrantSelector<'_>,
) -> Result<Option<GrantSnapshot>, StoreError> {
    store.lookup(selector)
}

pub fn authorize<T: HttpTransport + ?Sized, P: AccessPolicy + ?Sized>(
    authorizer: &Authorizer<'_, T>,
    request: &HttpRequest,
    rights: &[AccessItem],
    policy: &P,
) -> Result<Authorized, AuthorizationError> {
    authorizer.authorize(request, rights, policy, || 0)
}

pub fn extension<'a>(request: &'a GrantRequest, name: &str) -> Option<&'a serde_json::Value> {
    request.extra.get(name)
}

pub fn server_error(error: &ClientError) -> Option<&gnap_registry::ErrorCode> {
    match error {
        ClientError::Server(response) => Some(&response.code),
        _ => None,
    }
}

pub fn unavailable(error: AuthorizationError) -> bool {
    match error {
        AuthorizationError::Denied => false,
        AuthorizationError::Unavailable => true,
    }
}

#[test]
fn owned_messages_and_typed_errors() {
    fn shared<T: Send + Sync>() {}
    shared::<GrantRequest>();
    shared::<GrantResponse>();
    assert!(unavailable(AuthorizationError::Unavailable));
    assert!(!unavailable(AuthorizationError::Denied));
    let code = gnap_registry::ErrorCode::UserDenied;
    let refusal = ClientError::Server(gnap_types::GnapError::new(code.clone()));
    assert_eq!(server_error(&refusal), Some(&code));
    assert_eq!(server_error(&ClientError::Transport(String::new())), None);
}

// The downstream project enables these executable cases from 0.18 onward.
#[cfg(feature = "role-calls")]
mod roles {
    use super::*;
    use gnap_crypto::Ed25519Signer;
    use gnap_rs::{AudiencePolicy, TokenInfo, TrustedAs};
    use gnap_types::{rs::ResourceServer, token::TokenValue};
    use serde_json::{Value, json};
    use std::{cell::Cell, fmt};

    const GRANT: &str = "https://as.example/tx";
    const INTROSPECT: &str = "https://as.example/introspect";

    // HttpTransport::Error needs only Display. This error borrows local state,
    // is neither Send nor Sync and does not implement Debug or Error.
    struct LocalError<'a>(&'a Cell<usize>);
    impl fmt::Display for LocalError<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "offline at call {}", self.0.get())
        }
    }

    struct Local<'a> {
        sent: &'a Cell<usize>,
        respond: &'a dyn Fn(gnap_client::HttpRequest) -> Option<HttpResponse>,
    }

    impl<'a> gnap_client::HttpTransport for Local<'a> {
        type Error = LocalError<'a>;

        fn send(&self, request: HttpRequest) -> Result<gnap_client::HttpResponse, Self::Error> {
            self.sent.set(self.sent.get() + 1);
            (self.respond)(request).ok_or(LocalError(self.sent))
        }
    }

    fn response(status: u16, body: Value) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(&body).unwrap(),
        }
    }

    #[cfg(feature = "session-calls")]
    #[test]
    fn a_partial_grant_sends_only_the_named_read() {
        use std::time::Duration;

        let signer = Ed25519Signer::generate("reader").unwrap();
        let sent = Cell::new(0);
        let transport = Local {
            sent: &sent,
            respond: &|http| {
                if http.url == GRANT {
                    assert_eq!(http.method, "POST");
                    return Some(response(
                        200,
                        json!({
                            "access_token":[{"label":"notes","access":["read"],"value":"example","expires_in":10}],
                            "continue":{"uri":"https://as.example/next","access_token":{"value":"next"},"wait":5}
                        }),
                    ));
                }
                assert_eq!(http.method, "GET");
                assert_eq!(http.url, "https://files.example/notes");
                assert_eq!(http.header_value("Authorization"), Some("GNAP example"));
                assert!(http.header_value("Signature").is_some());
                Some(response(200, json!({"note":"hello"})))
            },
        };
        let request = serde_json::from_value(json!({
            "client":"reader", "access_token":[
                {"label":"draft","access":["write"]},
                {"label":"notes","access":["read"]}
            ]
        }))
        .unwrap();
        let mut session =
            Session::new(&transport, &signer, GRANT).with_continuation_clock(|| Duration::ZERO);
        assert!(matches!(session.start(&request, 0), Ok(Step::Approved(_))));
        let direct: &gnap_client::Session<_, _> = &session;
        assert_eq!(
            direct.continuation_wait_remaining().unwrap(),
            Some(Duration::from_secs(5))
        );
        let read = |label, now| {
            let token = session.usable_token(Some(label), now)?;
            assert!(std::ptr::eq(
                token,
                gnap_client::Session::usable_token(direct, Some(label), now).unwrap()
            ));
            assert_eq!(
                token.access.as_deref()?,
                [AccessItem::Reference("read".into())]
            );
            let key = direct.signer_for(Some(label)).unwrap();
            let get = HttpRequest::new("GET", "https://files.example/notes");
            let signed = gnap::client::sign_request(get, key, Some(&token.value), now).unwrap();
            transport.send(signed).ok()
        };
        assert!(read("draft", 0).is_none());
        assert_eq!(sent.get(), 1);
        assert_eq!(read("notes", 9).unwrap().status, 200);
        assert!(read("notes", 10).is_none());
        assert_eq!(sent.get(), 2);
    }

    #[test]
    fn client_distinguishes_local_error_from_server_refusal() {
        let client = Ed25519Signer::generate("reader").unwrap();
        let body = json!({"client":"reader","access_token":{"access":["read"]}});
        let request: gnap_types::GrantRequest = serde_json::from_value(body.clone()).unwrap();
        let sent = Cell::new(0);
        let offline = Cell::new(true);
        let transport: &dyn HttpTransport<Error = LocalError<'_>> = &Local {
            sent: &sent,
            respond: &|http| {
                assert_eq!(http.method, "POST");
                assert_eq!(http.url, GRANT);
                assert!(http.header_value("Signature").is_some());
                let content = serde_json::from_slice::<Value>(http.body.as_ref().unwrap()).unwrap();
                assert_eq!(content, body);
                (!offline.get()).then(|| response(400, json!({"error":"request_denied"})))
            },
        };
        let post = HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&body).unwrap());
        let signed = gnap_client::sign_request(post, &client, None, 0).unwrap();
        let sent_once: Result<gnap_client::HttpResponse, LocalError<'_>> = send(transport, signed);
        assert!(matches!(sent_once, Err(LocalError(source)) if std::ptr::eq(source, &sent)));
        assert_eq!(sent.get(), 1);
        for down in [true, false] {
            offline.set(down);
            let timeout = NonZeroU64::MIN;
            let facade: Result<gnap_client::Step, gnap_client::ClientError> =
                start(transport, &client, &request, timeout);
            let direct: Result<Step, ClientError> =
                gnap_client::Session::new(transport, &client, GRANT)
                    .with_finish_timeout(timeout)
                    .start(&request, 0);
            for result in [facade, direct] {
                if down {
                    assert!(matches!(result, Err(ClientError::Transport(_))));
                } else {
                    assert!(matches!(result, Err(ClientError::Server(e))
                        if e.code == gnap::registry::ErrorCode::RequestDenied));
                }
            }
        }
        assert_eq!(sent.get(), 5);
    }

    #[test]
    fn stale_grant_write_preserves_the_committed_extension() {
        use gnap_as::{GrantAggregate, GrantRecord, MemoryStorage};
        let store: &dyn GrantStore = &MemoryStorage::new();
        let first = gnap_as::GrantStore::create(
            store,
            GrantAggregate::new(GrantRecord {
                grant: gnap::core::Grant::new(),
                request: serde_json::from_value(json!({"client":"reader","x-value":"first"}))
                    .unwrap(),
                continuation_token: None,
                as_nonce: None,
                interact_handle: None,
                user_code: None,
                interact_expires_at: None,
                interact_ref: None,
                interaction_completed: false,
            }),
        )
        .unwrap();
        let key = gnap_as::GrantSelector::Id(first.id);
        let mut copy: gnap_as::GrantSnapshot = lookup(store, key).unwrap().unwrap();
        copy.aggregate
            .record
            .request
            .extra
            .insert("x-value".into(), json!("updated"));
        let saved =
            GrantStore::compare_exchange(store, copy.id, copy.revision, copy.aggregate).unwrap();
        assert_ne!(saved.revision, first.revision);
        let stale =
            gnap_as::GrantStore::compare_exchange(store, first.id, first.revision, first.aggregate);
        assert!(matches!(stale, Err(StoreError::Conflict)));
        for result in [lookup(store, key), gnap_as::GrantStore::lookup(store, key)] {
            let current = result.unwrap().unwrap();
            assert_eq!(current.revision, saved.revision);
            assert_eq!(
                extension(&current.aggregate.record.request, "x-value"),
                Some(&json!("updated"))
            );
        }
        GrantStore::remove(store, saved.id, saved.revision).unwrap();
        assert!(lookup(store, key).unwrap().is_none());
    }

    #[test]
    fn resource_distinguishes_outage_denial_and_authorized_content() {
        let client = Ed25519Signer::generate("reader").unwrap();
        let rs = gnap::crypto::Ed25519Signer::generate("files").unwrap();
        let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
        let identity = ResourceServer::ByReference("files".into());
        let rights = [AccessItem::Reference("write".into())];
        let value = TokenValue::new("synthetic").unwrap();
        let key = client.public_jwk().unwrap();
        for direct in [true, false] {
            let sent = Cell::new(0);
            let offline = Cell::new(true);
            let transport: &dyn HttpTransport<Error = LocalError<'_>> = &Local {
                sent: &sent,
                respond: &|http| {
                    if sent.get() % 2 == 1 {
                        assert_eq!(http.method, "GET");
                        assert_eq!(http.url, "https://as.example/.well-known/gnap-as-rs");
                        return Some(response(
                            200,
                            json!({
                                "grant_request_endpoint":GRANT, "introspection_endpoint":INTROSPECT
                            }),
                        ));
                    }
                    assert_eq!(http.method, "POST");
                    assert_eq!(http.url, INTROSPECT);
                    assert!(http.header_value("Signature").is_some());
                    (!offline.get()).then(|| {
                        response(
                            200,
                            json!({
                                "active":true,"iss":GRANT,"iat":0,"exp":60,"access":["write"],
                                "key":{"proof":"httpsig","jwk":key}
                            }),
                        )
                    })
                },
            };
            let consulted = Cell::new(0);
            let permit = Cell::new(false);
            let policy: &dyn gnap_rs::AccessPolicy = &|token: &TokenInfo<'_>| {
                assert_eq!(token.access, rights);
                consulted.set(consulted.get() + 1);
                if permit.get() {
                    Ok(())
                } else {
                    Err(gnap_rs::AuthorizationError::Denied)
                }
            };
            let spent = Cell::new(false);
            let remember = |_: &str, _: u64| !spent.replace(true);
            let authorizer = Authorizer::new(
                &trusted,
                &identity,
                transport,
                &rs,
                &remember,
                &AudiencePolicy::IntrospectionContext,
            );
            let write =
                HttpRequest::new("PUT", "https://files.example/notes").json_body(b"42".to_vec());
            let request = gnap::client::sign_request(write, &client, Some(&value), 0).unwrap();
            let check = || -> Result<gnap_rs::Authorized, AuthorizationError> {
                if direct {
                    gnap_rs::Authorizer::authorize(&authorizer, &request, &rights, policy, || 0)
                } else {
                    authorize(&authorizer, &request, &rights, policy)
                }
            };
            assert_eq!(check(), Err(AuthorizationError::Unavailable));
            assert_eq!((sent.get(), consulted.get(), spent.get()), (2, 0, false));
            offline.set(false);
            assert_eq!(check(), Err(AuthorizationError::Denied));
            assert_eq!((sent.get(), consulted.get(), spent.get()), (4, 1, false));
            permit.set(true);
            let authorized = check().unwrap();
            assert_eq!(authorized.content(), b"42");
            assert_eq!(authorized.into_content(), b"42");
            assert_eq!((sent.get(), consulted.get(), spent.get()), (6, 2, true));
        }
    }
}
