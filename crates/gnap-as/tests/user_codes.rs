//! Real SDK exchanges for the optional human-code profile, without HTTP.
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, Finish, GrantSelector, GrantStore, InteractionError,
    KeyResolver, MemoryStorage, Nonces, Policy, UserCodeStore, normalize_user_code,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_crypto::{Ps256Signer, Ps256Verifier, Verifier};
use gnap_types::{
    client::Client,
    message::{ContinueRequest, GrantRequest},
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    collections::VecDeque,
    sync::{Arc, Barrier, Mutex},
};

#[path = "user_codes/storage.rs"]
mod storage_tests;

const ENDPOINT: &str = "https://as.example/gnap";
const ENTRY: &str = "https://as.example/code";
const KEY: &str = include_str!("fixtures/rfc9421-b12.pkcs1.pem");
const PUBLIC: &str = include_str!("fixtures/rfc9421-b12.spki.pem");

struct Consent;
impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
    fn evaluate_after_interaction(&self, _: &GrantRequest) -> Decision {
        Decision::Approve {
            access: vec![gnap_types::access::AccessItem::Reference("files".into())],
            subject: None,
        }
    }
    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
}
struct Keys;
impl KeyResolver for Keys {
    fn resolve(&self, _: &Client) -> Option<Box<dyn Verifier>> {
        Some(Box::new(
            Ps256Verifier::from_public_key_pem(PUBLIC).unwrap(),
        ))
    }
}
#[derive(Default)]
struct Draws {
    next: u64,
    forced: VecDeque<String>,
    seen: Vec<String>,
}
#[derive(Clone, Default)]
struct Source(Arc<Mutex<Draws>>);
impl Nonces for Source {
    fn next(&self) -> Result<String, gnap_as::NonceError> {
        let mut draws = self.0.lock().unwrap();
        draws.next += 1;
        let value = draws
            .forced
            .pop_front()
            .unwrap_or_else(|| format!("test-nonce-{}", draws.next));
        draws.seen.push(value.clone());
        drop(draws);
        Ok(value)
    }
}
type Server<S = Arc<MemoryStorage>> = AuthorizationServer<Consent, Keys, S, Source>;
struct Fixture {
    server: Server,
    storage: Arc<MemoryStorage>,
    source: Source,
}
fn fixture() -> Fixture {
    let storage = Arc::new(MemoryStorage::new());
    let source = Source::default();
    let server = engine(storage.clone(), source.clone());
    Fixture {
        server,
        storage,
        source,
    }
}

fn engine<S: gnap_as::Storage>(storage: S, source: Source) -> Server<S> {
    AuthorizationServer::new(
        Consent,
        Keys,
        storage,
        source,
        Endpoints {
            grant: ENDPOINT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        },
    )
}
struct Direct<'a, S: gnap_as::Storage = Arc<MemoryStorage>> {
    server: &'a Server<S>,
    now: Cell<u64>,
}
impl<S: gnap_as::Storage> HttpTransport for Direct<'_, S> {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        Ok(self.server.handle(&request, self.now.get()))
    }
}
fn request(modes: &[&str], finish: Option<&str>) -> GrantRequest {
    let mut value = json!({"client":"test-client", "access_token":{"access":["files"]}, "interact":{"start":modes}});
    if let Some(method) = finish {
        value["interact"]["finish"] =
            json!({"method":method,"uri":"https://client.example/finish","nonce":"client-nonce"});
    }
    serde_json::from_value(value).unwrap()
}
fn code(step: &Step) -> &str {
    let interaction = step.response().interact.as_ref().unwrap();
    interaction
        .user_code
        .as_deref()
        .unwrap_or_else(|| &interaction.user_code_uri.as_ref().unwrap().code)
}

#[test]
fn requested_code_modes_preserve_uri_and_complete_by_poll_redirect_or_push() {
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    for modes in [
        vec!["user_code"],
        vec!["user_code_uri"],
        vec!["user_code", "user_code_uri"],
        vec!["redirect", "user_code", "user_code_uri"],
    ] {
        for finish in [None, Some("redirect"), Some("push")] {
            let mut f = fixture();
            f.server = f.server.with_user_code_uri(ENTRY).unwrap();
            let direct = Direct {
                server: &f.server,
                now: Cell::new(1_000),
            };
            let mut client = Session::new(&direct, &signer, ENDPOINT).supporting(&modes);
            let input = request(&modes, finish);
            let pending = client.start(&input, 1_000).unwrap();
            let response = pending.response().interact.as_ref().unwrap();
            assert_eq!(response.user_code.is_some(), modes.contains(&"user_code"));
            assert_eq!(
                response.user_code_uri.is_some(),
                modes.contains(&"user_code_uri")
            );
            assert_eq!(response.redirect.is_some(), modes.contains(&"redirect"));
            assert_eq!(response.expires_in, Some(600));
            let code = code(&pending);
            assert_eq!(normalize_user_code(code).as_deref(), Some(code));
            if let Some(pair) = &response.user_code_uri {
                assert_eq!(pair.uri, ENTRY);
                assert_eq!(pair.code, code);
                assert!(!pair.uri.to_ascii_uppercase().contains(code));
            }
            let formatted = format!("{} - {}", code[..4].to_ascii_lowercase(), &code[4..]);
            let handle = f.server.resolve_user_code(&formatted, 1_001).unwrap();
            let canonical = f.server.resolve_user_code(code, 1_001).unwrap();
            let mixed = format!("{}{}", code[..4].to_ascii_lowercase(), &code[4..]);
            assert!(mixed.bytes().any(|b| b.is_ascii_lowercase()));
            assert!(mixed.bytes().any(|b| b.is_ascii_uppercase()));
            assert_eq!(
                f.server.resolve_user_code(&mixed, 1_001).unwrap(),
                canonical
            );
            assert_eq!(canonical, handle);
            let incomplete = format!("{}é", &code[..7]);
            assert!(normalize_user_code(&incomplete).is_none());
            assert!(matches!(
                f.server.resolve_user_code(&incomplete, 1_001),
                Err(InteractionError::UnknownInteraction)
            ));
            assert_ne!(handle, code);
            if let Some(redirect) = &response.redirect {
                assert!(redirect.ends_with(&handle));
            }
            let saved = f.storage.lookup_user_code(code).unwrap().unwrap();
            assert!(!saved.aggregate.record.interaction_completed);
            let pending_id = saved.id;
            let record = saved.aggregate.record;
            assert_eq!(record.interact_handle.as_deref(), Some(canonical.as_str()));
            assert_eq!(record.request, input);
            let nonce = record.as_nonce.unwrap();
            assert_ne!(nonce, "");
            if finish.is_some() {
                assert_eq!(response.finish.as_ref(), Some(&nonce));
            }
            match f.server.complete_interaction(&handle, 1_001).unwrap() {
                Finish::SendTheUserBack => assert!(finish.is_none()),
                Finish::Redirect { uri } => client.accept_redirect(&uri, 1_001).unwrap(),
                Finish::Push { body, .. } => client.accept_push(&body, 1_001).unwrap(),
            }
            assert!(f.server.resolve_user_code(code, 1_002).is_err());
            assert!(matches!(
                f.server.resolve_user_code(&mixed, 1_002),
                Err(InteractionError::UnknownInteraction)
            ));
            assert!(f.server.complete_interaction(&handle, 1_002).is_err());
            assert!(f.storage.lookup_user_code(code).unwrap().is_none());
            let saved = f
                .storage
                .lookup(GrantSelector::Id(saved.id))
                .unwrap()
                .unwrap();
            assert!(saved.aggregate.record.user_code.is_none());
            assert!(saved.aggregate.record.interact_handle.is_none());
            assert!(saved.aggregate.record.interaction_completed);
            assert_eq!(saved.id, pending_id);
            assert_eq!(saved.aggregate.record.request, input);
            assert_eq!(saved.aggregate.record.as_nonce.as_ref(), Some(&nonce));
            direct.now.set(1_005);
            assert!(matches!(
                client.continue_grant(1_005).unwrap(),
                Step::Approved(_)
            ));
        }
    }
}

#[test]
fn normalization_has_one_bounded_case_insensitive_crockford_meaning() {
    for input in [
        "A10B2345",
        "a10B2345",
        "a l o b 2 3 4 5",
        "a-i-o-b-2-3-4-5",
        "A\n1\t0B!23🙂45",
    ] {
        assert_eq!(normalize_user_code(input).as_deref(), Some("A10B2345"));
    }
    for input in ["", "1234567", "123456789", "éééééééé", "!!!!!!!!"] {
        assert!(normalize_user_code(input).is_none());
    }
    assert!(normalize_user_code(&format!("{}12345678", " ".repeat(121))).is_none());
    assert_eq!(
        normalize_user_code(&format!("{}12345678", " ".repeat(120))).as_deref(),
        Some("12345678")
    );

    // This synthetic draw gives the live code both a zero and a one.
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let mut f = fixture();
    f.source
        .0
        .lock()
        .unwrap()
        .forced
        .extend(["as-nonce".into(), "example-code-32".into()]);
    f.server = f.server.with_user_code_uri(ENTRY).unwrap();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let pending = Session::new(&direct, &signer, ENDPOINT)
        .start(&request(&["user_code"], None), 1_000)
        .unwrap();
    let issued = code(&pending);
    assert!(!issued.contains(['O', 'I', 'L']));
    let expected = f.server.resolve_user_code(issued, 1_001).unwrap();
    for (digit, alias) in [('0', "O"), ('1', "I"), ('1', "L")] {
        let entry = issued.replace(digit, alias);
        assert_ne!(entry, issued);
        assert_eq!(normalize_user_code(&entry).as_deref(), Some(issued));
        assert_eq!(f.server.resolve_user_code(&entry, 1_001).unwrap(), expected);
    }
}

#[test]
fn redirect_and_code_starts_expire_on_the_same_second() {
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    for mode in ["redirect", "user_code", "user_code_uri"] {
        // Use fresh grants so the deadline refusal cannot be caused by reuse.
        for at in [1_599, 1_600] {
            let mut f = fixture();
            f.server = f.server.with_user_code_uri(ENTRY).unwrap();
            let direct = Direct {
                server: &f.server,
                now: Cell::new(1_000),
            };
            let pending = Session::new(&direct, &signer, ENDPOINT)
                .start(&request(&[mode], None), 1_000)
                .unwrap();
            let offer = pending.response().interact.as_ref().unwrap();
            assert_eq!(offer.expires_in, Some(600));
            let handle = if mode == "redirect" {
                offer
                    .redirect
                    .as_ref()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .to_owned()
            } else {
                let entry = code(&pending);
                let handle = f.server.resolve_user_code(entry, 1_599).unwrap();
                if at == 1_600 {
                    assert!(matches!(
                        f.server.resolve_user_code(entry, at),
                        Err(InteractionError::Expired)
                    ));
                }
                handle
            };
            let completion = f.server.complete_interaction(&handle, at);
            if at == 1_599 {
                assert!(matches!(completion, Ok(Finish::SendTheUserBack)), "{mode}");
            } else {
                assert!(
                    matches!(completion, Err(InteractionError::Expired)),
                    "{mode}"
                );
            }
        }
    }
}

#[test]
fn configuration_is_opt_in_bounded_and_preserved_by_encoder_changes() {
    let starts = |response: HttpResponse| {
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        let names = &body["interaction_start_modes_supported"];
        for name in names.as_array().unwrap() {
            assert!(
                gnap_registry::InteractionStartMode::REGISTERED.contains(&name.as_str().unwrap())
            );
        }
        names.clone()
    };
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let f = fixture();
    let options = HttpRequest::new("OPTIONS", ENDPOINT);
    assert_eq!(
        starts(f.server.handle(&options, 1_000)),
        json!(["redirect"])
    );
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&direct, &signer, ENDPOINT);
    assert!(client.start(&request(&["user_code"], None), 1_000).is_err());
    assert!(f.storage.is_empty().unwrap());
    assert!(f.server.resolve_user_code("12345678", 1_000).is_err());
    let fallback = Session::new(&direct, &signer, ENDPOINT)
        .start(
            &request(&["redirect", "user_code", "user_code_uri"], None),
            1_000,
        )
        .unwrap();
    let interaction = fallback.response().interact.as_ref().unwrap();
    assert!(interaction.redirect.is_some());
    assert!(interaction.user_code.is_none());
    assert!(interaction.user_code_uri.is_none());
    for uri in [
        "/code",
        "http://as.example/code",
        "https:///code",
        "https://a/code?x=1",
        "https://a/code#x",
        "https://a/%63ode",
        "https://name:secret@a/code",
        "http://[::1]evil/code",
    ] {
        let error = fixture().server.with_user_code_uri(uri).err().unwrap();
        assert_eq!(error.to_string(), "invalid user-code entry URI");
    }
    assert!(
        fixture()
            .server
            .with_user_code_uri(format!("https://a/{}", "x".repeat(256)))
            .is_err()
    );
    for uri in [
        ENTRY,
        "http://localhost:18081/code",
        "http://127.0.0.1/code",
        "http://[::1]/code",
    ] {
        let server = fixture()
            .server
            .with_user_code_uri(uri)
            .unwrap()
            .with_token_encoder(gnap_as::OpaqueTokenEncoder);
        assert_eq!(
            starts(server.handle(&options, 1_000)),
            json!(["redirect", "user_code", "user_code_uri"])
        );
    }
}

#[test]
fn expiry_replacement_and_removal_retire_codes_without_changing_other_grants() {
    let mut f = fixture();
    f.server = f.server.with_user_code_uri(ENTRY).unwrap();
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&direct, &signer, ENDPOINT);
    let pending = client
        .start(&request(&["user_code_uri"], None), 1_000)
        .unwrap();
    let old = code(&pending).to_owned();
    let old_handle = f.server.resolve_user_code(&old, 1_599).unwrap();
    assert!(matches!(
        f.server.resolve_user_code(&old, 1_600),
        Err(InteractionError::Expired)
    ));
    assert!(matches!(
        f.server.complete_interaction(&old_handle, 1_600),
        Err(InteractionError::Expired)
    ));
    let mut sibling = Session::new(&direct, &signer, ENDPOINT);
    let sibling = sibling
        .start(&request(&["user_code"], None), 1_000)
        .unwrap();
    direct.now.set(1_605);
    let changes: ContinueRequest =
        serde_json::from_value(json!({"interact":{"start":["user_code_uri"]}})).unwrap();
    let next = client.modify_grant(&changes, 1_605).unwrap();
    assert_ne!(code(&next), old);
    assert!(f.server.resolve_user_code(&old, 1_605).is_err());
    assert!(f.server.complete_interaction(&old_handle, 1_605).is_err());
    assert!(
        f.storage
            .lookup_user_code(code(&sibling))
            .unwrap()
            .is_some()
    );
    let saved = f.storage.lookup_user_code(code(&next)).unwrap().unwrap();
    f.storage.remove(saved.id, saved.revision).unwrap();
    assert!(f.storage.lookup_user_code(code(&next)).unwrap().is_none());
}

#[test]
fn simultaneous_completions_of_the_two_modes_have_one_winner() {
    let mut f = fixture();
    f.server = f.server.with_user_code_uri(ENTRY).unwrap();
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&direct, &signer, ENDPOINT);
    let pending = client
        .start(&request(&["redirect", "user_code_uri"], None), 1_000)
        .unwrap();
    let handle = f.server.resolve_user_code(code(&pending), 1_001).unwrap();
    let redirect = pending
        .response()
        .interact
        .as_ref()
        .unwrap()
        .redirect
        .as_ref()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    assert_eq!(handle, redirect);
    let gate = Barrier::new(3);
    std::thread::scope(|scope| {
        let workers = [&handle[..], redirect].map(|handle| {
            scope.spawn(|| {
                gate.wait();
                f.server.complete_interaction(handle, 1_001).is_ok()
            })
        });
        gate.wait();
        assert_eq!(
            workers
                .into_iter()
                .map(|worker| usize::from(worker.join().unwrap()))
                .sum::<usize>(),
            1
        );
    });
    assert!(f.server.resolve_user_code(code(&pending), 1_001).is_err());
}

#[test]
fn code_generation_retries_active_collisions_but_never_publishes_on_exhaustion() {
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    for collisions in [1, 3] {
        let mut f = fixture();
        f.server = f.server.with_user_code_uri(ENTRY).unwrap();
        let direct = Direct {
            server: &f.server,
            now: Cell::new(1_000),
        };
        let mut first = Session::new(&direct, &signer, ENDPOINT);
        let original = first.start(&request(&["user_code"], None), 1_000).unwrap();
        let seed = f.source.0.lock().unwrap().seen[1].clone();
        {
            let mut draws = f.source.0.lock().unwrap();
            assert_eq!(
                draws.seen.len(),
                4,
                "dedicated nonce, code seed, handle, continuation"
            );
            draws.forced.push_back("new-as-nonce".into());
            draws
                .forced
                .extend(std::iter::repeat_n(seed.clone(), collisions));
        }
        let saved = f
            .storage
            .lookup_user_code(code(&original))
            .unwrap()
            .unwrap();
        let mut second = Session::new(&direct, &signer, ENDPOINT);
        let result = second.start(&request(&["user_code"], None), 1_000);
        if collisions == 1 {
            let next = result.unwrap();
            assert_ne!(code(&next), code(&original));
            assert_eq!(f.storage.len().unwrap(), 2);
        } else {
            let message = result.unwrap_err().to_string();
            assert!(!message.contains(&seed));
            assert!(!message.contains(code(&original)));
            assert_eq!(f.storage.len().unwrap(), 1);
        }
        let current = f
            .storage
            .lookup_user_code(code(&original))
            .unwrap()
            .unwrap();
        assert_eq!(current.id, saved.id);
        assert_eq!(current.revision, saved.revision);
    }
}

#[test]
fn malformed_nonce_seeds_and_codes_embedded_in_the_entry_uri_are_not_emitted() {
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    for seed in [String::new(), "x".repeat(513)] {
        let mut f = fixture();
        f.server = f.server.with_user_code_uri(ENTRY).unwrap();
        f.source
            .0
            .lock()
            .unwrap()
            .forced
            .extend(["as-nonce".into(), seed]);
        let direct = Direct {
            server: &f.server,
            now: Cell::new(1_000),
        };
        assert!(
            Session::new(&direct, &signer, ENDPOINT)
                .start(&request(&["user_code"], None), 1_000)
                .is_err()
        );
        assert!(f.storage.is_empty().unwrap());
    }
    let mut f = fixture();
    f.server = f.server.with_user_code_uri(ENTRY).unwrap();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let first = Session::new(&direct, &signer, ENDPOINT)
        .start(&request(&["user_code_uri"], None), 1_000)
        .unwrap();
    let uri = format!("{ENTRY}/{}", code(&first).to_ascii_lowercase());
    let mut other = fixture();
    other.server = other.server.with_user_code_uri(&uri).unwrap();
    let direct = Direct {
        server: &other.server,
        now: Cell::new(1_000),
    };
    let second = Session::new(&direct, &signer, ENDPOINT)
        .start(&request(&["user_code_uri"], None), 1_000)
        .unwrap();
    assert_ne!(code(&first), code(&second));
    assert_eq!(
        second
            .response()
            .interact
            .as_ref()
            .unwrap()
            .user_code_uri
            .as_ref()
            .unwrap()
            .uri,
        uri
    );
}

#[test]
fn removing_an_expired_interaction_leaves_the_later_session_usable() {
    let mut f = fixture();
    f.server = f.server.with_user_code_uri(ENTRY).unwrap();
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    let mut first = Session::new(&direct, &signer, ENDPOINT);
    let request = request(&["user_code"], None);
    let early = first.start(&request, 1_000).unwrap();
    let expired = f.storage.lookup_user_code(code(&early)).unwrap().unwrap();
    direct.now.set(1_100);
    let mut second = Session::new(&direct, &signer, ENDPOINT);
    let later = second.start(&request, 1_100).unwrap();
    let live = f.storage.lookup_user_code(code(&later)).unwrap().unwrap();
    assert_ne!(expired.id, live.id);
    let handle = f.server.resolve_user_code(code(&early), 1_599).unwrap();
    for now in [1_600, 1_601] {
        assert!(matches!(
            f.server.resolve_user_code(code(&early), now),
            Err(InteractionError::Expired)
        ));
        assert!(matches!(
            f.server.complete_interaction(&handle, now),
            Err(InteractionError::Expired)
        ));
    }
    f.storage.remove(expired.id, expired.revision).unwrap();
    assert!(f.storage.lookup_user_code(code(&early)).unwrap().is_none());
    assert!(
        f.storage
            .lookup(GrantSelector::Id(expired.id))
            .unwrap()
            .is_none()
    );
    let current = f.storage.lookup_user_code(code(&later)).unwrap().unwrap();
    assert_eq!((current.id, current.revision), (live.id, live.revision));
    let handle = f.server.resolve_user_code(code(&later), 1_601).unwrap();
    assert!(matches!(
        f.server.complete_interaction(&handle, 1_601),
        Ok(Finish::SendTheUserBack)
    ));
    assert!(matches!(
        f.server.complete_interaction(&handle, 1_601),
        Err(InteractionError::UnknownInteraction)
    ));
    direct.now.set(1_602);
    assert!(matches!(
        second.continue_grant(1_602).unwrap(),
        Step::Approved(_)
    ));
}

#[test]
fn start_order_is_independent_of_enabled_code_entry() {
    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    for enabled in [false, true] {
        let mut f = fixture();
        if enabled {
            f.server = f.server.with_user_code_uri(ENTRY).unwrap();
        }
        let direct = Direct {
            server: &f.server,
            now: Cell::new(1_000),
        };
        let mut nonces = std::collections::HashSet::new();
        for modes in [
            &["redirect"][..],
            &["redirect", "user_code"],
            &["user_code", "redirect"],
            &["redirect", "app"],
        ] {
            let input = request(modes, Some("redirect"));
            let encoded = serde_json::to_value(&input).unwrap();
            assert_eq!(encoded["interact"]["start"], json!(modes));
            let mut session = Session::new(&direct, &signer, ENDPOINT).supporting(modes);
            let result = session.start(&input, 1_000).unwrap();
            assert!(matches!(result, Step::Pending(_)));
            let offer = result.response().interact.as_ref().unwrap();
            let redirect = offer.redirect.as_ref().unwrap();
            assert!(redirect.starts_with("https://as.example/interact/"));
            assert!(offer.app.is_none());
            assert!(offer.user_code_uri.is_none());
            assert_eq!(
                offer.user_code.is_some(),
                enabled && modes.contains(&"user_code")
            );
            let nonce = offer.finish.as_ref().unwrap();
            assert!(!nonce.is_empty() && nonce.is_ascii());
            assert!(nonces.insert(nonce.clone()));
            let handle = redirect.rsplit_once('/').unwrap().1;
            let stored = f
                .storage
                .lookup(GrantSelector::Interaction(handle))
                .unwrap()
                .unwrap();
            assert_eq!(
                stored.aggregate.record.grant.state(),
                gnap_core::State::Pending
            );
            assert_eq!(stored.aggregate.record.request.interact, input.interact);
        }
    }
}

struct ObservePost<'a> {
    direct: &'a Direct<'a>,
    sent: std::cell::RefCell<Vec<HttpRequest>>,
}

impl HttpTransport for ObservePost<'_> {
    type Error = std::convert::Infallible;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        self.sent.borrow_mut().push(request.clone());
        self.direct.send(request)
    }
}

impl ObservePost<'_> {
    fn continuation(&self, pending: &Step) -> Option<Value> {
        let sent = self.sent.borrow();
        let [_, post] = sent.as_slice() else {
            panic!("expected one continuation")
        };
        assert_eq!(post.method, "POST");
        assert_eq!(
            post.url,
            pending.response().r#continue.as_ref().unwrap().uri
        );
        post.body
            .as_deref()
            .map(|bytes| serde_json::from_slice(bytes).unwrap())
    }
}

#[test]
fn each_finish_matches_the_committed_interaction() {
    use gnap_crypto::hash::{HashMethod, InteractionHashInput, interaction_hash};
    use gnap_types::interact::{CallbackError, InteractCallback};

    let signer = Ps256Signer::from_pkcs1_pem(KEY, "client").unwrap();
    let f = fixture();
    let direct = Direct {
        server: &f.server,
        now: Cell::new(1_000),
    };
    for method in [None, Some("redirect"), Some("push")] {
        direct.now.set(1_000);
        let wire = ObservePost {
            direct: &direct,
            sent: std::cell::RefCell::default(),
        };
        let mut session = Session::new(&wire, &signer, ENDPOINT);
        let pending = session
            .start(&request(&["redirect"], method), 1_000)
            .unwrap();
        let offer = pending.response().interact.as_ref().unwrap();
        assert_eq!(offer.finish.is_some(), method.is_some());
        let handle = offer.redirect.as_ref().unwrap().rsplit_once('/').unwrap().1;
        let id = f
            .storage
            .lookup(GrantSelector::Interaction(handle))
            .unwrap()
            .unwrap()
            .id;
        let read = || {
            f.storage
                .lookup(GrantSelector::Id(id))
                .unwrap()
                .unwrap()
                .aggregate
                .record
        };
        let finish = f.server.complete_interaction(handle, 1_001).unwrap();
        let callback = match (method, finish) {
            (None, Finish::SendTheUserBack) => None,
            (Some("redirect"), Finish::Redirect { uri }) => {
                let callback = InteractCallback::from_redirect(&uri).unwrap();
                assert_ne!(Some(&callback.interact_ref), offer.finish.as_ref());
                for (field, value, missing) in [
                    ("hash", &callback.hash, "interact_ref"),
                    ("interact_ref", &callback.interact_ref, "hash"),
                ] {
                    let parsed = InteractCallback::from_redirect(&format!("{field}={value}"));
                    assert!(matches!(parsed, Err(CallbackError::Missing(name)) if name == missing));
                }
                Some(callback)
            }
            (Some("push"), Finish::Push { body, .. }) => {
                let callback = InteractCallback::from_push(&body).unwrap();
                let pushed: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(pushed["interact_ref"], callback.interact_ref);
                Some(callback)
            }
            _ => panic!("unexpected finish method"),
        };
        let committed_ref = read().interact_ref;
        if let Some(callback) = callback {
            let committed = read();
            assert!(
                committed
                    .interact_ref
                    .is_some_and(|value| value == callback.interact_ref)
            );
            let digest = |as_nonce| {
                interaction_hash(
                    &InteractionHashInput {
                        client_nonce: "client-nonce",
                        as_nonce,
                        interact_ref: &callback.interact_ref,
                        grant_endpoint: ENDPOINT,
                    },
                    HashMethod::Sha256,
                )
                .unwrap()
            };
            assert_eq!(callback.hash, digest(offer.finish.as_deref().unwrap()));
            let wrong = InteractCallback {
                hash: digest("another-server-nonce"),
                ..callback.clone()
            };
            assert!(session.accept_callback(&wrong, 1_001).is_err());
            session.accept_callback(&callback, 1_001).unwrap();
        }
        assert_eq!(wire.sent.borrow().len(), 1);
        direct.now.set(1_005);
        assert!(matches!(
            session.continue_grant(1_005).unwrap(),
            Step::Approved(_)
        ));
        assert!(read().interact_ref.is_none());
        let post = wire.continuation(&pending);
        if let Some(reference) = committed_ref {
            assert_eq!(post.unwrap()["interact_ref"], reference);
        } else {
            assert!(method.is_none() && post.is_none());
        }
    }
}
