//! The `lifecycle` scenario against a real authorization server, in memory:
//! a virtual clock, and a transport that enforces the scenario's admissions.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantSelector, GrantStore, KeyResolver,
    MemoryStorage, OsNonces, Policy, TokenApproval,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport};
use gnap_conformance::cli::Outcome;
use gnap_conformance::net::{Admitted, Destinations};
use gnap_conformance::scenario::{self, Admission, Clock, Plan};
use gnap_crypto::{PublicKey, Verifier};
use gnap_types::client::Client;
use gnap_types::message::GrantRequest;
use std::cell::{Cell, RefCell};

#[path = "scenario/reply_shapes.rs"]
mod reply_shapes;

const GRANT: &str = "https://as.example/gnap";
const RESOURCE: &str = "https://rs.example/files";

/// Accepts a client key by value, for its proof method.
struct PresentedKey;
impl KeyResolver for PresentedKey {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let key = client.as_value()?.key.as_value()?;
        let jwk = key.jwk.as_ref()?;
        let verifier = match key.proof.method().as_str() {
            "httpsig" => PublicKey::for_httpsig(jwk),
            _ => PublicKey::for_jws(jwk),
        };
        verifier.ok().map(|key| Box::new(key) as Box<dyn Verifier>)
    }
}

/// Approves the requested rights, after interaction when `interact` is set.
struct Approve {
    interact: bool,
    deny: bool,
}
impl Policy for Approve {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        if self.interact {
            return Decision::RequireInteraction;
        }
        self.evaluate_after_interaction(request)
    }
    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        if self.deny {
            return Decision::Deny(gnap_registry::ErrorCode::UserDenied);
        }
        let requested = &request.access_token.as_ref().unwrap().tokens[0];
        Decision::ApproveTokens {
            tokens: vec![TokenApproval {
                requested_label: requested.label.clone(),
                access: requested.access.clone(),
            }],
            subject: None,
        }
    }
    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        true
    }
    fn may_rotate_key(&self, _: &gnap_as::TokenRecord, _: &gnap_types::key::KeyObject) -> bool {
        true
    }
}

type Server = AuthorizationServer<Approve, PresentedKey, MemoryStorage, OsNonces>;

fn server(interact: bool, deny: bool) -> Server {
    AuthorizationServer::new(
        Approve { interact, deny },
        PresentedKey,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
    .with_jose_proofs(true)
    .with_key_rotation(true)
}

thread_local! {
    /// The operator's interrupt, per test thread.
    static INTERRUPTED: Cell<bool> = const { Cell::new(false) };
}

/// A clock the scenario moves forward by waiting.
struct Virtual(Cell<u64>);
impl Clock for Virtual {
    // All operations on this clock advance by exact whole seconds.
    fn precise_elapsed_time(&self) -> bool {
        true
    }
    fn now(&self) -> u64 {
        self.0.get()
    }
    fn sleep_until(&self, at: u64) -> bool {
        if self.interrupted() {
            return false;
        }
        self.0.set(self.0.get().max(at));
        true
    }
    fn interrupted(&self) -> bool {
        INTERRUPTED.with(Cell::get)
    }
    fn pause(&self, at: u64) {
        self.0.set(self.0.get().max(at));
    }
    fn elapsed(&self) -> u64 {
        self.0.get()
    }
}

/// Sends what the admissions permit to the AS, or to a resource that
/// accepts a token the AS still holds. The resource doesn't verify proofs:
/// the scenario's own logic is under test here.
struct InMemory<'a> {
    server: &'a Server,
    clock: &'a dyn Clock,
    admitted: &'a Admitted,
    sent: RefCell<Vec<(String, String, u64)>>,
    /// The resource's answer to a token, live at the AS or not; `None`
    /// fails the exchange.
    resource: fn(&str, bool) -> Option<u16>,
    /// Stands between the scenario and the AS, to stage a fault: it may
    /// forward the request, change the answer, or answer in its place.
    tamper: Tamper<'a>,
}

type Tamper<'a> = &'a dyn Fn(&HttpRequest, &dyn Fn() -> HttpResponse) -> HttpResponse;

fn untouched(_: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
    forward()
}

/// A resource that accepts the tokens the AS still holds.
#[allow(clippy::unnecessary_wraps)]
const fn live_tokens(_: &str, live: bool) -> Option<u16> {
    Some(if live { 200 } else { 401 })
}

impl HttpTransport for InMemory<'_> {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        if !self.admitted.permits(&request.method, &request.url) {
            return Err("not admitted");
        }
        self.sent.borrow_mut().push((
            request.method.clone(),
            request.url.clone(),
            self.clock.now(),
        ));
        if request.url == RESOURCE {
            let token = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, value)| value.strip_prefix("GNAP "))
                .unwrap_or_default()
                .to_owned();
            let live = self
                .server
                .storage()
                .lookup(GrantSelector::AccessToken(&token))
                .ok()
                .flatten()
                .is_some();
            let status = (self.resource)(&token, live).ok_or("unreachable resource")?;
            return Ok((self.tamper)(&request, &|| HttpResponse {
                status,
                headers: vec![],
                body: vec![],
            }));
        }
        Ok((self.tamper)(&request, &|| {
            self.server.handle(&request, self.clock.now())
        }))
    }
}

struct Admit<'a>(&'a Admitted);
impl Admission for Admit<'_> {
    fn admit(&self, method: &'static str, url: &str) -> bool {
        self.0.admit_same_origin(method, url)
    }
    fn clean_up(&self) {}
}

fn run(
    server: &Server,
    plan: &Plan,
    notify: &dyn Fn(&str),
) -> (gnap_conformance::cli::Report, Vec<(String, String, u64)>) {
    run_with(server, plan, notify, live_tokens, &untouched)
}

fn run_with(
    server: &Server,
    plan: &Plan,
    notify: &dyn Fn(&str),
    resource: fn(&str, bool) -> Option<u16>,
    tamper: Tamper<'_>,
) -> (gnap_conformance::cli::Report, Vec<(String, String, u64)>) {
    run_on(
        &Virtual(Cell::new(1_700_000_000)),
        server,
        plan,
        notify,
        resource,
        tamper,
    )
}

fn run_on(
    clock: &dyn Clock,
    server: &Server,
    plan: &Plan,
    notify: &dyn Fn(&str),
    resource: fn(&str, bool) -> Option<u16>,
    tamper: Tamper<'_>,
) -> (gnap_conformance::cli::Report, Vec<(String, String, u64)>) {
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    admitted.allow("OPTIONS", GRANT);
    if let Some(resource) = &plan.resource {
        admitted.allow("GET", resource);
    }
    let transport = InMemory {
        server,
        clock,
        admitted: &admitted,
        sent: RefCell::new(Vec::new()),
        resource,
        tamper,
    };
    let report = scenario::lifecycle(&transport, &Admit(&admitted), clock, notify, plan, false);
    let sent = transport.sent.into_inner();
    (report, sent)
}

fn plan(proof: &str, alg: &str, resource: bool, rotate_key: bool) -> Plan {
    Plan::new(
        GRANT,
        proof,
        alg,
        &["read".into()],
        resource.then_some(RESOURCE),
        rotate_key,
        30,
    )
    .unwrap()
}

fn outcome(report: &gnap_conformance::cli::Report, id: &str) -> Option<Outcome> {
    report
        .findings
        .iter()
        .find(|f| f.id == id)
        .map(|f| f.outcome)
}

/// Every method and algorithm runs the whole scenario to a success, with
/// the resource read before and refused after revocation.
#[test]
fn the_whole_lifecycle_passes_for_every_method() {
    for (proof, alg) in [
        ("httpsig", "ES256"),
        ("httpsig", "EdDSA"),
        ("jws", "RS256"),
        ("jwsd", "EdDSA"),
    ] {
        let server = server(false, false);
        let (report, _) = run(&server, &plan(proof, alg, true, true), &|_| {});
        for id in [
            "grant-request",
            "token-issued",
            "resource-access",
            "token-rotation",
            "key-rotation",
            "resource-access-before-revocation",
            "token-revocation",
            "revoked-token-refused",
            "grant-revocation",
        ] {
            assert_eq!(
                outcome(&report, id),
                Some(Outcome::Passed),
                "{proof} {alg} {id}: {}",
                report.text()
            );
        }
        for (id, detail) in [
            ("token-rotation", "AS rotated the token's value"),
            ("key-rotation", "AS bound the token"),
            ("resource-access-before-revocation", "answered 2xx"),
            ("revoked-token-refused", "resource refused"),
        ] {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.id == id && f.detail.contains(detail)),
                "{proof} {alg} {id}: {}",
                report.text()
            );
        }
        assert_eq!(report.exit_code(), 0, "{proof} {alg}");
    }
}

/// The scenario polls a pending grant: it shows the link, which the test
/// follows as an operator would, and the grant then goes through.
#[test]
fn a_pending_grant_is_polled_until_the_operator_approves() {
    let server = server(true, false);
    let notify = |message: &str| {
        let link = message.rsplit(' ').next().unwrap();
        let handle = link.rsplit('/').next().unwrap();
        server.complete_interaction(handle, 1_700_000_000).unwrap();
    };
    let (report, _) = run(&server, &plan("jwsd", "ES256", false, false), &notify);
    assert_eq!(
        outcome(&report, "token-issued"),
        Some(Outcome::Passed),
        "{}",
        report.text()
    );
    assert_eq!(report.exit_code(), 0);
}

/// An operator who never answers leaves the scenario inconclusive, and a
/// denial is a result of the scenario, not a deviation; both clean up.
#[test]
fn an_unanswered_or_denied_interaction_is_not_a_deviation() {
    let server = server(true, false);
    let (report, _) = run(&server, &plan("httpsig", "ES256", false, false), &|_| {});
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(
        outcome(&report, "grant-revocation"),
        Some(Outcome::Passed),
        "{}",
        report.text()
    );
    assert_eq!(report.exit_code(), 2);

    let server = server_denying();
    let notify = |message: &str| {
        let handle = message.rsplit('/').next().unwrap();
        server.complete_interaction(handle, 1_700_000_000).unwrap();
    };
    let (report, _) = run(&server, &plan("httpsig", "ES256", false, false), &notify);
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::NotApplicable),
        "{}",
        report.text()
    );
    let cleanup = report
        .findings
        .iter()
        .find(|f| f.id == "grant-revocation")
        .unwrap();
    assert_eq!(cleanup.outcome, Outcome::NotApplicable);
    assert!(
        cleanup.detail.contains("no continuation at cleanup"),
        "{}",
        cleanup.detail
    );
    assert_ne!(report.exit_code(), 1, "a denial is no deviation");
}

fn server_denying() -> Server {
    server(true, true)
}

/// An unknown client is the AS's policy: inconclusive, never a failure.
#[test]
fn a_refused_client_leaves_the_scenario_inconclusive() {
    struct Plain<'a, P: Policy, K: KeyResolver>(
        &'a AuthorizationServer<P, K, MemoryStorage, OsNonces>,
        &'a Admitted,
    );
    impl<P: Policy, K: KeyResolver> HttpTransport for Plain<'_, P, K> {
        type Error = &'static str;
        fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
            if !self.1.permits(&request.method, &request.url) {
                return Err("not admitted");
            }
            Ok(self.0.handle(&request, 1_700_000_000))
        }
    }
    struct Nobody;
    impl KeyResolver for Nobody {
        fn resolve(&self, _: &Client) -> Option<Box<dyn Verifier>> {
            None
        }
    }
    let server = AuthorizationServer::new(
        Approve {
            interact: false,
            deny: false,
        },
        Nobody,
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: GRANT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/manage".into(),
        },
    );
    let clock = Virtual(Cell::new(1_700_000_000));
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    let report = scenario::lifecycle(
        &Plain(&server, &admitted),
        &Admit(&admitted),
        &clock,
        &|_| {},
        &plan("httpsig", "ES256", false, false),
        false,
    );
    let detail = report
        .findings
        .iter()
        .find(|f| f.id == "grant-request")
        .unwrap()
        .detail;
    assert!(
        detail.contains("a GNAP error") && !detail.contains("continuation"),
        "{detail}"
    );
    assert!(report.text().contains("resource read not requested"));
    assert_eq!(
        outcome(&report, "grant-request"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(report.exit_code(), 2);
}

/// A plan is refused before any network work for a pair the method doesn't
/// take, too many or malformed rights, or too long a wait.
#[test]
fn a_plan_is_validated_before_the_network() {
    let entries = |n: usize| vec!["read".to_owned(); n];
    for (proof, alg, access, wait) in [
        ("httpsig", "RS256", entries(1), 30),
        ("jws", "PS256", entries(1), 30),
        ("mtls", "ES256", entries(1), 30),
        ("httpsig", "ES384", entries(1), 30),
        ("httpsig", "ES256", entries(0), 30),
        ("httpsig", "ES256", entries(9), 30),
        ("httpsig", "ES256", vec!["{\"type\":".into()], 30),
        ("httpsig", "ES256", vec!["{\"no\":\"type\"}".into()], 30),
        ("httpsig", "ES256", entries(1), 601),
    ] {
        assert!(
            Plan::new(GRANT, proof, alg, &access, None, false, wait).is_err(),
            "{proof} {alg} {access:?} {wait}"
        );
    }
}

/// The scenario only sends what it was given or what the AS's accepted
/// answers pointed to.
#[test]
fn the_scenario_stays_within_its_admissions() {
    let server = server(false, false);
    let (_, sent) = run(&server, &plan("jws", "ES256", true, false), &|_| {});
    for (method, url, _) in &sent {
        assert!(
            url == GRANT || url == RESOURCE || url.starts_with("https://as.example/"),
            "{method} {url}"
        );
    }
    assert!(
        sent.iter()
            .any(|(m, u, _)| m == "DELETE" && u.starts_with("https://as.example/continue"))
    );
    // The resource reads each prove at their own second: the check after
    // revocation is a fresh proof, never one the resource saw before.
    let reads: Vec<u64> = sent
        .iter()
        .filter(|(_, url, _)| url == RESOURCE)
        .map(|(_, _, at)| *at)
        .collect();
    assert_eq!(reads.len(), 3);
    assert!(reads.windows(2).all(|pair| pair[1] > pair[0]), "{reads:?}");
}

/// A refused management URI must not block an admitted grant DELETE.
/// With both destinations refused there is nothing to wait for.
#[test]
fn another_origin_is_never_followed() {
    for (continuation, allowed) in [
        ("https://elsewhere.example/continue", false),
        ("https://as.example/continue", true),
    ] {
        let server = AuthorizationServer::new(
            Approve {
                interact: false,
                deny: false,
            },
            PresentedKey,
            MemoryStorage::new(),
            OsNonces,
            Endpoints {
                grant: GRANT.into(),
                continuation: continuation.into(),
                interaction: "https://as.example/interact".into(),
                token_management: "https://elsewhere.example/manage".into(),
            },
        )
        .with_jose_proofs(true);
        let clock = Virtual(Cell::new(1_700_000_000));
        let start = clock.now();
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan("httpsig", "ES256", false, false),
            &|_| {},
            live_tokens,
            &untouched,
        );
        assert_eq!(
            outcome(&report, "destination-profile"),
            Some(Outcome::Inconclusive),
            "{}",
            report.text()
        );
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.id == "destination-profile")
                .count(),
            1
        );
        assert!(
            sent.iter().all(|(_, url, _)| !url.contains("elsewhere")),
            "{sent:?}"
        );
        assert_eq!(report.exit_code(), 2);
        assert_eq!(
            outcome(&report, "token-cleanup"),
            Some(Outcome::Inconclusive)
        );
        let grant = report
            .findings
            .iter()
            .find(|f| f.id == "grant-revocation")
            .unwrap();
        let deletes: Vec<_> = sent
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .collect();
        if allowed {
            assert_eq!(deletes.len(), 1);
            assert_eq!(deletes[0].1, continuation);
            assert_eq!(grant.outcome, Outcome::Passed);
        } else {
            assert_eq!(deletes.len(), 0, "{deletes:?}");
            assert_eq!(clock.now(), start);
            assert_eq!(grant.outcome, Outcome::Inconclusive);
            assert!(grant.detail.contains("no grant DELETE"), "{}", grant.detail);
            assert!(
                grant.detail.contains("may remain active"),
                "{}",
                grant.detail
            );
        }
    }
}

/// A poll can replace an admitted continuation with a refused one. Cleanup
/// still waits one second for a fresh token proof and retries the token DELETE.
#[test]
fn a_refused_replacement_only_stops_grant_cleanup() {
    let server = server(true, false);
    let clock = Virtual(Cell::new(1_700_000_000));
    let refused = Cell::new(false);
    let (report, sent) = run_on(
        &clock,
        &server,
        &plan("httpsig", "EdDSA", false, false),
        &|message| {
            let handle = message.rsplit('/').next().unwrap();
            server.complete_interaction(handle, clock.now()).unwrap();
        },
        live_tokens,
        &|request, forward| {
            if request.method == "POST" && request.url == "https://as.example/continue" {
                let mut body: serde_json::Value = serde_json::from_slice(&forward().body).unwrap();
                body["continue"]["uri"] = "https://elsewhere.example/continue".into();
                return json_answer(200, &body);
            }
            if request.method == "DELETE"
                && request.url.starts_with("https://as.example/manage/")
                && !refused.replace(true)
            {
                return HttpResponse {
                    status: 500,
                    headers: vec![],
                    body: vec![],
                };
            }
            forward()
        },
    );
    let deletes: Vec<_> = sent
        .iter()
        .filter(|(method, _, _)| method == "DELETE")
        .collect();
    assert_eq!(deletes.len(), 2, "{sent:?}");
    assert!(deletes[0].1.starts_with("https://as.example/manage/"));
    assert_eq!(deletes[0].1, deletes[1].1);
    assert_eq!(deletes[1].2, deletes[0].2 + 1);
    assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
    let grant = report
        .findings
        .iter()
        .find(|f| f.id == "grant-revocation")
        .unwrap();
    assert_eq!(grant.outcome, Outcome::Inconclusive);
    assert!(grant.detail.contains("no grant DELETE"), "{}", grant.detail);
}

/// A resource the scenario was asked to read but couldn't reach decides
/// nothing: the run can't succeed.
#[test]
fn an_unreachable_resource_is_inconclusive() {
    let server = server(false, false);
    let (report, _) = run_with(
        &server,
        &plan("jwsd", "ES256", true, false),
        &|_| {},
        |_, _| None,
        &untouched,
    );
    assert_eq!(
        outcome(&report, "resource-access"),
        Some(Outcome::Inconclusive)
    );
    for id in ["resource-access", "resource-access-before-revocation"] {
        let detail = report.findings.iter().find(|f| f.id == id).unwrap().detail;
        assert!(
            detail.contains("exchange") && !detail.contains("window"),
            "{detail}"
        );
    }
    assert_eq!(report.exit_code(), 2, "{}", report.text());
}

/// When the resource doesn't accept the last token before revocation, its
/// refusal afterwards says nothing about revocation.
#[test]
fn a_refusal_after_revocation_needs_an_acceptance_before() {
    use std::sync::OnceLock;
    static FIRST: OnceLock<String> = OnceLock::new();
    // Accepts only the first token it sees, as if the rotated value weren't
    // bound to the right key.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "It has the signature of the resource the scenario reads"
    )]
    fn first_only(token: &str, live: bool) -> Option<u16> {
        let first = FIRST.get_or_init(|| token.to_owned());
        Some(if live && first == token { 200 } else { 401 })
    }
    let server = server(false, false);
    let (report, _) = run_with(
        &server,
        &plan("httpsig", "ES256", true, false),
        &|_| {},
        first_only,
        &untouched,
    );
    assert_eq!(outcome(&report, "resource-access"), Some(Outcome::Passed));
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(
        outcome(&report, "revoked-token-refused"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
}

/// A token whose revocation the AS refused is revoked again at cleanup,
/// before the grant, within the reserved budget.
#[test]
fn cleanup_revokes_a_token_the_scenario_still_holds() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static REFUSED: AtomicBool = AtomicBool::new(false);
    // The AS never sees the first revocation, as if it failed before it.
    fn refuse_first_token_delete(
        request: &HttpRequest,
        forward: &dyn Fn() -> HttpResponse,
    ) -> HttpResponse {
        if request.method == "DELETE"
            && request.url.starts_with("https://as.example/manage")
            && !REFUSED.swap(true, Ordering::SeqCst)
        {
            return HttpResponse {
                status: 500,
                headers: vec![],
                body: vec![],
            };
        }
        forward()
    }
    let server = server(false, false);
    let (report, sent) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &refuse_first_token_delete,
    );
    assert_ne!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    assert_eq!(
        outcome(&report, "token-cleanup"),
        Some(Outcome::Passed),
        "{}",
        report.text()
    );
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
    let deletes: Vec<&str> = sent
        .iter()
        .filter(|(method, _, _)| method == "DELETE")
        .map(|(_, url, _)| url.as_str())
        .collect();
    assert_eq!(deletes.len(), 3, "{deletes:?}");
    assert!(
        deletes[2].starts_with("https://as.example/continue"),
        "{deletes:?}"
    );
    // Cleanup waits before its first request, so that the wait doesn't
    // spend the network budget its first request starts.
    let cleanup: Vec<u64> = sent
        .iter()
        .filter(|(method, _, _)| method == "DELETE")
        .skip(1)
        .map(|(_, _, at)| *at)
        .collect();
    assert_eq!(cleanup[0], cleanup[1], "{sent:?}");
    // A retried revocation is signed at a later second than the refused
    // one, so that it carries its own replay identity.
    let first = sent.iter().find(|(m, _, _)| m == "DELETE").unwrap().2;
    assert!(cleanup[0] > first, "{sent:?}");
}

/// Cleanup waits only for the remaining delay. A long wait never prevents
/// token revocation or makes the report claim a grant DELETE was sent.
#[test]
fn cleanup_reports_when_the_continuation_wait_outlasts_its_budget() {
    let limit = scenario::CLEANUP_WAIT;
    for (wait, resource, crosses_second, fits) in [
        (limit, false, false, true),
        (limit + 1, false, false, false),
        (limit + 1, true, false, true),
        (limit + 1, false, true, false),
    ] {
        let clock = Jumping::by(0);
        if crosses_second {
            clock.millis.set(900);
        }
        let change_wait = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
            let response = forward();
            if request.method == "POST" && request.url == GRANT {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["continue"]["wait"] = wait.into();
                return json_answer(200, &body);
            }
            if crosses_second && request.method == "DELETE" && request.url.contains("/manage") {
                // Receipt at 900 ms and cleanup at 1100 ms are only 200 ms apart.
                clock.elapsed.set(1);
                clock.millis.set(100);
                clock.now.set(clock.now() + 1);
            }
            response
        };
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", resource, false),
            &|_| {},
            live_tokens,
            &change_wait,
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "grant-revocation")
            .unwrap();
        assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
        assert!(report.findings.iter().any(|f| {
            f.id == "token-revocation"
                && f.detail
                    .contains("confirmed token revocation with HTTP 204")
        }));
        let grant_delete = sent.iter().find(|(method, uri, _)| {
            method == "DELETE" && uri.starts_with("https://as.example/continue")
        });
        if fits {
            assert_eq!(finding.outcome, Outcome::Passed, "{}", report.text());
            assert_eq!(grant_delete.unwrap().2, 1_700_000_000 + wait);
            assert_eq!(report.exit_code(), 0);
        } else {
            assert!(grant_delete.is_none());
            assert_eq!(clock.now(), 1_700_000_000 + u64::from(crosses_second));
            assert_eq!(finding.outcome, Outcome::Inconclusive);
            assert!(
                finding.detail.contains("no grant DELETE"),
                "{}",
                finding.detail
            );
            assert!(finding.detail.contains("wait"));
            assert_eq!(report.exit_code(), 2);
        }
    }
}

/// Without a continuation API, which RFC 9635 allows, there is no grant to
/// revoke: the scenario says so without failing or turning inconclusive.
#[test]
fn a_grant_without_continuation_needs_no_revocation() {
    fn drop_continuation(_: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        let mut response = forward();
        if let Ok(mut body) = serde_json::from_slice::<serde_json::Value>(&response.body)
            && body.get("continue").is_some()
            && body.get("access_token").is_some()
        {
            body.as_object_mut().unwrap().remove("continue");
            response.body = serde_json::to_vec(&body).unwrap();
        }
        response
    }
    let server = server(false, false);
    let (report, sent) = run_with(
        &server,
        &plan("jwsd", "EdDSA", false, false),
        &|_| {},
        live_tokens,
        &drop_continuation,
    );
    assert_eq!(
        outcome(&report, "grant-revocation"),
        Some(Outcome::NotApplicable),
        "{}",
        report.text()
    );
    assert_eq!(outcome(&report, "token-cleanup"), None);
    assert!(
        sent.iter().all(|(_, url, _)| !url.contains("/continue")),
        "{sent:?}"
    );
    assert_eq!(report.exit_code(), 0, "{}", report.text());
}

/// Only `user_denied` says the resource owner refused: another GNAP error
/// to a continuation decides nothing about the interaction.
#[test]
fn a_continuation_error_other_than_a_denial_is_inconclusive() {
    fn invalid_client(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "POST" && request.url.starts_with("https://as.example/continue") {
            return HttpResponse {
                status: 400,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                body: br#"{"error":"invalid_client"}"#.to_vec(),
            };
        }
        forward()
    }
    let server = server(true, false);
    let (report, _) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &invalid_client,
    );
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    assert_eq!(report.exit_code(), 2);
}

thread_local! {
    /// The request whose answer raises the interrupt: its method, its URI's
    /// prefix, and how many such requests pass first.
    static TRIGGER: Cell<(&'static str, &'static str, u32)> = const { Cell::new(("", "", 0)) };
}

fn interrupt_on_trigger(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
    let response = forward();
    let (method, prefix, left) = TRIGGER.with(Cell::get);
    if request.method == method && request.url.starts_with(prefix) {
        if left == 0 {
            INTERRUPTED.with(|flag| flag.set(true));
        }
        TRIGGER.with(|trigger| trigger.set((method, prefix, left.saturating_sub(1))));
    }
    response
}

/// An interrupt during a request stops the scenario at its next step: what
/// follows is cleanup only, and the steps not reached are listed.
#[test]
fn an_interrupt_stops_the_scenario_before_its_next_step() {
    const MANAGE: &str = "https://as.example/manage";
    // Each trigger is the last request before one of the scenario's stops.
    for (trigger, skipped, resource) in [
        (
            ("OPTIONS", GRANT, 0),
            &["grant-request", "token-issued"][..],
            false,
        ),
        (
            ("POST", GRANT, 0),
            &["resource-access", "token-rotation", "key-rotation"][..],
            true,
        ),
        (
            ("POST", GRANT, 0),
            &["token-rotation", "key-rotation"][..],
            false,
        ),
        (
            ("GET", RESOURCE, 0),
            &["token-rotation", "key-rotation"][..],
            true,
        ),
        (
            ("POST", MANAGE, 0),
            &["key-rotation", "token-revocation"][..],
            false,
        ),
        (
            ("POST", MANAGE, 1),
            &["resource-access-before-revocation", "token-revocation"][..],
            true,
        ),
        (
            ("POST", MANAGE, 1),
            &["token-revocation", "revoked-token-refused"][..],
            false,
        ),
        (
            ("GET", RESOURCE, 1),
            &["token-revocation", "revoked-token-refused"][..],
            true,
        ),
    ] {
        TRIGGER.with(|cell| cell.set(trigger));
        INTERRUPTED.with(|flag| flag.set(false));
        let server = server(false, false);
        let (report, sent) = run_with(
            &server,
            &plan("jws", "ES256", resource, true),
            &|_| {},
            live_tokens,
            &interrupt_on_trigger,
        );
        INTERRUPTED.with(|flag| flag.set(false));
        let (method, prefix, nth) = trigger;
        let after: Vec<&(String, String, u64)> = sent
            .iter()
            .filter(|(m, u, _)| m == method && u.starts_with(prefix))
            .nth(nth as usize)
            .map(|first| {
                sent.iter()
                    .skip_while(|request| !std::ptr::eq(*request, first))
                    .skip(1)
                    .collect()
            })
            .unwrap();
        assert!(
            after.iter().all(|(m, _, _)| m == "DELETE"),
            "{trigger:?}: {after:?}"
        );
        assert_eq!(
            outcome(&report, "operator-interrupt"),
            Some(Outcome::Inconclusive)
        );
        for id in skipped {
            assert_eq!(
                outcome(&report, id),
                Some(Outcome::Skipped),
                "{trigger:?} {id}: {}",
                report.text()
            );
        }
        let deletes = after
            .iter()
            .filter(|(method, uri, _)| method == "DELETE" && uri == "https://as.example/continue")
            .count();
        if trigger.0 == "OPTIONS" {
            assert!(after.is_empty(), "{trigger:?}: {after:?}");
        } else {
            assert_eq!(deletes, 1, "{trigger:?}: {after:?}");
            assert_eq!(
                outcome(&report, "grant-revocation"),
                Some(Outcome::Passed),
                "{trigger:?}"
            );
        }
        assert_eq!(report.exit_code(), 2);
    }
}

/// The report says what the scenario was asked to run, without its rights
/// or its resource.
#[test]
fn the_report_carries_the_plan_profile() {
    let server = server(false, false);
    let (report, _) = run(&server, &plan("jwsd", "EdDSA", true, false), &|_| {});
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["profile"],
        serde_json::json!({
            "proof": "jwsd", "alg": "EdDSA", "access": 1,
            "resource": true, "rotate_key": false, "wait": 30
        })
    );
    assert!(
        !json.to_string().contains(RESOURCE),
        "the resource URI stays out"
    );
    assert_eq!(outcome(&report, "key-rotation"), Some(Outcome::Skipped));
}

fn json_answer(status: u16, body: &serde_json::Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Cache-Control".into(), "no-store".into()),
        ],
        body: serde_json::to_vec(body).unwrap(),
    }
}

/// An unusable OPTIONS answer says nothing about key rotation. Only an
/// explicit boolean or omission in valid metadata decides support.
#[test]
fn discovery_distinguishes_unavailable_rotation_from_absent_support() {
    let absent = serde_json::json!({"grant_request_endpoint": GRANT});
    let declared = |value| {
        serde_json::json!({
            "grant_request_endpoint": GRANT, "key_rotation_supported": value
        })
    };
    let enabled = declared(serde_json::json!(true));
    let mut wrong_media = json_answer(200, &enabled);
    wrong_media.headers.clear();
    let mut duplicate = json_answer(200, &enabled);
    duplicate.body = br#"{"grant_request_endpoint":"https://as.example/gnap","key_rotation_supported":false,"key_rotation_supported":true}"#.to_vec();
    let mut malformed = json_answer(200, &enabled);
    malformed.body = b"{".to_vec();
    let mut large = json_answer(200, &enabled);
    large.body.resize(
        gnap_conformance::net::Limits::DIAGNOSTIC.response_body,
        b' ',
    );
    let mut oversized = large.clone();
    oversized.body.push(b' ');
    for (response, expected) in [
        (json_answer(503, &absent), Outcome::Inconclusive),
        (json_answer(503, &enabled), Outcome::Inconclusive),
        (malformed, Outcome::Inconclusive),
        (duplicate, Outcome::Inconclusive),
        (wrong_media, Outcome::Inconclusive),
        (oversized, Outcome::Inconclusive),
        (
            json_answer(200, &serde_json::json!({})),
            Outcome::Inconclusive,
        ),
        (
            json_answer(
                200,
                &serde_json::json!({"grant_request_endpoint":"https://as.example/other"}),
            ),
            Outcome::Inconclusive,
        ),
        (
            json_answer(200, &declared(serde_json::Value::Null)),
            Outcome::Inconclusive,
        ),
        (
            json_answer(200, &declared(serde_json::json!("true"))),
            Outcome::Inconclusive,
        ),
        (
            json_answer(200, &declared(serde_json::json!(false))),
            Outcome::Skipped,
        ),
        (json_answer(200, &absent), Outcome::Skipped),
        (large, Outcome::Passed),
    ] {
        let (report, sent) = run_with(
            &server(false, false),
            &plan("httpsig", "EdDSA", false, true),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "OPTIONS" {
                    response.clone()
                } else {
                    forward()
                }
            },
        );
        assert_eq!(
            outcome(&report, "key-rotation"),
            Some(expected),
            "{}",
            report.text()
        );
        let rotations = sent
            .iter()
            .filter(|(m, url, _)| m == "POST" && url.contains("/manage"))
            .count();
        assert_eq!(rotations, 1 + usize::from(expected == Outcome::Passed));
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        assert_eq!(
            report.exit_code(),
            if expected == Outcome::Inconclusive {
                2
            } else {
                0
            }
        );
    }
}

/// Rewrites the token lifetime the AS's first answer gives.
fn with_lifetime(response: HttpResponse, seconds: u64) -> HttpResponse {
    let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    body["access_token"]["expires_in"] = seconds.into();
    HttpResponse {
        body: serde_json::to_vec(&body).unwrap(),
        ..response
    }
}

/// A GNAP error to a revocation is the AS's refusal, which decides
/// nothing: the check is inconclusive, never failed.
#[test]
fn a_refused_revocation_is_inconclusive() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static REFUSED: AtomicBool = AtomicBool::new(false);
    fn refuse(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "DELETE"
            && request.url.starts_with("https://as.example/manage")
            && !REFUSED.swap(true, Ordering::SeqCst)
        {
            return json_answer(400, &serde_json::json!({"error": "invalid_client"}));
        }
        forward()
    }
    let server = server(false, false);
    let (report, _) = run_with(
        &server,
        &plan("jwsd", "ES256", false, false),
        &|_| {},
        live_tokens,
        &refuse,
    );
    assert_eq!(
        outcome(&report, "token-revocation"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
    assert_eq!(report.exit_code(), 2);
}

/// A token that expires during the scenario's wait is never presented: a
/// read after its lifetime decides nothing.
#[test]
fn an_expired_token_is_never_presented() {
    fn one_second(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "POST" && request.url == GRANT {
            return with_lifetime(forward(), 1);
        }
        forward()
    }
    let server = server(false, false);
    let (report, sent) = run_with(
        &server,
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &one_second,
    );
    assert_eq!(
        outcome(&report, "resource-access"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    // The token with its one second is never sent; the rotated one is.
    let rotation = sent
        .iter()
        .position(|(m, u, _)| m == "POST" && u.starts_with("https://as.example/manage"))
        .unwrap();
    assert!(
        sent[..rotation].iter().all(|(m, _, _)| m != "GET"),
        "{sent:?}"
    );
    assert_ne!(report.exit_code(), 0);
}

/// An approved token already past its lifetime is not "no token": the
/// scenario couldn't run, which is inconclusive.
#[test]
fn an_approved_but_expired_token_is_inconclusive() {
    fn expired(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "POST" && request.url == GRANT {
            return with_lifetime(forward(), 0);
        }
        forward()
    }
    let server = server(false, false);
    let (report, _) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &expired,
    );
    assert_eq!(
        outcome(&report, "token-issued"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    assert_eq!(report.exit_code(), 2);
}

thread_local! {
    /// The continuation of the grant's first answer.
    static CONTINUATION: std::cell::RefCell<serde_json::Value> = const { std::cell::RefCell::new(serde_json::Value::Null) };
}

/// A GNAP error with a new continuation is followed and remains inconclusive.
#[test]
fn a_recoverable_error_while_polling_is_inconclusive() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static ANSWERED: AtomicBool = AtomicBool::new(false);
    fn too_fast_once(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "POST" && request.url == GRANT {
            let response = forward();
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            CONTINUATION.with(|cell| *cell.borrow_mut() = body["continue"].clone());
            return response;
        }
        if request.method == "POST"
            && request.url.starts_with("https://as.example/continue")
            && !ANSWERED.swap(true, Ordering::SeqCst)
        {
            let continuation = CONTINUATION.with(|cell| cell.borrow().clone());
            return json_answer(
                400,
                &serde_json::json!({"error": "too_fast", "continue": continuation}),
            );
        }
        forward()
    }
    let server = server(true, false);
    let notify = |message: &str| {
        let handle = message.rsplit('/').next().unwrap();
        server.complete_interaction(handle, 1_700_000_000).unwrap();
    };
    let (report, _) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &notify,
        live_tokens,
        &too_fast_once,
    );
    assert_eq!(
        outcome(&report, "continuation-error"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    let detail = report
        .findings
        .iter()
        .find(|f| f.id == "continuation-error")
        .unwrap()
        .detail;
    assert_eq!(
        detail,
        "The AS answered a poll with a GNAP error and a new continuation."
    );
    assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
    assert_eq!(report.exit_code(), 2);
}

/// An interrupt before the first request, as during key generation, sends
/// nothing at all.
#[test]
fn an_interrupt_before_the_first_request_sends_nothing() {
    INTERRUPTED.with(|flag| flag.set(true));
    let server = server(false, false);
    let (report, sent) = run(&server, &plan("jws", "RS256", true, true), &|_| {});
    INTERRUPTED.with(|flag| flag.set(false));
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(report.exit_code(), 2);
}

/// Without a continuation to wait for, a retried revocation still waits for
/// a later second than the refused one, so that its proof is new.
#[test]
fn a_retried_revocation_is_signed_at_a_later_second() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static REFUSED: AtomicBool = AtomicBool::new(false);
    thread_local! {
        /// The `created` parameter of each revocation's HTTP signature.
        static SIGNED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }
    fn refuse_once_without_continuation(
        request: &HttpRequest,
        forward: &dyn Fn() -> HttpResponse,
    ) -> HttpResponse {
        if request.method == "DELETE" && request.url.starts_with("https://as.example/manage") {
            let created = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("signature-input"))
                .and_then(|(_, value)| value.split("created=").nth(1))
                .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|digits| digits.parse().ok())
                .unwrap();
            SIGNED.with(|signed| signed.borrow_mut().push(created));
        }
        if request.method == "DELETE"
            && request.url.starts_with("https://as.example/manage")
            && !REFUSED.swap(true, Ordering::SeqCst)
        {
            return HttpResponse {
                status: 500,
                headers: vec![],
                body: vec![],
            };
        }
        let mut response = forward();
        if request.method == "POST" && request.url == GRANT {
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            body.as_object_mut().unwrap().remove("continue");
            response.body = serde_json::to_vec(&body).unwrap();
        }
        response
    }
    let server = server(false, false);
    let (report, sent) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &refuse_once_without_continuation,
    );
    assert_eq!(
        outcome(&report, "token-cleanup"),
        Some(Outcome::Passed),
        "{}",
        report.text()
    );
    let deletes: Vec<u64> = sent
        .iter()
        .filter(|(m, _, _)| m == "DELETE")
        .map(|(_, _, at)| *at)
        .collect();
    assert_eq!(deletes.len(), 2, "{sent:?}");
    assert!(deletes[1] > deletes[0], "{sent:?}");
    let signed = SIGNED.with(|signed| signed.borrow().clone());
    assert_eq!(signed.len(), 2);
    assert!(
        signed[1] > signed[0],
        "the retry's proof is new: {signed:?}"
    );
}

/// A clock whose wall time jumps by `jump` seconds after its first wait,
/// while elapsed time keeps going.
struct Jumping {
    now: Cell<u64>,
    elapsed: Cell<u64>,
    millis: Cell<u64>,
    jumped: Cell<bool>,
    jump: i64,
    timer_error: i64,
    // A wall-clock change between checking a deadline and arming the timer.
    before_timer: Cell<u64>,
}

impl Jumping {
    const fn by(jump: i64) -> Self {
        Self {
            now: Cell::new(1_700_000_000),
            elapsed: Cell::new(0),
            millis: Cell::new(0),
            jumped: Cell::new(false),
            jump,
            timer_error: 0,
            before_timer: Cell::new(0),
        }
    }
}
impl Clock for Jumping {
    fn precise_elapsed_time(&self) -> bool {
        true
    }
    fn now(&self) -> u64 {
        self.now.get()
    }
    fn sleep_until(&self, at: u64) -> bool {
        self.now.set(self.now() - self.before_timer.replace(0));
        self.sleep_for(at.saturating_sub(self.now()))
    }
    fn sleep_for(&self, seconds: u64) -> bool {
        self.now.set(self.now() - self.before_timer.replace(0));
        self.pause(self.now() + seconds);
        self.elapsed
            .set(self.elapsed().saturating_add_signed(self.timer_error));
        true
    }
    fn interrupted(&self) -> bool {
        INTERRUPTED.with(Cell::get)
    }
    fn pause(&self, at: u64) {
        let step = at.saturating_sub(self.now.get());
        self.now.set(self.now.get() + step);
        self.elapsed.set(self.elapsed.get() + step);
        if !self.jumped.replace(true) {
            self.now
                .set(self.now.get().saturating_add_signed(self.jump));
        }
    }
    fn elapsed(&self) -> u64 {
        self.elapsed.get()
    }
    fn elapsed_duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.elapsed())
            + std::time::Duration::from_millis(self.millis.get())
    }
}

/// A small step back before or during sleep still permits polling.
/// Catch-up is bounded both by the clock tolerance and by the plan.
#[test]
fn polling_after_a_wall_clock_step_respects_both_limits() {
    for (before, during, budget, succeeds) in [
        (1, 0, 6, true),
        (0, 1, 6, true),
        (0, 5, 10, true),
        (0, 6, 30, false),
        (0, 20, 30, false),
        (1, 0, 5, false),
    ] {
        let clock = Jumping::by(-during);
        let server = server(true, false);
        let mut plan = plan("httpsig", "ES256", false, false);
        plan.wait = budget;
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan,
            &|message| {
                let handle = message.rsplit('/').next().unwrap();
                server.complete_interaction(handle, clock.now()).unwrap();
                clock.now.set(clock.now() - before);
            },
            live_tokens,
            &untouched,
        );
        let polls: Vec<_> = sent
            .iter()
            .filter(|(m, url, _)| m == "POST" && url.contains("/continue"))
            .collect();
        if succeeds {
            assert_eq!(polls.len(), 1, "{sent:?}");
            assert_eq!(polls[0].2, 1_700_000_005);
            assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
            assert_eq!(report.exit_code(), 0, "{}", report.text());
        } else {
            assert!(polls.is_empty(), "{sent:?}");
            let interaction = report
                .findings
                .iter()
                .find(|f| f.id == "interaction-outcome")
                .unwrap();
            assert_eq!(interaction.outcome, Outcome::Inconclusive);
            assert!(
                interaction.detail.contains("wall clock") && interaction.detail.contains("no poll"),
                "{}",
                interaction.detail
            );
            assert_eq!(report.exit_code(), 2);
        }
        assert!(clock.elapsed() <= budget + scenario::CLEANUP_WAIT);
    }
}

/// A clock that wakes exactly at an absolute Unix second. Starting at
/// W.600, the first wake at W+5 has only waited 4.4 seconds.
struct ExactSecond {
    millis: Cell<u64>,
    overshoot: u64,
}

impl Clock for ExactSecond {
    fn precise_elapsed_time(&self) -> bool {
        true
    }
    fn now(&self) -> u64 {
        1_700_000_000 + self.millis.get() / 1000
    }

    fn elapsed(&self) -> u64 {
        self.millis.get() / 1000
    }

    fn elapsed_duration(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.millis.get())
    }

    fn interrupted(&self) -> bool {
        false
    }

    fn sleep_until(&self, at: u64) -> bool {
        self.pause(at);
        true
    }

    fn pause(&self, at: u64) {
        let target = (at - 1_700_000_000) * 1000;
        self.millis
            .set(self.millis.get().max(target + self.overshoot));
    }
}

#[test]
fn absolute_second_wakeups_are_checked_against_receipt() {
    for pending in [false, true] {
        let clock = ExactSecond {
            millis: Cell::new(600),
            overshoot: 0,
        };
        let server = server(pending, false);
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan("httpsig", "EdDSA", false, false),
            &|message| {
                server
                    .complete_interaction(message.rsplit('/').next().unwrap(), clock.now())
                    .unwrap();
            },
            live_tokens,
            &untouched,
        );
        let calls: Vec<_> = sent
            .iter()
            .filter(|(_, url, _)| url.contains("/continue"))
            .map(|(m, _, at)| (m.as_str(), at - 1_700_000_000))
            .collect();
        if pending {
            assert_eq!(calls, [("POST", 6), ("DELETE", 11)]);
        } else {
            assert_eq!(calls, [("DELETE", 6)]);
        }
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        assert_eq!(report.exit_code(), 0, "{}", report.text());
    }
}

#[test]
fn rounding_a_cleanup_pause_never_spends_an_extra_second_past_the_cap() {
    for (wait, expected) in [
        (scenario::CLEANUP_WAIT - 1, Outcome::Passed),
        (scenario::CLEANUP_WAIT, Outcome::Inconclusive),
    ] {
        let clock = ExactSecond {
            millis: Cell::new(600),
            overshoot: 0,
        };
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method == "POST" && request.url == GRANT {
                    let mut body: serde_json::Value =
                        serde_json::from_slice(&response.body).unwrap();
                    body["continue"]["wait"] = wait.into();
                    return json_answer(200, &body);
                }
                response
            },
        );
        assert_eq!(clock.millis.get(), scenario::CLEANUP_WAIT * 1000);
        let sent_delete = sent
            .iter()
            .any(|(m, url, _)| m == "DELETE" && url.contains("/continue"));
        assert_eq!(sent_delete, expected == Outcome::Passed);
        assert_eq!(outcome(&report, "grant-revocation"), Some(expected));
    }
}

#[test]
fn a_final_poll_has_a_bounded_wakeup_tolerance() {
    for (late_ms, count) in [(3, 1), (50, 1), (51, 0)] {
        let clock = ExactSecond {
            millis: Cell::new(998),
            overshoot: 998 + late_ms,
        };
        let mut plan = plan("httpsig", "EdDSA", false, false);
        plan.wait = 5;
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan,
            &|_| {},
            live_tokens,
            &untouched,
        );
        let polls = sent
            .iter()
            .filter(|(m, url, _)| m == "POST" && url.contains("/continue"))
            .count();
        assert_eq!(polls, count, "{late_ms} ms late: {}", report.text());
    }
}

/// A wall-clock second alone cannot authorize an early or late poll.
#[test]
fn a_timer_outside_the_poll_window_never_sends_a_poll() {
    for timer_error in [-1, 1] {
        let clock = Jumping {
            timer_error,
            ..Jumping::by(0)
        };
        let mut plan = plan("httpsig", "EdDSA", false, false);
        plan.wait = 5;
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan,
            &|_| {},
            live_tokens,
            &untouched,
        );
        assert!(
            !sent
                .iter()
                .any(|(m, url, _)| m == "POST" && url.contains("/continue")),
            "{sent:?}"
        );
        assert_eq!(
            outcome(&report, "interaction-outcome"),
            Some(Outcome::Inconclusive)
        );
        assert!(report.text().contains("outside the polling window"));
    }
}

/// The interaction's wait is measured on elapsed time: a wall clock that
/// jumps forward doesn't cut it short, and the scenario keeps polling.
#[test]
fn the_interaction_wait_ignores_a_wall_clock_jump() {
    let clock = Jumping::by(100);
    let server = server(true, false);
    let (report, sent) = run_on(
        &clock,
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &untouched,
    );
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Inconclusive)
    );
    let polls = sent
        .iter()
        .filter(|(m, u, _)| m == "POST" && u.starts_with("https://as.example/continue"))
        .count();
    assert!(polls >= 3, "{polls} polls: {sent:?}");
    assert!(clock.elapsed.get() <= 30 + gnap_conformance::scenario::CLEANUP_WAIT);
}

/// A rotation that returns a token already past its lifetime leaves the
/// reads around revocation inconclusive, never skipped.
#[test]
fn an_expired_rotated_token_leaves_the_last_reads_inconclusive() {
    fn expired_rotation(request: &HttpRequest, forward: &dyn Fn() -> HttpResponse) -> HttpResponse {
        if request.method == "POST" && request.url.starts_with("https://as.example/manage") {
            return with_lifetime(forward(), 0);
        }
        forward()
    }
    let server = server(false, false);
    let (report, _) = run_with(
        &server,
        &plan("jwsd", "ES256", true, false),
        &|_| {},
        live_tokens,
        &expired_rotation,
    );
    for id in ["resource-access-before-revocation", "revoked-token-refused"] {
        assert_eq!(
            outcome(&report, id),
            Some(Outcome::Inconclusive),
            "{id}: {}",
            report.text()
        );
    }
    assert_eq!(report.exit_code(), 2);
}

/// A first answer that is a GNAP error with a continuation is polled, but
/// the grant request itself is inconclusive, even when a poll approves.
#[test]
fn a_recoverable_first_answer_is_inconclusive() {
    let server = server(true, false);
    // The first answer becomes a GNAP error with its continuation, and the
    // operator approves meanwhile, so that a poll finds the grant approved.
    let too_fast_first = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
        let response = forward();
        if request.method == "POST" && request.url == GRANT {
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            let link = body["interact"]["redirect"].as_str().unwrap();
            let handle = link.rsplit('/').next().unwrap();
            server.complete_interaction(handle, 1_700_000_000).unwrap();
            return json_answer(
                400,
                &serde_json::json!({"error": "too_fast", "continue": body["continue"]}),
            );
        }
        response
    };
    let (report, sent) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &|_| {},
        live_tokens,
        &too_fast_first,
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "grant-request"
                && f.detail.contains("a GNAP error with a continuation")),
        "{}",
        report.text()
    );
    assert_eq!(
        outcome(&report, "grant-request"),
        Some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    // The scenario polled the continuation and went on with the token.
    assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
    assert!(
        sent.iter()
            .any(|(m, url, _)| m == "POST" && url.starts_with("https://as.example/continue"))
    );
    assert_eq!(report.exit_code(), 2);
}

/// A pending poll can bring the interaction, as after a recoverable first
/// answer: the scenario shows its link, and the operator can approve.
#[test]
fn an_interaction_a_poll_brings_is_shown() {
    let interaction: RefCell<serde_json::Value> = RefCell::new(serde_json::Value::Null);
    let first_poll = Cell::new(true);
    let tamper = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
        let response = forward();
        let mut body: serde_json::Value =
            serde_json::from_slice(&response.body).unwrap_or_default();
        if request.method == "POST" && request.url == GRANT {
            *interaction.borrow_mut() = body["interact"].clone();
            return json_answer(
                400,
                &serde_json::json!({"error": "too_fast", "continue": body["continue"]}),
            );
        }
        if request.method == "POST"
            && request.url.starts_with("https://as.example/continue")
            && first_poll.replace(false)
        {
            body["interact"] = interaction.borrow().clone();
            return json_answer(200, &body);
        }
        response
    };
    let server = server(true, false);
    let shown = Cell::new(0);
    let notify = |message: &str| {
        shown.set(shown.get() + 1);
        let handle = message.rsplit('/').next().unwrap();
        server.complete_interaction(handle, 1_700_000_000).unwrap();
    };
    let (report, _) = run_with(
        &server,
        &plan("httpsig", "ES256", false, false),
        &notify,
        live_tokens,
        &tamper,
    );
    assert_eq!(shown.get(), 1, "{}", report.text());
    assert_eq!(
        outcome(&report, "token-issued"),
        Some(Outcome::Passed),
        "{}",
        report.text()
    );
}

/// A wall clock set back during revocation can't make the last read repeat
/// the second of the read before it: the scenario waits past it.
#[test]
fn a_read_after_revocation_never_repeats_a_proof_second() {
    for (set_back, fresh, poll) in [(1, true, false), (1, true, true), (60, false, false)] {
        let clock = Jumping::by(0);
        let reads = Cell::new(0);
        let created: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        let tamper = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
            let response = forward();
            if request.method == "GET" && request.url == RESOURCE {
                // The second the proof was signed at, as it went on the wire.
                let signed = request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("signature-input"))
                    .and_then(|(_, value)| value.split("created=").nth(1))
                    .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|digits| digits.parse().ok())
                    .unwrap();
                created.borrow_mut().push(signed);
                reads.set(reads.get() + 1);
                // Right after the read before revocation, the wall clock
                // goes back.
                if reads.get() == 2 {
                    clock.now.set(clock.now.get() - set_back);
                }
            }
            response
        };
        let server = server(poll, false);
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan("httpsig", "ES256", true, false),
            &|message| {
                let handle = message.rsplit('/').next().unwrap();
                server.complete_interaction(handle, clock.now()).unwrap();
            },
            live_tokens,
            &tamper,
        );
        let grant_delete = sent
            .iter()
            .any(|(m, url, _)| m == "DELETE" && url.contains("/continue"));
        let cleanup = report
            .findings
            .iter()
            .find(|f| f.id == "grant-revocation")
            .unwrap();
        let created = created.into_inner();
        assert!(
            created.windows(2).all(|pair| pair[1] > pair[0]),
            "{created:?}"
        );
        let refused = outcome(&report, "revoked-token-refused");
        if fresh {
            // The scenario waited past the second of the read before.
            assert!(grant_delete, "poll={poll}: {sent:?}");
            assert_eq!(cleanup.outcome, Outcome::Passed);
            assert_eq!(created.len(), 3, "{created:?}");
            assert_eq!(refused, Some(Outcome::Passed), "{}", report.text());
        } else {
            // Too far back to wait for: the read isn't sent, and decides
            // nothing.
            assert!(!grant_delete);
            assert_eq!(cleanup.outcome, Outcome::Inconclusive);
            assert!(
                cleanup.detail.contains("wall clock") && cleanup.detail.contains("no grant DELETE"),
                "{}",
                cleanup.detail
            );
            assert_eq!(created.len(), 2, "{created:?}");
            assert_eq!(refused, Some(Outcome::Inconclusive), "{}", report.text());
            assert!(clock.elapsed.get() < 60, "{} seconds", clock.elapsed.get());
        }
    }
}

/// JSON whitespace before an access object leaves it an object: the request
/// keeps the rights the operator asked for.
#[test]
fn an_access_object_may_start_with_json_whitespace() {
    let plan = Plan::new(
        GRANT,
        "httpsig",
        "ES256",
        &[" \n\t{\"type\":\"files\"}".into()],
        None,
        false,
        30,
    )
    .unwrap();
    let access = serde_json::to_value(&plan.access).unwrap();
    assert_eq!(access, serde_json::json!([{"type": "files"}]));
}

/// A rotation refused with a well-formed GNAP error is inconclusive; one
/// whose error carries another field is malformed, and fails.
#[test]
fn a_malformed_rotation_refusal_fails() {
    for (body, expected) in [
        (
            serde_json::json!({"error": "invalid_rotation"}),
            Outcome::Inconclusive,
        ),
        (
            serde_json::json!({"error": "invalid_rotation", "instance_id": "unexpected"}),
            Outcome::Failed,
        ),
    ] {
        let tamper = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
            if request.method == "POST" && request.url.starts_with("https://as.example/manage") {
                return json_answer(400, &body);
            }
            forward()
        };
        let server = server(false, false);
        let (report, _) = run_with(
            &server,
            &plan("httpsig", "ES256", false, true),
            &|_| {},
            live_tokens,
            &tamper,
        );
        for id in ["token-rotation", "key-rotation"] {
            assert_eq!(
                outcome(&report, id),
                Some(expected),
                "{id} {body}: {}",
                report.text()
            );
        }
    }
}

/// A wall clock set back after a failed revocation can't make cleanup
/// repeat its proof: cleanup waits past it, within its bound, or doesn't
/// send it.
#[test]
fn a_retried_revocation_never_repeats_its_proof() {
    for (set_back, retried) in [(1, true), (60, false)] {
        let clock = Jumping::by(0);
        let refused = Cell::new(false);
        let proofs: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let tamper = |request: &HttpRequest, forward: &dyn Fn() -> HttpResponse| {
            if request.method == "DELETE" && request.url.starts_with("https://as.example/manage") {
                let proof = request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("detached-jws"))
                    .map(|(_, value)| value.clone())
                    .unwrap();
                proofs.borrow_mut().push(proof);
                if !refused.replace(true) {
                    clock.now.set(clock.now.get() - set_back);
                    return HttpResponse {
                        status: 500,
                        headers: vec![],
                        body: vec![],
                    };
                }
            }
            let mut response = forward();
            if request.method == "POST" && request.url == GRANT {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body.as_object_mut().unwrap().remove("continue");
                response.body = serde_json::to_vec(&body).unwrap();
            }
            response
        };
        let server = server(false, false);
        let (report, _) = run_on(
            &clock,
            &server,
            &plan("jwsd", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &tamper,
        );
        let proofs = proofs.into_inner();
        assert!(
            proofs.windows(2).all(|pair| pair[0] != pair[1]),
            "a proof was repeated"
        );
        let cleanup = outcome(&report, "token-cleanup");
        if retried {
            assert_eq!(proofs.len(), 2);
            assert_eq!(cleanup, Some(Outcome::Passed), "{}", report.text());
        } else {
            assert_eq!(proofs.len(), 1);
            assert_eq!(cleanup, Some(Outcome::Inconclusive), "{}", report.text());
        }
    }
}

/// An access object is read whole: a member given twice is refused, not
/// silently replaced by its last value.
#[test]
fn an_access_object_with_a_repeated_member_is_refused() {
    let access = ["{\"type\":\"files\",\"type\":\"photos\"}".to_owned()];
    assert!(Plan::new(GRANT, "httpsig", "ES256", &access, None, false, 30).is_err());
}

/// A fresh continuation with this wait would outlast the cleanup budget.
fn with_long_wait(response: &HttpResponse) -> HttpResponse {
    let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    body["continue"]["wait"] = (scenario::CLEANUP_WAIT + 1).into();
    json_answer(200, &body)
}

/// A failed poll leaves the original continuation and its receipt time intact.
#[test]
fn cleanup_after_a_failed_poll_keeps_the_original_wait() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let poll_at = clock.now() + scenario::CLEANUP_WAIT + 1;
    let (report, sent) = run_on(
        &clock,
        &server(true, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            if request.method == "POST" && request.url == GRANT {
                return with_long_wait(&forward());
            }
            if request.method == "POST" && request.url.starts_with("https://as.example/continue") {
                return HttpResponse {
                    status: 500,
                    headers: vec![],
                    body: vec![],
                };
            }
            forward()
        },
    );
    let calls: Vec<_> = sent
        .iter()
        .filter(|(_, url, _)| url.starts_with("https://as.example/continue"))
        .map(|(method, _, at)| (method.as_str(), *at))
        .collect();
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Failed)
    );
    assert_eq!(calls, [("POST", poll_at), ("DELETE", poll_at + 1)]);
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// The token retry itself spends the last second of the continuation wait.
#[test]
fn cleanup_counts_time_spent_revoking_the_token() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let start = clock.now();
    let retry_at = start + scenario::CLEANUP_WAIT;
    let refused = Cell::new(false);
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            if request.method == "POST" && request.url == GRANT {
                return with_long_wait(&forward());
            }
            if request.method == "DELETE" && request.url.starts_with("https://as.example/manage") {
                if !refused.replace(true) {
                    return HttpResponse {
                        status: 500,
                        headers: vec![],
                        body: vec![],
                    };
                }
                let response = forward();
                clock.pause(clock.now() + 1);
                return response;
            }
            forward()
        },
    );
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Failed));
    assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
    let deletes: Vec<_> = sent
        .iter()
        .filter(|(method, _, _)| method == "DELETE")
        .map(|(_, url, at)| (url.as_str(), *at))
        .collect();
    let manage = deletes.first().unwrap().0;
    assert!(manage.starts_with("https://as.example/manage/"));
    assert_eq!(
        deletes,
        [
            (manage, start),
            (manage, retry_at),
            ("https://as.example/continue", retry_at + 1),
        ]
    );
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// Only a confirmed grant DELETE warrants telling the operator it succeeded.
#[test]
fn grant_revocation_reports_the_delete_result() {
    const CONTINUE: &str = "https://as.example/continue";
    let unavailable = HttpResponse {
        status: 500,
        headers: vec![],
        body: vec![],
    };
    let refused = json_answer(
        400,
        &serde_json::json!({"error": {"code": "invalid_client"}}),
    );
    for (reply, expected, exit) in [
        (None, Outcome::Passed, 0),
        (Some(unavailable), Outcome::Failed, 1),
        (Some(refused), Outcome::Inconclusive, 2),
    ] {
        let (report, sent) = run_with(
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method != "DELETE" || request.url != CONTINUE {
                    return forward();
                }
                reply.clone().unwrap_or_else(|| {
                    let response = forward();
                    assert_eq!(response.status, 204);
                    response
                })
            },
        );
        assert_eq!(
            sent.iter()
                .filter(|(method, uri, _)| method == "DELETE" && uri == CONTINUE)
                .count(),
            1
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "grant-revocation")
            .unwrap();
        assert_eq!(finding.outcome, expected, "{}", report.text());
        if expected == Outcome::Passed {
            assert_eq!(
                finding.detail,
                "The AS confirmed grant revocation with HTTP 204."
            );
        } else {
            assert!(
                finding.detail.contains("may remain active"),
                "{}",
                finding.detail
            );
            assert!(!finding.detail.contains("204"), "{}", finding.detail);
        }
        assert_eq!(report.exit_code(), exit, "{}", report.text());
    }
}

/// A warning neither replaces the last valid link nor hides the next one.
#[test]
fn polling_warns_once_and_shows_each_new_interaction_link() {
    let hidden = "https://as.example/interaction unsafe";
    let first = "https://as.example/first";
    let second = "https://as.example/second";
    let links = RefCell::new([first, hidden, hidden, first, hidden, second].into_iter());
    let messages = RefCell::new(Vec::new());
    let (report, _) = run_with(
        &server(true, false),
        &plan("httpsig", "EdDSA", false, false),
        &|message| messages.borrow_mut().push(message.to_owned()),
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method != "POST" {
                return response;
            }
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            let link = links.borrow_mut().next().unwrap_or(second);
            body["interact"] = serde_json::json!({"redirect": link});
            json_answer(200, &body)
        },
    );
    assert_eq!(links.into_inner().len(), 0, "{}", report.text());
    let messages = messages.into_inner();
    assert_eq!(messages.len(), 3, "{messages:?}");
    assert!(messages[1].contains("can't show"));
    assert!(messages.iter().all(|message| !message.contains(hidden)));
    assert!(messages[0].ends_with(first));
    assert!(messages[2].ends_with(second));
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// The time in transit of either approval cannot shorten the cleanup wait.
#[test]
fn cleanup_waits_from_receipt_of_a_slow_grant_or_poll_response() {
    const CONTINUE: &str = "https://as.example/continue";
    const TRANSIT: u64 = 3;
    const WAIT: u64 = 10;
    for delayed in [GRANT, CONTINUE] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let server = server(delayed == CONTINUE, false);
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan("httpsig", "EdDSA", false, false),
            &|message| {
                let handle = message.rsplit('/').next().unwrap();
                server.complete_interaction(handle, clock.now()).unwrap();
            },
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method != "POST" || request.url != delayed {
                    return response;
                }
                assert_eq!(response.status, 200);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["continue"]["wait"] = WAIT.into();
                clock.pause(clock.now() + TRANSIT);
                json_answer(200, &body)
            },
        );
        let requested_at = sent
            .iter()
            .find(|(method, uri, _)| method == "POST" && uri == delayed)
            .unwrap()
            .2;
        let deletes: Vec<_> = sent
            .iter()
            .filter(|(method, uri, _)| method == "DELETE" && uri == CONTINUE)
            .map(|(_, _, at)| *at)
            .collect();
        assert_eq!(
            deletes,
            [requested_at + TRANSIT + WAIT],
            "{delayed}: {sent:?}"
        );
        assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        assert_eq!(report.exit_code(), 0, "{}", report.text());
    }
}

struct DeleteOnly<'a>(&'a Admitted);
impl Admission for DeleteOnly<'_> {
    fn admit(&self, method: &'static str, url: &str) -> bool {
        method == "DELETE" && self.0.admit_same_origin(method, url)
    }
    fn clean_up(&self) {}
}

#[test]
fn a_refused_poll_still_allows_grant_cleanup() {
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    let clock = Virtual(Cell::new(1_700_000_000));
    let transport = InMemory {
        server: &server(true, false),
        clock: &clock,
        admitted: &admitted,
        sent: RefCell::new(Vec::new()),
        resource: live_tokens,
        tamper: &untouched,
    };
    let report = scenario::lifecycle(
        &transport,
        &DeleteOnly(&admitted),
        &clock,
        &|_| panic!("a refused poll prompted the operator"),
        &plan("httpsig", "EdDSA", false, false),
        false,
    );
    let sent = transport.sent.into_inner();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        sent[1],
        (
            "DELETE".into(),
            "https://as.example/continue".into(),
            1_700_000_005
        )
    );
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// A policy may refuse rotations and still allow both DELETE requests.
#[test]
fn a_refused_post_never_prevents_an_admitted_delete() {
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    let clock = Virtual(Cell::new(1_700_000_000));
    let refused = Cell::new(false);
    let transport = InMemory {
        server: &server(false, false),
        clock: &clock,
        admitted: &admitted,
        sent: RefCell::new(Vec::new()),
        resource: live_tokens,
        tamper: &|request, forward| {
            if request.method == "DELETE"
                && request.url.starts_with("https://as.example/manage/")
                && !refused.replace(true)
            {
                return HttpResponse {
                    status: 500,
                    headers: vec![],
                    body: vec![],
                };
            }
            forward()
        },
    };
    let report = scenario::lifecycle(
        &transport,
        &DeleteOnly(&admitted),
        &clock,
        &|_| {},
        &plan("httpsig", "EdDSA", false, false),
        false,
    );
    assert_eq!(
        outcome(&report, "destination-profile"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(
        outcome(&report, "token-rotation"),
        Some(Outcome::Inconclusive)
    );
    assert!(
        !report
            .text()
            .contains("replacement token may remain active")
    );
    assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// A zero wait permits immediate continuation, but two otherwise identical
/// polls still need distinct proof seconds when the wall clock steps back.
#[test]
fn zero_wait_polls_never_repeat_the_previous_proof() {
    for (budget, expected) in [(3, 2), (2, 1)] {
        let clock = Jumping::by(-1);
        clock.jumped.set(true);
        let mut plan = plan("jwsd", "EdDSA", false, false);
        plan.wait = budget;
        let pending = RefCell::new(None);
        let headers = RefCell::new(Vec::new());
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan,
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method != "POST" {
                    return forward();
                }
                if request.url == GRANT {
                    let mut body: serde_json::Value =
                        serde_json::from_slice(&forward().body).unwrap();
                    body["continue"]["wait"] = 0.into();
                    pending.replace(Some(json_answer(200, &body)));
                } else {
                    assert_eq!(request.url, "https://as.example/continue");
                    let (_, jws) = request
                        .headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("Detached-JWS"))
                        .unwrap();
                    headers
                        .borrow_mut()
                        .push(jws.split_once('.').unwrap().0.to_owned());
                    // Step back during the sleep between the two polls.
                    clock.jumped.set(false);
                }
                pending.borrow().clone().unwrap()
            },
        );
        let polls: Vec<_> = sent
            .iter()
            .filter(|(method, uri, _)| method == "POST" && uri != GRANT)
            .map(|(_, _, at)| *at)
            .collect();
        let headers = headers.into_inner();
        assert!(
            headers.windows(2).all(|pair| pair[0] != pair[1]),
            "repeated JWS protected header at {polls:?}"
        );
        assert_eq!(headers.len(), expected, "{}", report.text());
        if expected == 2 {
            assert_eq!(polls, [1_700_000_001, 1_700_000_002]);
        } else {
            assert_eq!(polls, [1_700_000_001]);
        }
        assert_eq!(
            outcome(&report, "interaction-outcome"),
            Some(Outcome::Inconclusive)
        );
    }
}

/// A refusal can concern the first offer or a replacement returned by a poll.
#[test]
fn a_refused_continuation_never_prompts_or_waits_for_a_poll() {
    for (initial, recoverable) in [(true, false), (false, false), (false, true)] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let start = clock.now();
        let notices = RefCell::new(Vec::new());
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan("httpsig", "EdDSA", false, false),
            &|message| notices.borrow_mut().push(message.to_owned()),
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method != "POST" || (!initial && request.url == GRANT) {
                    return response;
                }
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["continue"]["uri"] = "https://elsewhere.example/continue".into();
                body["continue"]["wait"] = 20.into();
                if recoverable {
                    return json_answer(
                        400,
                        &serde_json::json!({"error":"too_fast", "continue":body["continue"]}),
                    );
                }
                body["interact"] = serde_json::json!({"redirect":"https://as.example/unused"});
                json_answer(200, &body)
            },
        );
        let prior = usize::from(!initial);
        assert_eq!(sent.len(), 1 + prior, "{sent:?}");
        assert_eq!(clock.now() - start, if initial { 0 } else { 5 }, "{sent:?}");
        let notices = notices.into_inner();
        assert_eq!(notices.len(), prior, "{notices:?}");
        assert!(notices.iter().all(|notice| !notice.contains("unused")));
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "interaction-outcome")
            .unwrap();
        assert_eq!(finding.outcome, Outcome::Inconclusive);
        assert!(
            finding.detail.contains("outside") && finding.detail.contains("no poll"),
            "{}",
            report.text()
        );
        assert_eq!(
            outcome(&report, "destination-profile"),
            Some(Outcome::Inconclusive)
        );
        assert_eq!(
            outcome(&report, "grant-revocation"),
            Some(Outcome::Inconclusive)
        );
        if recoverable {
            assert_eq!(
                outcome(&report, "continuation-error"),
                Some(Outcome::Inconclusive)
            );
        }
    }
}

#[test]
fn token_cleanup_reports_whether_revocation_was_confirmed() {
    for (status, expected) in [
        (500, Outcome::Failed),
        (400, Outcome::Inconclusive),
        (204, Outcome::Passed),
    ] {
        let attempts = Cell::new(0);
        let (report, _) = run_with(
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method != "DELETE"
                    || !request.url.starts_with("https://as.example/manage/")
                {
                    return forward();
                }
                attempts.set(attempts.get() + 1);
                match (attempts.get(), status) {
                    (2, 204) => forward(),
                    (2, 400) => json_answer(400, &serde_json::json!({"error":"invalid_client"})),
                    _ => HttpResponse {
                        status: 500,
                        headers: vec![],
                        body: vec![],
                    },
                }
            },
        );
        assert_eq!(attempts.get(), 2);
        let finding = |id: &str| report.findings.iter().find(|f| f.id == id).unwrap();
        let cleanup = finding("token-cleanup");
        assert_eq!(cleanup.outcome, expected, "{}", report.text());
        assert_eq!(
            cleanup.detail.contains("may remain active"),
            status != 204,
            "{}",
            cleanup.detail
        );
        assert_eq!(
            cleanup
                .detail
                .contains("confirmed token revocation with HTTP 204"),
            status == 204,
            "{}",
            cleanup.detail
        );
        let first = finding("token-revocation");
        assert_eq!(first.outcome, Outcome::Failed);
        assert!(!first.detail.contains("204"), "{}", first.detail);
    }
}

#[test]
fn an_unmanaged_token_reports_that_no_revocation_was_sent() {
    let (report, sent) = run_with(
        &server(false, false),
        &plan("jwsd", "EdDSA", false, true),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method != "POST" || request.url != GRANT {
                return response;
            }
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert!(
                body["access_token"]
                    .as_object_mut()
                    .unwrap()
                    .remove("manage")
                    .is_some()
            );
            json_answer(200, &body)
        },
    );
    assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
    assert!(
        sent.iter().all(|(_, uri, _)| !uri.contains("/manage")),
        "{sent:?}"
    );
    let rotation = report
        .findings
        .iter()
        .find(|f| f.id == "token-rotation")
        .unwrap();
    assert_eq!(rotation.outcome, Outcome::Inconclusive);
    assert_eq!(
        rotation.detail,
        "The scenario couldn't confirm token rotation through a management API."
    );
    let key = report
        .findings
        .iter()
        .find(|f| f.id == "key-rotation")
        .unwrap();
    assert_eq!(key.outcome, Outcome::Inconclusive);
    assert_eq!(
        key.detail,
        "The scenario couldn't confirm key rotation through a management API."
    );
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "token-revocation")
        .unwrap();
    assert_eq!(finding.outcome, Outcome::Inconclusive);
    assert!(
        finding.detail.contains("no token DELETE") && finding.detail.contains("may remain active"),
        "{}",
        finding.detail
    );
    assert_eq!(outcome(&report, "token-cleanup"), None);
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
    assert_eq!(report.exit_code(), 2);
}

/// Each pending response carries a different link, including the last
/// response, for which there may be too little time left to poll.
#[test]
fn only_prompt_for_an_offer_that_fits_the_remaining_poll_window() {
    for (budget, offered, polls) in [
        (3, None, 0),
        (0, Some(0), 0),
        (5, None, 1),
        (9, None, 1),
        (10, None, 2),
        (120, Some(200), 0),
    ] {
        let mut plan = plan("httpsig", "EdDSA", false, false);
        plan.wait = budget;
        let notices = RefCell::new(Vec::new());
        let index = Cell::new(0);
        let clock = Virtual(Cell::new(1_700_000_000));
        let start = clock.now();
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan,
            &|message| notices.borrow_mut().push(message.to_owned()),
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method != "POST" {
                    return response;
                }
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                if let Some(wait) = offered {
                    body["continue"]["wait"] = wait.into();
                } else {
                    body["continue"].as_object_mut().unwrap().remove("wait");
                }
                index.set(index.get() + 1);
                body["interact"] = serde_json::json!({"redirect":format!("https://as.example/offer/{}", index.get())});
                json_answer(200, &body)
            },
        );
        let notices = notices.into_inner();
        assert_eq!(notices.len(), polls, "budget {budget}: {notices:?}");
        for (i, notice) in notices.iter().enumerate() {
            assert!(notice.ends_with(&format!("/offer/{}", i + 1)));
        }
        assert_eq!(
            sent.iter()
                .filter(|(method, uri, _)| method == "POST" && uri != GRANT)
                .count(),
            polls,
            "{sent:?}"
        );
        assert!(
            clock.now() - start <= budget + scenario::CLEANUP_WAIT,
            "budget exceeded at {budget}"
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "interaction-outcome")
            .unwrap();
        assert_eq!(finding.outcome, Outcome::Inconclusive);
        assert!(
            finding.detail.contains("no poll") && finding.detail.contains("remaining time"),
            "{}",
            finding.detail
        );
    }
}

#[test]
fn an_interrupt_during_the_pending_response_suppresses_the_prompt() {
    TRIGGER.with(|cell| cell.set(("POST", GRANT, 0)));
    let prompts = Cell::new(0);
    let (report, sent) = run_with(
        &server(true, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| prompts.set(prompts.get() + 1),
        live_tokens,
        &interrupt_on_trigger,
    );
    INTERRUPTED.with(|flag| flag.set(false));
    assert_eq!(
        outcome(&report, "operator-interrupt"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(prompts.get(), 0, "prompt after interruption");
    assert_eq!(
        sent.iter()
            .filter(|(method, _, _)| method == "POST")
            .count(),
        1
    );
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

#[test]
fn refusing_only_grant_deletion_still_allows_the_prompt_and_poll() {
    const CONTINUE: &str = "https://as.example/continue";
    struct NoGrantDelete<'a>(&'a Admitted);
    impl Admission for NoGrantDelete<'_> {
        fn admit(&self, method: &'static str, url: &str) -> bool {
            (method != "DELETE" || url != CONTINUE) && self.0.admit_same_origin(method, url)
        }
        fn clean_up(&self) {}
    }
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    let clock = Virtual(Cell::new(1_700_000_000));
    let server = server(true, false);
    let transport = InMemory {
        server: &server,
        clock: &clock,
        admitted: &admitted,
        sent: RefCell::new(Vec::new()),
        resource: live_tokens,
        tamper: &untouched,
    };
    let prompts = Cell::new(0);
    let report = scenario::lifecycle(
        &transport,
        &NoGrantDelete(&admitted),
        &clock,
        &|message| {
            prompts.set(prompts.get() + 1);
            let handle = message.rsplit('/').next().unwrap();
            server.complete_interaction(handle, clock.now()).unwrap();
        },
        &plan("httpsig", "EdDSA", false, false),
        false,
    );
    assert_eq!(prompts.get(), 1, "expected a prompt");
    let sent = transport.sent.into_inner();
    let methods: Vec<_> = sent
        .iter()
        .filter(|(_, uri, _)| uri == CONTINUE)
        .map(|(method, _, _)| method.as_str())
        .collect();
    assert_eq!(methods, ["POST"], "{sent:?}");
    assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    let grant = report
        .findings
        .iter()
        .find(|f| f.id == "grant-revocation")
        .unwrap();
    assert_eq!(grant.outcome, Outcome::Inconclusive);
    assert!(grant.detail.contains("no grant DELETE"), "{}", grant.detail);
}

/// Cleanup is the only chance to warn if the operator interrupts before
/// the normal revocation step, even when the grant has no continuation.
#[test]
fn an_interrupted_run_warns_once_about_a_live_unmanaged_token() {
    // Even if transit exhausts the presentation budget, the token can still be live.
    for (continuation, lifetime, warn) in [
        (false, None, true),
        (true, None, true),
        (false, Some(0), false),
        (false, Some(1), true),
    ] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("jwsd", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method != "POST" || request.url != GRANT {
                    return response;
                }
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                assert!(
                    body["access_token"]
                        .as_object_mut()
                        .unwrap()
                        .remove("manage")
                        .is_some()
                );
                if !continuation {
                    body.as_object_mut().unwrap().remove("continue");
                }
                if let Some(seconds) = lifetime {
                    body["access_token"]["expires_in"] = seconds.into();
                    clock.0.set(clock.now() + 2);
                }
                INTERRUPTED.with(|flag| flag.set(true));
                json_answer(200, &body)
            },
        );
        INTERRUPTED.with(|flag| flag.set(false));
        assert_eq!(
            outcome(&report, "operator-interrupt"),
            Some(Outcome::Inconclusive)
        );
        assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Skipped));
        assert!(
            sent.iter().all(|(_, uri, _)| !uri.contains("/manage")),
            "{sent:?}"
        );
        assert_eq!(sent.len(), 1 + usize::from(continuation), "{sent:?}");
        assert_eq!(
            outcome(&report, "grant-revocation"),
            Some(if continuation {
                Outcome::Passed
            } else {
                Outcome::NotApplicable
            })
        );
        let cleanup: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.id == "token-cleanup")
            .collect();
        assert_eq!(cleanup.len(), usize::from(warn), "{}", report.text());
        if warn {
            assert_eq!(cleanup[0].outcome, Outcome::Inconclusive);
            assert!(
                cleanup[0].detail.contains("may remain active")
                    && cleanup[0].detail.contains("no token DELETE")
            );
        }
    }
}

/// The token is live on the first resource read. It can expire while
/// waiting for the proof second of the read just before revocation.
#[test]
fn unmanaged_expiry_before_the_read_or_during_cleanup() {
    for lifetime in [2, 3, 6] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("jwsd", "EdDSA", true, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.url != GRANT || request.method != "POST" {
                    return response;
                }
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                assert!(
                    body["access_token"]
                        .as_object_mut()
                        .unwrap()
                        .remove("manage")
                        .is_some()
                );
                body["access_token"]["expires_in"] = lifetime.into();
                json_answer(200, &body)
            },
        );
        let reads: Vec<_> = sent
            .iter()
            .filter(|(_, uri, _)| uri == RESOURCE)
            .map(|(_, _, at)| *at)
            .collect();
        assert_eq!(reads.len(), if lifetime == 2 { 1 } else { 2 }, "{sent:?}");
        assert_eq!(reads[0], 1_700_000_001);
        assert!(sent.iter().all(|(_, uri, _)| !uri.contains("/manage")));
        let revocation = report
            .findings
            .iter()
            .find(|f| f.id == "token-revocation")
            .unwrap();
        assert_eq!(revocation.outcome, Outcome::Inconclusive);
        assert_eq!(clock.now(), 1_700_000_005);
        assert!(revocation.detail.contains("no token DELETE"));
        assert_eq!(
            revocation.detail.contains("may remain active"),
            lifetime > 5,
            "{}",
            revocation.detail
        );
        assert_eq!(revocation.detail.contains("expired"), lifetime <= 5);
        assert_eq!(outcome(&report, "token-cleanup"), None);
    }
}

#[test]
fn a_slow_notice_leaves_no_time_for_a_polling_sleep() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let start = clock.now();
    let mut plan = plan("httpsig", "EdDSA", false, false);
    plan.wait = 5;
    let (report, sent) = run_on(
        &clock,
        &server(true, false),
        &plan,
        &|_| clock.0.set(clock.now() + 6),
        live_tokens,
        &untouched,
    );
    // The operator took six seconds. Only the cleanup pause for a fresh
    // proof can advance the clock after the callback returns.
    assert_eq!(clock.now() - start, 7, "unexpected sleep after callback");
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        sent[1],
        (
            "DELETE".into(),
            "https://as.example/continue".into(),
            start + 7
        )
    );
    assert_eq!(
        outcome(&report, "interaction-outcome"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
}

/// A managed token may expire during the pause before cleanup. A 204
/// remains conclusive, but a refusal cannot make an expired token live.
#[test]
fn cleanup_checks_lifetime_after_the_pause() {
    for (lifetime, blocked, confirmed) in [
        (10, false, false),
        (11, false, false),
        (10, true, false),
        (11, true, false),
        (10, false, true),
    ] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let start = clock.now();
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "DELETE" && request.url.contains("/manage/") {
                    return if confirmed {
                        forward()
                    } else {
                        json_answer(400, &serde_json::json!({"error":"invalid_client"}))
                    };
                }
                let response = forward();
                if request.url != GRANT || request.method != "POST" {
                    return response;
                }
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["access_token"]["expires_in"] = lifetime.into();
                body["continue"]["wait"] = 10.into();
                if blocked {
                    body["access_token"]["manage"]["uri"] =
                        "https://elsewhere.example/manage/blocked".into();
                }
                INTERRUPTED.with(|flag| flag.set(true));
                json_answer(200, &body)
            },
        );
        INTERRUPTED.with(|flag| flag.set(false));
        let deletes: Vec<_> = sent
            .iter()
            .filter(|(method, uri, _)| method == "DELETE" && uri.contains("/manage/"))
            .map(|(_, _, at)| *at)
            .collect();
        assert_eq!(deletes.len(), usize::from(!blocked), "{sent:?}");
        assert_eq!(clock.now(), start + 10);
        if !blocked {
            assert_eq!(deletes[0], start + 10);
        }
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "token-cleanup")
            .unwrap();
        assert_eq!(
            finding.outcome,
            if confirmed {
                Outcome::Passed
            } else {
                Outcome::Inconclusive
            }
        );
        assert_eq!(
            finding.detail.contains("may remain active"),
            !confirmed && lifetime > 10,
            "{}",
            finding.detail
        );
        assert_eq!(
            finding.detail.contains("expired"),
            !confirmed && lifetime == 10
        );
        assert_eq!(finding.detail.contains("HTTP 204"), confirmed);
    }
}

/// A delayed response may not extend the session's conservative lifetime.
/// Advance the clock only after the AS has created the access token.
fn check_grant_lifetime(after_poll: bool, transit: u64) {
    const START: u64 = 1_700_000_000;
    const TTL: u64 = 4;
    let clock = Virtual(Cell::new(START));
    let server = server(after_poll, false);
    let issued = Cell::new(None);
    let (report, sent) = run_on(
        &clock,
        &server,
        &plan("jwsd", "EdDSA", true, false),
        &|message| {
            let handle = message.rsplit('/').next().unwrap();
            server.complete_interaction(handle, clock.now()).unwrap();
        },
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method != "POST"
                || request.url
                    != if after_poll {
                        "https://as.example/continue"
                    } else {
                        GRANT
                    }
            {
                return response;
            }
            assert_eq!(response.status, 200);
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert!(
                body["access_token"]
                    .as_object_mut()
                    .unwrap()
                    .remove("manage")
                    .is_some()
            );
            body["access_token"]["expires_in"] = TTL.into();
            assert_eq!(issued.replace(Some(clock.now())), None);
            clock.pause(clock.now() + transit);
            json_answer(200, &body)
        },
    );
    let origin = issued.get().unwrap();
    let deadline = origin + TTL;
    let reads: Vec<_> = sent
        .iter()
        .filter(|(method, uri, _)| method == "GET" && uri == RESOURCE)
        .map(|(_, _, at)| *at)
        .collect();
    let finding = |id: &str| report.findings.iter().find(|f| f.id == id).unwrap();
    assert_eq!(finding("token-issued").outcome, Outcome::Passed);
    assert_eq!(finding("resource-access").outcome, Outcome::Passed);
    assert!(sent.iter().all(|(_, uri, _)| !uri.contains("/manage")));
    assert_eq!(reads[0], origin + transit + 1);
    // The continuation pause goes beyond the four seconds since receipt.
    assert!(clock.now() >= origin + transit + TTL);
    let detail = finding("token-revocation").detail;
    assert!(
        detail.contains("expired") && !detail.contains("may remain active"),
        "{detail}"
    );
    if transit == 0 {
        assert_eq!(reads, [origin + 1, origin + 2]);
        assert_eq!(
            finding("resource-access-before-revocation").outcome,
            Outcome::Passed
        );
    } else {
        assert_eq!(
            reads,
            [origin + transit + 1],
            "the second GET reaches the session deadline at {deadline}"
        );
        let detail = finding("resource-access-before-revocation").detail;
        assert!(
            detail.contains("presentation window") && !detail.contains("answered 2xx"),
            "{detail}"
        );
        assert_eq!(
            finding("resource-access-before-revocation").outcome,
            Outcome::Inconclusive
        );
    }
}

#[test]
fn immediate_grant_lifetime_control() {
    check_grant_lifetime(false, 0);
    check_grant_lifetime(true, 0);
}

#[test]
fn slow_grant_deadline() {
    check_grant_lifetime(false, 2);
}

#[test]
fn slow_poll_deadline() {
    check_grant_lifetime(true, 2);
}

/// A response delayed during rotation cannot move the deadline at which
/// expiration alone could explain a refusal after revocation.
fn check_rotation_lifetime(key: bool, transit: u64) {
    const TTL: u64 = 4;
    let clock = Virtual(Cell::new(1_700_000_000));
    let rotations = Cell::new(0);
    let issued = Cell::new(None);
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, key),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method != "POST" || !request.url.contains("/manage/") {
                return response;
            }
            rotations.set(rotations.get() + 1);
            if rotations.get() != 1 + usize::from(key) {
                return response;
            }
            assert_eq!(response.status, 200);
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert!(body["access_token"]["manage"].is_object());
            body["access_token"]["expires_in"] = TTL.into();
            assert_eq!(issued.replace(Some(clock.now())), None);
            clock.pause(clock.now() + transit);
            json_answer(200, &body)
        },
    );
    let origin = issued.get().unwrap();
    let deadline = origin + TTL;
    let reads: Vec<_> = sent
        .iter()
        .filter(|(method, uri, _)| method == "GET" && uri == RESOURCE)
        .map(|(_, _, at)| *at)
        .collect();
    let revoked = outcome(&report, "revoked-token-refused");
    assert_eq!(outcome(&report, "token-rotation"), Some(Outcome::Passed));
    if key {
        assert_eq!(outcome(&report, "key-rotation"), Some(Outcome::Passed));
    }
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Passed)
    );
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
    if transit == 0 {
        assert_eq!(reads.len(), 3);
        assert_eq!(revoked, Some(Outcome::Passed));
        assert_eq!(report.exit_code(), 0);
    } else {
        assert!(
            reads.iter().all(|at| *at < deadline),
            "the post-revocation GET reaches the session deadline at {deadline}"
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "revoked-token-refused")
            .unwrap();
        assert!(
            finding.detail.contains("presentation window")
                && !finding.detail.contains("resource refused"),
            "{}",
            finding.detail
        );
        assert_eq!(revoked, Some(Outcome::Inconclusive));
        assert_eq!(report.exit_code(), 2);
    }
}

#[test]
fn immediate_rotation_lifetime_control() {
    check_rotation_lifetime(false, 0);
    check_rotation_lifetime(true, 0);
}

#[test]
fn slow_token_rotation_deadline() {
    check_rotation_lifetime(false, 2);
}

#[test]
fn slow_key_rotation_deadline() {
    check_rotation_lifetime(true, 2);
}

/// Timing the outbound request alone is insufficient. A refusal at
/// the deadline may also be explained by expiration.
fn check_after_revocation(
    status: u16,
    reply_delay: u64,
    expected: Outcome,
    detail: &str,
    exit: u8,
) {
    let clock = Virtual(Cell::new(1_700_000_000));
    let start = clock.now();
    let observed = Cell::new(None);
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method == "POST" && request.url.contains("/manage/") {
                assert_eq!(clock.now(), start + 1);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["access_token"]["expires_in"] = 4.into();
                clock.pause(clock.now() + 1);
                return json_answer(200, &body);
            }
            if request.method == "GET" && response.status == 401 {
                clock.pause(clock.now() + reply_delay);
                observed.set(Some(clock.now()));
                return HttpResponse { status, ..response };
            }
            response
        },
    );
    let reads: Vec<_> = sent
        .iter()
        .filter(|(method, uri, _)| method == "GET" && uri == RESOURCE)
        .map(|(_, _, at)| at - start)
        .collect();
    assert_eq!(reads, [1, 3, 4]);
    assert_eq!(observed.get(), Some(start + 4 + reply_delay));
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Passed)
    );
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "revoked-token-refused")
        .unwrap();
    assert_eq!(
        finding.outcome, expected,
        "status {status}, delay {reply_delay}"
    );
    assert!(finding.detail.contains(detail), "{}", finding.detail);
    assert_eq!(report.exit_code(), exit);
}

#[test]
fn refusal_before_expiry_control() {
    for status in [401, 403] {
        check_after_revocation(status, 0, Outcome::Passed, "resource refused", 0);
    }
}

#[test]
fn refusal_at_expiry_is_inconclusive() {
    for status in [401, 403] {
        check_after_revocation(status, 1, Outcome::Inconclusive, "presentation window", 2);
    }
}

#[test]
fn acceptance_after_confirmed_revocation_fails_even_on_a_late_reply() {
    for delay in [0, 1, 2] {
        for status in [200, 299] {
            check_after_revocation(
                status,
                delay,
                Outcome::Failed,
                "2xx after confirmed revocation",
                1,
            );
        }
    }
}

#[test]
fn an_unrelated_status_after_revocation_is_inconclusive() {
    check_after_revocation(
        500,
        0,
        Outcome::Inconclusive,
        "neither acceptance nor refusal",
        2,
    );
}

#[test]
fn a_lost_resource_response_after_revocation_is_inconclusive() {
    let (report, sent) = run_with(
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        |_, live| live.then_some(200),
        &untouched,
    );
    assert_eq!(sent.iter().filter(|(_, u, _)| u == RESOURCE).count(), 3);
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Passed)
    );
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "revoked-token-refused")
        .unwrap();
    assert_eq!(finding.outcome, Outcome::Inconclusive);
    assert!(finding.detail.contains("exchange"), "{}", finding.detail);
    assert_eq!(report.exit_code(), 2);
}

/// Delayed delivery can exhaust the local cutoff before we can use
/// the token. Its management API can still be needed for cleanup.
#[test]
fn a_delayed_grant_retains_its_cleanup_destination() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.url != GRANT {
                return response;
            }
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            body["access_token"]["expires_in"] = 4.into();
            body.as_object_mut().unwrap().remove("continue");
            clock.pause(clock.now() + 4);
            json_answer(200, &body)
        },
    );
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1].0, "DELETE");
    assert!(sent[1].1.contains("/manage/"));
    assert_eq!(sent[1].2, 1_700_000_005);
    assert_eq!(
        outcome(&report, "token-issued"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
    assert_eq!(report.exit_code(), 2);
}

/// A forward wall-clock jump must not suppress cleanup. A backward
/// jump must not extend the window for presenting the token.
#[test]
fn a_clock_step_cannot_extend_reads_or_cancel_cleanup() {
    for step in [-2, 20] {
        let clock = Jumping::by(0);
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", true, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "POST" && request.url.contains("/manage/") {
                    return json_answer(400, &serde_json::json!({"error":"invalid_rotation"}));
                }
                let response = forward();
                if request.url == GRANT {
                    return with_lifetime(response, 4);
                }
                if request.url == RESOURCE {
                    clock.now.set(clock.now().saturating_add_signed(step));
                    if step > 0 {
                        INTERRUPTED.with(|flag| flag.set(true));
                    }
                }
                response
            },
        );
        INTERRUPTED.with(|flag| flag.set(false));
        let reads = sent.iter().filter(|(_, uri, _)| uri == RESOURCE).count();
        assert_eq!(reads, 1, "{sent:?}");
        if step > 0 {
            assert_eq!(
                outcome(&report, "resource-access"),
                Some(Outcome::Inconclusive)
            );
            assert_eq!(outcome(&report, "token-cleanup"), Some(Outcome::Passed));
        } else {
            assert_eq!(
                outcome(&report, "resource-access-before-revocation"),
                Some(Outcome::Inconclusive)
            );
        }
    }
}

/// The token is live on receipt. Its advertised lifetime can end
/// before, exactly at, or after the cleanup pause for grant revocation.
fn check_unmanaged_after_pause(lifetime: u64, wait: u64, delay: u64, warn: bool) {
    for interrupted in [true, false] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let start = clock.now();
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("jwsd", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method == "DELETE" {
                    clock.pause(clock.now() + delay);
                }
                if request.method != "POST" || request.url != GRANT {
                    return response;
                }
                assert_eq!(response.status, 200);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                assert!(
                    body["access_token"]
                        .as_object_mut()
                        .unwrap()
                        .remove("manage")
                        .is_some()
                );
                body["access_token"]["expires_in"] = lifetime.into();
                body["continue"]["wait"] = wait.into();
                INTERRUPTED.with(|flag| flag.set(interrupted));
                json_answer(200, &body)
            },
        );
        INTERRUPTED.with(|flag| flag.set(false));
        assert_eq!(
            outcome(&report, "operator-interrupt"),
            interrupted.then_some(Outcome::Inconclusive)
        );
        assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
        let revocation = report
            .findings
            .iter()
            .find(|f| f.id == "token-revocation")
            .unwrap();
        if interrupted {
            assert_eq!(revocation.outcome, Outcome::Skipped);
        } else {
            assert_eq!(revocation.outcome, Outcome::Inconclusive);
            assert!(revocation.detail.contains("no token DELETE"));
            assert_eq!(
                revocation.detail.contains("may remain active"),
                warn,
                "lifetime {lifetime}, wait {wait}"
            );
            assert_eq!(revocation.detail.contains("expired"), !warn);
        }
        assert_eq!(report.exit_code(), 2);
        assert_eq!(sent[0], ("POST".to_owned(), GRANT.to_owned(), start));
        if wait <= scenario::CLEANUP_WAIT {
            assert_eq!(clock.now(), start + wait + delay);
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert_eq!(
                sent[1],
                (
                    "DELETE".to_owned(),
                    "https://as.example/continue".to_owned(),
                    start + wait
                )
            );
            assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        } else {
            assert_eq!(clock.now(), start);
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(
                outcome(&report, "grant-revocation"),
                Some(Outcome::Inconclusive)
            );
        }
        let cleanup: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.id == "token-cleanup")
            .collect();
        assert_eq!(
            cleanup.len(),
            usize::from(warn && interrupted),
            "lifetime {lifetime}, wait {wait}, sent {sent:?}: {}",
            report.text()
        );
        if warn && interrupted {
            assert_eq!(cleanup[0].outcome, Outcome::Inconclusive);
            assert!(cleanup[0].detail.contains("may remain active"));
            assert!(cleanup[0].detail.contains("no token DELETE"));
        }
    }
}

#[test]
fn unmanaged_expires_during_pause() {
    check_unmanaged_after_pause(5, 10, 0, false);
}

#[test]
fn unmanaged_expires_at_end_of_pause() {
    check_unmanaged_after_pause(10, 10, 0, false);
}

#[test]
fn unmanaged_survives_pause() {
    check_unmanaged_after_pause(11, 10, 0, true);
}

#[test]
fn unmanaged_lifetime_includes_the_final_grant_exchange() {
    check_unmanaged_after_pause(7, 5, 2, false);
    check_unmanaged_after_pause(8, 5, 2, true);
}

#[test]
fn unmanaged_survives_skipped_pause() {
    check_unmanaged_after_pause(5, 11, 0, true);
}

/// The AS commits a rotation, but the client cannot adopt the answer.
/// If the grant DELETE also fails, expiry of the old value proves nothing
/// about the replacement. A definite refusal has no such ambiguity.
#[test]
fn an_uncertain_rotation_survives_expiry_of_the_old_token() {
    for (key, committed, delayed) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (false, true, true),
    ] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let server = server(false, false);
        let value_rotated = Cell::new(false);
        let replacement = RefCell::new(None);
        let (report, sent) = run_on(
            &clock,
            &server,
            &plan("httpsig", "EdDSA", false, key),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "OPTIONS" {
                    return forward();
                }
                if request.method == "DELETE" {
                    return json_answer(400, &serde_json::json!({"error":"invalid_client"}));
                }
                if request.url == GRANT || (key && !value_rotated.replace(true)) {
                    let mut body: serde_json::Value =
                        serde_json::from_slice(&forward().body).unwrap();
                    body["access_token"]["expires_in"] = 10.into();
                    if request.url == GRANT {
                        body["continue"]["wait"] = 10.into();
                    }
                    return json_answer(200, &body);
                }
                assert!(request.url.contains("/manage/"));
                if !committed {
                    return json_answer(400, &serde_json::json!({"error":"invalid_rotation"}));
                }
                let response = forward();
                assert_eq!(response.status, 200);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                if delayed {
                    clock.pause(clock.now() + 10);
                }
                replacement.replace(Some(
                    body["access_token"]["value"].as_str().unwrap().to_string(),
                ));
                assert!(
                    body["access_token"]
                        .as_object_mut()
                        .unwrap()
                        .remove("manage")
                        .is_some()
                );
                json_answer(200, &body)
            },
        );
        assert_eq!(clock.now(), 1_700_000_010 + u64::from(delayed));
        assert_eq!(
            sent.iter().filter(|(m, _, _)| m == "DELETE").count(),
            if delayed { 2 } else { 3 }
        );
        assert_eq!(
            outcome(&report, "grant-revocation"),
            Some(Outcome::Inconclusive)
        );
        let step = if key {
            "key-rotation"
        } else {
            "token-rotation"
        };
        let expected = if committed {
            Outcome::Failed
        } else {
            Outcome::Inconclusive
        };
        assert_eq!(outcome(&report, step), Some(expected));
        if let Some(value) = replacement.into_inner() {
            assert!(
                server
                    .storage()
                    .lookup(GrantSelector::AccessToken(&value))
                    .unwrap()
                    .is_some()
            );
            assert!(!report.text().contains(&value));
        } else {
            assert!(!committed);
        }
        let warning = report
            .findings
            .iter()
            .any(|f| f.detail.contains("replacement") && f.detail.contains("may remain active"));
        assert_eq!(warning, committed, "{}", report.text());
    }
}

/// A clock rollback can prevent retries. A refused retry can itself
/// consume the remaining lifetime. Check the warning at the decision.
#[test]
fn cleanup_uses_elapsed_lifetime_even_when_a_retry_is_impossible_or_slow() {
    for rollback in [true, false] {
        let elapsed = if rollback { 5 } else { 7 };
        for ttl in [elapsed, elapsed + 1] {
            let clock = Jumping::by(if rollback { -20 } else { 0 });
            let attempts = Cell::new(0);
            let (report, _) = run_on(
                &clock,
                &server(false, false),
                &plan("httpsig", "EdDSA", false, false),
                &|_| {},
                live_tokens,
                &|request, forward| {
                    if request.url.contains("/manage/") {
                        if request.method == "POST" {
                            return with_lifetime(forward(), ttl);
                        }
                        attempts.set(attempts.get() + 1);
                        if attempts.get() == 2 {
                            clock.pause(clock.now() + 2);
                        }
                        return json_answer(400, &serde_json::json!({"error":"invalid_client"}));
                    }
                    forward()
                },
            );
            assert_eq!(outcome(&report, "token-rotation"), Some(Outcome::Passed));
            assert_eq!(attempts.get(), if rollback { 1 } else { 2 });
            assert_eq!(clock.elapsed(), elapsed);
            let cleanup = report
                .findings
                .iter()
                .find(|f| f.id == "token-cleanup")
                .unwrap();
            assert_eq!(cleanup.outcome, Outcome::Inconclusive);
            assert_eq!(
                cleanup.detail.contains("expired"),
                ttl == elapsed,
                "{}",
                cleanup.detail
            );
            assert_eq!(
                cleanup.detail.contains("may remain active"),
                ttl > elapsed,
                "{}",
                cleanup.detail
            );
        }
    }
}

#[test]
fn a_late_success_cannot_establish_acceptance_before_revocation() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let calls = Cell::new(0);
    let (report, _) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method == "POST" && request.url.contains("/manage/") {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["access_token"]["expires_in"] = 2.into();
                return json_answer(200, &body);
            }
            if request.url == RESOURCE {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    assert_eq!(response.status, 200);
                    clock.pause(clock.now() + 1);
                }
            }
            response
        },
    );
    assert_eq!(calls.get(), 2);
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(
        outcome(&report, "revoked-token-refused"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn the_final_grant_exchange_counts_toward_the_token_lifetime() {
    for lifetime in [7, 8] {
        let clock = Virtual(Cell::new(1_700_000_000));
        let (report, sent) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.url.contains("/manage/") {
                    if request.method == "POST" {
                        return with_lifetime(forward(), lifetime);
                    }
                    return json_answer(400, &serde_json::json!({"error":"invalid_client"}));
                }
                let response = forward();
                if request.method == "DELETE" {
                    assert_eq!(clock.now(), 1_700_000_005);
                    clock.pause(clock.now() + 2);
                }
                response
            },
        );
        assert_eq!(clock.now(), 1_700_000_007);
        assert_eq!(sent.iter().filter(|(m, _, _)| m == "DELETE").count(), 3);
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        let cleanup = report
            .findings
            .iter()
            .find(|f| f.id == "token-cleanup")
            .unwrap();
        assert_eq!(cleanup.outcome, Outcome::Inconclusive);
        assert_eq!(
            cleanup.detail.contains("expired"),
            lifetime == 7,
            "{}",
            cleanup.detail
        );
        assert_eq!(cleanup.detail.contains("may remain active"), lifetime == 8);
    }
}

/// The client cannot tell whether the initial POST reached the AS.
#[test]
fn a_lost_grant_reply_calls_for_checking_issued_tokens() {
    struct LostGrant {
        server: Server,
        sent: Cell<bool>,
        issued: RefCell<Option<String>>,
    }

    impl HttpTransport for LostGrant {
        type Error = &'static str;

        fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
            assert!(!self.sent.replace(true), "unexpected follow-up request");
            assert_eq!(request.method, "POST");
            assert_eq!(request.url, GRANT);
            let response = self.server.handle(&request, 1_700_000_000);
            assert_eq!(response.status, 200);
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            let value = body["access_token"]["value"].as_str().unwrap();
            self.issued.replace(Some(value.to_owned()));
            Err("lost grant reply")
        }
    }

    let transport = LostGrant {
        server: server(false, false),
        sent: Cell::new(false),
        issued: RefCell::new(None),
    };
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    let report = scenario::lifecycle(
        &transport,
        &Admit(&admitted),
        &Virtual(Cell::new(1_700_000_000)),
        &|_| panic!("unexpected interaction"),
        &plan("httpsig", "EdDSA", false, false),
        false,
    );
    assert_eq!(outcome(&report, "grant-revocation"), None);
    let value = transport.issued.into_inner().unwrap();
    assert!(
        transport
            .server
            .storage()
            .lookup(GrantSelector::AccessToken(&value))
            .unwrap()
            .is_some()
    );
    assert!(!report.text().contains(&value));
    assert_eq!(report.exit_code(), 2);
    let grant = report
        .findings
        .iter()
        .find(|f| f.id == "grant-request")
        .unwrap();
    assert_eq!(grant.outcome, Outcome::Inconclusive);
    assert!(
        grant
            .detail
            .contains("Check the grant status at the AS, including any issued tokens"),
        "{}",
        grant.detail
    );
}

/// Lose the reply only after the AS replaces the token. The last token
/// the client accepted expires before the error reaches it.
fn check_lost_rotation_reply(key: bool, truncated: bool) {
    struct LostReply<'a> {
        server: &'a Server,
        clock: &'a Virtual,
        admitted: &'a Admitted,
        key: bool,
        truncated: bool,
        replacement: RefCell<Option<String>>,
    }

    impl HttpTransport for LostReply<'_> {
        type Error = &'static str;

        fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
            assert!(self.admitted.permits(&request.method, &request.url));
            if request.method == "DELETE" {
                return Ok(json_answer(
                    400,
                    &serde_json::json!({"error":"invalid_client"}),
                ));
            }
            let mut response = self.server.handle(&request, self.clock.now());
            assert_eq!(response.status, 200);
            if request.method == "OPTIONS" {
                return Ok(response);
            }
            assert_eq!(request.method, "POST");
            if request.url == GRANT || (self.key && request.body.is_none()) {
                return Ok(with_lifetime(response, 1));
            }
            assert!(request.url.contains("/manage/"));
            assert_eq!(request.body.is_some(), self.key);
            assert!(response.has_json_content_type());
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            let value = body["access_token"]["value"].as_str().unwrap();
            assert!(self.replacement.replace(Some(value.to_owned())).is_none());
            self.clock.pause(self.clock.now() + 1);
            if self.truncated {
                assert_eq!(response.body.pop(), Some(b'}'));
                Ok(response)
            } else {
                Err("lost rotation reply")
            }
        }
    }

    let clock = Virtual(Cell::new(1_700_000_000));
    let admitted = Admitted::new(GRANT, false).unwrap();
    admitted.allow("POST", GRANT);
    admitted.allow("OPTIONS", GRANT);
    let server = server(false, false);
    let transport = LostReply {
        server: &server,
        clock: &clock,
        admitted: &admitted,
        key,
        truncated,
        replacement: RefCell::new(None),
    };
    let report = scenario::lifecycle(
        &transport,
        &Admit(&admitted),
        &clock,
        &|_| {},
        &plan("httpsig", "EdDSA", false, key),
        false,
    );
    let value = transport.replacement.into_inner().unwrap();
    assert!(
        server
            .storage()
            .lookup(GrantSelector::AccessToken(&value))
            .unwrap()
            .is_some()
    );
    assert!(!report.text().contains(&value));
    let step = if key {
        "key-rotation"
    } else {
        "token-rotation"
    };
    let finding = report.findings.iter().find(|f| f.id == step).unwrap();
    assert_eq!(
        finding.outcome,
        if truncated {
            Outcome::Failed
        } else {
            Outcome::Inconclusive
        }
    );
    assert!(
        finding.detail.contains("replacement") && finding.detail.contains("may remain active"),
        "{}",
        finding.detail
    );
}

#[test]
fn lost_value_rotation_reply() {
    check_lost_rotation_reply(false, false);
}

#[test]
fn lost_key_rotation_reply() {
    check_lost_rotation_reply(true, false);
}

#[test]
fn truncated_value_rotation_reply() {
    check_lost_rotation_reply(false, true);
}

#[test]
fn truncated_key_rotation_reply() {
    check_lost_rotation_reply(true, true);
}

/// As with SystemClock, sleep_for waits a relative duration, including when
/// called partway through a wall second. Advancing this clock never blocks.
struct FractionClock(Cell<u64>);
impl Clock for FractionClock {
    fn precise_elapsed_time(&self) -> bool {
        true
    }
    fn now(&self) -> u64 {
        1_700_000_000 + self.0.get() / 1000
    }

    fn elapsed(&self) -> u64 {
        self.0.get() / 1000
    }

    fn elapsed_duration(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.0.get())
    }

    fn interrupted(&self) -> bool {
        INTERRUPTED.with(Cell::get)
    }

    fn sleep_until(&self, at: u64) -> bool {
        self.sleep_for(at.saturating_sub(self.now()))
    }

    fn sleep_for(&self, seconds: u64) -> bool {
        self.0.set(self.0.get() + 1000 * seconds);
        true
    }

    fn sleep_duration(&self, delay: std::time::Duration) -> bool {
        self.0
            .set(self.0.get() + u64::try_from(delay.as_millis()).unwrap());
        true
    }

    fn pause(&self, at: u64) {
        self.sleep_until(at);
    }
}

#[test]
fn polling_credits_the_time_spent_showing_an_offer() {
    for (notice, budget, expected) in [
        (4250, 5, Some(5000)),
        (4000, 5, Some(5000)),
        (4250, 10, Some(5000)),
        (5000, 5, Some(5000)),
        (5050, 5, Some(5050)),
        (5051, 5, None),
        (6000, 5, None),
        (6000, 10, Some(6000)),
    ] {
        let clock = FractionClock(Cell::new(0));
        let server = server(true, false);
        let mut plan = plan("httpsig", "EdDSA", false, false);
        plan.wait = budget;
        let poll_ms = Cell::new(None);
        let (report, _) = run_on(
            &clock,
            &server,
            &plan,
            &|message| {
                clock.0.set(notice);
                server
                    .complete_interaction(message.rsplit('/').next().unwrap(), clock.now())
                    .unwrap();
            },
            live_tokens,
            &|request, forward| {
                if request.method == "POST" && request.url == "https://as.example/continue" {
                    assert_eq!(poll_ms.replace(Some(clock.0.get())), None);
                }
                forward()
            },
        );
        assert_eq!(poll_ms.get(), expected, "notice {notice}, budget {budget}");
        if expected.is_none() {
            let interaction = report
                .findings
                .iter()
                .find(|f| f.id == "interaction-outcome")
                .unwrap();
            assert_eq!(interaction.outcome, Outcome::Inconclusive);
            assert!(
                interaction.detail.contains("time spent showing")
                    && interaction.detail.contains("no poll"),
                "{}",
                interaction.detail
            );
        }
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        assert_eq!(
            report.exit_code(),
            if expected.is_some() { 0 } else { 2 },
            "{}",
            report.text()
        );
    }
}

#[test]
fn an_interrupt_during_the_notice_stops_even_an_immediately_due_poll() {
    let clock = Virtual(Cell::new(1_700_000_000));
    let (report, sent) = run_on(
        &clock,
        &server(true, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| {
            clock.pause(clock.now() + 5);
            INTERRUPTED.with(|flag| flag.set(true));
        },
        live_tokens,
        &untouched,
    );
    INTERRUPTED.with(|flag| flag.set(false));
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1].0, "DELETE");
    assert_eq!(
        outcome(&report, "operator-interrupt"),
        Some(Outcome::Inconclusive)
    );
}

#[test]
fn whole_second_clocks_round_a_partial_wait_up() {
    let clock = Virtual(Cell::new(0));
    assert!(clock.sleep_duration(std::time::Duration::from_millis(750)));
    assert_eq!(clock.now(), 1);
}

#[test]
fn the_resource_wait_is_bounded_even_if_wall_time_changes_while_arming_it() {
    for rollback in [0, 20] {
        let clock = Jumping::by(0);
        clock.before_timer.set(rollback);
        let rotation = Cell::new(None);
        let (report, _) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", true, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "POST" && request.url.contains("/manage/") {
                    rotation.set(Some(clock.elapsed()));
                }
                forward()
            },
        );
        assert_eq!(rotation.get(), Some(1), "rollback {rollback}");
        let expected = if rollback == 0 {
            Outcome::Passed
        } else {
            Outcome::Inconclusive
        };
        assert_eq!(outcome(&report, "resource-access"), Some(expected));
        assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
        // A 20-second step also exceeds the separate grant cleanup budget.
        assert_eq!(outcome(&report, "grant-revocation"), Some(expected));
    }
}

#[test]
fn a_resource_proof_can_wait_at_most_five_seconds_for_a_fresh_timestamp() {
    for (rollback, expected) in [(4, Outcome::Passed), (5, Outcome::Inconclusive)] {
        let clock = Jumping::by(0);
        let first = Cell::new(true);
        let (report, _) = run_on(
            &clock,
            &server(false, false),
            &plan("httpsig", "EdDSA", true, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.url == RESOURCE && first.replace(false) {
                    clock.now.set(clock.now() - rollback);
                }
                response
            },
        );
        assert_eq!(outcome(&report, "resource-access"), Some(Outcome::Passed));
        assert_eq!(
            outcome(&report, "resource-access-before-revocation"),
            Some(expected),
            "rollback {rollback}"
        );
    }
}

/// The resource fixture checks liveness alone. A 2xx there cannot tell us
/// which key, if any, the client can use to present the token.
#[test]
fn resource_reads_and_management_use_the_keys_available_to_the_session() {
    for (bearer, requested, rotate) in [
        (true, true, true),
        (true, false, true),
        (false, true, true),
        (true, true, false),
        (false, true, false),
        (true, false, false),
        (false, false, false),
    ] {
        let (report, sent) = run_with(
            &server(false, false),
            &plan("httpsig", "EdDSA", requested, rotate),
            &|_| {},
            live_tokens,
            &|request, forward| {
                let response = forward();
                if request.method != "POST"
                    || (request.url != GRANT && !request.url.contains("/manage/"))
                {
                    return response;
                }
                assert_eq!(response.status, 200);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                if bearer {
                    body["access_token"]["flags"] = serde_json::json!(["bearer"]);
                } else {
                    body["access_token"]["key"] = "unresolved-resource-key".into();
                }
                json_answer(200, &body)
            },
        );
        assert_eq!(outcome(&report, "token-issued"), Some(Outcome::Passed));
        assert!(
            !sent.iter().any(|(m, _, _)| m == "GET"),
            "unexpected GET {sent:?}"
        );
        let expected = if requested {
            Outcome::Inconclusive
        } else {
            Outcome::Skipped
        };
        for id in ["resource-access", "resource-access-before-revocation"] {
            let finding = report.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(finding.outcome, expected);
            assert_eq!(finding.detail.contains("presentation key"), requested);
        }
        check_management_without_presentation_key(&report, &sent, bearer, rotate, expected);
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
        assert_eq!(
            report.exit_code(),
            if requested || rotate || !bearer { 2 } else { 0 }
        );
    }
}

fn check_management_without_presentation_key(
    report: &gnap_conformance::cli::Report,
    sent: &[(String, String, u64)],
    bearer: bool,
    rotate: bool,
    expected: Outcome,
) {
    let rotation = report
        .findings
        .iter()
        .find(|f| f.id == "key-rotation")
        .unwrap();
    if rotate {
        assert_eq!(rotation.outcome, Outcome::Inconclusive);
        assert!(
            rotation.detail.contains("no key rotation request")
                && rotation.detail.contains("presentation key"),
            "{}",
            rotation.detail
        );
    } else {
        assert_eq!(rotation.outcome, Outcome::Skipped);
    }
    let posts = sent
        .iter()
        .filter(|(m, u, _)| m == "POST" && u.contains("/manage/"))
        .count();
    assert_eq!(posts, usize::from(bearer));
    if bearer {
        assert_eq!(outcome(report, "token-rotation"), Some(Outcome::Passed));
        assert_eq!(outcome(report, "token-revocation"), Some(Outcome::Passed));
        let last = report
            .findings
            .iter()
            .find(|f| f.id == "revoked-token-refused")
            .unwrap();
        assert_eq!(last.outcome, expected);
        assert_eq!(
            last.detail.contains("presentation key"),
            expected == Outcome::Inconclusive,
            "{}",
            last.detail
        );
        assert!(
            sent.iter()
                .any(|(m, u, _)| m == "DELETE" && u.contains("/manage/"))
        );
    } else {
        assert!(
            sent.iter().all(|(_, u, _)| !u.contains("/manage/")),
            "unexpected management call {sent:?}"
        );
        assert_eq!(
            outcome(report, "token-rotation"),
            Some(Outcome::Inconclusive)
        );
        assert_eq!(
            outcome(report, "token-revocation"),
            Some(Outcome::Inconclusive)
        );
        assert_eq!(
            outcome(report, "revoked-token-refused"),
            Some(Outcome::Skipped)
        );
        let cleanup = report
            .findings
            .iter()
            .find(|f| f.id == "token-cleanup")
            .unwrap();
        assert!(cleanup.detail.contains("may remain active"));
        assert!(
            !report
                .text()
                .contains("replacement token may remain active")
        );
    }
}

/// A legacy clock that rounds its readings down but waits full seconds.
/// A 200 ms notice crossing a second boundary must never earn a full second.
#[test]
fn a_whole_second_clock_cannot_shorten_a_poll_by_rounding() {
    struct Coarse(Cell<u64>);
    impl Clock for Coarse {
        fn now(&self) -> u64 {
            1_700_000_000 + self.elapsed()
        }
        fn elapsed(&self) -> u64 {
            self.0.get() / 1000
        }
        fn interrupted(&self) -> bool {
            false
        }
        fn sleep_for(&self, seconds: u64) -> bool {
            self.0.set(self.0.get() + 1000 * seconds);
            true
        }
        fn sleep_until(&self, at: u64) -> bool {
            self.sleep_for(at.saturating_sub(self.now()))
        }
        fn pause(&self, at: u64) {
            self.sleep_until(at);
        }
    }
    let clock = Coarse(Cell::new(900));
    let server = server(true, false);
    let at = Cell::new(None);
    let (report, _) = run_on(
        &clock,
        &server,
        &plan("httpsig", "EdDSA", false, false),
        &|message| {
            clock.0.set(1100);
            server
                .complete_interaction(message.rsplit('/').next().unwrap(), clock.now())
                .unwrap();
        },
        live_tokens,
        &|request, forward| {
            if request.method == "POST" && request.url.contains("/continue") {
                at.set(Some(clock.0.get()));
            }
            forward()
        },
    );
    assert_eq!(
        at.get(),
        Some(6100),
        "the clock must wait five full seconds"
    );
    assert_eq!(report.exit_code(), 0, "{}", report.text());
}

#[test]
fn subject_alone_cannot_decide_the_requested_token_lifecycle() {
    for pending in [false, true] {
        let (report, sent) = run_with(
            &server(pending, false),
            &plan("httpsig", "EdDSA", true, false),
            &|_| {},
            live_tokens,
            &|request, forward| {
                if request.method == "POST"
                    && request.url
                        == if pending {
                            "https://as.example/continue"
                        } else {
                            GRANT
                        }
                {
                    return json_answer(
                        200,
                        &serde_json::json!({"subject": {"sub_ids": [{"format": "opaque", "id": "test-subject"}]}}),
                    );
                }
                forward()
            },
        );
        assert_eq!(sent.len(), if pending { 2 } else { 1 });
        let grant = report
            .findings
            .iter()
            .find(|f| f.id == "grant-request")
            .unwrap();
        assert_eq!(grant.outcome, Outcome::Passed);
        assert_eq!(
            outcome(&report, "token-issued"),
            Some(Outcome::Inconclusive)
        );
        assert!(
            grant
                .detail
                .contains(if pending { "pending" } else { "approved" })
        );
        assert_eq!(outcome(&report, "resource-access"), Some(Outcome::Skipped));
        assert_eq!(report.exit_code(), 2);
    }
}

/// A wait arms a single clock change just after the pre-signing reading.
/// No other operation advances monotonic time between that check and send.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadEvent {
    Wait,
    Signing,
    Expiry,
    Delete,
}

struct ReadClock {
    time: Virtual,
    event: ReadEvent,
    armed: Cell<bool>,
    interrupted: Cell<bool>,
}

impl Clock for ReadClock {
    fn now(&self) -> u64 {
        self.time.now()
    }
    fn elapsed(&self) -> u64 {
        self.time.elapsed()
    }
    fn elapsed_duration(&self) -> std::time::Duration {
        let before = self.elapsed();
        if self.armed.replace(false) {
            match self.event {
                ReadEvent::Expiry => self.time.pause(before + 1),
                ReadEvent::Signing => self.interrupted.set(true),
                _ => {}
            }
        }
        std::time::Duration::from_secs(before)
    }
    fn interrupted(&self) -> bool {
        self.interrupted.get()
    }
    fn sleep_until(&self, at: u64) -> bool {
        assert!(!self.interrupted(), "unexpected wait after interruption");
        if self.event == ReadEvent::Wait {
            self.interrupted.set(true);
            return false;
        }
        self.time.pause(at);
        self.armed.set(true);
        true
    }
    fn pause(&self, at: u64) {
        self.time.pause(at);
    }
}

fn check_stopped_read(event: ReadEvent) {
    let clock = ReadClock {
        time: Virtual(Cell::new(1_700_000_000)),
        event,
        armed: Cell::new(false),
        interrupted: Cell::new(false),
    };
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if event == ReadEvent::Delete
                && request.method == "DELETE"
                && request.url.contains("/manage/")
            {
                assert_eq!(response.status, 204);
                clock.interrupted.set(true);
            }
            if matches!(event, ReadEvent::Expiry | ReadEvent::Signing) && request.method == "POST" {
                assert_eq!(response.status, 200);
                return with_lifetime(response, 2);
            }
            response
        },
    );
    let after = event == ReadEvent::Delete;
    let reads = sent.iter().filter(|(m, _, _)| m == "GET").count();
    assert_eq!(
        reads,
        if after { 2 } else { 0 },
        "unexpected resource send {sent:?}"
    );
    let id = if after {
        "revoked-token-refused"
    } else {
        "resource-access"
    };
    let finding = report.findings.iter().find(|f| f.id == id).unwrap();
    assert_eq!(finding.outcome, Outcome::Inconclusive);
    if event == ReadEvent::Expiry {
        assert!(
            finding.detail.contains("presentation window"),
            "{}",
            finding.detail
        );
        assert_eq!(outcome(&report, "operator-interrupt"), None);
    } else {
        assert!(
            finding.detail.contains("operator interrupted")
                && finding.detail.contains("before sending"),
            "{}",
            finding.detail
        );
        assert_eq!(
            outcome(&report, "operator-interrupt"),
            Some(Outcome::Inconclusive)
        );
    }
    if after {
        assert_eq!(
            outcome(&report, "resource-access-before-revocation"),
            Some(Outcome::Passed)
        );
        assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    }
    assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn an_interrupted_proof_wait_is_not_an_exchange_failure() {
    check_stopped_read(ReadEvent::Wait);
}

#[test]
fn an_interrupt_during_signing_prevents_the_get() {
    check_stopped_read(ReadEvent::Signing);
}

#[test]
fn an_interrupt_on_the_delete_answer_stops_the_last_read() {
    check_stopped_read(ReadEvent::Delete);
}

#[test]
fn expiry_during_signing_prevents_the_get() {
    check_stopped_read(ReadEvent::Expiry);
}

/// Check the declared key IDs on the wire. The resource fixture itself
/// checks liveness and does not verify signatures.
#[test]
fn the_resource_reads_follow_the_rotated_key() {
    let ids = RefCell::new(Vec::new());
    let (report, _) = run_with(
        &server(false, false),
        &plan("httpsig", "EdDSA", true, true),
        &|_| {},
        live_tokens,
        &|request, forward| {
            if (request.method == "POST" && request.url == GRANT)
                || (request.method == "GET" && request.url == RESOURCE)
            {
                let id = request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("signature-input"))
                    .and_then(|(_, value)| value.split_once(";keyid=\""))
                    .and_then(|(_, rest)| rest.split_once('"'))
                    .unwrap()
                    .0;
                ids.borrow_mut().push(id.to_owned());
            }
            forward()
        },
    );
    assert_eq!(outcome(&report, "key-rotation"), Some(Outcome::Passed));
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    let ids = ids.into_inner();
    let [grant, first, before, after] = ids.as_slice() else {
        panic!("expected a grant and three GETs");
    };
    assert_eq!(first, grant);
    assert_eq!(before, &format!("{grant}-next"), "read after key rotation");
    assert_eq!(after, before);
    assert_eq!(report.exit_code(), 0);
}

/// Even a 2xx is undecidable without a successful read of the same
/// token and key immediately before revocation.
#[test]
fn a_success_after_revocation_requires_prior_acceptance() {
    let (report, sent) = run_with(
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        |_, live| Some(if live { 401 } else { 200 }),
        &untouched,
    );
    assert_eq!(
        sent.iter()
            .filter(|(m, u, _)| m == "GET" && u == RESOURCE)
            .count(),
        3
    );
    assert_eq!(
        outcome(&report, "resource-access-before-revocation"),
        Some(Outcome::Inconclusive)
    );
    assert_eq!(outcome(&report, "token-revocation"), Some(Outcome::Passed));
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "revoked-token-refused")
        .unwrap();
    assert_eq!(
        finding.outcome,
        Outcome::Inconclusive,
        "missing prior acceptance"
    );
    assert!(finding.detail.contains("prior acceptance"));
    assert_eq!(report.exit_code(), 2);
}

/// An explicit GNAP error is an answer even without a continuation.
#[test]
fn an_initial_refusal_does_not_fail_the_client_profile() {
    let notices = Cell::new(0);
    for code in ["invalid_client", "user_denied"] {
        let (report, sent) = run_with(
            &server(false, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| notices.set(notices.get() + 1),
            live_tokens,
            &|request, forward| {
                if request.method == "POST" && request.url == GRANT {
                    return json_answer(200, &serde_json::json!({"error":code}));
                }
                forward()
            },
        );
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "POST");
        assert_eq!(sent[0].1, GRANT);
        assert_eq!(notices.get(), 0);
        let grant = report
            .findings
            .iter()
            .find(|f| f.id == "grant-request")
            .unwrap();
        assert_eq!(grant.outcome, Outcome::Inconclusive);
        assert!(grant.detail.contains("GNAP error"));
        assert_eq!(outcome(&report, "interaction-outcome"), None);
        assert_eq!(outcome(&report, "grant-revocation"), None);
        assert_eq!(report.exit_code(), 2);
    }
}

/// A response with no usable next step fails the client profile. Only a
/// failure after polling leaves a previous continuation for cleanup.
#[test]
fn no_pending_claim_without_a_continuation() {
    for after_poll in [false, true] {
        for body in [
            serde_json::json!({}),
            serde_json::json!({"instance_id":"example"}),
            serde_json::json!({"extension":true}),
            // This scenario offers a redirect start without a callback.
            serde_json::json!({
                "interact":{"redirect":"https://as.example/interaction","finish":"unrequested"},
                "continue":{"uri":"https://as.example/continue","access_token":{"value":"unused"},"wait":0}
            }),
        ] {
            let notices = Cell::new(0);
            let (report, sent) = run_with(
                &server(after_poll, false),
                &plan("httpsig", "EdDSA", false, false),
                &|_| notices.set(notices.get() + 1),
                live_tokens,
                &|request, forward| {
                    if request.method == "POST"
                        && request.url
                            == if after_poll {
                                "https://as.example/continue"
                            } else {
                                GRANT
                            }
                    {
                        return json_answer(200, &body);
                    }
                    forward()
                },
            );
            let finding = |id| report.findings.iter().find(|f| f.id == id).unwrap();
            let grant = finding("grant-request");
            if after_poll {
                assert_eq!(grant.outcome, Outcome::Passed);
                assert!(grant.detail.contains("pending"));
            } else {
                assert_eq!(grant.outcome, Outcome::Failed, "{body}");
                assert!(grant.detail.contains("client rejected the grant response"));
                assert!(grant.detail.contains("Check the grant status at the AS"));
                assert!(!grant.detail.contains("pending"));
            }
            assert_eq!(notices.get(), usize::from(after_poll));
            if after_poll {
                let interaction = finding("interaction-outcome");
                assert_eq!(interaction.outcome, Outcome::Failed);
                assert!(interaction.detail.contains("refused by the client"));
                assert_eq!(sent.len(), 3);
                assert_eq!(sent[2].0, "DELETE");
                assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
            } else {
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0, "POST");
                assert_eq!(sent[0].1, GRANT);
                assert_eq!(outcome(&report, "interaction-outcome"), None);
                assert_eq!(outcome(&report, "grant-revocation"), None);
                for id in [
                    "token-issued",
                    "resource-access",
                    "token-rotation",
                    "key-rotation",
                    "resource-access-before-revocation",
                    "token-revocation",
                    "revoked-token-refused",
                ] {
                    assert_eq!(outcome(&report, id), Some(Outcome::Skipped), "{id}");
                }
            }
            assert_eq!(report.exit_code(), 1);
        }
    }
}

/// Whole-second readings with precise control of interruption and absolute wakes.
struct Rounded {
    ms: Cell<u64>,
    wall_offset: u64,
    pauses: Cell<u64>,
    stop_ms: u64,
}
impl Clock for Rounded {
    fn now(&self) -> u64 {
        1_700_000_000 + (self.ms.get() + self.wall_offset) / 1000
    }
    fn elapsed(&self) -> u64 {
        self.ms.get() / 1000
    }
    fn interrupted(&self) -> bool {
        self.ms.get() >= self.stop_ms
    }
    fn sleep_until(&self, _: u64) -> bool {
        self.ms.set(self.stop_ms);
        false
    }
    fn pause(&self, at: u64) {
        self.pauses.set(self.pauses.get() + 1);
        self.ms.set(
            self.ms
                .get()
                .max(((at - 1_700_000_000) * 1000).saturating_sub(self.wall_offset)),
        );
    }
}

/// Receipt at 900 ms and interruption at 1,100 ms straddle a second
/// boundary, but only 200 ms of the advertised lifetime have elapsed.
fn check_rounded_cleanup(managed: bool, stop_ms: u64, lifetime: u64, live: bool) {
    let clock = Rounded {
        ms: Cell::new(900),
        pauses: Cell::new(0),
        wall_offset: 0,
        stop_ms,
    };
    let (report, sent) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", true, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.url != GRANT {
                return response;
            }
            assert_eq!(response.status, 200);
            let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            body.as_object_mut().unwrap().remove("continue");
            body["access_token"]["expires_in"] = lifetime.into();
            if !managed {
                assert!(
                    body["access_token"]
                        .as_object_mut()
                        .unwrap()
                        .remove("manage")
                        .is_some()
                );
            }
            json_answer(200, &body)
        },
    );
    assert_eq!(
        outcome(&report, "operator-interrupt"),
        (lifetime != 0).then_some(Outcome::Inconclusive),
        "{}",
        report.text()
    );
    assert!(sent.iter().all(|(m, _, _)| m != "GET"));
    assert_eq!(
        sent.iter()
            .filter(|(method, uri, _)| method == "DELETE" && uri.contains("/manage/"))
            .count(),
        usize::from(managed && live),
        "missing or unexpected management DELETE: {sent:?}"
    );
    assert_eq!(
        outcome(&report, "token-cleanup"),
        match (managed, live) {
            (true, true) => Some(Outcome::Passed),
            (false, true) => Some(Outcome::Inconclusive),
            (_, false) => None,
        },
        "unexpected token cleanup: {}",
        report.text()
    );
}

#[test]
fn rounded_cleanup_managed() {
    check_rounded_cleanup(true, 1100, 1, true);
}

#[test]
fn rounded_cleanup_unmanaged() {
    check_rounded_cleanup(false, 1100, 1, true);
}

#[test]
fn rounded_cleanup_expired() {
    for managed in [false, true] {
        check_rounded_cleanup(managed, 2100, 1, false);
        check_rounded_cleanup(managed, 1100, 0, false);
    }
}

#[test]
fn rounded_cleanup_grant() {
    check_rounded_grant(5, 0, Some(6000));
    check_rounded_grant(
        scenario::CLEANUP_WAIT - 1,
        0,
        Some(1000 * scenario::CLEANUP_WAIT),
    );
}

#[test]
fn rounded_cleanup_grant_cap() {
    check_rounded_grant(scenario::CLEANUP_WAIT, 0, None);
}

#[test]
fn rounded_cleanup_grant_zero() {
    check_rounded_grant(0, 0, Some(1000));
    // A fresh signing second suffices even before the next elapsed tick.
    check_rounded_grant(0, 50, Some(950));
}

fn check_rounded_grant(wait: u64, wall_offset: u64, expected: Option<u64>) {
    let clock = Rounded {
        ms: Cell::new(900),
        pauses: Cell::new(0),
        wall_offset,
        stop_ms: u64::MAX,
    };
    let deleted = Cell::new(None);
    let (report, _) = run_on(
        &clock,
        &server(false, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| {},
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.method == "DELETE" && request.url.contains("/continue") {
                assert!(deleted.replace(Some(clock.ms.get())).is_none());
                // The fixture AS still enforces its original five-second wait.
                if wait == 0 {
                    return HttpResponse {
                        status: 204,
                        headers: vec![],
                        body: vec![],
                    };
                }
            }
            if request.url == GRANT {
                assert_eq!(response.status, 200);
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["continue"]["wait"] = wait.into();
                return json_answer(200, &body);
            }
            response
        },
    );
    assert_eq!(deleted.get(), expected, "wrong grant DELETE time");
    if expected.is_none() {
        assert_eq!(
            clock.pauses.get(),
            0,
            "paused for an unconfirmable grant wait"
        );
        check_uncertain_wait(&report);
    }
    assert!(
        clock.ms.get() <= 1000 * scenario::CLEANUP_WAIT,
        "cleanup exceeded its budget"
    );
    assert_eq!(
        outcome(&report, "grant-revocation"),
        Some(if expected.is_some() {
            Outcome::Passed
        } else {
            Outcome::Inconclusive
        })
    );
}

fn check_uncertain_wait(report: &gnap_conformance::cli::Report) {
    let detail = report
        .findings
        .iter()
        .find(|f| f.id == "grant-revocation")
        .unwrap()
        .detail;
    assert!(
        detail.contains("couldn't confirm")
            && detail.contains("no grant DELETE")
            && detail.contains("may remain active"),
        "missing uncertainty: {detail}"
    );
}

/// The Unix second can change before the elapsed counter does.
#[test]
fn rounded_cleanup_never_extends_a_full_pause() {
    check_offset_pause(scenario::CLEANUP_WAIT, 1100, false);
    check_offset_pause(scenario::CLEANUP_WAIT - 1, 100, false);
}

#[test]
fn rounded_cleanup_corrects_a_short_pause_within_budget() {
    check_offset_pause(5, 100, true);
    // The first pause plus uncertainty leaves exactly one correction.
    check_offset_pause(scenario::CLEANUP_WAIT - 2, 100, true);
}

fn check_offset_pause(wait: u64, stop_ms: u64, revoke: bool) {
    let clock = Rounded {
        ms: Cell::new(0),
        pauses: Cell::new(0),
        wall_offset: 100,
        stop_ms,
    };
    let (report, sent) = run_on(
        &clock,
        &server(true, false),
        &plan("httpsig", "EdDSA", false, false),
        &|_| clock.ms.set(clock.stop_ms),
        live_tokens,
        &|request, forward| {
            let response = forward();
            if request.url == GRANT {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body["continue"]["wait"] = wait.into();
                return json_answer(response.status, &body);
            }
            response
        },
    );
    assert_eq!(
        outcome(&report, "operator-interrupt"),
        Some(Outcome::Inconclusive)
    );
    let paused = clock.ms.get() - clock.stop_ms;
    assert!(
        paused <= 1000 * scenario::CLEANUP_WAIT,
        "cleanup paused for {paused} ms"
    );
    assert_eq!(
        clock.pauses.get(),
        if revoke { 2 } else { 1 },
        "unexpected pause count"
    );
    let expected = if revoke {
        // One uncertain tick and a correction, less the offset and notice.
        (wait + 2) * 1000 - clock.wall_offset - stop_ms
    } else {
        9800
    };
    assert_eq!(paused, expected, "wait {wait}");
    assert_eq!(sent.len(), 1 + usize::from(revoke), "{sent:?}");
    if revoke {
        assert_eq!(sent[1].0, "DELETE");
    } else {
        check_uncertain_wait(&report);
    }
    assert_eq!(
        outcome(&report, "grant-revocation"),
        Some(if revoke {
            Outcome::Passed
        } else {
            Outcome::Inconclusive
        })
    );
}

#[test]
fn rounded_cleanup_counts_uncertainty_once_after_a_tick() {
    for stop_ms in [950, 1100, 2100, 4100] {
        let clock = Rounded {
            ms: Cell::new(900),
            pauses: Cell::new(0),
            wall_offset: 0,
            stop_ms,
        };
        let deleted = Cell::new(None);
        let (report, sent) = run_on(
            &clock,
            &server(true, false),
            &plan("httpsig", "EdDSA", false, false),
            &|_| clock.ms.set(stop_ms),
            live_tokens,
            &|request, forward| {
                if request.method == "DELETE" && request.url.contains("/continue") {
                    assert!(deleted.replace(Some(clock.ms.get())).is_none());
                }
                forward()
            },
        );
        assert_eq!(
            outcome(&report, "operator-interrupt"),
            Some(Outcome::Inconclusive)
        );
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(
            deleted.get(),
            Some(6000),
            "grant DELETE after interruption at {stop_ms} ms"
        );
        assert_eq!(outcome(&report, "grant-revocation"), Some(Outcome::Passed));
    }
}
