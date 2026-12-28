//! An open grant, exercised through the real client, AS and proof verifier.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, EvaluationContext, Finish, GrantId, GrantSelector,
    GrantStore, KeyResolver, MemoryStorage, Nonces, Policy,
};
use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step, sign_request,
};
use gnap_core::State;
use gnap_crypto::{
    proof::Verifier,
    ps256::Ps256Signer,
    verify::{Expectations, SignedRequest, verify_request},
};
use gnap_types::{
    access::AccessItem,
    client::Client,
    interact::InteractCallback,
    message::{Continue, ContinueRequest, GrantRequest, GrantResponse},
    token::{AccessToken, TokenValue},
};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    rc::Rc,
};

const GRANT: &str = "https://as.example/gnap";
const CONTINUE: &str = "https://as.example/continue";
const RESOURCE: &str = "https://rs.example/files";

fn signer() -> Ps256Signer {
    Ps256Signer::from_pkcs1_pem(include_str!("fixtures/rfc9421-b12.pkcs1.pem"), "client-key")
        .unwrap()
}
struct Keys;
impl KeyResolver for Keys {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        if let Some(key) = client.as_value().and_then(|client| client.key.as_value()) {
            let jwk = key.jwk.as_ref()?;
            let public = gnap_crypto::PublicKey::for_jws(jwk)
                .or_else(|_| gnap_crypto::PublicKey::for_httpsig(jwk))
                .ok()?;
            return Some(Box::new(public));
        }
        Some(Box::new(signer().verifier()))
    }
}
struct Counter(Cell<u64>);
impl Nonces for Counter {
    fn next(&self) -> Result<String, gnap_as::NonceError> {
        let next = self.0.get() + 1;
        self.0.set(next);
        Ok(format!("value{next}"))
    }
}

#[derive(Clone, Copy)]
enum Choice {
    Approve,
    Interact,
    Deny,
}
struct Control {
    choice: Cell<Choice>,
    open: Cell<bool>,
    contexts: RefCell<Vec<ObservedContext>>,
}
struct ObservedContext {
    id: Option<GrantId>,
    reference: Option<String>,
    previous: GrantRequest,
    modification: Option<State>,
    proposed: GrantRequest,
}
struct OpenPolicy(Rc<Control>);
impl Policy for OpenPolicy {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        match self.0.choice.get() {
            Choice::Approve => Decision::Approve {
                access: request.access_token.as_ref().unwrap().tokens[0]
                    .access
                    .clone(),
                subject: request.subject.as_ref().map(|_| gnap_as::ReleasedSubject {
                    ground: gnap_as::SubjectGround::EstablishedOtherwise("synthetic owner"),
                    subject: Box::new(
                        serde_json::from_value(serde_json::json!({
                            "sub_ids":[{"format":"opaque","id":"owner"}]
                        }))
                        .unwrap(),
                    ),
                }),
            },
            Choice::Interact => Decision::RequireInteraction,
            Choice::Deny => Decision::Deny(gnap_registry::ErrorCode::RequestDenied),
        }
    }
    fn evaluate_context(&self, request: &GrantRequest, context: EvaluationContext<'_>) -> Decision {
        let modification = match context {
            EvaluationContext::Modification(snapshot) => {
                Some(snapshot.aggregate.record.grant.state())
            }
            _ => None,
        };
        let (id, reference, previous) = match context {
            EvaluationContext::Initial => (None, None, request.clone()),
            EvaluationContext::Modification(snapshot)
            | EvaluationContext::AfterInteraction(snapshot) => (
                Some(snapshot.id),
                snapshot.aggregate.record.interact_ref.clone(),
                snapshot.aggregate.record.request.clone(),
            ),
        };
        self.0.contexts.borrow_mut().push(ObservedContext {
            id,
            reference,
            previous,
            modification,
            proposed: request.clone(),
        });
        self.evaluate(request)
    }
    fn keep_grant_open(&self, _: &GrantRequest) -> bool {
        self.0.open.get()
    }
}
type Server = AuthorizationServer<OpenPolicy, Keys, MemoryStorage, Counter>;
fn server() -> (Server, Rc<Control>) {
    server_with_target(CONTINUE)
}
fn server_with_target(target: &str) -> (Server, Rc<Control>) {
    let control = Rc::new(Control {
        choice: Cell::new(Choice::Approve),
        open: Cell::new(true),
        contexts: RefCell::default(),
    });
    let server = AuthorizationServer::new(
        OpenPolicy(control.clone()),
        Keys,
        MemoryStorage::new(),
        Counter(Cell::new(0)),
        Endpoints {
            grant: GRANT.into(),
            continuation: target.into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        },
    );
    (server, control)
}
struct Direct<'a> {
    server: &'a Server,
    now: Cell<u64>,
}
impl HttpTransport for Direct<'_> {
    type Error = String;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        Ok(self.server.handle(&request, self.now.get()))
    }
}
fn request() -> GrantRequest {
    serde_json::from_str(r#"{"client":"client","access_token":{"access":["read","write"]},"interact":{"start":["redirect"],"finish":{"method":"redirect","uri":"https://client.example/cb","nonce":"client-first"}}}"#).unwrap()
}
fn patch() -> ContinueRequest {
    serde_json::from_str(r#"{"access_token":{"access":["read"]}}"#).unwrap()
}
fn call(
    server: &Server,
    method: &str,
    url: &str,
    token: &TokenValue,
    body: Option<Vec<u8>>,
    now: u64,
) -> HttpResponse {
    let mut request = HttpRequest::new(method, url);
    if let Some(body) = body {
        request = request.json_body(body);
    }
    let signed = sign_request(request, &signer(), Some(token), now).unwrap();
    server.handle(&signed, now)
}
fn rs_accepts(server: &Server, token: &TokenValue, right: &str, now: u64) -> bool {
    let request = sign_request(
        HttpRequest::new("GET", RESOURCE),
        &signer(),
        Some(token),
        now,
    )
    .unwrap();
    let Some(snapshot) = server
        .storage()
        .lookup(GrantSelector::AccessToken(token.as_str()))
        .unwrap()
    else {
        return false;
    };
    let Some(record) = snapshot
        .aggregate
        .tokens
        .values()
        .find(|record| &record.token.value == token)
    else {
        return false;
    };
    let nonces = RefCell::new(HashSet::new());
    record.is_valid_at(now)
        && record
            .token
            .access
            .as_ref()
            .unwrap()
            .contains(&AccessItem::Reference(right.into()))
        && verify_request(
            &SignedRequest {
                method: &request.method,
                target_uri: &request.url,
                headers: &request.headers,
                body: request.body.as_deref(),
            },
            &signer().verifier(),
            &Expectations {
                now,
                max_clock_skew: 30,
                key_id: Some("client-key"),
            },
            &|nonce: &str, _: u64| nonces.borrow_mut().insert(nonce.to_owned()),
        )
        .is_ok()
}
fn held(session: &Session<&Direct<'_>, &Ps256Signer>, now: u64) -> AccessToken {
    session.usable_tokens(now).unwrap()[0].clone()
}
fn management_refused(server: &Server, token: &AccessToken, now: u64) {
    let manage = token.manage.as_ref().unwrap();
    assert_eq!(
        call(
            server,
            "POST",
            &manage.uri,
            &manage.access_token.value,
            None,
            now
        )
        .status,
        400
    );
}

/// Exercise a multi-token aggregate without claiming multi-token issuance.
fn add_sibling(server: &Server, token: &AccessToken) -> AccessToken {
    let mut snapshot = server
        .storage()
        .lookup(GrantSelector::AccessToken(token.value.as_str()))
        .unwrap()
        .unwrap();
    let mut sibling = snapshot.aggregate.tokens.values().next().unwrap().clone();
    sibling.token.value = TokenValue::new("sibling-access").unwrap();
    sibling.management_token = "sibling-management".into();
    sibling.identifier = Some(vec![77]);
    let manage = sibling.token.manage.as_mut().unwrap();
    manage.uri = "https://as.example/token/sibling".into();
    manage.access_token.value = TokenValue::new("sibling-management").unwrap();
    let token = sibling.token.clone();
    snapshot.aggregate.tokens.insert("sibling".into(), sibling);
    server
        .storage()
        .compare_exchange(snapshot.id, snapshot.revision, snapshot.aggregate)
        .unwrap();
    token
}

#[test]
fn approved_poll_rotates_only_continuation_and_patch_replaces_the_old_tokens() {
    let (server, control) = server();
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let old = held(&client, 1_000);
    let sibling = add_sibling(&server, &old);
    let first_cont = client.continuation().unwrap().access_token.value.clone();
    let first = server
        .storage()
        .lookup(GrantSelector::AccessToken(old.value.as_str()))
        .unwrap()
        .unwrap();
    assert!(rs_accepts(&server, &old.value, "write", 1_000));
    transport.now.set(1_005);
    let poll = client.continue_grant(1_005).unwrap();
    assert!(matches!(poll, Step::Approved(_)));
    assert!(poll.response().access_token.is_none());
    assert_ne!(
        client.continuation().unwrap().access_token.value,
        first_cont
    );
    assert_eq!(held(&client, 1_005), old);
    assert_eq!(control.contexts.borrow().len(), 1);
    assert_eq!(
        call(&server, "POST", CONTINUE, &first_cont, None, 1_005).status,
        400
    );
    transport.now.set(1_010);
    client.modify_grant(&patch(), 1_010).unwrap();
    let new = held(&client, 1_010);
    assert!(!rs_accepts(&server, &old.value, "read", 1_010));
    assert!(rs_accepts(&server, &new.value, "read", 1_010));
    assert!(!rs_accepts(&server, &new.value, "write", 1_010));
    management_refused(&server, &old, 1_010);
    management_refused(&server, &sibling, 1_010);
    assert!(!rs_accepts(&server, &sibling.value, "read", 1_010));
    assert!(
        server
            .storage()
            .lookup(GrantSelector::TokenIdentifier(&[77]))
            .unwrap()
            .is_none()
    );
    let current = server
        .storage()
        .lookup(GrantSelector::AccessToken(new.value.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!(current.id, first.id);
    assert_eq!(current.aggregate.tokens.len(), 1);
    assert_eq!(control.contexts.borrow()[1].id, Some(first.id));
    assert_eq!(control.contexts.borrow()[1].previous, request());
    let mut proposed = request();
    proposed.access_token = patch().access_token;
    let history = control.contexts.borrow();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].modification, Some(State::Approved));
    assert_eq!(history[1].proposed, proposed);
    assert_eq!(current.aggregate.record.request, proposed);
    assert_eq!(first.aggregate.record.request, request());
}

#[test]
fn new_interaction_keeps_old_access_until_approval_and_exposes_authenticated_context() {
    let (server, control) = server();
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let old = held(&client, 1_000);
    control.choice.set(Choice::Interact);
    let changes: ContinueRequest = serde_json::from_str(r#"{"access_token":[{"label":"subset","access":["read"]}],"interact":{"start":["redirect"],"finish":{"method":"redirect","uri":"https://client.example/new","nonce":"client-second","hash_method":"sha3-512"}}}"#).unwrap();
    transport.now.set(1_005);
    let pending = client.modify_grant(&changes, 1_005).unwrap();
    assert!(matches!(pending, Step::Pending(_)));
    assert_eq!(held(&client, 1_005), old);
    assert!(rs_accepts(&server, &old.value, "write", 1_005));
    let handle = pending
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
    let Finish::Redirect { uri } = server.complete_interaction(handle, 1_006).unwrap() else {
        panic!("redirect expected");
    };
    let callback = InteractCallback::from_redirect(&uri).unwrap();
    client.accept_callback(&callback, 1_006).unwrap();
    control.choice.set(Choice::Approve);
    transport.now.set(1_010);
    client.continue_grant(1_010).unwrap();
    let new = held(&client, 1_010);
    assert_eq!(new.label.as_deref(), Some("subset"));
    assert!(!rs_accepts(&server, &old.value, "read", 1_010));
    assert!(rs_accepts(&server, &new.value, "read", 1_010));
    management_refused(&server, &old, 1_010);
    let contexts = control.contexts.borrow();
    assert_eq!(contexts[1].id, contexts[2].id);
    assert_eq!(
        contexts[2].reference.as_deref(),
        Some(callback.interact_ref.as_str())
    );
    assert_eq!(
        contexts[2]
            .previous
            .access_token
            .as_ref()
            .unwrap()
            .cardinality,
        gnap_types::Cardinality::Multiple
    );
}

#[test]
fn terminal_error_closes_continuation_without_revoking_existing_tokens() {
    for invalid_content in [false, true] {
        let (server, control) = server();
        let key = signer();
        let transport = Direct {
            server: &server,
            now: Cell::new(1_000),
        };
        let mut client = Session::new(&transport, &key, GRANT);
        client.start(&request(), 1_000).unwrap();
        let old = held(&client, 1_000);
        let continuation = client.continuation().unwrap().access_token.value.clone();
        control.choice.set(Choice::Deny);
        transport.now.set(1_005);
        if invalid_content {
            let response = call(
                &server,
                "PATCH",
                CONTINUE,
                &continuation,
                Some(b"not json".to_vec()),
                1_005,
            );
            assert_eq!(response.status, 400);
            let body: GrantResponse = serde_json::from_slice(&response.body).unwrap();
            assert!(body.error.is_some());
            assert!(body.r#continue.is_none());
        } else {
            assert!(matches!(
                client.modify_grant(&patch(), 1_005),
                Err(ClientError::Server(_))
            ));
            assert!(client.continuation().is_none());
            assert_eq!(held(&client, 1_005), old);
        }
        assert_eq!(
            call(&server, "POST", CONTINUE, &continuation, None, 1_010).status,
            400
        );
        assert!(rs_accepts(&server, &old.value, "write", 1_010));
    }
}

#[test]
fn revoking_an_open_grant_removes_all_credentials_and_local_tokens() {
    let (server, _) = server();
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let old = held(&client, 1_000);
    let sibling = add_sibling(&server, &old);
    let continuation = client.continuation().unwrap().access_token.value.clone();
    let before = server
        .storage()
        .lookup(GrantSelector::AccessToken(old.value.as_str()))
        .unwrap()
        .unwrap();
    transport.now.set(1_005);
    client.revoke_grant(1_005).unwrap();
    assert_eq!(client.state(), State::Finalized);
    assert!(client.usable_tokens(1_005).is_none());
    assert!(client.continuation().is_none());
    assert!(!rs_accepts(&server, &old.value, "read", 1_005));
    management_refused(&server, &old, 1_005);
    management_refused(&server, &sibling, 1_005);
    assert!(!rs_accepts(&server, &sibling.value, "read", 1_005));
    assert!(
        server
            .storage()
            .lookup(GrantSelector::TokenIdentifier(&[77]))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        call(&server, "POST", CONTINUE, &continuation, None, 1_005).status,
        400
    );
    let revoked = server
        .storage()
        .lookup(GrantSelector::Id(before.id))
        .unwrap()
        .unwrap();
    assert!(revoked.aggregate.revoked);
    assert!(revoked.aggregate.tokens.is_empty());
    assert!(
        server
            .storage()
            .compare_exchange(before.id, before.revision, before.aggregate)
            .is_err()
    );
}

#[test]
fn live_credentials_cannot_be_used_in_another_protocol_role_even_with_a_valid_signature() {
    let (server, _) = server();
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let token = held(&client, 1_000);
    let management = token.manage.as_ref().unwrap();
    let continuation = client.continuation().unwrap().access_token.value.clone();
    for wrong in [&token.value, &management.access_token.value] {
        let reply = call(&server, "DELETE", CONTINUE, wrong, None, 1_005);
        assert_eq!(reply.status, 400);
        let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            response.error.unwrap().code,
            gnap_registry::ErrorCode::InvalidContinuation
        );
        assert!(response.r#continue.is_none());
    }
    for wrong in [&token.value, &continuation] {
        assert_eq!(
            call(&server, "DELETE", &management.uri, wrong, None, 1_005).status,
            400
        );
    }
    for wrong in [&continuation, &management.access_token.value] {
        assert!(!rs_accepts(&server, wrong, "read", 1_005));
    }
    assert!(rs_accepts(&server, &token.value, "write", 1_005));
    let revoked = call(&server, "DELETE", CONTINUE, &continuation, None, 1_005);
    assert_eq!(revoked.status, 204);
}

#[test]
fn each_approval_reconsiders_whether_to_keep_the_grant_open() {
    let (server, control) = server();
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let old = held(&client, 1_000);
    let offer = client.continuation().unwrap().clone();
    control.open.set(false);
    transport.now.set(1_005);
    client.modify_grant(&patch(), 1_005).unwrap();
    assert!(client.continuation().is_none());
    assert!(!rs_accepts(&server, &old.value, "read", 1_005));
    assert!(rs_accepts(
        &server,
        &held(&client, 1_005).value,
        "read",
        1_005
    ));
    let id = control.contexts.borrow()[1].id.unwrap();
    let stored = || {
        server
            .storage()
            .lookup(GrantSelector::Id(id))
            .unwrap()
            .unwrap()
    };
    let closed = stored();
    assert!(closed.aggregate.record.continuation_token.is_none());
    let reply = call(
        &server,
        "PATCH",
        &offer.uri,
        &offer.access_token.value,
        Some(serde_json::to_vec(&patch()).unwrap()),
        1_010,
    );
    assert_eq!(reply.status, 400);
    let refused: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        refused.error.unwrap().code,
        gnap_registry::ErrorCode::InvalidContinuation
    );
    assert!(refused.r#continue.is_none() && refused.access_token.is_none());
    assert_eq!(stored().revision, closed.revision);
    assert_eq!(control.contexts.borrow().len(), 2);
}

#[test]
fn approving_a_pending_modification_does_not_leave_the_client_waiting_for_an_old_callback() {
    let (server, control) = server();
    control.choice.set(Choice::Interact);
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    let pending = client.start(&request(), 1_000).unwrap();
    let old_handle = pending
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
    control.choice.set(Choice::Approve);
    transport.now.set(1_005);
    client.modify_grant(&patch(), 1_005).unwrap();
    assert!(server.complete_interaction(old_handle, 1_006).is_err());
    transport.now.set(1_010);
    assert!(matches!(
        client.continue_grant(1_010),
        Ok(Step::Approved(_))
    ));
}

#[test]
fn an_unrotated_grant_uses_the_stored_client_proof_for_continuation_and_deletion() {
    use serde_json::json;
    let key = signer();
    let identity = |proof| {
        serde_json::from_value::<Client>(json!({
            "key": {"proof":proof, "jwk":key.public_jwk().unwrap()}
        }))
        .unwrap()
    };
    for (method, manage_token, expected) in [
        ("POST", false, 200),
        ("DELETE", false, 204),
        ("DELETE", true, 204),
    ] {
        for stale in [false, true] {
            let (server, _) = server();
            let transport = Direct {
                server: &server,
                now: Cell::new(1_000),
            };
            let mut session = Session::new(&transport, &key, GRANT);
            let mut grant = request();
            grant.client = identity(json!("httpsig"));
            session.start(&grant, 1_000).unwrap();
            let token = held(&session, 1_000);
            let continuation = session.continuation().unwrap();
            let manage = token.manage.as_ref().unwrap();
            let (url, credential) = if manage_token {
                (&manage.uri, &manage.access_token.value)
            } else {
                (&continuation.uri, &continuation.access_token.value)
            };

            // In 0.1.1 an unrotated token inherited its client's key. The
            // continuation and management routes read separate client copies.
            let store = server.storage();
            let selector = GrantSelector::AccessToken(token.value.as_str());
            let mut stored = store.lookup(selector).unwrap().unwrap();
            let record = stored.aggregate.tokens.values_mut().next().unwrap();
            assert!(record.token.key.is_none());
            assert_eq!(record.client, grant.client);
            if stale {
                record.client = identity(json!({"method":"httpsig"}));
                stored.aggregate.record.request.client = record.client.clone();
            }
            // Reload the fixture because compare_exchange forbids changing clients.
            store.remove(stored.id, stored.revision).unwrap();
            let before = store.create(stored.aggregate).unwrap();
            let response = call(&server, method, url, credential, None, 1_005);
            if stale {
                assert_eq!(response.status, 400, "{method} {url}");
                assert!(response.has_no_store());
                let body: GrantResponse = serde_json::from_slice(&response.body).unwrap();
                let error = body.error.unwrap();
                assert_eq!(error.code, gnap_registry::ErrorCode::InvalidClient);
                assert!(error.description.unwrap().contains("httpsig parameters"));
                let after = store.lookup(selector).unwrap().unwrap();
                assert_eq!(after.id, before.id);
                assert_eq!(after.revision, before.revision);
            } else {
                assert_eq!(response.status, expected, "{method} {url}");
            }
        }
    }
}

fn return_from_owner(server: &Server, pending: &Step, now: u64) -> InteractCallback {
    let redirect = pending
        .response()
        .interact
        .as_ref()
        .unwrap()
        .redirect
        .as_deref()
        .unwrap();
    let Finish::Redirect { uri } = server
        .complete_interaction(redirect.rsplit('/').next().unwrap(), now)
        .unwrap()
    else {
        panic!("missing redirect");
    };
    InteractCallback::from_redirect(&uri).unwrap()
}

#[test]
fn replacing_pending_interaction_invalidates_the_old_handle_and_callback() {
    // Explicit renewal after expiry keeps the original rights.
    let (renewed, policy) = server();
    policy.choice.set(Choice::Interact);
    let key = signer();
    let transport = Direct {
        server: &renewed,
        now: Cell::new(1_000),
    };
    let mut session = Session::new(&transport, &key, GRANT);
    let offered = session.start(&request(), 1_000).unwrap();
    let expired = offered.response().interact.as_ref().unwrap();
    let deadline = 1_000 + expired.expires_in.unwrap();
    let expired_uri = expired.redirect.as_deref().unwrap();
    let previous = expired_uri.rsplit('/').next().unwrap();
    assert!(matches!(
        renewed.complete_interaction(previous, deadline),
        Err(gnap_as::InteractionError::Expired)
    ));
    transport.now.set(deadline);
    let renewal = ContinueRequest {
        interact: request().interact,
        ..Default::default()
    };
    let pending = session.modify_grant(&renewal, deadline).unwrap();
    let fresh = pending.response().interact.as_ref().unwrap();
    assert_ne!(fresh.redirect, expired.redirect);
    assert_ne!(fresh.finish, expired.finish);
    assert_eq!(policy.contexts.borrow()[1].proposed, request());
    assert!(
        renewed
            .complete_interaction(previous, deadline + 1)
            .is_err()
    );
    return_from_owner(&renewed, &pending, deadline + 1);

    // A separate grant changes only the rights, before the first offer expires.
    let (server, control) = server();
    control.choice.set(Choice::Interact);
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    let first = client.start(&request(), 1_000).unwrap();
    let first_interaction = first.response().interact.as_ref().unwrap();
    let handle = first_interaction
        .redirect
        .as_ref()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    let Finish::Redirect { uri } = server.complete_interaction(handle, 1_001).unwrap() else {
        panic!("redirect expected");
    };
    let old_callback = InteractCallback::from_redirect(&uri).unwrap();
    transport.now.set(1_005);
    let second = client.modify_grant(&patch(), 1_005).unwrap();
    let mut changed = request();
    changed.access_token = patch().access_token;
    assert_eq!(control.contexts.borrow()[1].previous, request());
    assert_eq!(control.contexts.borrow()[1].proposed, changed);
    assert!(matches!(second, Step::Pending(_)));
    assert!(second.response().access_token.is_none());
    let second_interaction = second.response().interact.as_ref().unwrap();
    assert_ne!(first_interaction.finish, second_interaction.finish);
    assert_ne!(first_interaction.redirect, second_interaction.redirect);
    assert!(client.accept_callback(&old_callback, 1_006).is_err());
    assert!(server.complete_interaction(handle, 1_006).is_err());
    let continuation = client.continuation().unwrap().access_token.value.clone();
    let reference_body =
        serde_json::to_vec(&serde_json::json!({"interact_ref":old_callback.interact_ref})).unwrap();
    let refused = call(
        &server,
        "POST",
        CONTINUE,
        &continuation,
        Some(reference_body),
        1_010,
    );
    assert_eq!(refused.status, 400);
    let refused: GrantResponse = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(
        refused.error.unwrap().code,
        gnap_registry::ErrorCode::InvalidInteraction
    );
    let replacement = refused.r#continue.unwrap().access_token.value;
    assert_ne!(replacement, continuation);
    let snapshot = server
        .storage()
        .lookup(GrantSelector::Continuation(replacement.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.aggregate.record.grant.state(), State::Pending);
    assert!(!snapshot.aggregate.record.interaction_completed);
    assert!(snapshot.aggregate.record.interact_ref.is_none());
    let fresh_callback = return_from_owner(&server, &second, 1_011);
    assert_ne!(fresh_callback.interact_ref, old_callback.interact_ref);
}

fn assert_closed(server: &Server, continuation: &TokenValue, id: GrantId, revoked: bool) {
    let saved = || {
        server
            .storage()
            .lookup(GrantSelector::Id(id))
            .unwrap()
            .unwrap()
    };
    let terminal = saved();
    assert_eq!(terminal.aggregate.record.grant.state(), State::Finalized);
    assert_eq!(terminal.aggregate.revoked, revoked);
    assert!(terminal.aggregate.record.continuation_token.is_none());
    assert!(terminal.aggregate.record.interact_handle.is_none());
    for method in ["POST", "PATCH", "DELETE"] {
        let body = (method == "PATCH").then(|| serde_json::to_vec(&patch()).unwrap());
        let reply = call(server, method, CONTINUE, continuation, body, 1_020);
        assert_eq!(reply.status, 400);
        let response: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            response.error.unwrap().code,
            gnap_registry::ErrorCode::InvalidContinuation
        );
        assert!(response.r#continue.is_none());
        assert_eq!(saved().revision, terminal.revision);
    }
}

#[test]
fn too_fast_on_an_approved_grant_closes_only_continuation() {
    for method in ["POST", "PATCH", "DELETE"] {
        let (server, control) = server();
        let key = signer();
        let transport = Direct {
            server: &server,
            now: Cell::new(1_000),
        };
        let mut client = Session::new(&transport, &key, GRANT);
        client.start(&request(), 1_000).unwrap();
        let old = held(&client, 1_000);
        let continuation = client.continuation().unwrap().access_token.value.clone();
        let id = server
            .storage()
            .lookup(GrantSelector::AccessToken(old.value.as_str()))
            .unwrap()
            .unwrap()
            .id;
        transport.now.set(1_001);
        let result = match method {
            "POST" => client.continue_grant(1_005).map(drop),
            "PATCH" => client.modify_grant(&patch(), 1_005).map(drop),
            _ => client.revoke_grant(1_005),
        };
        assert!(
            matches!(result, Err(ClientError::Server(e)) if e.code == gnap_registry::ErrorCode::TooFast)
        );
        assert_eq!(control.contexts.borrow().len(), 1);
        assert!(client.continuation().is_none());
        assert_eq!(client.state(), State::Finalized, "{method}");
        assert_eq!(held(&client, 1_010), old);
        assert_closed(&server, &continuation, id, false);
        assert!(rs_accepts(&server, &old.value, "write", 1_020));
    }
}

#[test]
fn denial_after_a_callback_and_deletion_while_pending_have_distinct_token_outcomes() {
    for revoke in [false, true] {
        let (server, control) = server();
        let key = signer();
        let transport = Direct {
            server: &server,
            now: Cell::new(1_000),
        };
        let mut client = Session::new(&transport, &key, GRANT);
        client.start(&request(), 1_000).unwrap();
        let old = held(&client, 1_000);
        control.choice.set(Choice::Interact);
        transport.now.set(1_005);
        let changes = ContinueRequest {
            interact: request().interact,
            ..patch()
        };
        let pending = client.modify_grant(&changes, 1_005).unwrap();
        assert!(matches!(pending, Step::Pending(_)));
        let id = control.contexts.borrow()[1].id.unwrap();
        let continuation = client.continuation().unwrap().access_token.value.clone();
        let redirect = pending
            .response()
            .interact
            .as_ref()
            .unwrap()
            .redirect
            .as_ref()
            .unwrap();
        let handle = redirect.rsplit('/').next().unwrap();
        assert!(rs_accepts(&server, &old.value, "write", 1_005));
        transport.now.set(1_010);
        if revoke {
            client.revoke_grant(1_010).unwrap();
            assert!(client.usable_tokens(1_010).is_none());
            management_refused(&server, &old, 1_011);
        } else {
            let Finish::Redirect { uri } = server.complete_interaction(handle, 1_006).unwrap()
            else {
                panic!("redirect expected")
            };
            let callback = InteractCallback::from_redirect(&uri).unwrap();
            client.accept_callback(&callback, 1_006).unwrap();
            control.choice.set(Choice::Deny);
            assert!(
                matches!(client.continue_grant(1_010), Err(ClientError::Server(e)) if e.code == gnap_registry::ErrorCode::RequestDenied)
            );
            assert_eq!(held(&client, 1_010), old);
            assert!(client.accept_callback(&callback, 1_011).is_err());
        }
        assert_eq!(client.state(), State::Finalized);
        assert!(client.continuation().is_none());
        assert!(server.complete_interaction(handle, 1_011).is_err());
        assert_closed(&server, &continuation, id, revoke);
        assert_eq!(rs_accepts(&server, &old.value, "write", 1_020), !revoke);
    }
}

fn approve_redirect(
    server: &Server,
    control: &Control,
) -> (InteractCallback, Continue, AccessToken) {
    control.choice.set(Choice::Interact);
    let key = signer();
    let transport = Direct {
        server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    let pending = client.start(&request(), 1_000).unwrap();
    assert!(matches!(pending, Step::Pending(_)));
    let first = client.continuation().unwrap().access_token.value.clone();
    let handle = pending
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
    let Finish::Redirect { uri } = server.complete_interaction(handle, 1_001).unwrap() else {
        panic!("redirect expected");
    };
    let callback = InteractCallback::from_redirect(&uri).unwrap();
    client.accept_callback(&callback, 1_001).unwrap();
    control.choice.set(Choice::Approve);
    transport.now.set(1_005);
    let approved = client.continue_grant(1_005).unwrap();
    assert!(matches!(approved, Step::Approved(_)));
    assert_eq!(
        control.contexts.borrow()[1].reference.as_deref(),
        Some(callback.interact_ref.as_str())
    );
    let current = client.continuation().unwrap();
    assert_eq!(current.uri, CONTINUE);
    assert_ne!(current.access_token.value, first);

    // Reusing the old credential fails before the AS considers the reference.
    let response = post_reference(server, &first, &callback.interact_ref, 1_005);
    assert_eq!(
        response.error.unwrap().code,
        gnap_registry::ErrorCode::InvalidContinuation
    );
    (callback, current.clone(), held(&client, 1_005))
}

fn post_reference(server: &Server, token: &TokenValue, reference: &str, now: u64) -> GrantResponse {
    let body = serde_json::to_vec(&serde_json::json!({"interact_ref":reference})).unwrap();
    let response = call(server, "POST", CONTINUE, token, Some(body), now);
    assert_eq!(response.status, 400);
    let returned: GrantResponse = serde_json::from_slice(&response.body).unwrap();
    assert!(returned.r#continue.is_none());
    assert!(returned.access_token.is_none());
    assert!(returned.subject.is_none());
    returned
}

#[test]
fn approved_post_without_reference_stays_open() {
    let (server, control) = server();
    let (_, current, _) = approve_redirect(&server, &control);
    let credential = &current.access_token.value;
    let now = 1_005 + current.effective_wait();
    let response = call(&server, "POST", CONTINUE, credential, None, now);
    assert_eq!(response.status, 200);
    let returned: GrantResponse = serde_json::from_slice(&response.body).unwrap();
    assert!(returned.error.is_none());
    assert_ne!(returned.r#continue.unwrap().access_token.value, *credential);
}

#[test]
fn a_reference_after_approval_closes_only_continuation() {
    use gnap_registry::ErrorCode::{TooFast, TooManyAttempts};

    // §5.1 applies to any reference outside the pending state, once the wait has elapsed.
    for (unknown, early, expected) in [
        (false, false, TooManyAttempts),
        (true, false, TooManyAttempts),
        (false, true, TooFast),
    ] {
        let (server, control) = server();
        let (callback, current, access) = approve_redirect(&server, &control);
        let credential = &current.access_token.value;
        let before = server
            .storage()
            .lookup(GrantSelector::Continuation(credential.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(before.aggregate.record.grant.state(), State::Approved);
        assert!(before.aggregate.record.interact_ref.is_none());
        let now = 1_005 + current.effective_wait() - u64::from(early);
        let reference = if unknown {
            "unknown"
        } else {
            &callback.interact_ref
        };
        let response = post_reference(&server, credential, reference, now);
        assert_eq!(
            response.error.unwrap().code,
            expected,
            "unknown={unknown}, early={early}"
        );
        assert_closed(&server, credential, before.id, false);
        assert!(rs_accepts(&server, &access.value, "write", 1_020));
    }

    // Present the same wrong reference while still pending. The first
    // refusal replaces the continuation and starts a new wait period.
    let (server, control) = server();
    control.choice.set(Choice::Interact);
    let key = signer();
    let transport = Direct {
        server: &server,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    let pending = client.start(&request(), 1_000).unwrap();
    let callback = return_from_owner(&server, &pending, 1_001);
    let mut offer = client.continuation().unwrap().clone();
    let mut now = 1_000 + offer.effective_wait() - 1;
    let wrong = "other-reference";
    assert_ne!(wrong, callback.interact_ref);
    for expected in [TooFast, gnap_registry::ErrorCode::InvalidInteraction] {
        let saved = server
            .storage()
            .lookup(GrantSelector::Continuation(
                offer.access_token.value.as_str(),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(saved.aggregate.record.grant.state(), State::Pending);
        assert_eq!(
            saved.aggregate.record.interact_ref.as_deref(),
            Some(callback.interact_ref.as_str())
        );
        let reply = call(
            &server,
            "POST",
            &offer.uri,
            &offer.access_token.value,
            Some(serde_json::to_vec(&serde_json::json!({"interact_ref":wrong})).unwrap()),
            now,
        );
        assert_eq!(reply.status, 400);
        let result: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(result.error.unwrap().code, expected);
        assert!(result.access_token.is_none() && result.subject.is_none());
        let next = result.r#continue.unwrap();
        assert_ne!(next.access_token.value, offer.access_token.value);
        now += next.effective_wait();
        offer = next;
    }
    control.choice.set(Choice::Approve);
    let accepted = call(
        &server,
        "POST",
        &offer.uri,
        &offer.access_token.value,
        Some(
            serde_json::to_vec(&serde_json::json!({"interact_ref":callback.interact_ref})).unwrap(),
        ),
        now,
    );
    assert_eq!(accepted.status, 200);
    assert!(
        serde_json::from_slice::<GrantResponse>(&accepted.body)
            .unwrap()
            .access_token
            .is_some()
    );
}

#[test]
fn approved_reference_precedes_other_post_fields() {
    use gnap_registry::ErrorCode::{InvalidRequest, TooFast, TooManyAttempts, UnknownUser};
    use serde_json::json;

    for (fields, without) in [
        (json!({"access_token":{"access":["read"]}}), InvalidRequest),
        (json!({"user":"unknown-user"}), UnknownUser),
        (
            json!({"interact":{"start":["redirect"],"finish":{
                "method":"unknown","uri":"https://client.example/finish","nonce":"finish-test"
            }}}),
            InvalidRequest,
        ),
    ] {
        for (method, with_reference, early, expected) in [
            ("PATCH", true, false, without.clone()),
            ("POST", false, false, without),
            ("POST", true, false, TooManyAttempts),
            ("POST", true, true, TooFast),
        ] {
            let (server, control) = server();
            let (callback, current, access) = approve_redirect(&server, &control);
            let credential = &current.access_token.value;
            let before = server
                .storage()
                .lookup(GrantSelector::Continuation(credential.as_str()))
                .unwrap()
                .unwrap();
            assert_eq!(before.aggregate.record.grant.state(), State::Approved);
            let mut body = fields.clone();
            if with_reference {
                body["interact_ref"] = callback.interact_ref.into();
            }
            let now = 1_005 + current.effective_wait() - u64::from(early);
            let response = call(
                &server,
                method,
                CONTINUE,
                credential,
                Some(serde_json::to_vec(&body).unwrap()),
                now,
            );
            assert_eq!(response.status, 400);
            let returned: GrantResponse = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(
                returned.error.unwrap().code,
                expected,
                "{method} {fields}, reference={with_reference}, early={early}"
            );
            assert!(
                returned.r#continue.is_none()
                    && returned.access_token.is_none()
                    && returned.subject.is_none()
            );
            assert_closed(&server, credential, before.id, false);
            assert!(rs_accepts(&server, &access.value, "write", 1_020));
        }
    }
}

#[test]
fn the_first_token_delete_after_grant_revocation_finds_no_binding() {
    let (revoked, _) = server();
    let (live, _) = server();
    let key = signer();
    let transport = Direct {
        server: &revoked,
        now: Cell::new(1_000),
    };
    let mut client = Session::new(&transport, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let token = held(&client, 1_000);
    let manage = token.manage.as_ref().unwrap();
    let handle = manage.uri.rsplit('/').next().unwrap();
    let binding = || {
        revoked
            .storage()
            .lookup(GrantSelector::Management(handle))
            .unwrap()
    };

    // Preserve the same grant in a separate store with its own proof history.
    let before = binding().unwrap();
    live.storage().create(before.aggregate).unwrap();
    transport.now.set(1_005);
    client.revoke_grant(1_005).unwrap();
    assert!(binding().is_none());
    assert!(rs_accepts(&live, &token.value, "read", 1_006));
    assert!(!rs_accepts(&revoked, &token.value, "read", 1_006));

    // Send the same first token DELETE once to each AS. The live copy
    // verifies the management URI, credential and proof on this request.
    let delete = sign_request(
        HttpRequest::new("DELETE", &manage.uri),
        &key,
        Some(&manage.access_token.value),
        1_006,
    )
    .unwrap();
    assert_eq!(live.handle(&delete, 1_006).status, 204);
    let refused = revoked.handle(&delete, 1_006);
    assert_eq!(refused.status, 400);
    let body: GrantResponse = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(
        body.error.unwrap().code,
        gnap_registry::ErrorCode::InvalidClient
    );
    assert!(!rs_accepts(&revoked, &token.value, "read", 1_006));
}

#[path = "support/continuation_wire.rs"]
mod continuation_wire;
