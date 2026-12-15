//! An unavailable store must not be mistaken for absence or a committed grant.

use gnap_as::{
    AuthorizationServer, Decision, Endpoints, GrantAggregate, GrantId, GrantSelector,
    GrantSnapshot, GrantStore, KeyResolver, MemoryStorage, NonceStore, OsNonces, Policy, Revision,
    StoreError,
};
use gnap_client::{HttpRequest, sign_request};
use gnap_crypto::{proof::Verifier, ps256::Ps256Signer};
use gnap_types::{client::Client, message::GrantRequest, message::GrantResponse};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Create,
    Read,
    Replace,
    LostAcknowledgement,
}

struct Faults {
    inner: MemoryStorage,
    fault: Cell<Fault>,
}
impl GrantStore for Faults {
    fn create(&self, aggregate: GrantAggregate) -> Result<GrantSnapshot, StoreError> {
        if self.fault.get() == Fault::Create {
            return Err(StoreError::Unavailable);
        }
        let saved = self.inner.create(aggregate)?;
        if self.fault.get() == Fault::LostAcknowledgement {
            return Err(StoreError::Unavailable);
        }
        Ok(saved)
    }
    fn lookup(&self, selector: GrantSelector<'_>) -> Result<Option<GrantSnapshot>, StoreError> {
        if self.fault.get() == Fault::Read {
            return Err(StoreError::Unavailable);
        }
        self.inner.lookup(selector)
    }
    fn compare_exchange(
        &self,
        id: GrantId,
        revision: Revision,
        aggregate: GrantAggregate,
    ) -> Result<GrantSnapshot, StoreError> {
        if self.fault.get() == Fault::Replace {
            return Err(StoreError::Unavailable);
        }
        let saved = self.inner.compare_exchange(id, revision, aggregate)?;
        if self.fault.get() == Fault::LostAcknowledgement {
            return Err(StoreError::Unavailable);
        }
        Ok(saved)
    }
    fn remove(&self, id: GrantId, revision: Revision) -> Result<(), StoreError> {
        self.inner.remove(id, revision)
    }
}
impl NonceStore for Faults {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.inner.remember_nonce(nonce, now)
    }
}

struct Approve;
impl Policy for Approve {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::Approve {
            access: vec![gnap_types::access::AccessItem::Reference("read".into())],
            subject: None,
        }
    }
}
struct Keys;
impl KeyResolver for Keys {
    fn resolve(&self, _: &Client) -> Option<Box<dyn Verifier>> {
        Some(Box::new(signer().verifier()))
    }
}
fn signer() -> Ps256Signer {
    Ps256Signer::from_pkcs1_pem(include_str!("fixtures/rfc9421-b12.pkcs1.pem"), "client-key")
        .unwrap()
}

fn server<P: Policy>(policy: P) -> AuthorizationServer<P, Keys, Faults, OsNonces> {
    AuthorizationServer::new(
        policy,
        Keys,
        Faults {
            inner: MemoryStorage::new(),
            fault: Cell::new(Fault::None),
        },
        OsNonces,
        Endpoints {
            grant: "https://as.example/gnap".into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/interact".into(),
            token_management: "https://as.example/token".into(),
        },
    )
}

#[test]
fn storage_failure_never_returns_a_success_or_an_absence_error() {
    let server = server(Approve);
    server.storage().fault.set(Fault::Create);
    let grant = || {
        sign_request(
            HttpRequest::new("POST", "https://as.example/gnap")
                .json_body(br#"{"client":"client","access_token":{"access":["read"]}}"#.to_vec()),
            &signer(),
            None,
            1_000,
        )
        .unwrap()
    };
    let refused = server.handle(&grant(), 1_000);
    assert_eq!(refused.status, 503);
    assert_eq!(refused.body, Vec::<u8>::new());
    assert!(refused.has_no_store());
    server.storage().fault.set(Fault::None);
    let issued = server.handle(&grant(), 1_000);
    assert_eq!(issued.status, 200);
    let response: GrantResponse = serde_json::from_slice(&issued.body).unwrap();
    let token = &response.access_token.unwrap().tokens[0];
    let original = server
        .storage()
        .lookup(GrantSelector::AccessToken(token.value.as_str()))
        .unwrap()
        .unwrap();
    assert_eq!(
        original.id,
        GrantId(1),
        "failed create did not publish an identity"
    );
    let manage = token.manage.as_ref().unwrap();
    for fault in [Fault::Read, Fault::Replace] {
        server.storage().fault.set(fault);
        for method in ["POST", "DELETE"] {
            let request = sign_request(
                HttpRequest::new(method, &manage.uri),
                &signer(),
                Some(&manage.access_token.value),
                1_001,
            )
            .unwrap();
            let before = server.storage().inner.remembered_nonces().unwrap();
            let refused = server.handle(&request, 1_001);
            assert_eq!(refused.status, 503);
            assert_eq!(refused.body, Vec::<u8>::new());
            assert!(refused.has_no_store());
            if fault == Fault::Read {
                assert_eq!(
                    server.storage().inner.remembered_nonces().unwrap(),
                    before,
                    "failed lookup did not authenticate or spend a nonce"
                );
            }
            let current = server
                .storage()
                .inner
                .lookup(GrantSelector::Id(original.id))
                .unwrap()
                .unwrap();
            assert_eq!(current.revision, original.revision);
            assert_eq!(
                current.aggregate.tokens.values().next().unwrap().token,
                *token
            );
        }
    }
}

struct Interact;
impl Policy for Interact {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
}

#[test]
fn continuation_and_interaction_responses_require_a_committed_revision() {
    let server = server(Interact);
    let grant = sign_request(
        HttpRequest::new("POST", "https://as.example/gnap")
            .json_body(br#"{"client":"client","interact":{"start":["redirect"]}}"#.to_vec()),
        &signer(),
        None,
        1_000,
    )
    .unwrap();
    let pending = server.handle(&grant, 1_000);
    assert_eq!(pending.status, 200);
    let response: GrantResponse = serde_json::from_slice(&pending.body).unwrap();
    let continuation = response.r#continue.unwrap();
    let original = server
        .storage()
        .lookup(GrantSelector::Continuation(
            continuation.access_token.value.as_str(),
        ))
        .unwrap()
        .unwrap();
    let handle = original
        .aggregate
        .record
        .interact_handle
        .as_deref()
        .unwrap();
    for fault in [Fault::Read, Fault::Replace] {
        server.storage().fault.set(fault);
        for method in ["POST", "DELETE"] {
            let request = sign_request(
                HttpRequest::new(method, &continuation.uri),
                &signer(),
                Some(&continuation.access_token.value),
                1_010,
            )
            .unwrap();
            let refused = server.handle(&request, 1_010);
            assert_eq!(refused.status, 503);
            assert_eq!(refused.body, Vec::<u8>::new());
            assert!(refused.has_no_store());
        }
        assert!(matches!(
            server.complete_interaction(handle, 1_010),
            Err(gnap_as::InteractionError::Storage(StoreError::Unavailable))
        ));
        let current = server
            .storage()
            .inner
            .lookup(GrantSelector::Id(original.id))
            .unwrap()
            .unwrap();
        assert_eq!(current.revision, original.revision);
        assert_eq!(
            current.aggregate.record.continuation_token,
            original.aggregate.record.continuation_token
        );
        assert_eq!(
            current.aggregate.record.interact_handle.as_deref(),
            Some(handle)
        );
        assert!(!current.aggregate.record.interaction_completed);
        assert!(!current.aggregate.revoked);
    }
    server.storage().fault.set(Fault::None);
    assert!(server.complete_interaction(handle, 1_010).is_ok());
    let current = server
        .storage()
        .lookup(GrantSelector::Id(original.id))
        .unwrap()
        .unwrap();
    assert_eq!(current.revision, Revision(1));
    assert!(current.aggregate.record.interaction_completed);
}

struct Consent;
impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }
    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        Approve.evaluate(request)
    }
}

#[test]
fn lost_commit_acknowledgement_cannot_reissue_an_approved_grant() {
    let server = server(Consent);
    let store = server.storage();
    let start = |client: &str, now| {
        let body = serde_json::json!({"client":client,"access_token":{"access":["read"]},"interact":{"start":["redirect"]}});
        let request = HttpRequest::new("POST", "https://as.example/gnap")
            .json_body(serde_json::to_vec(&body).unwrap());
        let reply = server.handle(&sign_request(request, &signer(), None, now).unwrap(), now);
        assert_eq!(reply.status, 200);
        let grant: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
        let credential = grant.r#continue.unwrap();
        let saved = store
            .lookup(GrantSelector::Continuation(
                credential.access_token.value.as_str(),
            ))
            .unwrap()
            .unwrap();
        let handle = saved.aggregate.record.interact_handle.unwrap();
        server.complete_interaction(&handle, now + 1).unwrap();
        (credential, saved.id)
    };
    let resume = |credential: &gnap_types::message::Continue, now| {
        let request = HttpRequest::new("POST", &credential.uri);
        server.handle(
            &sign_request(
                request,
                &signer(),
                Some(&credential.access_token.value),
                now,
            )
            .unwrap(),
            now,
        )
    };
    let read = |id| store.lookup(GrantSelector::Id(id)).unwrap().unwrap();
    let (first, id) = start("first", 1_000);
    let before = read(id);
    assert!(before.aggregate.tokens.is_empty());
    store.fault.set(Fault::LostAcknowledgement);
    let failed = resume(&first, 1_005);
    assert_eq!(failed.status, 503);
    assert!(failed.body.is_empty() && failed.has_no_store());
    store.fault.set(Fault::None);
    let committed = read(id);
    assert_eq!(committed.revision, Revision(before.revision.0 + 1));
    assert_eq!(committed.aggregate.tokens.len(), 1);
    let issued = &committed
        .aggregate
        .tokens
        .values()
        .next()
        .unwrap()
        .token
        .value;
    assert!(
        store
            .lookup(GrantSelector::Continuation(
                first.access_token.value.as_str()
            ))
            .unwrap()
            .is_none()
    );
    let refused = resume(&first, 1_010);
    assert_eq!(refused.status, 400);
    let error: GrantResponse = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(error.error.unwrap().code.as_str(), "invalid_continuation");
    assert!(error.access_token.is_none() && error.r#continue.is_none());

    let (second, other) = start("second", 1_015);
    assert_ne!(other, id);
    let recovered = resume(&second, 1_020);
    assert_eq!(recovered.status, 200);
    let result: GrantResponse = serde_json::from_slice(&recovered.body).unwrap();
    let tokens = result.access_token.unwrap().tokens;
    assert_eq!(tokens.len(), 1);
    assert_ne!(&tokens[0].value, issued);
    for (value, expected) in [(issued, id), (&tokens[0].value, other)] {
        let saved = store
            .lookup(GrantSelector::AccessToken(value.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(saved.id, expected);
        assert_eq!(saved.aggregate.tokens.len(), 1);
    }
    assert_eq!(read(id).revision, committed.revision);
}

#[test]
fn lost_completion_and_delete_acknowledgements_leave_the_decisions_committed() {
    use gnap_as::InteractionError;
    let server = server(Consent);
    let store = server.storage();
    let body = serde_json::json!({
        "client":"first", "access_token":{"access":["read"]},
        "interact":{"start":["redirect"], "finish":{
            "method":"redirect", "uri":"https://client.example/cb","nonce":"client-nonce"
        }}
    });
    let grant = HttpRequest::new("POST", "https://as.example/gnap")
        .json_body(serde_json::to_vec(&body).unwrap());
    let reply = server.handle(&sign_request(grant, &signer(), None, 1_000).unwrap(), 1_000);
    assert_eq!(reply.status, 200);
    let pending: GrantResponse = serde_json::from_slice(&reply.body).unwrap();
    let credential = pending.r#continue.unwrap();
    let selector = GrantSelector::Continuation(credential.access_token.value.as_str());
    let original = store.lookup(selector).unwrap().unwrap();
    let handle = original.aggregate.record.interact_handle.unwrap();
    let current = || {
        store
            .lookup(GrantSelector::Id(original.id))
            .unwrap()
            .unwrap()
    };
    store.fault.set(Fault::LostAcknowledgement);
    assert!(matches!(
        server.complete_interaction(&handle, 1_001),
        Err(InteractionError::Storage(StoreError::Unavailable))
    ));
    store.fault.set(Fault::None);
    let completed = current();
    assert_eq!(completed.revision, Revision(original.revision.0 + 1));
    assert!(completed.aggregate.record.interaction_completed);
    assert!(completed.aggregate.record.interact_ref.is_some());
    assert!(completed.aggregate.tokens.is_empty());
    assert!(
        store
            .lookup(GrantSelector::Interaction(&handle))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        server.complete_interaction(&handle, 1_002),
        Err(InteractionError::UnknownInteraction)
    ));
    assert_eq!(current().revision, completed.revision);
    assert_eq!(
        store.lookup(selector).unwrap().unwrap().revision,
        completed.revision
    );

    let delete = |now| {
        let request = HttpRequest::new("DELETE", &credential.uri);
        server.handle(
            &sign_request(
                request,
                &signer(),
                Some(&credential.access_token.value),
                now,
            )
            .unwrap(),
            now,
        )
    };
    store.fault.set(Fault::LostAcknowledgement);
    let failed = delete(1_005);
    assert_eq!(failed.status, 503);
    assert!(failed.body.is_empty() && failed.has_no_store());
    store.fault.set(Fault::None);
    let deleted = current();
    assert_eq!(deleted.revision, Revision(completed.revision.0 + 1));
    assert!(deleted.aggregate.revoked);
    assert!(deleted.aggregate.tokens.is_empty());
    assert!(deleted.aggregate.record.interact_ref.is_none());
    assert!(store.lookup(selector).unwrap().is_none());
    let retry = delete(1_010);
    assert_eq!(retry.status, 400);
    let error: GrantResponse = serde_json::from_slice(&retry.body).unwrap();
    assert_eq!(error.error.unwrap().code.as_str(), "invalid_continuation");
    assert!(error.access_token.is_none() && error.r#continue.is_none());
    assert_eq!(current().revision, deleted.revision);
}

#[test]
fn retrying_after_a_lost_create_acknowledgement_adds_an_independent_grant() {
    check_lost_create(Approve, false);
    check_lost_create(Consent, true);
}

fn check_lost_create(policy: impl Policy, interaction: bool) {
    let server = server(policy);
    let store = server.storage();
    let mut body = serde_json::json!({"client":"first", "access_token":{"access":["read"]}});
    if interaction {
        body["interact"] = serde_json::json!({"start":["redirect"]});
    }
    let initial = |now| {
        let request = HttpRequest::new("POST", "https://as.example/gnap")
            .json_body(serde_json::to_vec(&body).unwrap());
        server.handle(&sign_request(request, &signer(), None, now).unwrap(), now)
    };
    store.fault.set(Fault::LostAcknowledgement);
    let failed = initial(1_000);
    assert_eq!(failed.status, 503);
    assert!(failed.body.is_empty() && failed.has_no_store());
    store.fault.set(Fault::None);
    // MemoryStorage::len counts only grants with a continuation.
    assert_eq!(store.inner.len().unwrap(), usize::from(interaction));
    assert!(
        store
            .lookup(GrantSelector::Id(GrantId(2)))
            .unwrap()
            .is_none()
    );
    let first = store
        .lookup(GrantSelector::Id(GrantId(1)))
        .unwrap()
        .unwrap();
    assert_eq!(first.revision, Revision(0));

    let retried = initial(1_001);
    assert_eq!(retried.status, 200);
    let reply: GrantResponse = serde_json::from_slice(&retried.body).unwrap();
    assert_eq!(store.inner.len().unwrap(), 2 * usize::from(interaction));
    assert!(
        store
            .lookup(GrantSelector::Id(GrantId(3)))
            .unwrap()
            .is_none()
    );
    let (old, new) = if interaction {
        assert!(first.aggregate.tokens.is_empty());
        assert!(reply.access_token.is_none());
        let lost = first
            .aggregate
            .record
            .continuation_token
            .as_deref()
            .unwrap();
        let recovered = reply
            .r#continue
            .as_ref()
            .unwrap()
            .access_token
            .value
            .as_str();
        assert_ne!(lost, recovered);
        (
            GrantSelector::Continuation(lost),
            GrantSelector::Continuation(recovered),
        )
    } else {
        assert_eq!(first.aggregate.tokens.len(), 1);
        let lost = first
            .aggregate
            .tokens
            .values()
            .next()
            .unwrap()
            .token
            .value
            .as_str();
        let tokens = &reply.access_token.as_ref().unwrap().tokens;
        assert_eq!(tokens.len(), 1);
        let recovered = tokens[0].value.as_str();
        assert_ne!(lost, recovered);
        (
            GrantSelector::AccessToken(lost),
            GrantSelector::AccessToken(recovered),
        )
    };
    let original = store.lookup(old).unwrap().unwrap();
    let other = store.lookup(new).unwrap().unwrap();
    assert_eq!((original.id, original.revision), (first.id, first.revision));
    assert_eq!(other.id, GrantId(2));
    assert_eq!(other.revision, Revision(0));
}
