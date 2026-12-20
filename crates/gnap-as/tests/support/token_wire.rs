//! Compare each management offer with its own label, approved right and stored binding.

use super::*;
use gnap_as::{Finish, GrantAggregate, GrantId, GrantSnapshot, NonceStore, Revision, StoreError};
use gnap_registry::{AccessTokenFlag, ErrorCode};
use gnap_types::token::{
    AccessToken, AccessTokenError,
    AccessTokenError::{DuplicateFlag, MissingAccess},
    TokenManage,
};

struct Consent {
    approved: bool,
}

impl Policy for Consent {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        if self.approved {
            Selection(both()).evaluate(request)
        } else {
            Decision::Deny(ErrorCode::UserDenied)
        }
    }
}

#[test]
fn pending_and_denied_batches_never_release_resource_tokens() {
    let mut body = request();
    body["interact"] = json!({"start":["redirect"]});
    for approved in [false, true] {
        let server = server_with(Consent { approved }, MemoryStorage::new(), &[]);
        let offer = send(&server, "POST", ENDPOINT, Some(&body), None, 1_000);
        assert_eq!(offer.status, 200);
        let pending: Value = serde_json::from_slice(&offer.body).unwrap();
        assert!(pending.get("access_token").is_none());
        let handle = pending["interact"]["redirect"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap();
        let continuation = &pending["continue"];
        let credential = continuation["access_token"]["value"].as_str().unwrap();
        let before = server
            .storage()
            .lookup(GrantSelector::Continuation(credential))
            .unwrap()
            .unwrap();
        assert_eq!(
            before
                .aggregate
                .record
                .request
                .access_token
                .unwrap()
                .tokens
                .len(),
            2
        );
        assert!(before.aggregate.tokens.is_empty());
        assert!(matches!(
            server.complete_interaction(handle, 1_001),
            Ok(Finish::SendTheUserBack)
        ));
        let reply = send(
            &server,
            "POST",
            continuation["uri"].as_str().unwrap(),
            None,
            Some(credential),
            1_000 + continuation["wait"].as_u64().unwrap(),
        );
        let outcome: Value = serde_json::from_slice(&reply.body).unwrap();
        let after = server
            .storage()
            .lookup(GrantSelector::Id(before.id))
            .unwrap()
            .unwrap();
        if approved {
            assert_eq!(reply.status, 200);
            assert_eq!(outcome["access_token"].as_array().unwrap().len(), 2);
            assert_eq!(after.aggregate.tokens.len(), 2);
        } else {
            assert_eq!(reply.status, 400);
            assert_eq!(outcome["error"]["code"], "user_denied");
            assert!(outcome.get("access_token").is_none());
            assert_eq!(outcome.as_object().unwrap().len(), 1);
            assert!(after.aggregate.tokens.is_empty());
            assert!(after.aggregate.record.continuation_token.is_none());
        }
    }
}

struct BeforePublication {
    store: MemoryStorage,
    inspect: fn(&GrantAggregate),
    checked: Cell<bool>,
}

impl NonceStore for BeforePublication {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.store.remember_nonce(nonce, now)
    }
}

impl GrantStore for BeforePublication {
    fn create(&self, candidate: GrantAggregate) -> Result<GrantSnapshot, StoreError> {
        assert!(self.store.is_empty().unwrap());
        assert!(!self.checked.replace(true));
        (self.inspect)(&candidate);
        self.store.create(candidate)
    }

    fn lookup(&self, selector: GrantSelector<'_>) -> Result<Option<GrantSnapshot>, StoreError> {
        self.store.lookup(selector)
    }

    fn compare_exchange(
        &self,
        id: GrantId,
        revision: Revision,
        candidate: GrantAggregate,
    ) -> Result<GrantSnapshot, StoreError> {
        self.store.compare_exchange(id, revision, candidate)
    }

    fn remove(&self, id: GrantId, revision: Revision) -> Result<(), StoreError> {
        self.store.remove(id, revision)
    }
}

fn inspect_prepared_batch(inspect: fn(&GrantAggregate)) {
    let storage = BeforePublication {
        store: MemoryStorage::new(),
        inspect,
        checked: Cell::new(false),
    };
    let server = server_with(Selection(both()), storage, &[]);
    let response = send(&server, "POST", ENDPOINT, Some(&request()), None, 1_000);
    assert_eq!(response.status, 200);
    assert!(server.storage().checked.get());
    let wire: Value = serde_json::from_slice(&response.body).unwrap();
    let tokens = wire["access_token"].as_array().unwrap();
    assert_eq!(tokens.len(), 2);
    assert!(tokens.iter().all(|t| t.get("flags").is_none()));
}

#[test]
fn prepared_batch_has_valid_access_arrays_before_publication() {
    inspect_prepared_batch(|batch| {
        assert_eq!(batch.tokens.len(), 2);
        for record in batch.tokens.values() {
            let prepared = &record.token;
            assert_eq!(prepared.validate(), Ok(()));
            let approved = both()
                .into_iter()
                .find(|a| a.requested_label == prepared.label)
                .unwrap();
            let wire = serde_json::to_value(prepared).unwrap();
            assert!(wire["access"].is_array());
            assert_eq!(
                wire["access"],
                serde_json::to_value(approved.access).unwrap()
            );
            let mut absent = prepared.clone();
            absent.access = None;
            assert_eq!(absent.validate(), Err(MissingAccess));
        }
    });
}

#[test]
fn a_test_issuer_checks_flag_names_before_publishing_a_copy() {
    inspect_prepared_batch(|batch| {
        // The standard issuer sets no flags. Exercise the wire model on a
        // separate candidate and keep its publication in a separate store.
        let store = MemoryStorage::new();
        let mut flagged = batch.clone();
        assert_eq!(flagged.tokens.len(), 2);
        for record in flagged.tokens.values_mut() {
            assert_eq!(record.token.flags, [] as [AccessTokenFlag; 0]);
            record.token.flags = vec![AccessTokenFlag::Durable, AccessTokenFlag::from("example")];
        }
        let publish = |candidate: GrantAggregate| -> Result<GrantSnapshot, AccessTokenError> {
            for record in candidate.tokens.values() {
                record.token.validate()?;
                let wire = serde_json::to_value(&record.token).unwrap();
                let flags = wire["flags"].as_array().unwrap();
                let names: std::collections::HashSet<_> =
                    flags.iter().map(|name| name.as_str().unwrap()).collect();
                assert_eq!(names.len(), flags.len());
                assert_eq!(flags, &[json!("durable"), json!("example")]);
            }
            Ok(store.create(candidate).unwrap())
        };
        let mut duplicate = flagged.clone();
        duplicate
            .tokens
            .values_mut()
            .next()
            .unwrap()
            .token
            .flags
            .push(AccessTokenFlag::Durable);
        assert!(matches!(publish(duplicate), Err(DuplicateFlag(name)) if name == "durable"));
        assert!(store.is_empty().unwrap());
        let published = publish(flagged).unwrap();
        assert_eq!(published.aggregate.tokens.len(), 2);
    });
}

#[test]
fn each_issued_slot_matches_its_own_policy_and_management_record() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    let entries = issued["access_token"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let mut handles = std::collections::HashSet::new();
    for (entry, approval) in entries.iter().zip(both().iter().rev()) {
        let token: AccessToken = serde_json::from_value(entry.clone()).unwrap();
        assert_eq!(token.validate(), Ok(()));
        assert_eq!(token.label, approval.requested_label);
        assert_eq!(token.access.as_ref(), Some(&approval.access));
        assert_ne!(entry["value"].as_str().unwrap(), "");
        assert!(entry.get("key").is_none());
        assert!(entry.get("flags").is_none());
        let manage = token.manage.as_ref().unwrap();
        assert!(manage.uri.starts_with("https://as.example/token/"));
        let handle = manage.uri.rsplit('/').next().unwrap();
        assert!(!handle.is_empty() && handles.insert(handle.to_owned()));
        let snapshot = server
            .storage()
            .lookup(GrantSelector::Management(handle))
            .unwrap()
            .unwrap();
        let record = &snapshot.aggregate.tokens[handle];
        assert_eq!(record.token, token);
        assert_eq!(record.management_token, manage.access_token.value.as_str());
        assert_eq!(
            entry["manage"]["access_token"],
            json!({"value": record.management_token})
        );
        assert_ne!(token.value, manage.access_token.value);
    }
}

#[test]
fn decoding_and_validation_reject_distinct_changes_to_an_issued_entry() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    for entry in issued["access_token"].as_array().unwrap() {
        let mut token: AccessToken = serde_json::from_value(entry.clone()).unwrap();
        token.validate().unwrap();
        let mut absent = entry.clone();
        absent.as_object_mut().unwrap().remove("value").unwrap();
        assert!(
            serde_json::from_value::<AccessToken>(absent)
                .unwrap_err()
                .to_string()
                .contains("missing field `value`")
        );
        token.access = None;
        assert_eq!(token.validate(), Err(AccessTokenError::MissingAccess));
        let manage = &entry["manage"];
        for field in ["uri", "access_token"] {
            let mut changed = manage.clone();
            changed.as_object_mut().unwrap().remove(field).unwrap();
            let error = serde_json::from_value::<TokenManage>(changed).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("missing field `{field}`"))
            );
        }
        let mut changed = manage.clone();
        changed["access_token"] = manage["access_token"]["value"].clone();
        assert!(
            serde_json::from_value::<TokenManage>(changed)
                .unwrap_err()
                .to_string()
                .contains("invalid type: string")
        );
        let mut flagged = entry.clone();
        flagged["flags"] = json!(["durable"]);
        let single: AccessToken = serde_json::from_value(flagged.clone()).unwrap();
        assert_eq!(single.validate(), Ok(()));
        flagged["flags"] = json!(["durable", "durable"]);
        let repeated: AccessToken = serde_json::from_value(flagged).unwrap();
        assert_eq!(
            repeated.validate(),
            Err(AccessTokenError::DuplicateFlag("durable".into()))
        );
    }
}

fn check_management(call: &HttpRequest, method: &str, token: &AccessToken) {
    let manage = token.manage.as_ref().unwrap();
    let expected = format!("GNAP {}", manage.access_token.value.as_str());
    assert_eq!(call.method, method);
    assert_eq!(call.url, manage.uri);
    assert_eq!(call.header_value("authorization"), Some(expected.as_str()));
    assert!(call.header_value("signature").is_some());
}

#[test]
fn the_client_follows_the_management_offer_of_the_selected_label() {
    for omit_manage in [false, true] {
        let transport = Recording::new(omit_manage);
        let signer = Ps256Signer::from_pkcs1_pem(PRIVATE, "test-key").unwrap();
        let mut client = Session::new(&transport, &signer, ENDPOINT);
        client
            .start(&serde_json::from_value(request()).unwrap(), 1_000)
            .unwrap();
        let held = client.usable_tokens(1_000).unwrap();
        assert_eq!(held.len(), 2);
        let documents = held[0].clone();
        let reports = held[1].clone();
        assert_eq!(documents.label.as_deref(), Some("documents"));
        assert_eq!(reports.label.as_deref(), Some("reports"));
        assert!(
            matches!(client.rotate_token(None, 1_001), Err(ClientError::Usage(reason)) if reason.contains("label"))
        );
        assert_eq!(transport.calls.borrow().len(), 1);
        if omit_manage {
            assert!(
                matches!(client.rotate_token(Some("documents"), 1_001), Err(ClientError::Usage(reason)) if reason.contains("manage"))
            );
            assert_eq!(transport.calls.borrow().len(), 1);
            continue;
        }
        let replacement = client.rotate_token(Some("reports"), 1_001).unwrap();
        check_management(&transport.calls.borrow()[1], "POST", &reports);
        {
            let replies = transport.replies.borrow();
            let rotated = &replies[1];
            assert_eq!(rotated.status, 200);
            let body: Value = serde_json::from_slice(&rotated.body).unwrap();
            let entry = &body["access_token"];
            assert!(entry.is_object());
            let uri = entry["manage"]["uri"].as_str().unwrap();
            assert_ne!(uri, "");
            assert_eq!(uri, replacement.manage.as_ref().unwrap().uri);
            assert_eq!(entry["value"], replacement.value.as_str());
            assert_eq!(entry["access"], json!(["reports"]));
        }
        assert_eq!(replacement.access, reports.access);
        assert_ne!(replacement.value, reports.value);
        assert_ne!(
            replacement.manage.as_ref().unwrap().uri,
            reports.manage.as_ref().unwrap().uri
        );
        let next = client.rotate_token(Some("reports"), 1_002).unwrap();
        check_management(&transport.calls.borrow()[2], "POST", &replacement);
        client.revoke_token(Some("documents"), 1_003).unwrap();
        check_management(&transport.calls.borrow()[3], "DELETE", &documents);
        assert_eq!(client.usable_tokens(1_003).unwrap(), vec![&next]);
    }
}

#[test]
fn the_store_can_retire_one_live_entry_without_changing_its_sibling() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    let entries = issued["access_token"].as_array().unwrap();
    let lookup = |entry: &Value| {
        server
            .storage()
            .lookup(GrantSelector::AccessToken(entry["value"].as_str().unwrap()))
            .unwrap()
    };
    let mut before = lookup(&entries[0]).unwrap();
    let handle = entries[0]["manage"]["uri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    let retired = before.aggregate.tokens.remove(handle).unwrap();
    assert!(retired.is_valid_at(1_001));
    let survivor = before.aggregate.tokens.values().next().unwrap().clone();
    server
        .storage()
        .compare_exchange(before.id, before.revision, before.aggregate)
        .unwrap();
    assert!(lookup(&entries[0]).is_none());
    let after = lookup(&entries[1]).unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.aggregate.tokens.len(), 1);
    let kept = after.aggregate.tokens.values().next().unwrap();
    assert_eq!(kept.token, survivor.token);
    assert_eq!(kept.management_token, survivor.management_token);
    assert_eq!(kept.issued_at, survivor.issued_at);
    assert!(kept.is_valid_at(1_001));
}
