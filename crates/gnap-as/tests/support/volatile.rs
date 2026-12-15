//! Common subset of the volatile adapters. The session has one live token
//! and no continuation, so a continuation count cannot stand in for lookup.
use gnap_as::{
    GrantAggregate, GrantRecord, GrantSelector, GrantSnapshot, GrantStore, Revision, StoreError,
    TokenRecord,
};

fn session(label: &str, value: &str, now: u64) -> GrantAggregate {
    let request = serde_json::from_value(serde_json::json!({"client":label})).unwrap();
    let mut aggregate = GrantAggregate::new(GrantRecord {
        // The application tests have no direct dependency on gnap-core.
        #[allow(clippy::default_trait_access)]
        grant: Default::default(),
        request,
        continuation_token: None,
        as_nonce: None,
        interact_handle: None,
        user_code: None,
        interact_expires_at: None,
        interact_ref: None,
        interaction_completed: false,
    });
    let issued = TokenRecord {
        derivation: None,
        identifier: Some(value.as_bytes().into()),
        issued_at: now,
        token: serde_json::from_value(
            serde_json::json!({"value":value,"access":["read"],"expires_in":600}),
        )
        .unwrap(),
        client: aggregate.record.request.client.clone(),
        management_token: format!("manage-{value}"),
    };
    aggregate.tokens.insert(format!("handle-{value}"), issued);
    aggregate
}

fn check(store: &impl GrantStore, expected: &GrantSnapshot, value: &str) {
    let handle = format!("handle-{value}");
    for selector in [
        GrantSelector::Id(expected.id),
        GrantSelector::Management(&handle),
        GrantSelector::AccessToken(value),
        GrantSelector::TokenIdentifier(value.as_bytes()),
    ] {
        let saved = store.lookup(selector).unwrap().expect("published grant");
        assert_eq!(
            (saved.id, saved.revision),
            (expected.id, expected.revision),
            "published revision"
        );
        assert_eq!(saved.aggregate.tokens.len(), 1);
        let token = &saved.aggregate.tokens[&handle];
        assert_eq!(token.token.value.as_str(), value);
        assert_eq!(token.identifier.as_deref(), Some(value.as_bytes()));
        assert_eq!(token.management_token, format!("manage-{value}"));
        assert_eq!(token.client, expected.aggregate.record.request.client);
    }
}

fn retired(store: &impl GrantStore, value: &str) {
    for selector in [
        GrantSelector::Management(&format!("handle-{value}")),
        GrantSelector::AccessToken(value),
        GrantSelector::TokenIdentifier(value.as_bytes()),
    ] {
        assert!(store.lookup(selector).unwrap().is_none());
    }
}

#[test]
fn volatile_store_contract() {
    exercise::<super::ContractStore>();
}

fn exercise<S: GrantStore + Default>() {
    // App adapters re-read wall time. Leave slack for a small clock adjustment.
    let now = gnap_types::unix_now().saturating_sub(60);
    let store = S::default();
    let first = store.create(session("first", "old", now)).unwrap();
    let other = store.create(session("second", "sibling", now)).unwrap();
    assert_ne!(first.id, other.id);
    check(&store, &first, "old");
    check(&store, &other, "sibling");
    let next = store
        .compare_exchange(first.id, first.revision, session("first", "new", now))
        .unwrap();
    assert_eq!(next.id, first.id);
    assert_eq!(next.revision, Revision(first.revision.0 + 1));
    check(&store, &next, "new");
    retired(&store, "old");
    // Reuse before removal, while the replacement still owns its new aliases.
    let reclaimed = store.create(session("reclaimed", "old", now)).unwrap();
    assert_ne!(reclaimed.id, first.id);
    check(&store, &reclaimed, "old");
    assert!(matches!(
        store.compare_exchange(first.id, first.revision, first.aggregate.clone()),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        store.remove(first.id, first.revision),
        Err(StoreError::Conflict)
    );
    check(&store, &next, "new");
    check(&store, &other, "sibling");
    store.remove(next.id, next.revision).unwrap();
    assert!(store.lookup(GrantSelector::Id(first.id)).unwrap().is_none());
    retired(&store, "new");
    let reused = store.create(session("third", "new", now)).unwrap();
    assert_ne!(reused.id, first.id);
    assert!(matches!(
        store.compare_exchange(next.id, next.revision, first.aggregate),
        Err(StoreError::Conflict)
    ));
    check(&store, &reused, "new");
    check(&store, &other, "sibling");
    check(&store, &reclaimed, "old");
    drop(store);
    let fresh = S::default();
    for id in [first.id, other.id, reused.id, reclaimed.id] {
        assert!(fresh.lookup(GrantSelector::Id(id)).unwrap().is_none());
    }
    retired(&fresh, "sibling");
    retired(&fresh, "new");
    retired(&fresh, "old");
}
