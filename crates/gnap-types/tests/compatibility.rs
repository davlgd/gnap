//! Public auto traits used by downstream applications.
use gnap_types::{GrantRequest, GrantResponse};

#[test]
fn owned_grant_messages_are_send_and_sync() {
    fn shared<T: Send + Sync>() {}

    shared::<GrantRequest>();
    shared::<GrantResponse>();
}
