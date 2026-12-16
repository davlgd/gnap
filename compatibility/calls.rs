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
