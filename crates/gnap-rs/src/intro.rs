use gnap_client::HttpTransport;
use gnap_crypto::{proof::Signer, verify::NonceMemory};
use gnap_rs::{AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs};
use gnap_types::{access::AccessItem, http::HttpRequest, rs::ResourceServer};

pub fn authorize_read<T: HttpTransport>(
    request: &HttpRequest,
    transport: &T,
    rs_signer: &dyn Signer,
    replay: &dyn NonceMemory,
    now: impl Fn() -> u64,
) -> Result<Vec<u8>, AuthorizationError> {
    let trusted = TrustedAs::new("https://as.example/gnap", "https://as.example/introspect")
        .map_err(|_| AuthorizationError::Unavailable)?;
    let identity = ResourceServer::ByReference("registered-files-rs".into());
    let required = [AccessItem::Reference("files:read".into())];
    let policy = |token: &TokenInfo<'_>| {
        if token.subject == Some("approved-owner") {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    };
    Authorizer::new(
        &trusted,
        &identity,
        transport,
        rs_signer,
        replay,
        &AudiencePolicy::IntrospectionContext,
    )
    .authorize(request, &required, &policy, now)
    .map(gnap_rs::Authorized::into_content)
}
