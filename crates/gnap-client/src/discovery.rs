//! Discovery at a grant endpoint selected by the caller (RFC 9635 §9).

use crate::{ClientError, HttpRequest, HttpTransport};
use gnap_types::message::AsDiscovery;

/// Maximum discovery body the client will parse, in bytes.
pub const MAX_DISCOVERY_BYTES: usize = 8192;

/// Validates a configured HTTPS destination without normalizing its spelling.
pub(crate) fn check_endpoint(endpoint: &str) -> Result<(), ClientError> {
    let valid = endpoint.split_once("://").is_some_and(|(scheme, rest)| {
        let authority = rest.split(['/', '?']).next().unwrap_or_default();
        scheme.eq_ignore_ascii_case("https")
            && !authority.is_empty()
            && !authority.starts_with(':')
            && !authority.contains('@')
    });
    if !valid || !gnap_types::uri::is_absolute(endpoint) {
        return Err(ClientError::Usage(
            "expected an absolute HTTPS endpoint with a host and no userinfo or fragment".into(),
        ));
    }
    Ok(())
}

/// Fetches the AS metadata with one unsigned OPTIONS request (RFC 9635 §9).
///
/// Supply a trusted grant endpoint. The transport must authenticate TLS,
/// preserve the exact URL, disable redirects and ambient credentials, and
/// bound the response while reading it. This client checks the size after
/// delivery. The endpoint must match exactly, including its path and query.
///
/// Metadata is advisory. Unrecognized methods and extensions are preserved
/// for the caller. Choose only capabilities that the application supports.
///
/// # Errors
///
/// Refuses an invalid destination before transport. Fails if transport fails,
/// the response is not a single JSON document with status 200, it exceeds
/// [`MAX_DISCOVERY_BYTES`], or the AS announces another endpoint.
pub fn discover(
    transport: &(impl HttpTransport + ?Sized),
    grant_endpoint: &str,
) -> Result<AsDiscovery, ClientError> {
    check_endpoint(grant_endpoint)?;
    let response = transport
        .send(HttpRequest::new("OPTIONS", grant_endpoint))
        .map_err(|_| ClientError::Transport("AS discovery failed".into()))?;
    if response.status != 200 || !response.has_json_content_type() {
        return Err(ClientError::Protocol(
            "expected status 200 and one application/json Content-Type".into(),
        ));
    }
    if response.body.len() > MAX_DISCOVERY_BYTES {
        return Err(ClientError::Protocol(
            "AS discovery document exceeds the size limit".into(),
        ));
    }
    let metadata: AsDiscovery = serde_json::from_slice(&response.body)
        .map_err(|_| ClientError::Parse("invalid AS discovery document".into()))?;
    metadata
        .validate_for(grant_endpoint)
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    Ok(metadata)
}
