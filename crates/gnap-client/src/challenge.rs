//! RS-first discovery with a configured resource and grant endpoint (RFC 9635 §9.1).

use crate::{ClientError, HttpResponse, discovery::check_endpoint};
use std::fmt;

/// Maximum size of the single WWW-Authenticate field value, in bytes.
pub const MAX_CHALLENGE_BYTES: usize = 8192;

/// A GNAP challenge checked against the caller's trusted RS and AS.
///
/// Parsing performs no I/O. Decide whether to request the suggested access
/// and disclose the resource URI before sending a grant. A reference can
/// authorize more than the action attempted at the resource server.
pub struct ResourceChallenge {
    grant_endpoint: String,
    referrer: Option<String>,
    access: Option<String>,
}

impl fmt::Debug for ResourceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceChallenge").finish_non_exhaustive()
    }
}

impl ResourceChallenge {
    /// Reads one GNAP challenge from an HTTPS response to `resource_uri`.
    ///
    /// Configure both URIs independently of the response. Authenticate TLS
    /// and disable redirects in the transport. The grant endpoint stays
    /// pinned even when the challenge omits `as_uri`.
    ///
    /// This profile accepts a bare GNAP challenge or any combination of
    /// `as_uri`, `referrer` and `access`. Use HTTP authentication parameters
    /// (RFC 9110 §§11.2–3), with commas between parameters and quoted URIs.
    /// The semicolon syntax in the RFC 9635 §9.1 example is ambiguous because
    /// a semicolon can be part of a URI.
    ///
    /// The example challenge gives the RS origin but its follow-up request
    /// includes a path. This profile requires `referrer` to match the full
    /// requested URI, including path and query. An origin alone fails when
    /// the request includes a path or query.
    ///
    /// # Errors
    ///
    /// Rejects invalid HTTPS endpoints, a status other than 401, missing or
    /// multiple fields or challenges, and fields over [`MAX_CHALLENGE_BYTES`].
    /// Malformed, repeated, unknown or empty parameters and any difference
    /// from the supplied URIs also fail.
    pub fn parse(
        response: &HttpResponse,
        resource_uri: &str,
        trusted_grant_endpoint: &str,
    ) -> Result<Self, ClientError> {
        check_endpoint(resource_uri)?;
        check_endpoint(trusted_grant_endpoint)?;
        let mut fields = response.header_values("www-authenticate");
        let (401, Some(field), None) = (response.status, fields.next(), fields.next()) else {
            return Err(ClientError::Parse(
                "expected status 401 and one WWW-Authenticate field from the RS".into(),
            ));
        };
        let params = parameters(field)
            .ok_or_else(|| ClientError::Parse("invalid GNAP challenge from the RS".into()))?;
        if params
            .as_uri
            .as_deref()
            .is_some_and(|uri| uri != trusted_grant_endpoint)
        {
            return Err(ClientError::Parse(
                "unexpected grant endpoint in GNAP challenge".into(),
            ));
        }
        // RFC 9635 §9.1 requires simple string comparison (RFC 3986 §6.2.1).
        if params
            .referrer
            .as_deref()
            .is_some_and(|uri| uri != resource_uri)
        {
            return Err(ClientError::Parse(
                "unexpected referrer in GNAP challenge".into(),
            ));
        }
        Ok(Self {
            grant_endpoint: trusted_grant_endpoint.to_owned(),
            referrer: params.referrer,
            access: params.access,
        })
    }

    /// The configured grant endpoint, including its original spelling.
    #[must_use]
    pub fn grant_endpoint(&self) -> &str {
        &self.grant_endpoint
    }

    /// The exact resource URI to send as Referer if the RS supplied it.
    #[must_use]
    pub fn referrer(&self) -> Option<&str> {
        self.referrer.as_deref()
    }

    /// The opaque access reference after HTTP quoted-string decoding.
    #[must_use]
    pub fn access(&self) -> Option<&str> {
        self.access.as_deref()
    }
}

#[derive(Default)]
struct Parameters {
    as_uri: Option<String>,
    referrer: Option<String>,
    access: Option<String>,
}

fn parameters(field: &str) -> Option<Parameters> {
    if field.len() > MAX_CHALLENGE_BYTES
        || field.bytes().any(|b| b.is_ascii_control() && b != b'\t')
    {
        return None;
    }
    // Ignore empty list elements within the field bound (RFC 9110 §5.6.1.2).
    let separators = [' ', '\t', ','];
    let (scheme, rest) = token(field.trim_matches(separators))?;
    if !scheme.eq_ignore_ascii_case("GNAP") {
        return None;
    }
    let mut params = Parameters::default();
    if rest.is_empty() {
        return Some(params);
    }
    let mut rest = rest.strip_prefix(' ')?.trim_start_matches(separators);
    loop {
        let (name, tail) = token(rest)?;
        let slot = match name.to_ascii_lowercase().as_str() {
            "as_uri" => &mut params.as_uri,
            "referrer" => &mut params.referrer,
            "access" => &mut params.access,
            _ => return None,
        };
        let value = tail.trim_start_matches([' ', '\t']).strip_prefix('=')?;
        let (value, tail) = parameter_value(value.trim_start_matches([' ', '\t']))?;
        if value.is_empty() || slot.replace(value).is_some() {
            return None;
        }
        let tail = tail.trim_start_matches([' ', '\t']);
        if tail.is_empty() {
            return Some(params);
        }
        rest = tail.strip_prefix(',')?.trim_start_matches(separators);
    }
}

fn token(input: &str) -> Option<(&str, &str)> {
    let tail = input
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
    let len = input.len() - tail.len();
    (len > 0).then(|| input.split_at(len))
}

fn parameter_value(input: &str) -> Option<(String, &str)> {
    let Some(quoted) = input.strip_prefix('"') else {
        let (value, tail) = token(input)?;
        return Some((value.to_owned(), tail));
    };
    let mut chars = quoted.chars();
    let mut value = String::new();
    loop {
        match chars.next()? {
            '"' => return Some((value, chars.as_str())),
            '\\' => value.push(chars.next()?),
            c => value.push(c),
        }
    }
}
