//! The protocol messages — RFC 9635 §2, §3 and §5.

use crate::client::Client;
use crate::error::GnapError;
use crate::interact::{InteractRequest, InteractResponse};
use crate::token::{AccessTokenRequest, AccessTokenResponse, BoundToken, TokenValue};
use crate::user::{SubjectRequest, SubjectResponse, User};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;

/// The request sent to the AS grant endpoint (§2).
///
/// Sent as a POST with `application/json` content — unless the proofing method
/// says otherwise, as attached JWS (§7.3.4) does by wrapping the object.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRequest {
    /// The requesting client. Required on an initial request, never present
    /// on a continuation (§2.3, §5.3).
    pub client: Client,

    /// The tokens requested.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub access_token: Option<AccessTokenRequest>,

    /// Parent access-token value for downstream derivation (RFC 9767 §4).
    /// This is sensitive request content, never a continuation credential.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "existing_token"
    )]
    pub existing_access_token: Option<TokenValue>,

    /// The information requested about the RO.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub subject: Option<SubjectRequest>,

    /// What the client knows about the end user.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user: Option<User>,

    /// What the client can do about interaction.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub interact: Option<InteractRequest>,

    /// Extension fields, kept as they are (Appendix D).
    #[serde(
        flatten,
        serialize_with = "request_extensions",
        deserialize_with = "grant_extensions"
    )]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn grant_extensions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error> {
    let extra = serde_json::Map::deserialize(deserializer)?;
    if extra.contains_key("interact_ref") {
        return Err(de::Error::custom(
            "interact_ref belongs on a continuation request",
        ));
    }
    Ok(extra)
}

// Keep extensions separate from typed fields even when a caller leaves
// a field unset. Only a continuation can carry an interaction reference.
fn request_extensions<S: serde::Serializer>(
    extra: &serde_json::Map<String, serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_extensions(
        extra,
        serializer,
        &[
            "access_token",
            "client",
            "subject",
            "user",
            "interact",
            "existing_access_token",
            "interact_ref",
        ],
    )
}

fn response_extensions<S: serde::Serializer>(
    extra: &serde_json::Map<String, serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_extensions(
        extra,
        serializer,
        &[
            "continue",
            "access_token",
            "interact",
            "subject",
            "instance_id",
            "error",
        ],
    )
}

pub(crate) fn serialize_extensions<S: serde::Serializer>(
    extra: &serde_json::Map<String, serde_json::Value>,
    serializer: S,
    reserved: &[&str],
) -> Result<S::Ok, S::Error> {
    if let Some(name) = extra.keys().find(|name| reserved.contains(&name.as_str())) {
        return Err(serde::ser::Error::custom(format!(
            "{name} cannot be supplied through extensions",
        )));
    }
    extra.serialize(serializer)
}

fn existing_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TokenValue>, D::Error> {
    TokenValue::deserialize(deserializer).map(Some)
}

impl fmt::Debug for GrantRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantRequest")
            .field("client", &self.client)
            .field("access_token", &self.access_token)
            .field(
                "existing_access_token",
                &self.existing_access_token.as_ref().map(|_| "[redacted]"),
            )
            .field("subject", &self.subject)
            .field("user", &self.user)
            .field("interact", &self.interact)
            .field("extra", &self.extra)
            .finish()
    }
}

/// The AS response (§3).
///
/// The AS **must** send it with `Cache-Control: no-store` (§3) — a transport
/// constraint, so outside this type.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GrantResponse {
    /// What is needed to continue the request (§3.1).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub r#continue: Option<Continue>,

    /// The tokens issued. Requires the _approved_ state (§3.2).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub access_token: Option<AccessTokenResponse>,

    /// The interaction modes offered. Requires the _pending_ state (§3.3).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub interact: Option<InteractResponse>,

    /// Information about the RO. Requires the _approved_ state (§3.4).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub subject: Option<SubjectResponse>,

    /// An instance identifier to reuse (§3.5).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub instance_id: Option<String>,

    /// The error, if any (§3.6).
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub error: Option<GnapError>,

    /// Extension fields, kept as they are.
    #[serde(flatten, serialize_with = "response_extensions")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

// A derived struct also accepts a sequence in declaration order. Require
// named members. Reject other JSON types without echoing their values.
// Forward errors the deserializer reports while reading an object or
// skipping array elements.
pub(crate) fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
    description: &'static str,
) -> Result<T, D::Error> {
    struct Object<T>(&'static str, std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.write_str("a JSON object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }

        fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<T, S::Error> {
            // Report the wrong type only once the array is complete.
            while seq.next_element::<de::IgnoredAny>()?.is_some() {}
            Err(de::Error::custom(self.0))
        }

        fn visit_unit<E: de::Error>(self) -> Result<T, E> {
            Err(E::custom(self.0))
        }

        fn visit_str<E: de::Error>(self, _: &str) -> Result<T, E> {
            Err(E::custom(self.0))
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<T, E> {
            Err(E::custom(self.0))
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> Result<T, E> {
            Err(E::custom(self.0))
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> Result<T, E> {
            Err(E::custom(self.0))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<T, E> {
            Err(E::custom(self.0))
        }
    }

    deserializer.deserialize_any(Object(description, std::marker::PhantomData))
}

/// What is needed to continue the request (§3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Continue {
    /// The continuation URI. Absolute, to be used exactly as given.
    pub uri: String,

    /// The continuation token. Bound to the client's key, never `bearer`.
    pub access_token: BoundToken,

    /// The minimum wait before the next call, in seconds.
    ///
    /// §3.1 recommends at least five seconds; an absent value means five.
    /// See [`Continue::effective_wait`].
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub wait: Option<u64>,

    /// Extension fields, kept as they are.
    #[serde(flatten, serialize_with = "continuation_extensions")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn continuation_extensions<S: serde::Serializer>(
    extra: &serde_json::Map<String, serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_extensions(extra, serializer, &["uri", "access_token", "wait"])
}

impl Continue {
    /// The default wait when `wait` is absent: five seconds (§3.1, §5).
    pub const DEFAULT_WAIT: u64 = 5;

    /// The wait to honour before the next call.
    ///
    /// Ignoring it earns a `too_fast` response (§5).
    #[must_use]
    pub fn effective_wait(&self) -> u64 {
        self.wait.unwrap_or(Self::DEFAULT_WAIT)
    }

    /// Checks what §3.1 requires of a continuation response.
    ///
    /// §3.1-M02 makes the URI absolute, and §3.1-M03 has the client use it
    /// "exactly as given". Those two go together: a client that may not adjust
    /// the value has to be handed one it can use as it stands.
    ///
    /// # Errors
    ///
    /// Fails when the continuation URI is not an absolute URI.
    pub fn validate(&self) -> Result<(), ContinueError> {
        if crate::uri::is_absolute(&self.uri) {
            Ok(())
        } else {
            Err(ContinueError::UriNotAbsolute(self.uri.clone()))
        }
    }
}

/// What makes a continuation response unusable (§3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinueError {
    /// The continuation URI is not an absolute URI.
    UriNotAbsolute(String),
}

impl fmt::Display for ContinueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UriNotAbsolute(uri) => write!(
                f,
                "continue.uri: `{uri}` is not an absolute URI, and this one MUST be; the \
                 client instance MUST use it exactly as given, so it has to be usable as \
                 it stands (RFC 9635 §3.1, RFC 3986)"
            ),
        }
    }
}

impl std::error::Error for ContinueError {}

/// A continuation request (§5).
///
/// §5.3-MN09 forbids repeating `client` here: "the client instance is assumed
/// not to have changed", and the AS finds it through the continuation token.
/// The field is therefore absent from this type, and refused on the way in
/// rather than absorbed as an extension. Its `Debug` output hides the
/// interaction reference.
#[derive(Clone, PartialEq, Eq, Default, Serialize)]
pub struct ContinueRequest {
    /// The interaction reference, after a callback (§5.1). Single use.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub interact_ref: Option<String>,

    /// The tokens requested, amending the initial request (§5.3).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub access_token: Option<AccessTokenRequest>,

    /// The information requested, amended (§5.3).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub subject: Option<SubjectRequest>,

    /// New interaction capabilities (§5.3).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub interact: Option<InteractRequest>,

    /// New information about the end user (§5.3).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user: Option<User>,

    /// Extension fields, kept as they are.
    #[serde(flatten, serialize_with = "request_extensions")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl<'de> Deserialize<'de> for ContinueRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            interact_ref: Option<String>,
            #[serde(default)]
            access_token: Option<AccessTokenRequest>,
            #[serde(default)]
            subject: Option<SubjectRequest>,
            #[serde(default)]
            interact: Option<InteractRequest>,
            #[serde(default)]
            user: Option<User>,
            #[serde(flatten)]
            extra: serde_json::Map<String, serde_json::Value>,
        }

        let raw = Raw::deserialize(deserializer)?;
        if raw.extra.contains_key("existing_access_token") {
            return Err(de::Error::custom(
                "existing_access_token belongs on the initial derivation request",
            ));
        }
        if raw.extra.contains_key("client") {
            return Err(de::Error::custom(
                "a continuation request carries `client`; the client instance MUST NOT \
                 include it, since it is assumed not to have changed (RFC 9635 §5.3)",
            ));
        }
        Ok(Self {
            interact_ref: raw.interact_ref,
            access_token: raw.access_token,
            subject: raw.subject,
            interact: raw.interact,
            user: raw.user,
            extra: raw.extra,
        })
    }
}

/// The AS discovery document (§9).
///
/// Fetched with an OPTIONS on the grant endpoint. Advisory only: §9 is a
/// reminder that the AS may deny a request for a capability it advertises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsDiscovery {
    /// The grant endpoint, which must equal the URL that was queried.
    pub grant_request_endpoint: String,

    /// The interaction start modes supported.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub interaction_start_modes_supported: Option<Vec<gnap_registry::InteractionStartMode>>,

    /// The interaction finish methods supported.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub interaction_finish_methods_supported: Option<Vec<gnap_registry::InteractionFinishMethod>>,

    /// The key proofing methods supported.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub key_proofs_supported: Option<Vec<gnap_registry::KeyProofingMethod>>,

    /// The Subject Identifier formats supported.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub sub_id_formats_supported: Option<Vec<String>>,

    /// The assertion formats supported.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub assertion_formats_supported: Option<Vec<gnap_registry::AssertionFormat>>,

    /// Whether the AS supports rotating a token-bound key (§6.1.1).
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "present"
    )]
    pub key_rotation_supported: Option<bool>,

    /// Extension fields, kept as they are.
    #[serde(
        flatten,
        deserialize_with = "discovery_extensions",
        serialize_with = "write_discovery_extensions"
    )]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn write_discovery_extensions<S: serde::Serializer>(
    extra: &serde_json::Map<String, serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_extensions(extra, serializer, gnap_registry::AS_DISCOVERY_FIELDS)
}

fn discovery_extensions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error> {
    struct Extensions;
    impl<'de> de::Visitor<'de> for Extensions {
        type Value = serde_json::Map<String, serde_json::Value>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("distinct discovery fields")
        }
        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut fields = serde_json::Map::new();
            while let Some((name, value)) = map.next_entry()? {
                if fields.insert(name, value).is_some() {
                    return Err(de::Error::custom("duplicate discovery field"));
                }
            }
            Ok(fields)
        }
    }
    deserializer.deserialize_map(Extensions)
}

/// An unusable endpoint in AS discovery (RFC 9635 §9, RFC 9767 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The endpoint is not an absolute URL with a nonempty host and no fragment.
    InvalidEndpoint,
    /// Discovery requires HTTPS; HTTP is not a conformant discovery endpoint.
    HttpsRequired,
    /// The announced endpoint differs from the exact URL queried by the client.
    EndpointMismatch,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEndpoint => "discovery endpoint must be an absolute URL with a host and no fragment (RFC 9635 §9, RFC 9767 §3.1)",
            Self::HttpsRequired => "discovery endpoint must use HTTPS (RFC 9635 §9, RFC 9767 §3.1); HTTP loopback is a separate development-only exception",
            Self::EndpointMismatch => "grant_request_endpoint must exactly match the discovery request URL (RFC 9635 §9)",
        })
    }
}

impl std::error::Error for DiscoveryError {}

impl AsDiscovery {
    /// Validates the required endpoint's syntax, HTTPS scheme and exact identity.
    ///
    /// Port, path and query are allowed; fragments and an empty host are not.
    /// The endpoint is compared without URL normalization. This checks the
    /// endpoint, not whether advertised capabilities actually work or belong to
    /// their respective current registries. Unknown extension fields are kept.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] for a malformed, non-HTTPS or mismatched URL.
    pub fn validate_for(&self, queried_endpoint: &str) -> Result<(), DiscoveryError> {
        self.validate_endpoint(queried_endpoint, false)
    }

    /// Development-only variant permitting HTTP on explicit loopback hosts.
    ///
    /// **This is not RFC 9635 §9 conformance.** It exists for local examples
    /// running without a TLS reverse proxy. Only `localhost`, IPv4 loopback
    /// addresses and `::1` may use HTTP. Other schemes/hosts remain rejected.
    /// It does not resolve DNS or relax exact endpoint identity. Production and
    /// conformance consumers must use [`Self::validate_for`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] for an invalid URL, non-loopback HTTP endpoint
    /// or a mismatch with the URL queried by the client.
    pub fn validate_for_local_development(
        &self,
        queried_endpoint: &str,
    ) -> Result<(), DiscoveryError> {
        self.validate_endpoint(queried_endpoint, true)
    }

    fn validate_endpoint(
        &self,
        queried_endpoint: &str,
        allow_loopback_http: bool,
    ) -> Result<(), DiscoveryError> {
        let endpoint = &self.grant_request_endpoint;
        validate_discovery_endpoint(endpoint, allow_loopback_http)?;
        if endpoint != queried_endpoint {
            return Err(DiscoveryError::EndpointMismatch);
        }
        Ok(())
    }
}

/// Common URL constraints for client-facing and RS-facing AS discovery.
pub(crate) fn validate_discovery_endpoint(
    endpoint: &str,
    allow_loopback_http: bool,
) -> Result<(), DiscoveryError> {
    if !crate::uri::is_absolute(endpoint) {
        return Err(DiscoveryError::InvalidEndpoint);
    }
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or(DiscoveryError::InvalidEndpoint)?;
    // RFC 3986 checks syntax; discovery additionally requires a nonempty host.
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = host_port.strip_prefix('[').map_or_else(
        || host_port.split(':').next().unwrap_or_default(),
        |literal| literal.split(']').next().unwrap_or_default(),
    );
    if host.is_empty() {
        return Err(DiscoveryError::InvalidEndpoint);
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !(scheme.eq_ignore_ascii_case("https")
        || allow_loopback_http
            && scheme.eq_ignore_ascii_case("http")
            && loopback
            && !authority.contains('@'))
    {
        return Err(DiscoveryError::HttpsRequired);
    }
    Ok(())
}

impl fmt::Debug for ContinueRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContinueRequest")
            .field(
                "interact_ref",
                &crate::interact::redacted(self.interact_ref.as_ref()),
            )
            .field("access_token", &self.access_token)
            .field("subject", &self.subject)
            .field("interact", &self.interact)
            .field("user", &self.user)
            .field("extra", &self.extra)
            .finish()
    }
}
