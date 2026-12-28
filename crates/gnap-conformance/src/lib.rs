//! Check selected GNAP messages and server responses.
//!
//! [Run a local redirection check](https://github.com/davlgd/gnap/blob/main/crates/gnap-conformance/README.md#exercise-web-redirection-locally) and inspect the report.
//! To follow a grant through a resource request, [read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read).
//!
//! Use [RFC 9635](https://www.rfc-editor.org/rfc/rfc9635) and
//! [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767) to interpret the results.
//! [`analyze`] inspects one captured message offline. It never fetches a URL
//! from the message.
//!
//! [`discovery`] and [`probe`] check a server's discovery document and
//! response to a malformed grant request. [`scenario`] exercises a grant's
//! lifecycle through the bounded transport in [`net`]. The [`cli`] module
//! runs the command-line checks and reports their results.
//!
//! Use [`cli::c1()`] for Web redirection and [`cli::c2()`] for Secondary Device.
//! Both simulate approval and denial in memory with a local SDK client
//! and authorization server.
//!
//! Each check names the clause it relies on. Passing the selected checks isn't
//! conformance, and no report is a certification.

use gnap_types::{ContinueRequest, GrantRequest, GrantResponse};
use serde::{Deserialize, Serialize};

const DIGEST_CHECK: &str = "Compares a supplied digest with the exact UTF-8 body. SHA-512 alone works here. GNAP HTTP signatures in the SDK need SHA-256.";

pub mod cli;
pub mod discovery;
pub mod net;
pub mod probe;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Import checks stay crate-private; unreachable_pub rejects pub in this module"
)]
mod rs_import;
pub mod scenario;
#[allow(
    clippy::redundant_pub_crate,
    reason = "Import checks stay crate-private; unreachable_pub rejects pub in this module"
)]
mod token_exchange;
pub use rs_import::{Binding as TokenBinding, Context as RsContext};

/// The largest import envelope a caller should accept, in bytes: the message
/// and its captured context together.
pub const MAX_UPLOAD: usize = 65_536;
/// The largest message [`analyze`] reads, in UTF-8 bytes.
pub const MAX_MESSAGE: usize = 32_768;

/// What a captured message is, which selects the checks [`analyze`] runs.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// A grant request (RFC 9635 §2).
    GrantRequest,
    /// A grant response (RFC 9635 §3).
    GrantResponse,
    /// A continuation request (RFC 9635 §5).
    ContinueRequest,
    /// An authorization server's discovery document (RFC 9635 §9).
    AsDiscovery,
    /// The AS's discovery document for resource servers (RFC 9767 §3.1).
    RsDiscovery,
    /// A token introspection request (RFC 9767 §3.3).
    IntrospectionRequest,
    /// A token introspection response (RFC 9767 §3.3).
    IntrospectionResponse,
    /// An error the authorization server returns to the resource server (RFC 9767 §3.5).
    RsErrorResponse,
    /// A resource-set registration request (RFC 9767 §3.4).
    ResourceRegistrationRequest,
    /// A resource-set registration response (RFC 9767 §3.4).
    ResourceRegistrationResponse,
    /// A downstream token derivation request (RFC 9767 §4).
    DerivationRequest,
    /// A downstream token derivation response (RFC 9767 §4).
    DerivationResponse,
    /// A grant request and its response, compared token by token (RFC 9635 §3.2).
    TokenExchange,
}

/// A captured message and its context, as [`analyze`] reads it.
///
/// Headers are optional: absence means the trace did not capture them, not an
/// empty list of actual headers. Keep duplicates and the exact message bytes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    /// What the message is.
    pub kind: MessageKind,
    /// The message body, exactly as captured.
    pub body: String,
    /// The captured headers, in order and with duplicates. For `token_exchange`,
    /// use `None` even if the list is empty.
    pub headers: Option<Vec<(String, String)>>,
    /// The captured `Content-Digest` value. Supply it separately from [`Self::headers`].
    ///
    /// For `as_discovery`, [`analyze`] checks only the 4096-byte limit on this field.
    /// For `token_exchange`, both this field and [`Self::headers`] must be `None`.
    /// For other kinds, [`analyze`] compares a supplied digest with the exact
    /// UTF-8 bytes of [`Self::body`].
    pub content_digest: Option<String>,
    /// Optional comparison fields for `rs_discovery`, `introspection_response`
    /// or `rs_error_response`. See [`RsContext`] for the fields each kind accepts.
    pub rs_context: Option<RsContext>,
    /// The queried endpoint for `as_discovery` only. This URL is never fetched.
    pub queried_endpoint: Option<String>,
    /// The captured HTTP status for `as_discovery` only. For `rs_error_response`,
    /// put the status in [`RsContext::http_status`] instead.
    pub http_status: Option<u16>,
}

/// The outcome of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// What the check examined met its rule.
    Pass,
    /// What the check examined broke its rule.
    Fail,
    /// The check examined nothing, or couldn't decide: see [`Check::undecided`].
    NotTested,
}

/// One named check, with the rule it applies and where that rule comes from.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// A stable identifier.
    pub id: &'static str,
    /// The outcome.
    pub status: Status,
    /// What the check examines, and what it doesn't.
    pub detail: &'static str,
    /// The clause the check relies on, as a URL.
    pub reference: &'static str,
    /// What to change, for a failed or undecided check. It never repeats the examined values.
    pub remediation: Option<&'static str>,
    /// True when the check examined input but couldn't decide the outcome.
    /// Both this case and a missing observation have status [`Status::NotTested`].
    /// Rust callers can read this flag. The text output of `analyze` marks
    /// undecided checks. The import JSON used by the workbench and
    /// `analyze --json` omits the flag and reports `not_tested` for both.
    #[serde(skip)]
    pub undecided: bool,
}

/// When and by what a report was produced.
#[derive(Debug, Serialize)]
pub struct Observation {
    /// Where the examined message came from: `import` or `live`.
    pub source: &'static str,
    /// The version of this crate.
    pub harness_version: &'static str,
    /// The value of the `CC_COMMIT_ID` environment variable of the running
    /// process when it is a hexadecimal commit identifier, `unknown` otherwise.
    /// The operator sets it; it doesn't attest the source of this crate.
    pub revision: String,
    /// The time of the observation, in Unix seconds, or 0 when the clock is before the epoch.
    pub observed_at_unix_seconds_utc: u64,
}

/// An observation from `source`, made now.
#[must_use]
pub fn observation(source: &'static str) -> Observation {
    let revision = std::env::var("CC_COMMIT_ID")
        .ok()
        .filter(|v| (7..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".into());
    Observation {
        source,
        harness_version: env!("CARGO_PKG_VERSION"),
        revision,
        observed_at_unix_seconds_utc: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    }
}

/// The report of [`analyze`] on one message.
#[derive(Debug, Serialize)]
pub struct Report {
    /// The version of this report's format.
    pub schema_version: u8,
    /// The named set of checks that ran.
    pub profile: &'static str,
    /// What the message was.
    pub kind: MessageKind,
    /// Always `false`: a report is never a certification.
    pub certification: bool,
    /// How independent the checks are from the implementation they test.
    pub independence: &'static str,
    /// When and by what the report was produced.
    pub observation: Observation,
    /// The checks, in order.
    pub checks: Vec<Check>,
}

impl Check {
    /// A check named `id`: passed when `outcome` is `Some(true)`, failed when
    /// `Some(false)`, not tested when `None`. A failed check carries the
    /// remediation this crate has for its identifier, or a generic one.
    #[must_use]
    pub fn new(
        id: &'static str,
        outcome: Option<bool>,
        detail: &'static str,
        reference: &'static str,
    ) -> Self {
        check(id, outcome, detail, reference)
    }
}

fn check(
    id: &'static str,
    outcome: Option<bool>,
    detail: &'static str,
    reference: &'static str,
) -> Check {
    let remediation = (outcome == Some(false)).then_some(match id {
        "message-shape" => "Check the required fields and JSON types for this kind of message.",
        "key-presentation" => "Use one key format. JWK alg and kid must be strings. Remove private fields. Avoid alg \"none\" and kty \"oct\".",
        "display-uris" | "continuation-uri" => "Replace relative URIs with absolute URIs. Do not paste a production token or private URL into this public tool.",
        "interaction-finish" => "Check the callback URI and nonce. Remove fragments and query parameters named hash or interact_ref.",
        "response-no-store" | "error-response-no-store" => "Add Cache-Control: no-store to the AS response, including error responses. If capture is incomplete, omit headers instead of submitting an empty captured list.",
        "content-digest" => "Compute Content-Digest over the original body bytes. Use a sha-256 dictionary member for GNAP HTTP signatures. Keep the JSON bytes unchanged after signing.",
        "user-identifiers" | "subject-identifiers" => "Ensure identifiers from the same issuer do not disagree about the subject; identity and assertion authenticity need separate validation.",
        "malformed-request-gnap-error-only" => "Return a GNAP error without access tokens or interaction results. An error response may include continue only for a pending grant.",
        "malformed-request-http-4xx" => "A suitable 4xx status is recommended by this deployment profile, not required by RFC 9635. Evaluate the GNAP error body separately.",
        "known-error-code" => "Compare the code with the current IANA GNAP Error Codes registry; this build's vendored snapshot may lag a new registration.",
        "error-response-json" => "Return application/json and a GNAP error field for rejected grant requests. Check reverse-proxy errors separately from AS errors.",
        "protected-resource-rejects-unauthenticated" => "Verify that this exact endpoint is intended to require authentication. If it is, reject credential-free access. A public resource is not an appropriate target for this policy test.",
        "discovery-http-200" => "Configure the grant endpoint to answer OPTIONS successfully without credentials. HTTP 200 is this diagnostic profile's expectation, not an explicit status-code MUST in RFC 9635 section 9. Redirects are not followed.",
        "discovery-media-type" => "Return exactly one Content-Type field with media type application/json. Check OPTIONS routing, authentication middleware and reverse-proxy error pages.",
        "discovery-json-object" => "Return one JSON object, not an array, scalar, HTML page or malformed JSON.",
        "discovery-endpoint" => "Provide a string grant_request_endpoint: an absolute HTTPS URL with a host and no fragment. Local HTTP development is not a normative exception.",
        "discovery-endpoint-match" => "Advertise the exact URL queried by the client, including path and query. Do not normalize or substitute another endpoint.",
        "discovery-key-rotation-type" => "When supplied, key_rotation_supported must be a JSON boolean, not a string or null. Omission means unsupported.",
        "discovery-duplicate-members" => "Use unique top-level JSON member names. Ambiguous duplicate fields are rejected by this diagnostic profile; RFC 8259 recommends unique names.",
        _ if id.starts_with("token-exchange-") => "Check the local request/response pair and the named shape or label relationship against the linked section. These independent JSON comparisons do not verify authority, token contents or an authenticated exchange.",
        _ => "Inspect the linked RFC section and the named SDK validation rule. No raw submitted values are included in this report.",
    });
    Check {
        id,
        status: match outcome {
            Some(true) => Status::Pass,
            Some(false) => Status::Fail,
            None => Status::NotTested,
        },
        detail,
        reference,
        remediation,
        undecided: false,
    }
}

// serde_json groups these limits with syntax errors. Keep the distinction
// local to diagnostics, and never put the parser's message in the report.
fn json_limit(error: &serde_json::Error) -> bool {
    let reason = error.to_string();
    reason.starts_with("number out of range") || reason.starts_with("recursion limit exceeded")
}

fn json_object(parsed: &serde_json::Result<serde_json::Value>, body: &[u8]) -> Option<bool> {
    match parsed {
        Ok(value) => Some(value.is_object()),
        // A limit can mask a later syntax error, but cannot hide the root
        // type. Check the full original text without converting numbers.
        Err(error)
            if json_limit(error)
                && std::str::from_utf8(body).is_ok_and(|text| {
                    text.trim_ascii_start().starts_with('{')
                        && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
                }) =>
        {
            None
        }
        Err(_) => Some(false),
    }
}

// Unlike an absent input, a limit affects the result of a command.
fn json_check(
    id: &'static str,
    outcome: Option<bool>,
    detail: &'static str,
    reference: &'static str,
) -> Check {
    if outcome.is_some() {
        return check(id, outcome, detail, reference);
    }
    let mut result = check(
        id,
        None,
        "The JSON reader reached its number or nesting limit. It couldn't check this part of the response.",
        reference,
    );
    result.undecided = true;
    result
}

const RFC: &str = "https://www.rfc-editor.org/rfc/rfc9635.html";

// Reuse the SDK decoders so that extensions follow the same rules as
// the original parse. Only inspect the declared paths.
fn management_advice(token: &serde_json::Value) -> Option<&'static str> {
    let member = token.get("manage")?;
    if !member.is_object() {
        return Some(
            "At initial issuance, omit manage or use an object with uri and access_token. Use a distinct management token.",
        );
    }
    gnap_types::token::TokenManage::deserialize(member).err().map(|error| {
        if member.pointer("/access_token/flags").is_some_and(|flags| {
            flags.as_array().is_none_or(|items| items.iter().any(|item| !item.is_string()))
        }) {
            return "Set manage.access_token.flags to an array of strings.";
        }
        // The bound token decoder names the repeated flag. Keep that value out of the report.
        if error.to_string().starts_with("access token flag `") {
            "Use each flag only once in manage.access_token.flags."
        } else {
            "Check manage.uri and manage.access_token.value. Use a distinct bound token without bearer, key or manage."
        }
    })
}

fn response_advice(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Option<(&'static str, &'static str)> {
    if fields.get("error").is_some_and(serde_json::Value::is_null) {
        return Some((
            "When present, error must name the error that occurred.",
            "Omit error on success instead of sending null.",
        ));
    }
    if let Some(advice) = fields.get("access_token").and_then(|tokens| match tokens {
        serde_json::Value::Array(list) => list.iter().find_map(management_advice),
        token => management_advice(token),
    }) {
        return Some(("The SDK cannot read access_token.manage.", advice));
    }
    let code = fields.get("interact")?.get("user_code_uri")?;
    gnap_types::interact::UserCodeUri::deserialize(code)
        .err()
        .map(|_| {
            (
                "The SDK cannot read interact.user_code_uri.",
                "Set user_code_uri to an object with code and uri as strings, or omit the field.",
            )
        })
}

fn issued_token_check(response: &GrantResponse) -> Check {
    let validation = response
        .access_token
        .as_ref()
        .map(gnap_types::token::AccessTokenResponse::validate);
    let mut result = check(
        "issued-token-constraints",
        validation.as_ref().map(Result::is_ok),
        "Selected access-token flags, key and management constraints implemented by the SDK. No lifecycle, rights or request/response cardinality comparison.",
        "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2",
    );
    if validation
        == Some(Err(
            gnap_types::token::AccessTokenError::ManageTokenIsTheManagedToken,
        ))
    {
        result.detail = "The management token has the same value as the token it manages.";
        result.remediation = Some("Issue a distinct token for access_token.manage.access_token.");
    }
    result
}

// Suggest just one repair. Only a fixed phrase leaves this function. Do not
// copy a field value or a parser diagnostic into a downloadable report.
fn shape_advice(input: &Import, unambiguous: bool) -> (&'static str, &'static str) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&input.body) else {
        return (
            "The JSON reader couldn't check the whole message.",
            "Check the JSON syntax, nesting depth and number range.",
        );
    };
    // Value keeps a single entry per name. Do not select a repair from
    // its surviving fields when the original has conflicting copies.
    if !unambiguous {
        return (
            "Repeated member names make the input ambiguous.",
            "Use each name only once per JSON object and check the message again.",
        );
    }
    let Some(fields) = value.as_object() else {
        return (
            "This message type requires a JSON object.",
            "Send one JSON object for this message.",
        );
    };
    if matches!(input.kind, MessageKind::GrantResponse)
        && let Some(advice) = response_advice(fields)
    {
        return advice;
    }
    match input.kind {
        MessageKind::ContinueRequest if fields.contains_key("client") => (
            "The initial request already identifies the client.",
            "Remove client from the continuation request.",
        ),
        MessageKind::ContinueRequest if fields.contains_key("existing_access_token") => (
            "Only the initial request can present an existing access token this way.",
            "Remove existing_access_token. A continuation must not repeat client or carry existing_access_token.",
        ),
        MessageKind::GrantRequest if fields.contains_key("interact_ref") => (
            "A reference from an interaction belongs in a continuation.",
            "An initial grant request must not carry interact_ref.",
        ),
        _ if fields
            .get("access_token")
            .and_then(serde_json::Value::as_array)
            .is_some_and(Vec::is_empty) =>
        {
            (
                "The SDK profile rejects empty access_token arrays. The cited section does not explicitly forbid them.",
                "Omit access_token when there are no tokens. The SDK profile rejects empty arrays. The cited section does not explicitly forbid them.",
            )
        }
        _ => (
            "This JSON does not match the selected message type.",
            "Check the required fields and JSON types for this kind of message.",
        ),
    }
}

fn parse_check<T: serde::de::DeserializeOwned>(
    input: &Import,
    checks: &mut Vec<Check>,
    reference: &'static str,
) -> Option<T> {
    // Error Display implementations can contain submitted secrets. Deliberately
    // return stable diagnostics, never the supplied field value or parser text.
    // A typed map can discard repeated names. Check the original body before
    // using any decoded field, including ones outside the ambiguous object.
    let unambiguous = rs_import::unambiguous(&input.body);
    let outcome = match serde_json::from_str(&input.body) {
        Ok(message) if unambiguous => {
            checks.push(check(
                "message-shape",
                Some(true),
                "The SDK can read this JSON as the selected message type.",
                reference,
            ));
            return Some(message);
        }
        // A reader limit can also prevent checking every name.
        Ok(_) => None,
        Err(_) => Some(false),
    };
    let (detail, advice) = shape_advice(input, unambiguous);
    let mut shape = check("message-shape", outcome, detail, reference);
    shape.undecided = outcome.is_none();
    shape.remediation = Some(advice);
    checks.push(shape);
    None
}

/// Checks one captured message, offline: it fetches nothing the message names.
///
/// # Errors
///
/// The reason repeats none of the input. The body can contain up to
/// [`MAX_MESSAGE`] bytes. Supply at most 64 headers with names up to 128
/// bytes and values up to 4096 bytes. Neither may contain CR or LF.
/// The digest and `queried_endpoint` each allow up to 4096 bytes.
/// For a `token_exchange` pair, omit `headers` and `content_digest`.
///
/// Context fields must apply to the message kind. Each URL in `rs_context`
/// must contain 1 through 4096 UTF-8 bytes. An HTTP status at the top
/// level or in `rs_context` must be in the range 100 through 599.
#[allow(
    clippy::too_many_lines,
    reason = "Each message kind is one arm, with its checks in the order the report gives them"
)]
pub fn analyze(input: &Import) -> Result<Report, &'static str> {
    if input.body.len() > MAX_MESSAGE {
        return Err("Message exceeds 32768 UTF-8 bytes.");
    }
    if matches!(input.kind, MessageKind::TokenExchange)
        && (input.headers.is_some() || input.content_digest.is_some())
    {
        return Err(concat!(
            "A token_exchange import is a pair, not one HTTP message; ",
            "omit headers and content_digest.",
        ));
    }
    if input.headers.as_ref().is_some_and(|h| {
        h.len() > 64
            || h.iter().any(|(n, v)| {
                n.len() > 128
                    || v.len() > 4096
                    || n.contains(['\r', '\n'])
                    || v.contains(['\r', '\n'])
            })
    }) {
        return Err("At most 64 headers; names <=128 bytes, values <=4096 bytes, no CR/LF.");
    }
    if input
        .content_digest
        .as_ref()
        .is_some_and(|d| d.len() > 4096)
    {
        return Err("Content-Digest exceeds 4096 bytes.");
    }
    if !matches!(input.kind, MessageKind::AsDiscovery)
        && (input.queried_endpoint.is_some() || input.http_status.is_some())
    {
        return Err(rs_import::context_error(
            input.kind,
            "Top-level queried_endpoint and http_status are only supported for kind as_discovery.",
        ));
    }
    rs_import::validate_context(input)?;
    if input
        .queried_endpoint
        .as_ref()
        .is_some_and(|url| url.len() > 4096)
        || input
            .http_status
            .is_some_and(|status| !(100..=599).contains(&status))
    {
        return Err(
            "For as_discovery, limit queried_endpoint to 4096 UTF-8 bytes and http_status to 100 through 599.",
        );
    }
    let mut checks = Vec::new();
    match input.kind {
        MessageKind::TokenExchange => return Ok(token_exchange::analyze(input)),
        MessageKind::AsDiscovery => {
            return Ok(Report {
                schema_version: 1,
                profile: "gnap-as-discovery-diagnostics-v1",
                kind: input.kind,
                certification: false,
                independence: discovery::INDEPENDENCE,
                observation: observation("import"),
                checks: discovery::checks(
                    input.body.as_bytes(),
                    input.headers.as_deref(),
                    input.http_status,
                    input.queried_endpoint.as_deref(),
                ),
            });
        }
        MessageKind::RsDiscovery
        | MessageKind::IntrospectionRequest
        | MessageKind::IntrospectionResponse
        | MessageKind::RsErrorResponse
        | MessageKind::ResourceRegistrationRequest
        | MessageKind::ResourceRegistrationResponse
        | MessageKind::DerivationRequest
        | MessageKind::DerivationResponse => return rs_import::analyze(input),
        MessageKind::GrantRequest => {
            if let Some(req) = parse_check::<GrantRequest>(
                input,
                &mut checks,
                "https://www.rfc-editor.org/rfc/rfc9635.html#section-2",
            ) {
                let client = req.client.as_value();
                checks.push(check("key-presentation", client.and_then(|c| c.key.as_value()).map(|k| k.validate().is_ok()), "The key check rejects known private JWK fields even when null. It skips key and certificate verification and leaves references unresolved.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-7.1"));
                checks.push(check("display-uris", client.and_then(|c| c.display.as_ref()).map(|d| d.validate().is_ok()), "When display is present, supplied display URIs must be absolute. No URI is fetched.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-2.3.2"));
                finish_check(req.interact.as_ref(), &mut checks);
                checks.push(check("user-identifiers", req.user.as_ref().and_then(|u| u.as_value()).map(|u| u.validate().is_ok()), "Selected same-issuer subject identifier consistency; does not prove real-world identity or validate assertions.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-2.4"));
            }
        }
        MessageKind::ContinueRequest => {
            if let Some(req) = parse_check::<ContinueRequest>(
                input,
                &mut checks,
                "https://www.rfc-editor.org/rfc/rfc9635.html#section-5.3",
            ) {
                finish_check(req.interact.as_ref(), &mut checks);
                checks.push(check(
                    "user-identifiers",
                    req.user
                        .as_ref()
                        .and_then(|u| u.as_value())
                        .map(|u| u.validate().is_ok()),
                    "Selected same-issuer subject consistency only; no grant or identity lookup.",
                    "https://www.rfc-editor.org/rfc/rfc9635.html#section-2.4",
                ));
            }
        }
        MessageKind::GrantResponse => {
            if let Some(res) = parse_check::<GrantResponse>(
                input,
                &mut checks,
                "https://www.rfc-editor.org/rfc/rfc9635.html#section-3",
            ) {
                checks.push(check("continuation-uri", res.r#continue.as_ref().map(|c| c.validate().is_ok()), "Continuation URI absolute syntax only; reachability, transport and token validity are not checked.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.1"));
                checks.push(issued_token_check(&res));
                checks.push(check("subject-identifiers", res.subject.as_ref().map(|s| s.validate().is_ok()), "Selected same-issuer subject identifier consistency only; assertions are not cryptographically verified.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.4"));
            }
            checks.push(check("response-no-store", input.headers.as_ref().map(|h| gnap_types::http::HttpResponse { status: 200, headers: h.clone(), body: vec![] }.has_no_store()), "The captured response must contain a no-store Cache-Control directive. Omitted headers mean not tested; an empty captured list fails.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-3"));
        }
    }
    checks.push(check(
        "content-digest",
        input
            .content_digest
            .as_ref()
            .map(|d| gnap_crypto::verify_content_digest(input.body.as_bytes(), d).is_ok()),
        DIGEST_CHECK,
        "https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.1",
    ));
    checks.extend([
        check("request-proof", None, "Verifying the signature, covered components, key trust, token binding, time and replay requires request context and state.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-7"),
        check("grant-lifecycle", None, "One message cannot establish consent, wait times, callback validity, token changes, expiry or rights across requests.", RFC),
        check("resource-server", None, "The import skips server authentication, introspection, audience and rights enforcement, discovery and registration.", "https://www.rfc-editor.org/rfc/rfc9767.html"),
        check("transport-and-interop", None, "An import cannot test live HTTP, TLS, mTLS, JWS, detached JWS or interoperability.", RFC),
    ]);
    Ok(Report {
        schema_version: 1,
        profile: "gnap-import-diagnostics-v1",
        kind: input.kind,
        certification: false,
        independence: "Shared gnap-types and gnap-crypto implementation; not an independent conformance oracle. Pass applies only to each named check.",
        observation: observation("import"),
        checks,
    })
}

fn finish_check(interact: Option<&gnap_types::interact::InteractRequest>, checks: &mut Vec<Check>) {
    checks.push(check("interaction-finish", interact.and_then(|i| i.finish.as_ref()).map(|f| f.validate().is_ok()), "Redirect and push require a URI. Any supplied URI must be absolute. Use a nonempty ASCII nonce without line feeds. This check skips callback delivery, nonce randomness and uniqueness.", "https://www.rfc-editor.org/rfc/rfc9635.html#section-2.5.2"));
}
