//! Signing a request without choosing an HTTP transport.

use crate::session::SessionProof;
use crate::{ClientError, HttpRequest};
use gnap_crypto::digest::{DigestAlgorithm, content_digest};
use gnap_crypto::httpsig::{Component, Message, SignatureInput, Tag, fresh_nonce, sign};
use gnap_crypto::jws::{
    DETACHED_JWS_HEADER, JOSE_MEDIA_TYPE, JwsKey, JwsMethod, JwsParams, JwsProof, ReplayId,
    sign_jws, verify_jws_request,
};
use gnap_crypto::proof::Signer;
use gnap_crypto::verify::SignedRequest;
use gnap_crypto::{JWS_ALGORITHMS, PublicKey, Verifier as _};
use gnap_registry::KeyProofingMethod;
use gnap_types::message::GrantRequest;
use gnap_types::polymorphic::MethodOrObject;
use gnap_types::token::TokenValue;

/// Adds a GNAP HTTP signature and, when supplied, an access token (§7.2–7.3.1).
///
/// Signs but does not send. The method, exact target URI, body and existing
/// application headers are preserved; no JSON content type is imposed. A
/// present body, including an empty one, receives a SHA-256 Content-Digest.
/// The signature covers the method, target URI, that digest and Authorization
/// when present. Other application headers are not covered by this helper.
///
/// `now` is the current Unix timestamp in seconds. Each call generates a fresh,
/// unpredictable nonce: send its result only once and sign again for a retry.
/// TLS, redirect policy, audience, token validity and the choice of a matching
/// signing key remain the caller's responsibility. This function neither
/// validates a token's permissions nor constrains the destination URI.
///
/// # Errors
///
/// Rejects pre-existing Authorization, Signature, Signature-Input,
/// Content-Digest or Detached-JWS headers, regardless of case. Also fails if secure randomness
/// or signing fails. It never silently replaces a supplied security header.
pub fn sign_request(
    request: HttpRequest,
    signer: &(impl Signer + ?Sized),
    token: Option<&TokenValue>,
    now: u64,
) -> Result<HttpRequest, ClientError> {
    sign_request_labelled(request, signer, token, now, "sig1")
}

/// Signs as [`sign_request`] does and checks the result against a public JWK.
///
/// Use this when presenting an `httpsig` key by value. Supply the same key
/// in the message. This helper checks the supplied key and signature, without
/// interpreting the request body or authenticating the remote endpoint.
///
/// # Errors
///
/// Returns [`ClientError::Usage`] for an unsupported declaration, a key
/// mismatch or a signature that fails local verification. Signing can also
/// fail as described in [`sign_request`].
pub fn sign_request_with_key(
    request: HttpRequest,
    signer: &(impl Signer + ?Sized),
    key: &gnap_types::key::KeyObject,
    token: Option<&TokenValue>,
    now: u64,
) -> Result<HttpRequest, ClientError> {
    use gnap_crypto::verify::{Expectations, verify_request};
    let usage = |reason: &str| ClientError::Usage(format!("key: {reason}"));
    key.validate()
        .map_err(|e| ClientError::Usage(e.to_string()))?;
    if !gnap_crypto::httpsig::supports_parameters(key, signer.algorithm()) {
        return Err(usage(
            "unsupported or inconsistent httpsig parameters (RFC 9635 §7.3.1)",
        ));
    }
    let jwk = key
        .jwk
        .as_ref()
        .ok_or_else(|| usage("expected a public JWK"))?;
    let public = PublicKey::for_httpsig(jwk).map_err(|e| ClientError::Usage(e.to_string()))?;
    if public.algorithm() != signer.algorithm() {
        return Err(usage("JWK algorithm differs from the signer's algorithm"));
    }
    if key.jwk_key_id() != Some(signer.key_id()) {
        return Err(usage("JWK kid differs from the signer's key identifier"));
    }
    let outgoing = sign_request(request, signer, token, now)?;
    // Verify only our own freshly generated signature. The receiver maintains
    // its independent replay cache.
    verify_request(
        &signed_view(&outgoing),
        &public,
        &Expectations {
            now,
            max_clock_skew: 0,
            key_id: key.jwk_key_id(),
        },
        &|_: &str, _: u64| true,
    )
    .map_err(|_| usage("the signer's proof doesn't verify under the presented JWK"))?;
    Ok(outgoing)
}

/// [`sign_request`] with a chosen signature label.
///
/// The label names the signature within `Signature-Input` and `Signature`
/// (RFC 9421 §4.1); a key rotation covers the first signature by that name.
///
/// # Errors
///
/// As [`sign_request`].
pub(crate) fn sign_request_labelled(
    mut request: HttpRequest,
    signer: &(impl Signer + ?Sized),
    token: Option<&TokenValue>,
    now: u64,
    label: &str,
) -> Result<HttpRequest, ClientError> {
    const RESERVED: [&str; 5] = [
        "Authorization",
        "Signature",
        "Signature-Input",
        "Content-Digest",
        DETACHED_JWS_HEADER,
    ];
    if request.headers.iter().any(|(name, _)| {
        RESERVED
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
    }) {
        return Err(ClientError::Usage(
            "sign_request requires a request without Authorization, Signature, Signature-Input, Content-Digest or Detached-JWS headers"
                .into(),
        ));
    }
    let digest = request
        .body
        .as_ref()
        .map(|body| content_digest(body, DigestAlgorithm::Sha256));
    // GNAP-9635-§7.2-M03 — present the token using the GNAP scheme.
    let authorization = token.map(|value| format!("GNAP {}", value.as_str()));
    let mut components = vec![Component::Method, Component::TargetUri];
    if digest.is_some() {
        components.push(Component::ContentDigest);
    }
    if authorization.is_some() {
        components.push(Component::Authorization);
    }
    let message = Message {
        method: &request.method,
        target_uri: &request.url,
        content_digest: digest.as_deref(),
        authorization: authorization.as_deref(),
        other: Vec::new(),
    };
    let input = SignatureInput {
        components,
        created: now,
        keyid: signer.key_id().to_owned(),
        // §7.3.1-S13 — use an unguessable nonce for every signature.
        nonce: Some(fresh_nonce()?),
        tag: Tag::Gnap,
    };
    let (signature_input, signature) = sign(&message, &input, &signer, label)?;
    if let Some(value) = authorization {
        request = request.header("Authorization", value);
    }
    if let Some(value) = digest {
        request = request.header("Content-Digest", value);
    }
    Ok(request
        .header("Signature-Input", signature_input)
        .header("Signature", signature))
}

/// The proof method a grant request commits its session to (§2.3, §7.3), and
/// for `jws` and `jwsd` the public key it presents.
///
/// A key sent by value names its method, and the session's signer has to be
/// able to perform it. For `jws` and `jwsd`, the proof takes no parameters,
/// and the JWK has to import as a public key of an algorithm they take, with
/// the signer's algorithm and `kid`, since the proof carries both: a JWK with
/// private members never leaves. A key named by reference, or a client named
/// by reference, proves with `httpsig`.
pub(crate) fn session_proof(
    request: &GrantRequest,
    signer: &dyn Signer,
) -> Result<(SessionProof, Option<PublicKey>), ClientError> {
    let Some(key) = request
        .client
        .as_value()
        .and_then(|client| client.key.as_value())
    else {
        return Ok((SessionProof::Httpsig, None));
    };
    let jose = match key.proof.method() {
        // A by-value HTTP key is checked by sign_request_with_key.
        KeyProofingMethod::Httpsig => return Ok((SessionProof::Httpsig, None)),
        KeyProofingMethod::Jws => JwsMethod::Jws,
        KeyProofingMethod::Jwsd => JwsMethod::Jwsd,
        other => {
            return Err(ClientError::Usage(format!(
                "client.key.proof: this session can't present a `{}` proof; the key MUST be \
                 used with the proofing mechanism it declares (RFC 9635 §2.3, §7.3)",
                other.as_str()
            )));
        }
    };
    let usage = |reason: &str| ClientError::Usage(format!("client.key: {reason}"));
    if matches!(&key.proof, MethodOrObject::Detailed { params, .. } if !params.is_empty()) {
        return Err(usage(
            "the jws and jwsd proofs take no parameters (RFC 9635 §7.3.3, §7.3.4)",
        ));
    }
    let alg = signer.algorithm();
    if !JWS_ALGORITHMS.contains(&alg) {
        return Err(usage(&format!(
            "the signer's {alg} isn't an algorithm of jws and jwsd"
        )));
    }
    let jwk = key
        .jwk
        .as_ref()
        .ok_or_else(|| usage("a jws or jwsd proof names its key, presented as a JWK"))?;
    let presented = PublicKey::for_jws(jwk).map_err(|e| usage(&e.to_string()))?;
    if presented.algorithm() != alg || presented.expected_key_id() != Some(signer.key_id()) {
        return Err(usage(
            "the JWK's alg and kid must be the signer's, which the proof carries \
             (RFC 9635 §7.3.3, §7.3.4)",
        ));
    }
    Ok((SessionProof::Jose(jose), Some(presented)))
}

/// Checks the JOSE proof of a built request under the key it presents, before
/// it leaves: a signer that doesn't hold that key would send a request the AS
/// can only refuse.
pub(crate) fn check_jose_proof(
    request: &HttpRequest,
    method: JwsMethod,
    presented: &PublicKey,
    now: u64,
) -> Result<(), ClientError> {
    let unreserved = |_: &[ReplayId], _: u64| true;
    verify_jws_request(
        method,
        &signed_view(request),
        &JwsKey::for_public_key(presented, now, 0),
        &unreserved,
    )
    .map(drop)
    .map_err(|e| {
        ClientError::Usage(format!(
            "client.key: the signer's proof doesn't verify under the presented JWK: {e}"
        ))
    })
}

/// Signs a request with a `jws` or `jwsd` proof (RFC 9635 §7.3.3, §7.3.4).
///
/// `content` is the JSON content, if any. A detached proof travels in
/// `Detached-JWS` next to it; an attached one replaces it, as
/// `application/jose`. The access token, if any, is presented with the GNAP
/// scheme, and the proof covers it in `ath`.
pub(crate) fn sign_jose(
    request: HttpRequest,
    method: JwsMethod,
    content: Option<Vec<u8>>,
    signer: &dyn Signer,
    token: Option<&TokenValue>,
    now: u64,
) -> Result<HttpRequest, ClientError> {
    let content = content.unwrap_or_default();
    let proof = sign_jws(
        method,
        &JwsParams {
            method: &request.method,
            target_uri: &request.url,
            created: now,
            access_token: token.map(TokenValue::as_str),
        },
        &content,
        signer,
    )?;
    Ok(jose_request(request, proof, content, token))
}

/// Places a JOSE proof on its request: a detached one in `Detached-JWS`, next
/// to the JSON content, an attached one as the content, `application/jose`.
/// The access token, if any, is presented with the GNAP scheme.
pub(crate) fn jose_request(
    request: HttpRequest,
    proof: JwsProof,
    content: Vec<u8>,
    token: Option<&TokenValue>,
) -> HttpRequest {
    let mut request = match proof {
        JwsProof::Detached(value) => {
            let request = if content.is_empty() {
                request
            } else {
                request.json_body(content)
            };
            request.header(DETACHED_JWS_HEADER, value)
        }
        JwsProof::Attached(value) => {
            let mut request = request.header("Content-Type", JOSE_MEDIA_TYPE);
            request.body = Some(value.into_bytes());
            request
        }
    };
    if let Some(value) = token {
        // GNAP-9635-§7.2-M03 — present the token using the GNAP scheme.
        request = request.header("Authorization", format!("GNAP {}", value.as_str()));
    }
    request
}

/// The request as the HTTP signature and JOSE verifiers read it.
pub(crate) fn signed_view(request: &HttpRequest) -> SignedRequest<'_> {
    SignedRequest {
        method: &request.method,
        target_uri: &request.url,
        headers: &request.headers,
        body: request.body.as_deref(),
    }
}

/// Adds a `jws` or `jwsd` proof and, when supplied, an access token
/// (RFC 9635 §7.2, §7.3.3, §7.3.4), as [`sign_request`] does for `httpsig`.
///
/// Signs but does not send, and proves possession of `signer`'s key: the
/// caller chooses that key, the method its JWK declares, and the token, and
/// this function doesn't check the key against a JWK. A `jwsd` proof covers
/// the body's exact bytes and leaves the body and its `Content-Type` as they
/// are, whatever the media type. A `jws` proof attaches a JSON body: the body
/// becomes the compact JWS, of type `application/jose`, a declared
/// `Content-Length` takes its length, and a `Content-Type` other than
/// `application/json` is refused. A request without a body is
/// proven in `Detached-JWS` either way. A proof of the same request signed
/// in the same second is the same proof to a verifier's replay protection.
///
/// # Errors
///
/// Fails for a request that already carries `Authorization`, `Signature`,
/// `Signature-Input`, `Content-Digest`, or `Detached-JWS`, for a body or a
/// `Content-Type` the method can't carry, and when the signer fails.
pub fn sign_jose_request(
    mut request: HttpRequest,
    method: JwsMethod,
    signer: &dyn Signer,
    token: Option<&TokenValue>,
    now: u64,
) -> Result<HttpRequest, ClientError> {
    const RESERVED: [&str; 5] = [
        "Authorization",
        "Signature",
        "Signature-Input",
        "Content-Digest",
        DETACHED_JWS_HEADER,
    ];
    if request.headers.iter().any(|(name, _)| {
        RESERVED
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
    }) {
        return Err(ClientError::Usage(
            "sign_jose_request requires a request without Authorization, Signature, \
             Signature-Input, Content-Digest or Detached-JWS headers"
                .into(),
        ));
    }
    let proof = sign_jws(
        method,
        &JwsParams {
            method: &request.method,
            target_uri: &request.url,
            created: now,
            access_token: token.map(TokenValue::as_str),
        },
        request.body.as_deref().unwrap_or_default(),
        signer,
    )?;
    match proof {
        JwsProof::Detached(value) => request = request.header(DETACHED_JWS_HEADER, value),
        JwsProof::Attached(value) => {
            let json = |value: &str| {
                value
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            };
            let mut types = request
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"));
            let single = types.next().is_none_or(|(_, value)| json(value));
            if !single || types.next().is_some() {
                return Err(ClientError::Usage(
                    "a jws proof attaches JSON content; the request needs at most one \
                     Content-Type, application/json (RFC 9635 §7.3.4)"
                        .into(),
                ));
            }
            request
                .headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
            request = request.header("Content-Type", JOSE_MEDIA_TYPE);
            // The compact JWS is longer than the content it replaces: a
            // declared length follows it, or a transport would cut it.
            let length = value.len().to_string();
            for (name, declared) in &mut request.headers {
                if name.eq_ignore_ascii_case("content-length") {
                    declared.clone_from(&length);
                }
            }
            request.body = Some(value.into_bytes());
        }
    }
    if let Some(value) = token {
        // GNAP-9635-§7.2-M03 — present the token using the GNAP scheme.
        request = request.header("Authorization", format!("GNAP {}", value.as_str()));
    }
    Ok(request)
}
