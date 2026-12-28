//! Wire requests and independently scripted AS responses, without an AS store.
use gnap_client::{HttpTransport, sign_request};
use gnap_crypto::{
    httpsig::{Component, Message, SignatureInput, Tag, sign},
    proof::Signer,
    ps256::Ps256Signer,
    verify::{Expectations, NonceMemory, SignedRequest, verify_request},
};
use gnap_rs::{
    AccessPolicy, Audience, AudiencePolicy, AuthorizationError, Authorizer, TokenInfo, TrustedAs,
};
use gnap_types::{
    access::AccessItem,
    http::{HttpRequest, HttpResponse},
    rs::{IntrospectionResponse, ResourceServer},
    token::TokenValue,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    sync::OnceLock,
};

const GRANT: &str = "https://as.example/gnap?tenant=one";
const INTROSPECT: &str = "https://as.example/introspect";
const RESOURCE: &str = "https://rs.example/files/a?raw=%2f";
const VALUE: &str = "synthetic-token";

fn client() -> &'static Ps256Signer {
    static KEY: OnceLock<Ps256Signer> = OnceLock::new();
    KEY.get_or_init(|| {
        Ps256Signer::from_pkcs1_pem(include_str!("fixtures/rfc9421-b12.pkcs1.pem"), "same-kid")
            .unwrap()
    })
}
fn rs() -> &'static Ps256Signer {
    static KEY: OnceLock<Ps256Signer> = OnceLock::new();
    KEY.get_or_init(|| Ps256Signer::generate(2048, "same-kid").unwrap())
}
fn right() -> AccessItem {
    AccessItem::Reference("files:read".into())
}
fn response(value: &Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(value).unwrap(),
    }
}
fn active() -> Value {
    json!({"active":true,"iss":GRANT,"iat":1000,"exp":1100,"access":["files:read"],
        "key":{"proof":"httpsig","jwk":client().public_jwk().unwrap()}})
}
fn discovery() -> Value {
    json!({"grant_request_endpoint":GRANT,"introspection_endpoint":INTROSPECT,"key_proofs_supported":["httpsig"]})
}
#[derive(Default)]
struct Replay(RefCell<HashSet<String>>);
impl NonceMemory for Replay {
    fn remember_nonce(&self, value: &str, _: u64) -> bool {
        self.0.borrow_mut().insert(value.into())
    }
}
struct Scripted {
    discovery: HttpResponse,
    introspection: HttpResponse,
    error_at: Option<usize>,
    calls: RefCell<Vec<HttpRequest>>,
}
impl Scripted {
    fn new() -> Self {
        Self {
            discovery: response(&discovery()),
            introspection: response(&active()),
            error_at: None,
            calls: RefCell::default(),
        }
    }
}
impl HttpTransport for Scripted {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let mut calls = self.calls.borrow_mut();
        let position = calls.len() % 2;
        calls.push(request);
        if self.error_at == Some(position) {
            return Err("secret transport diagnostic must not escape");
        }
        Ok(if position == 0 {
            self.discovery.clone()
        } else {
            self.introspection.clone()
        })
    }
}
fn request() -> HttpRequest {
    sign_request(
        HttpRequest::new("GET", RESOURCE),
        client(),
        Some(&TokenValue::new(VALUE).unwrap()),
        1000,
    )
    .unwrap()
}
// An intentionally accepting callback with the required policy signature.
#[allow(clippy::unnecessary_wraps)]
const fn permit(_: &TokenInfo<'_>) -> Result<(), AuthorizationError> {
    Ok(())
}
fn authorize(
    transport: &Scripted,
    nonces: &Replay,
    request: &HttpRequest,
    audience: &AudiencePolicy,
    policy: &(impl AccessPolicy + ?Sized),
    clock: impl Fn() -> u64,
) -> Result<(), AuthorizationError> {
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let identity = ResourceServer::ByReference("rs-registration-not-audience".into());
    Authorizer::new(&trusted, &identity, transport, rs(), nonces, audience)
        .authorize(request, &[right()], policy, clock)
        .map(|authorized| {
            // With `httpsig`, the authenticated content is the body as sent.
            assert_eq!(
                authorized.content(),
                request.body.as_deref().unwrap_or_default()
            );
        })
}

#[test]
fn success_uses_two_exact_requests_and_a_distinct_rs_proof_without_cache() {
    let transport = Scripted::new();
    let nonces = Replay::default();
    for _ in 0..2 {
        assert_eq!(
            authorize(
                &transport,
                &nonces,
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Ok(())
        );
    }
    let calls = transport.calls.borrow();
    assert_eq!(calls.len(), 4);
    for pair in calls.chunks(2) {
        assert_eq!(
            (&*pair[0].method, &*pair[0].url),
            ("GET", "https://as.example/.well-known/gnap-as-rs")
        );
        let outgoing = &pair[1];
        assert_eq!((&*outgoing.method, &*outgoing.url), ("POST", INTROSPECT));
        assert!(outgoing.header_value("authorization").is_none());
        let body: Value = serde_json::from_slice(outgoing.body.as_ref().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"resource_server":"rs-registration-not-audience","access_token":VALUE,"proof":"httpsig","access":["files:read"]})
        );
        let signed = SignedRequest {
            method: &outgoing.method,
            target_uri: &outgoing.url,
            headers: &outgoing.headers,
            body: outgoing.body.as_deref(),
        };
        let expected = Expectations {
            now: 1000,
            max_clock_skew: 300,
            key_id: None,
        };
        assert!(verify_request(&signed, &rs().verifier(), &expected, &Replay::default()).is_ok());
        assert!(
            verify_request(&signed, &client().verifier(), &expected, &Replay::default()).is_err()
        );
    }
}

#[test]
fn trusted_endpoints_use_shared_url_validation_and_explicit_loopback_deviation() {
    for (grant, introspection) in [
        ("http://as.example/gnap", INTROSPECT),
        (GRANT, "http://as.example/i"),
        ("https://as.example/gnap#fragment", INTROSPECT),
        ("https:///missing", INTROSPECT),
    ] {
        assert!(TrustedAs::new(grant, introspection).is_err());
    }
    assert!(TrustedAs::new("http://127.0.0.1/gnap", "http://127.0.0.1/i").is_err());
    let local =
        TrustedAs::for_local_development("http://127.0.0.1:8080/gnap", "http://[::1]:8081/i")
            .unwrap();
    assert_eq!(
        local.discovery_endpoint(),
        "http://127.0.0.1:8080/.well-known/gnap-as-rs"
    );
    assert!(TrustedAs::for_local_development("http://evil.example/g", INTROSPECT).is_err());
    let separate = TrustedAs::new(GRANT, "https://trusted-separate.example/i").unwrap();
    assert_eq!(
        separate.introspection_endpoint(),
        "https://trusted-separate.example/i"
    );
}

#[test]
fn endpoint_userinfo_is_refused_without_confusing_at_in_path_or_query() {
    for (grant, endpoint) in [
        ("https://user@as.example/g", INTROSPECT),
        ("https://user:password@as.example/g", INTROSPECT),
        (GRANT, "https://user@as.example/i"),
        (GRANT, "https://user:password@as.example/i"),
    ] {
        assert_eq!(
            TrustedAs::new(grant, endpoint).unwrap_err(),
            gnap_types::message::DiscoveryError::InvalidEndpoint
        );
        assert_eq!(
            TrustedAs::for_local_development(grant, endpoint).unwrap_err(),
            gnap_types::message::DiscoveryError::InvalidEndpoint
        );
    }
    for local in [false, true] {
        let grant = "https://as.example/@path?email=owner@example";
        let endpoint = "https://as.example/introspect?contact=admin@example";
        let trusted = if local {
            TrustedAs::for_local_development(grant, endpoint)
        } else {
            TrustedAs::new(grant, endpoint)
        }
        .unwrap();
        assert_eq!(trusted.grant_endpoint(), grant);
        assert_eq!(trusted.introspection_endpoint(), endpoint);
        assert_eq!(
            trusted.discovery_endpoint(),
            "https://as.example/.well-known/gnap-as-rs"
        );
    }
}

#[test]
fn discovery_cannot_replace_configured_issuer_destination_or_proof() {
    let signed = request();
    assert_eq!(
        authorize(
            &Scripted::new(),
            &Replay::default(),
            &signed,
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Ok(())
    );
    for (field, value) in [
        ("grant_request_endpoint", json!("https://evil.example/gnap")),
        (
            "grant_request_endpoint",
            json!("https://as.example/other?tenant=one"),
        ),
        (
            "grant_request_endpoint",
            json!("https://as.example/gnap?tenant=two"),
        ),
        (
            "introspection_endpoint",
            json!("https://evil.example/introspect"),
        ),
        ("introspection_endpoint", Value::Null),
        ("key_proofs_supported", json!([])),
        ("key_proofs_supported", json!(["mtls"])),
    ] {
        let mut transport = Scripted::new();
        let mut metadata = discovery();
        metadata[field] = value;
        transport.discovery = response(&metadata);
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &signed,
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Unavailable),
            "{field} = {}",
            metadata[field]
        );
        assert_eq!(
            &*transport.calls.borrow(),
            &[HttpRequest::new(
                "GET",
                "https://as.example/.well-known/gnap-as-rs"
            )]
        );
    }
    let mut transport = Scripted::new();
    let mut metadata = discovery();
    metadata
        .as_object_mut()
        .unwrap()
        .remove("key_proofs_supported");
    transport.discovery = response(&metadata);
    assert_eq!(
        authorize(
            &transport,
            &Replay::default(),
            &signed,
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Ok(())
    );
}

#[test]
fn malformed_or_ambiguous_authorization_is_rejected_without_network_work() {
    for credentials in [
        "Bearer synthetic-token",
        "GNAP",
        "GNAP token suffix",
        "GNAP token\t",
        "GNAP ",
    ] {
        let transport = Scripted::new();
        let mut request = request();
        for (name, value) in &mut request.headers {
            if name.eq_ignore_ascii_case("authorization") {
                *value = credentials.into();
            }
        }
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request,
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Denied)
        );
        assert!(transport.calls.borrow().is_empty());
    }
    let transport = Scripted::new();
    let mut request = request();
    request
        .headers
        .push(("AUTHORIZATION".into(), format!("GNAP {VALUE}")));
    assert_eq!(
        authorize(
            &transport,
            &Replay::default(),
            &request,
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Denied)
    );
    assert!(transport.calls.borrow().is_empty());
}

#[test]
fn policy_acceptance_never_bypasses_a_wrong_key_or_tampered_request() {
    for attack in 0..4 {
        let mut request = request();
        let mut transport = Scripted::new();
        match attack {
            0 => {
                let mut value = active();
                value["key"]["jwk"] = serde_json::to_value(rs().public_jwk().unwrap()).unwrap();
                transport.introspection = response(&value);
            }
            1 => request.url = "https://rs.example/files/b?raw=%2f".into(),
            2 => request.method = "DELETE".into(),
            _ => {
                for (name, value) in &mut request.headers {
                    if name.eq_ignore_ascii_case("authorization") {
                        *value = "GNAP other-token".into();
                    }
                }
            }
        }
        let calls = Cell::new(0);
        let policy = |_: &TokenInfo<'_>| {
            calls.set(calls.get() + 1);
            Ok(())
        };
        let nonces = Replay::default();
        assert_eq!(
            authorize(
                &transport,
                &nonces,
                &request,
                &AudiencePolicy::IntrospectionContext,
                &policy,
                || 1000
            ),
            Err(AuthorizationError::Denied)
        );
        assert_eq!(calls.get(), 1);
        assert!(nonces.0.borrow().is_empty());
    }
}

#[test]
fn policy_refusal_preserves_the_nonce_and_a_later_replay_is_refused() {
    let transport = Scripted::new();
    let nonces = Replay::default();
    let request = request();
    for error in [AuthorizationError::Denied, AuthorizationError::Unavailable] {
        let policy = |_: &TokenInfo<'_>| Err(error);
        assert_eq!(
            authorize(
                &transport,
                &nonces,
                &request,
                &AudiencePolicy::IntrospectionContext,
                &policy,
                || 1000
            ),
            Err(error)
        );
        assert!(nonces.0.borrow().is_empty());
    }
    assert_eq!(
        authorize(
            &transport,
            &nonces,
            &request,
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Ok(())
    );
    assert_eq!(nonces.0.borrow().len(), 1);
    assert_eq!(
        authorize(
            &transport,
            &nonces,
            &request,
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Denied)
    );
}

#[test]
fn required_rights_are_nonempty_exact_and_not_overridden_by_policy() {
    let mut claims = active();
    claims["aud"] = json!("files");
    let transport = Scripted {
        introspection: response(&claims),
        ..Scripted::new()
    };
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let identity = ResourceServer::ByReference("rs".into());
    let nonces = Replay::default();
    let audience = AudiencePolicy::Exact("files".into());
    let authorizer = Authorizer::new(&trusted, &identity, &transport, rs(), &nonces, &audience);
    let read = [right()];
    let write = [AccessItem::Reference("files:write".into())];
    let content = br#"{"page":1}"#;
    let signed = |key: &Ps256Signer| {
        sign_request(
            HttpRequest::new("POST", RESOURCE).json_body(content.to_vec()),
            key,
            Some(&TokenValue::new(VALUE).unwrap()),
            1000,
        )
        .unwrap()
    };
    let request = signed(client());
    assert_eq!(
        authorizer.authorize(&request, &[], &permit, || 1000),
        Err(AuthorizationError::Denied)
    );
    assert!(transport.calls.borrow().is_empty());
    assert_eq!(
        authorizer.authorize(&request, &write, &permit, || 1000),
        Err(AuthorizationError::Denied)
    );
    // Keep the write and permissive policy, but remove a required claim.
    claims.as_object_mut().unwrap().remove("iat");
    let unusable = Scripted {
        introspection: response(&claims),
        ..Scripted::new()
    };
    assert_eq!(
        Authorizer::new(&trusted, &identity, &unusable, rs(), &nonces, &audience).authorize(
            &request,
            &write,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Unavailable)
    );
    // Profile rejection must keep its classification even when rights are absent.
    let unavailable = |_: &TokenInfo<'_>| Err(AuthorizationError::Unavailable);
    assert_eq!(
        authorizer.authorize(&request, &write, &unavailable, || 1000),
        Err(AuthorizationError::Unavailable)
    );
    // Vary one condition at a time against the same active read response.
    let wrong = AudiencePolicy::Exact("archive".into());
    assert_eq!(
        Authorizer::new(&trusted, &identity, &transport, rs(), &nonces, &wrong).authorize(
            &request,
            &read,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        authorizer.authorize(&signed(rs()), &read, &permit, || 1000),
        Err(AuthorizationError::Denied)
    );
    for now in [999, 1100] {
        assert_eq!(
            authorizer.authorize(&request, &read, &permit, || now),
            Err(AuthorizationError::Denied),
            "token time {now}"
        );
    }
    let refuse = |_: &TokenInfo<'_>| Err(AuthorizationError::Denied);
    assert_eq!(
        authorizer.authorize(&request, &read, &refuse, || 1000),
        Err(AuthorizationError::Denied)
    );
    assert!(nonces.0.borrow().is_empty());
    let accepted = authorizer
        .authorize(&request, &read, &permit, || 1000)
        .unwrap();
    assert_eq!(accepted.content(), content);
    assert_eq!(nonces.0.borrow().len(), 1);
}

#[test]
fn inactive_and_unusable_token_profiles_remain_fail_closed() {
    let inactive = Scripted {
        introspection: response(&json!({"active":false})),
        ..Scripted::new()
    };
    assert_eq!(
        authorize(
            &inactive,
            &Replay::default(),
            &request(),
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Denied)
    );
    for (field, value) in [
        ("iss", json!("https://evil.example/gnap")),
        ("iat", Value::Null),
        ("exp", json!(1000)),
        ("key", Value::Null),
        ("flags", json!(["bearer"])),
        ("flags", json!(["durable"])),
        ("unknown", json!(true)),
        ("nbf", json!(-1)),
        ("nbf", json!(1000.5)),
        ("nbf", Value::Null),
        ("sub", json!(4)),
        ("sub", Value::Null),
        ("instance_id", json!({})),
        ("aud", json!(["rs", 1])),
        ("aud", Value::Null),
    ] {
        let mut data = active();
        data[field] = value;
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        let nonces = Replay::default();
        assert_eq!(
            authorize(
                &transport,
                &nonces,
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Unavailable),
            "{field}"
        );
        assert!(nonces.0.borrow().is_empty());
    }
    for proof in [json!("mtls"), json!({"method":"httpsig","extra":true})] {
        let mut data = active();
        data["key"]["proof"] = proof;
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Unavailable)
        );
    }
}

#[test]
fn audience_is_explicit_and_never_inferred_from_the_rs_reference() {
    for audience in [
        json!("resource-audience"),
        json!(["other", "resource-audience"]),
    ] {
        let mut data = active();
        data["aud"] = audience;
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Unavailable)
        );
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::Exact("resource-audience".into()),
                &permit,
                || 1000
            ),
            Ok(())
        );
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::Exact("rs-registration-not-audience".into()),
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Denied)
        );
    }
    assert_eq!(
        authorize(
            &Scripted::new(),
            &Replay::default(),
            &request(),
            &AudiencePolicy::Exact("resource-audience".into()),
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Denied)
    );
}

#[test]
fn policy_receives_strict_typed_claims_without_keys_or_raw_tokens() {
    let mut data = active();
    data["aud"] = json!(["rs-audience"]);
    data["nbf"] = json!(1000);
    data["sub"] = json!("owner");
    data["instance_id"] = json!("client-instance");
    let transport = Scripted {
        introspection: response(&data),
        ..Scripted::new()
    };
    let policy = |info: &TokenInfo<'_>| {
        assert_eq!(info.access, &[right()]);
        assert_eq!(info.issued_at, 1000);
        assert_eq!(info.expires_at, 1100);
        assert_eq!(info.not_before, Some(1000));
        assert_eq!(info.subject, Some("owner"));
        assert_eq!(info.instance_id, Some("client-instance"));
        assert_eq!(info.audience, Some(Audience::Multiple(vec!["rs-audience"])));
        Ok(())
    };
    assert_eq!(
        authorize(
            &transport,
            &Replay::default(),
            &request(),
            &AudiencePolicy::Exact("rs-audience".into()),
            &policy,
            || 1000
        ),
        Ok(())
    );
}

#[test]
fn three_clock_reads_enforce_expiration_monotonicity_and_not_before_without_skew() {
    for (times, expected, consumed) in [
        ([1000, 1000, 1000], Ok(()), true),
        ([1000, 999, 1000], Err(AuthorizationError::Denied), false),
        ([1000, 1001, 1000], Err(AuthorizationError::Denied), true),
        ([1000, 1099, 1100], Err(AuthorizationError::Denied), true),
        ([1000, 1100, 1100], Err(AuthorizationError::Denied), false),
        ([999, 999, 999], Err(AuthorizationError::Denied), false),
    ] {
        let position = Cell::new(0);
        let clock = || {
            let index = position.get();
            position.set(index + 1);
            times[index]
        };
        let nonces = Replay::default();
        assert_eq!(
            authorize(
                &Scripted::new(),
                &nonces,
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                clock
            ),
            expected
        );
        assert_eq!(!nonces.0.borrow().is_empty(), consumed);
        assert_eq!(position.get(), if consumed { 3 } else { 2 });
    }
    for (nbf, expected) in [
        (999, Ok(())),
        (1000, Ok(())),
        (1001, Err(AuthorizationError::Denied)),
    ] {
        let mut data = active();
        data["nbf"] = json!(nbf);
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        assert_eq!(
            authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            expected
        );
    }
}

#[test]
fn network_status_mime_json_and_body_limits_are_redacted_unavailability() {
    // A valid inactive body is a decision only when the AS returns success.
    let mut inactive = Scripted {
        introspection: response(&json!({"active":false})),
        ..Scripted::new()
    };
    let nonces = Replay::default();
    let signed = request();
    for (status, expected) in [
        (200, AuthorizationError::Denied),
        (503, AuthorizationError::Unavailable),
    ] {
        inactive.introspection.status = status;
        assert_eq!(
            authorize(
                &inactive,
                &nonces,
                &signed,
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000,
            ),
            Err(expected),
            "inactive response with status {status}"
        );
    }
    assert_eq!(inactive.calls.borrow().len(), 4);
    assert!(nonces.0.borrow().is_empty());
    for stage in 0..2 {
        for mode in 0..7 {
            let mut transport = Scripted::new();
            let response = if stage == 0 {
                &mut transport.discovery
            } else {
                &mut transport.introspection
            };
            match mode {
                0 => response.status = 503,
                1 => response.headers.clear(),
                2 => response
                    .headers
                    .push(("CONTENT-TYPE".into(), "application/json".into())),
                3 => response.headers[0].1 = "text/html".into(),
                4 => response.body = b"{invalid sensitive token response".to_vec(),
                5 => response.body = vec![b' '; 8193],
                _ => transport.error_at = Some(stage),
            }
            let error = authorize(
                &transport,
                &Replay::default(),
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000,
            )
            .unwrap_err();
            assert_eq!(error, AuthorizationError::Unavailable);
            assert_eq!(error.to_string(), "resource authorization unavailable");
            assert_eq!(format!("{error:?}"), "Unavailable");
            assert_eq!(transport.calls.borrow().len(), stage + 1);
        }
    }
    let mut transport = Scripted::new();
    transport.introspection.body.resize(8192, b' ');
    transport.introspection.headers[0].1 = "Application/JSON; charset=utf-8".into();
    assert_eq!(
        authorize(
            &transport,
            &Replay::default(),
            &request(),
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Ok(())
    );
}

fn resource_request(method: &str) -> HttpRequest {
    HttpRequest::new(method, RESOURCE).header("Authorization", format!("GNAP {VALUE}"))
}

fn add_signature(
    request: &mut HttpRequest,
    label: &str,
    signer: &Ps256Signer,
    tag: Tag,
    created: u64,
    nonce: Option<&str>,
) {
    let message = Message {
        method: &request.method,
        target_uri: &request.url,
        authorization: request.header_value("authorization"),
        content_digest: request.header_value("content-digest"),
        other: Vec::new(),
    };
    let mut components = vec![
        Component::Method,
        Component::TargetUri,
        Component::Authorization,
    ];
    if message.content_digest.is_some() {
        components.push(Component::ContentDigest);
    }
    let headers = sign(
        &message,
        &SignatureInput {
            components,
            created,
            keyid: signer.key_id().into(),
            nonce: nonce.map(str::to_owned),
            tag,
        },
        signer,
        label,
    )
    .unwrap();
    request.headers.push(("Signature-Input".into(), headers.0));
    request.headers.push(("Signature".into(), headers.1));
}

fn check_proof(request: &HttpRequest, nonces: &Replay) -> Result<(), AuthorizationError> {
    authorize(
        &Scripted::new(),
        nonces,
        request,
        &AudiencePolicy::IntrospectionContext,
        &permit,
        || 1000,
    )
}

#[test]
fn nonce_is_required_even_when_otherwise_valid_signature_omits_it() {
    for nonce in [None, Some("")] {
        let mut request = resource_request("GET");
        add_signature(&mut request, "sig1", client(), Tag::Gnap, 1000, nonce);
        let nonces = Replay::default();
        assert_eq!(
            check_proof(&request, &nonces),
            Err(AuthorizationError::Denied)
        );
        assert!(nonces.0.borrow().is_empty());
    }
}

#[test]
fn httpsig_requires_one_complete_candidate_and_spends_only_its_nonce() {
    let paired = |request: &HttpRequest, second: &Ps256Signer| {
        use gnap_crypto::Verifier;
        use gnap_crypto::httpsig::{
            parse_covered_components, parse_signature_params, parse_signatures, signature_base,
        };

        for field in ["signature", "signature-input"] {
            let mut labels: Vec<_> = request
                .header_values(field)
                .map(|item| item.split_once('=').unwrap().0)
                .collect();
            labels.sort_unstable();
            assert_eq!(labels, ["first", "second"], "{field}");
        }
        let pairs = parse_signatures(
            &request.combined_header_value("signature-input").unwrap(),
            &request.combined_header_value("signature").unwrap(),
        )
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        assert_eq!(pairs.len(), 2);
        let message = Message {
            method: &request.method,
            target_uri: &request.url,
            authorization: request.header_value("authorization"),
            content_digest: None,
            other: Vec::new(),
        };
        for (label, nonce, key) in [
            ("first", "rotate", client()),
            ("second", "ordinary", second),
        ] {
            let pair = pairs.iter().find(|pair| pair.label == label).unwrap();
            let params = parse_signature_params(&pair.raw_params).unwrap();
            assert_eq!(params.nonce.as_deref(), Some(nonce));
            let covered = parse_covered_components(&pair.raw_params).unwrap();
            let base = signature_base(&message, &covered, &pair.raw_params).unwrap();
            key.verifier()
                .verify(base.as_bytes(), &pair.signature)
                .unwrap();
        }
    };
    let nonces = Replay::default();
    let mut first = resource_request("GET");
    // Sign the wrong tag, so the signature itself still verifies.
    add_signature(
        &mut first,
        "first",
        client(),
        Tag::GnapRotate,
        1000,
        Some("rotate"),
    );
    assert_eq!(
        check_proof(&first, &nonces),
        Err(AuthorizationError::Denied)
    );
    assert!(nonces.0.borrow().is_empty());

    // The second signature has the right tag and key ID, but the wrong key.
    assert_eq!(client().key_id(), rs().key_id());
    let mut split = first.clone();
    add_signature(
        &mut split,
        "second",
        rs(),
        Tag::Gnap,
        1000,
        Some("ordinary"),
    );
    paired(&split, rs());
    assert_eq!(
        check_proof(&split, &nonces),
        Err(AuthorizationError::Denied)
    );
    assert!(nonces.0.borrow().is_empty());

    add_signature(
        &mut first,
        "second",
        client(),
        Tag::Gnap,
        1000,
        Some("ordinary"),
    );
    paired(&first, client());
    assert_eq!(check_proof(&first, &nonces), Ok(()));
    assert_eq!(*nonces.0.borrow(), HashSet::from(["ordinary".to_owned()]));
    assert_eq!(
        check_proof(&first, &nonces),
        Err(AuthorizationError::Denied)
    );
}

#[test]
fn httpsig_skips_a_valid_signature_without_the_required_nonce() {
    let mut request = resource_request("GET");
    add_signature(&mut request, "first", client(), Tag::Gnap, 1000, None);
    add_signature(
        &mut request,
        "second",
        client(),
        Tag::Gnap,
        1000,
        Some("fresh"),
    );
    let nonces = Replay::default();
    assert_eq!(check_proof(&request, &nonces), Ok(()));
    assert_eq!(*nonces.0.borrow(), HashSet::from(["fresh".to_owned()]));
}

#[test]
fn httpsig_accepts_both_clock_limits_and_refuses_one_second_beyond() {
    // Keep token validity and all three clock reads fixed. Only created varies.
    let skew = gnap_rs::MAX_CLOCK_SKEW;
    for (limit, beyond) in [
        (1000 - skew, 1000 - skew - 1),
        (1000 + skew, 1000 + skew + 1),
    ] {
        let nonces = Replay::default();
        let signed = |created| {
            let mut request = resource_request("GET");
            add_signature(
                &mut request,
                "sig1",
                client(),
                Tag::Gnap,
                created,
                Some("timed"),
            );
            request
        };
        assert_eq!(
            check_proof(&signed(beyond), &nonces),
            Err(AuthorizationError::Denied),
            "created={beyond}"
        );
        assert!(nonces.0.borrow().is_empty());
        assert_eq!(
            check_proof(&signed(limit), &nonces),
            Ok(()),
            "created={limit}"
        );
        assert!(nonces.0.borrow().contains("timed"));
    }
}

#[test]
fn httpsig_requires_a_signed_sha256_digest_matching_the_received_body() {
    use gnap_crypto::digest::{DigestAlgorithm, content_digest};
    let body = b"{}";
    let digest = content_digest(body, DigestAlgorithm::Sha256);
    let signed = |field: Option<&str>| {
        let mut request = resource_request("POST").json_body(body.to_vec());
        if let Some(value) = field {
            request = request.header("Content-Digest", value);
        }
        add_signature(
            &mut request,
            "sig1",
            client(),
            Tag::Gnap,
            1000,
            Some("body"),
        );
        request
    };
    let sha512 = content_digest(body, DigestAlgorithm::Sha512);
    let valid = signed(Some(&format!("{sha512}, {digest}")));
    let mut stripped = valid.clone();
    stripped.body = None;
    let nonces = Replay::default();
    for (case, request) in [
        ("changed", valid.clone().json_body(b"[]".to_vec())),
        ("stripped", stripped),
        ("uncovered", signed(None).header("Content-Digest", &digest)),
        ("sha-512 only", signed(Some(&sha512))),
    ] {
        assert_eq!(
            check_proof(&request, &nonces),
            Err(AuthorizationError::Denied),
            "{case}"
        );
        assert!(nonces.0.borrow().is_empty(), "{case}");
    }
    let sha256_only = signed(Some(&digest));
    assert_eq!(check_proof(&sha256_only, &nonces), Ok(()));
    assert_eq!(*nonces.0.borrow(), HashSet::from(["body".to_owned()]));

    // The combined field is also valid. It uses the same fixed nonce.
    let nonces = Replay::default();
    assert_eq!(check_proof(&valid, &nonces), Ok(()));
    assert!(nonces.0.borrow().contains("body"));
}

#[test]
fn well_formed_bearer_reference_binding_and_malformed_jwk_are_not_supported() {
    for mode in 0..3 {
        let mut data = active();
        match mode {
            0 => {
                data["flags"] = json!(["bearer"]);
                data.as_object_mut().unwrap().remove("key");
            }
            1 => data["key"] = json!("client-key-reference"),
            _ => {
                data["key"]["jwk"].as_object_mut().unwrap().remove("n");
            }
        }
        // These are usable introspection envelopes. The RS profile, rather
        // than a missing-bound-key envelope check, must refuse them.
        let _: gnap_types::rs::IntrospectionResponse =
            serde_json::from_value(data.clone()).unwrap();
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        let nonces = Replay::default();
        assert_eq!(
            authorize(
                &transport,
                &nonces,
                &request(),
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000
            ),
            Err(AuthorizationError::Unavailable)
        );
        assert!(nonces.0.borrow().is_empty());
    }
}

#[test]
fn by_value_rs_identity_is_serialized_without_becoming_the_audience_or_client_key() {
    let public_identity = json!({"key":{"proof":"httpsig","jwk":rs().public_jwk().unwrap()}});
    let identity: ResourceServer = serde_json::from_value(public_identity.clone()).unwrap();
    let mut data = active();
    data["aud"] = json!("resource-audience");
    let transport = Scripted {
        introspection: response(&data),
        ..Scripted::new()
    };
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let nonces = Replay::default();
    assert_eq!(
        Authorizer::new(
            &trusted,
            &identity,
            &transport,
            rs(),
            &nonces,
            &AudiencePolicy::Exact("resource-audience".into())
        )
        .authorize(&request(), &[right()], &permit, || 1000)
        .map(drop),
        Ok(())
    );
    let calls = transport.calls.borrow();
    let outgoing: Value = serde_json::from_slice(calls[1].body.as_ref().unwrap()).unwrap();
    assert_eq!(outgoing["resource_server"], public_identity);
    assert_eq!(outgoing["access_token"], VALUE);
    assert_eq!(outgoing["proof"], "httpsig");
    assert_eq!(nonces.0.borrow().len(), 1);
}

/// A token bound to an ES256 or Ed25519 key authorizes a request signed with
/// it, and refuses the same request when the AS names the other key.
#[test]
fn es256_and_ed25519_token_keys_authorize_their_own_requests_only() {
    use gnap_crypto::{Ed25519Signer, Es256Signer, JwkSigner};

    // The same `kid`, so that only the key material tells the two apart.
    let es256 = Es256Signer::generate("same-kid").unwrap();
    let ed25519 = Ed25519Signer::generate("same-kid").unwrap();
    let pairs: [(&dyn JwkSigner, &dyn JwkSigner); 2] = [(&es256, &ed25519), (&ed25519, &es256)];
    for (signer, other) in pairs {
        let signed = sign_request(
            HttpRequest::new("GET", RESOURCE),
            signer,
            Some(&TokenValue::new(VALUE).unwrap()),
            1000,
        )
        .unwrap();
        for (named, expected) in [(signer, Ok(())), (other, Err(AuthorizationError::Denied))] {
            let mut introspection = active();
            introspection["key"]["jwk"] = Value::Object(named.public_jwk().unwrap());
            let transport = Scripted {
                introspection: response(&introspection),
                ..Scripted::new()
            };
            let outcome = authorize(
                &transport,
                &Replay::default(),
                &signed,
                &AudiencePolicy::IntrospectionContext,
                &permit,
                || 1000,
            );
            assert_eq!(
                outcome,
                expected,
                "{} request, {} key",
                signer.algorithm(),
                named.algorithm()
            );
        }
    }
}

#[test]
fn httpsig_parameters_bind_each_side_of_introspection_to_its_own_key() {
    use gnap_crypto::{Ed25519Signer, Es256Signer};
    let caller = Ed25519Signer::generate("client").unwrap();
    let service = Es256Signer::generate("rs").unwrap();
    let signed = sign_request(
        HttpRequest::new("POST", RESOURCE).json_body(b"{}".to_vec()),
        &caller,
        Some(&TokenValue::new(VALUE).unwrap()),
        1000,
    )
    .unwrap();
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let client_proof = json!({"method":"httpsig","alg":"ed25519","content-digest-alg":"sha-256"});
    let rs_proof =
        json!({"method":"httpsig","alg":"ecdsa-p256-sha256","content-digest-alg":"sha-256"});
    let empty = json!({"method":"httpsig"});
    let no_algorithm = json!({"method":"httpsig","content-digest-alg":"sha-256"});
    for (outgoing, incoming, calls, expected) in [
        (&rs_proof, &client_proof, 2, Ok(())),
        (
            &rs_proof,
            &rs_proof,
            2,
            Err(AuthorizationError::Unavailable),
        ),
        (&rs_proof, &empty, 2, Err(AuthorizationError::Unavailable)),
        (
            &rs_proof,
            &no_algorithm,
            2,
            Err(AuthorizationError::Unavailable),
        ),
        (
            &client_proof,
            &client_proof,
            0,
            Err(AuthorizationError::Unavailable),
        ),
        (
            &empty,
            &client_proof,
            0,
            Err(AuthorizationError::Unavailable),
        ),
        (
            &no_algorithm,
            &client_proof,
            0,
            Err(AuthorizationError::Unavailable),
        ),
    ] {
        let identity = serde_json::from_value(
            json!({"key":{"proof":outgoing,"jwk":service.public_jwk().unwrap()}}),
        )
        .unwrap();
        let mut data = active();
        data["key"] = json!({"proof":incoming,"jwk":caller.public_jwk().unwrap()});
        let transport = Scripted {
            introspection: response(&data),
            ..Scripted::new()
        };
        let replay = Replay::default();
        let result = Authorizer::new(
            &trusted,
            &identity,
            &transport,
            &service,
            &replay,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(&signed, &[right()], &permit, || 1000)
        .map(drop);
        assert_eq!(result, expected);
        assert_eq!(transport.calls.borrow().len(), calls);
        assert_eq!(replay.0.borrow().len(), usize::from(expected.is_ok()));
    }
}

#[test]
fn a_by_value_rs_proves_its_own_public_key_before_network_work() {
    use gnap_crypto::Ed25519Signer;
    let service = Ed25519Signer::generate("rs").unwrap();
    let other = Ed25519Signer::generate("rs").unwrap();
    let jose = gnap_crypto::Rs256Signer::from_pkcs1_pem(
        include_str!("fixtures/rfc9421-b12.pkcs1.pem"),
        "rs",
    )
    .unwrap();
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let signed = request();
    for (signer, mut key, allowed) in [
        (
            &jose as &dyn Signer,
            json!({"jwk":jose.public_jwk().unwrap()}),
            false,
        ),
        (&service, json!({"jwk":other.public_jwk().unwrap()}), false),
        (
            &service,
            json!({"cert":"-----BEGIN PRIVATE KEY-----"}),
            false,
        ),
        (&service, json!({"jwk":service.public_jwk().unwrap()}), true),
    ] {
        key["proof"] = json!("httpsig");
        let identity = serde_json::from_value(json!({"key":key})).unwrap();
        let transport = Scripted::new();
        let replay = Replay::default();
        let outcome = Authorizer::new(
            &trusted,
            &identity,
            &transport,
            signer,
            &replay,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(&signed, &[right()], &permit, || 1000)
        .map(drop);
        assert_eq!(
            outcome,
            if allowed {
                Ok(())
            } else {
                Err(AuthorizationError::Unavailable)
            }
        );
        assert_eq!(transport.calls.borrow().len(), if allowed { 2 } else { 0 });
        assert_eq!(replay.0.borrow().len(), usize::from(allowed));
    }
}

#[test]
fn rs_extensions_cannot_replace_the_key() {
    let trusted = TrustedAs::new(GRANT, INTROSPECT).unwrap();
    let signed = request();
    for shadow in [true, false] {
        let mut identity: ResourceServer =
            serde_json::from_value(json!({"key":"reference","example":true})).unwrap();
        if shadow {
            let ResourceServer::ByValue(server) = &mut identity else {
                unreachable!()
            };
            server
                .extra
                .insert("key".into(), json!({"proof":"httpsig","jwk":{"d":"dummy"}}));
        }
        let transport = Scripted::new();
        let replay = Replay::default();
        let outcome = Authorizer::new(
            &trusted,
            &identity,
            &transport,
            rs(),
            &replay,
            &AudiencePolicy::IntrospectionContext,
        )
        .authorize(&signed, &[right()], &permit, || 1000)
        .map(drop);
        if shadow {
            assert_eq!(outcome, Err(AuthorizationError::Unavailable));
            assert!(transport.calls.borrow().is_empty());
        } else {
            assert_eq!(outcome, Ok(()));
            let sent: Value =
                serde_json::from_slice(transport.calls.borrow()[1].body.as_ref().unwrap()).unwrap();
            assert_eq!(
                sent["resource_server"],
                json!({"key":"reference","example":true})
            );
        }
    }
}

#[test]
fn sample_read() {
    let transport = Scripted::new();
    let nonces = Replay::default();
    let read = request();
    let _ = rs();
    let start = std::time::Instant::now();
    let result = authorize(
        &transport,
        &nonces,
        &read,
        &AudiencePolicy::IntrospectionContext,
        &permit,
        || 1000,
    );
    let elapsed = start.elapsed().as_nanos();
    result.unwrap();
    assert_eq!(transport.calls.borrow().len(), 2);
    assert_eq!(nonces.0.borrow().len(), 1);
    let bytes = read.method.len()
        + read.url.len()
        + read
            .headers
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>();
    println!("sample read {bytes} {elapsed}");
}

#[test]
fn an_omitted_introspection_endpoint_stops_the_resource_server() {
    let mut transport = Scripted::new();
    let mut metadata = discovery();
    metadata
        .as_object_mut()
        .unwrap()
        .remove("introspection_endpoint");
    transport.discovery = response(&metadata);
    assert_eq!(
        authorize(
            &transport,
            &Replay::default(),
            &request(),
            &AudiencePolicy::IntrospectionContext,
            &permit,
            || 1000
        ),
        Err(AuthorizationError::Unavailable)
    );
    let calls = transport.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "GET");
}

#[test]
fn reading_an_active_extension_and_authorizing_a_request_are_separate() {
    let mut baseline = active();
    baseline["aud"] = json!("photos");
    let request = request();
    let audience = AudiencePolicy::Exact("photos".into());
    // Synthetic response fields. Keep the key, audience, times and rights fixed.
    for (with_format, with_grant) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut reply = baseline.clone();
        if with_format {
            reply["format"] = json!("opaque");
        }
        if with_grant {
            reply["grant_id"] = json!("example-grant");
        }
        let transport = Scripted {
            introspection: response(&reply),
            ..Scripted::new()
        };
        let parsed: IntrospectionResponse =
            serde_json::from_slice(&transport.introspection.body).unwrap();
        let IntrospectionResponse::Active(token) = parsed else {
            panic!("expected an active reply");
        };
        token.validate().unwrap();
        for (field, expected) in [
            ("format", with_format.then(|| json!("opaque"))),
            ("grant_id", with_grant.then(|| json!("example-grant"))),
            ("aud", Some(json!("photos"))),
        ] {
            assert_eq!(reply.get(field), expected.as_ref(), "{field}");
            assert_eq!(token.extra.get(field), reply.get(field), "{field}");
        }

        let nonces = Replay::default();
        let decisions = Cell::new(0);
        let policy = |_: &TokenInfo<'_>| {
            decisions.set(decisions.get() + 1);
            Ok(())
        };
        let result = authorize(&transport, &nonces, &request, &audience, &policy, || 1000);
        let calls = transport.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0],
            HttpRequest::new("GET", "https://as.example/.well-known/gnap-as-rs")
        );
        assert_eq!(calls[1].method, "POST");
        assert_eq!(calls[1].url, INTROSPECT);
        if with_format || with_grant {
            let fields = format_args!("format={with_format}, grant_id={with_grant}");
            assert_eq!(result, Err(AuthorizationError::Unavailable), "{fields}");
            assert_eq!(decisions.get(), 0, "{fields}");
            assert!(nonces.0.borrow().is_empty(), "{fields}");
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(decisions.get(), 1);
            assert_eq!(nonces.0.borrow().len(), 1);
        }
    }
}
