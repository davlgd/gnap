//! RFC 9767 discovery and introspection message boundaries.

use gnap_registry::RsErrorCode;
use gnap_types::rs::{
    IntrospectionRequest, IntrospectionResponse, ResourceRegistrationRequest,
    ResourceRegistrationResponse, ResourceServer, RsDiscovery, RsErrorResponse,
};

#[test]
fn registration_preserves_omission_false_empty_lists_and_unknown_parameters() {
    for (formats, expected) in [
        ("", None),
        (",\"token_formats_supported\":[]", Some(Vec::new())),
    ] {
        let body =
            format!(r#"{{"resource_server":"files","access":["read"],"extension":true{formats}}}"#);
        let request: ResourceRegistrationRequest = serde_json::from_str(&body).unwrap();
        assert_eq!(request.token_formats_supported, expected);
        assert_eq!(request.token_introspection_required, None);
        assert_eq!(request.extra["extension"], true);
    }
    let request: ResourceRegistrationRequest = serde_json::from_str(
        r#"{"resource_server":"files","access":[],"token_introspection_required":false}"#,
    )
    .unwrap();
    assert_eq!(request.token_introspection_required, Some(false));
    // Empty access is represented by the type and refused by the selected SDK profile.
    assert_eq!(request.access, Vec::<gnap_types::access::AccessItem>::new());
}

#[test]
fn registration_requires_fields_and_rejects_wrong_optional_types() {
    for body in [
        r#"{"access":[]}"#,
        r#"{"resource_server":"files"}"#,
        r#"{"resource_server":"files","access":null}"#,
        r#"{"resource_server":"files","access":[],"token_formats_supported":null}"#,
        r#"{"resource_server":"files","access":[],"token_formats_supported":"jwt-signed"}"#,
        r#"{"resource_server":"files","access":[],"token_introspection_required":null}"#,
        r#"{"resource_server":"files","access":[],"token_introspection_required":1}"#,
        r#"{"resource_server":"files","access":[],"access":["read"]}"#,
    ] {
        assert!(
            serde_json::from_str::<ResourceRegistrationRequest>(body).is_err(),
            "{body}"
        );
    }
}

#[test]
fn registered_reference_is_a_required_json_string_not_an_access_token() {
    let wire = serde_json::json!({"resource_reference":"espace / 雪", "extension":true});
    let response: ResourceRegistrationResponse = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(response.resource_reference, "espace / 雪");
    assert_eq!(serde_json::to_value(response).unwrap(), wire);
    for body in [
        r"{}",
        r#"{"resource_reference":1}"#,
        r#"{"resource_reference":"ref","instance_id":null}"#,
    ] {
        assert!(serde_json::from_str::<ResourceRegistrationResponse>(body).is_err());
    }
}

#[test]
fn introspection_has_its_own_required_resource_server_identity() {
    let request: IntrospectionRequest = serde_json::from_str(
        r#"{"access_token":"opaque","resource_server":"files","extension":true}"#,
    )
    .unwrap();
    assert_eq!(request.resource_server.as_reference(), Some("files"));
    assert!(request.proof.is_none());
    assert!(request.access.is_none());
    assert_eq!(request.extra["extension"], true);
    for body in [
        r#"{"access_token":"opaque","client":"files"}"#,
        r#"{"resource_server":"files"}"#,
        r#"{"access_token":"opaque","resource_server":{}}"#,
        r#"{"access_token":"opaque","resource_server":""}"#,
    ] {
        assert!(serde_json::from_str::<IntrospectionRequest>(body).is_err());
    }
    let value: ResourceServer = serde_json::from_str(r#"{"key":"registered-rs-key"}"#).unwrap();
    assert!(value.as_value().is_some());
}

#[test]
fn inactive_is_only_active_false_and_active_requires_issuer_and_access() {
    assert_eq!(
        serde_json::to_string(&IntrospectionResponse::Inactive).unwrap(),
        r#"{"active":false}"#
    );
    for body in [
        r#"{"active":false,"access":[]}"#,
        r#"{"active":false,"extension":true}"#,
        r#"{"active":true,"access":[]}"#,
        r#"{"active":true,"iss":"https://as.example/gnap"}"#,
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","value":"secret"}"#,
    ] {
        assert!(
            serde_json::from_str::<IntrospectionResponse>(body).is_err(),
            "{body}"
        );
    }
}

#[test]
fn discovery_is_at_the_grant_origin_not_its_path_or_query() {
    let discovery: RsDiscovery = serde_json::from_str(
        r#"{"grant_request_endpoint":"https://as.example:8443/a/gnap?tenant=1","introspection_endpoint":"https://as.example:8443/introspect"}"#,
    )
    .unwrap();
    assert_eq!(
        discovery.discovery_url().unwrap(),
        "https://as.example:8443/.well-known/gnap-as-rs"
    );
    for endpoint in [
        "http://as.example/gnap",
        "https:///gnap",
        "https://as.example/gnap#fragment",
    ] {
        let mut invalid = discovery.clone();
        invalid.grant_request_endpoint = endpoint.into();
        assert!(invalid.discovery_url().is_err());
    }
}

#[test]
fn key_binding_and_duplicate_response_fields_are_not_ambiguous() {
    for body in [
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","key":"registered-client-key","extension":true}"#,
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","flags":["bearer"]}"#,
    ] {
        let response: IntrospectionResponse = serde_json::from_str(body).unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::from_str::<serde_json::Value>(body).unwrap()
        );
    }
    for body in [
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap"}"#,
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","key":"key","flags":["bearer"]}"#,
        r#"{"active":false,"active":true}"#,
        r#"{"active":true,"access":[],"access":["expanded"],"iss":"https://as.example/gnap","key":"key"}"#,
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","key":"key","manage":{"uri":"https://as.example/token/handle"}}"#,
    ] {
        assert!(
            serde_json::from_str::<IntrospectionResponse>(body).is_err(),
            "{body}"
        );
    }
}

#[test]
fn rs_errors_are_strings_or_objects_inside_a_single_error_field() {
    for (body, expected_code, expected_description) in [
        (
            r#"{"error":"invalid_resource_server"}"#,
            RsErrorCode::InvalidResourceServer,
            None,
        ),
        (
            r#"{"error":{"code":"invalid_access","description":"Not permitted for this RS"}}"#,
            RsErrorCode::InvalidAccess,
            Some("Not permitted for this RS"),
        ),
    ] {
        let response: RsErrorResponse = serde_json::from_str(body).unwrap();
        let code = response.error.code.as_str();
        assert!(!code.is_empty() && code.is_ascii());
        assert_eq!(response.error.code, expected_code);
        assert_eq!(response.error.description.as_deref(), expected_description);
        let envelope = serde_json::to_value(response).unwrap();
        assert_eq!(envelope.as_object().unwrap().len(), 1);
        assert!(envelope.get("error").is_some());
        assert_eq!(
            envelope,
            serde_json::from_str::<serde_json::Value>(body).unwrap()
        );
    }
    for body in [
        r#"{"error":"invalid_access","active":false}"#,
        r#"{"error":{"code":"invalid_access","description":"Denied"},"active":false}"#,
        r#"{"error":false}"#,
        r#"{"error":""}"#,
        r#"{"error":{"code":""}}"#,
        r#"{"error":"échec"}"#,
        r#"{"error":{"code":"échec"}}"#,
        r#"{"error":{"description":"missing code"}}"#,
    ] {
        assert!(serde_json::from_str::<RsErrorResponse>(body).is_err());
    }
}

#[test]
fn http_loopback_is_an_explicit_discovery_deviation() {
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let discovery: RsDiscovery = serde_json::from_value(serde_json::json!({"grant_request_endpoint":format!("http://{host}:8080/gnap?x=1"),"introspection_endpoint":format!("http://{host}:8080/introspect")})).unwrap();
        assert!(discovery.discovery_url().is_err());
        assert_eq!(
            discovery.discovery_url_for_local_development().unwrap(),
            format!("http://{host}:8080/.well-known/gnap-as-rs")
        );
    }
    for endpoint in [
        "http://remote.example/gnap",
        "https://[::1]evil/gnap",
        "https://as.example:bad/gnap",
    ] {
        let discovery: RsDiscovery =
            serde_json::from_value(serde_json::json!({"grant_request_endpoint":endpoint})).unwrap();
        assert!(discovery.discovery_url_for_local_development().is_err());
    }
}

#[test]
fn introspection_preserves_duplicate_proof_fields_for_validation() {
    let raw = r#"{"active":true,"access":[],"iss":"https://as.example/gnap","key":{"proof":{"method":"httpsig","alg":"other","alg":"ed25519","content-digest-alg":"sha-256"},"jwk":{"alg":"EdDSA","kid":"a"}}}"#;
    let err = serde_json::from_str::<IntrospectionResponse>(raw).unwrap_err();
    assert!(
        err.to_string().contains("a method object repeats a field"),
        "{err}"
    );
    let valid = raw.replace(r#""alg":"other","#, "");
    assert!(serde_json::from_str::<IntrospectionResponse>(&valid).is_ok());
    for bad in [
        r#"{"active":false,"key":null}"#,
        r#"{"active":true,"access":[],"iss":"https://as.example/gnap","key":null,"key":"k"}"#,
    ] {
        assert!(serde_json::from_str::<IntrospectionResponse>(bad).is_err());
    }
}

#[test]
fn grant_endpoint_is_required_even_with_a_pinned_introspection_url() {
    let mut reply = serde_json::json!({"introspection_endpoint":"https://as.example/introspect"});
    assert!(serde_json::from_value::<RsDiscovery>(reply.clone()).is_err());
    reply["grant_request_endpoint"] = serde_json::json!("https://as.example/grant");
    assert!(serde_json::from_value::<RsDiscovery>(reply).is_ok());
}

#[test]
fn registration_preserves_each_introspection_choice_and_format_list() {
    for choice in [None, Some(false), Some(true)] {
        for formats in [None, Some(Vec::<String>::new())] {
            let mut body = serde_json::json!({"resource_server":"files","access":["read"]});
            if let Some(value) = choice {
                body["token_introspection_required"] = serde_json::json!(value);
            }
            if let Some(list) = formats {
                body["token_formats_supported"] = serde_json::json!(list);
            }
            let request: ResourceRegistrationRequest =
                serde_json::from_value(body.clone()).unwrap();
            assert_eq!(request.token_introspection_required, choice);
            assert_eq!(serde_json::to_value(request).unwrap(), body);
        }
    }
}
