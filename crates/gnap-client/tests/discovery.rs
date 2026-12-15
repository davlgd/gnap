//! Client-facing AS discovery over a recording transport (RFC 9635 §9).

use gnap_client::{
    ClientError, HttpRequest, HttpResponse, HttpTransport, discover, discovery::MAX_DISCOVERY_BYTES,
};
use serde_json::json;
use std::cell::RefCell;

const URL: &str = "https://as.example:8443/path@rs/tx?tenant=a%2Fb";

struct Exchange {
    seen: RefCell<Vec<HttpRequest>>,
    reply: HttpResponse,
}

impl HttpTransport for Exchange {
    type Error = &'static str;
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        self.seen.borrow_mut().push(request);
        Ok(self.reply.clone())
    }
}

fn reply() -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![(
            "content-type".into(),
            "Application/JSON; charset=utf-8".into(),
        )],
        body: serde_json::to_vec(&json!({
            "grant_request_endpoint": URL,
            "key_proofs_supported": ["httpsig","future"],
            "key_rotation_supported": false,
            "extension":42
        }))
        .unwrap(),
    }
}

fn exchange(response: HttpResponse) -> Result<gnap_types::message::AsDiscovery, ClientError> {
    let wire = Exchange {
        seen: RefCell::default(),
        reply: response,
    };
    let result = discover(&wire, URL);
    assert_eq!(*wire.seen.borrow(), [HttpRequest::new("OPTIONS", URL)]);
    result
}

#[test]
fn discovery_checks_the_destination_before_an_unsigned_options_request() {
    let wire = Exchange {
        seen: RefCell::default(),
        reply: reply(),
    };
    for destination in [
        "http://as.example/tx",
        "https:///tx",
        "https://:443/tx",
        "https://@as.example/tx",
        "https://user:pass@as.example/tx",
        "https://as.example/tx#part",
        "https://as.example:abc/tx",
        "https://as.example/tx%zz",
        "https://as.example/tx\r\n",
    ] {
        assert!(
            matches!(discover(&wire, destination), Err(ClientError::Usage(_))),
            "{destination}"
        );
        assert!(wire.seen.borrow().is_empty());
    }
    let metadata = exchange(reply()).unwrap();
    assert_eq!(metadata.grant_request_endpoint, URL);
    assert_eq!(metadata.key_rotation_supported, Some(false));
    let proofs = metadata.key_proofs_supported.unwrap();
    assert_eq!(proofs[0].as_str(), "httpsig");
    assert!(!proofs[1].is_registered());
    assert_eq!(metadata.extra["extension"], 42);
}

#[test]
fn discovery_rejects_another_endpoint_including_an_equivalent_spelling() {
    for changed in [
        URL.replace("as.example", "other.example"),
        URL.replace("8443", "8444"),
        URL.replace("/tx", "/other"),
        URL.replace("tenant=a", "tenant=b"),
        URL.replace("%2F", "%2f"),
    ] {
        let response = HttpResponse {
            body: serde_json::to_vec(&json!({"grant_request_endpoint":changed})).unwrap(),
            ..reply()
        };
        assert!(
            matches!(exchange(response),Err(ClientError::Protocol(e)) if e.contains("exactly"))
        );
    }
}

#[test]
fn discovery_requires_a_bounded_json_success_without_redirects() {
    for status in [201, 302, 400, 503] {
        assert!(matches!(
            exchange(HttpResponse { status, ..reply() }),
            Err(ClientError::Protocol(_))
        ));
    }
    for headers in [
        vec![],
        vec![("Content-Type".into(), "text/plain".into())],
        vec![("Content-Type".into(), "application/json".into()); 2],
    ] {
        assert!(matches!(
            exchange(HttpResponse { headers, ..reply() }),
            Err(ClientError::Protocol(_))
        ));
    }
    let mut response = reply();
    response.body.resize(MAX_DISCOVERY_BYTES, b' ');
    exchange(response.clone()).unwrap();
    response.body.push(b' ');
    assert!(matches!(exchange(response),Err(ClientError::Protocol(e)) if e.contains("size limit")));
}

#[test]
fn discovery_requires_an_object_with_typed_capabilities() {
    for invalid in [
        format!(r#"{{"grant_request_endpoint":"{URL}", "extension":1, "extension":2}}"#),
        "{}".into(),
        "[]".into(),
        format!(r#"{{"grant_request_endpoint":"{URL}", "grant_request_endpoint":"{URL}"}}"#),
        format!(r#"{{"grant_request_endpoint":"{URL}", "key_proofs_supported":[42]}}"#),
        format!(r#"{{"grant_request_endpoint":"{URL}", "key_rotation_supported":"false"}}"#),
        format!(r#"{{"grant_request_endpoint":"{URL}"}} {{}}"#),
    ] {
        assert!(matches!(
            exchange(HttpResponse {
                body: invalid.into_bytes(),
                ..reply()
            }),
            Err(ClientError::Parse(_))
        ));
    }
    for field in gnap_registry::AS_DISCOVERY_FIELDS {
        let mut document = json!({"grant_request_endpoint":URL});
        document[field] = serde_json::Value::Null;
        let response = HttpResponse {
            body: serde_json::to_vec(&document).unwrap(),
            ..reply()
        };
        assert!(
            matches!(exchange(response), Err(ClientError::Parse(_))),
            "{field}"
        );
    }
    let minimal = HttpResponse {
        body: serde_json::to_vec(&json!({"grant_request_endpoint":URL})).unwrap(),
        ..reply()
    };
    assert_eq!(exchange(minimal).unwrap().key_rotation_supported, None);
}

#[test]
fn transport_errors_are_redacted_and_never_retried() {
    struct Offline(std::cell::Cell<u8>);
    impl HttpTransport for Offline {
        type Error = &'static str;
        fn send(&self, _: HttpRequest) -> Result<HttpResponse, Self::Error> {
            self.0.set(self.0.get() + 1);
            Err("sensitive diagnostic")
        }
    }
    let wire = Offline(std::cell::Cell::new(0));
    let err = discover(&wire, URL).unwrap_err();
    assert!(matches!(err,ClientError::Transport(msg) if msg == "AS discovery failed"));
    assert_eq!(wire.0.get(), 1);
}

#[test]
fn discovery_extensions_cannot_announce_reserved_metadata() {
    let mut doc = exchange(reply()).unwrap();
    let wire = serde_json::to_value(&doc).unwrap();
    assert_eq!(wire["extension"], 42);
    for name in gnap_registry::AS_DISCOVERY_FIELDS {
        doc.extra.insert((*name).into(), json!("shadow"));
        assert!(
            serde_json::to_vec(&doc)
                .unwrap_err()
                .to_string()
                .contains("cannot be supplied through extensions")
        );
        doc.extra.remove(*name);
    }
}

#[test]
fn padded_documents_keep_extensions_through_the_last_allowed_byte() {
    for octets in [8191, 8192, 8193] {
        let mut response = reply();
        assert!(response.body.len() < octets);
        response.body.resize(octets, b' ');
        let result = exchange(response);
        if octets <= 8192 {
            let metadata = result.expect("discovery within 8192 bytes");
            assert_eq!(metadata.grant_request_endpoint, URL);
            assert_eq!(metadata.extra["extension"], 42);
        } else {
            assert!(
                matches!(result, Err(ClientError::Protocol(reason)) if reason == "AS discovery document exceeds the size limit")
            );
        }
    }
}
