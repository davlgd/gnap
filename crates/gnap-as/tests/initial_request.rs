//! Compare the initial signed request with the AS decision using only public APIs.
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, KeyResolver, MemoryStorage, OsNonces, Policy,
    ReleasedSubject, SubjectGround,
};
use gnap_client::{HttpRequest, HttpResponse, HttpTransport, Session, sign_request};
use gnap_crypto::{Ed25519Signer, PublicKey, Verifier};
use gnap_registry::ErrorCode;
use gnap_types::{GrantRequest, access::AccessItem, client::Client};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::{Value, from_slice, from_value, json, to_vec};
use std::cell::OnceCell;

const ENDPOINT: &str = "https://as.example/tx";
const NOW: u64 = 1000;

struct ExamplePolicy;

impl Policy for ExamplePolicy {
    fn evaluate(&self, request: &GrantRequest) -> Decision {
        if request.interact.is_some() {
            return Decision::RequireInteraction;
        }
        if request.subject.is_some() && request.access_token.is_none() {
            return Decision::Approve {
                access: vec![],
                subject: Some(ReleasedSubject {
                    ground: SubjectGround::EstablishedOtherwise("synthetic owner"),
                    subject: Box::new(
                        from_value(json!({"sub_ids":[{"format":"opaque","id":"owner"}]})).unwrap(),
                    ),
                }),
            };
        }
        let read = vec![AccessItem::Reference("read".into())];
        if request
            .access_token
            .as_ref()
            .is_some_and(|tokens| tokens.tokens.len() == 1 && tokens.tokens[0].access == read)
        {
            Decision::Approve {
                access: read,
                subject: None,
            }
        } else {
            Decision::Deny(ErrorCode::RequestDenied)
        }
    }
}

struct Keys<'a>(Option<&'a Ed25519Signer>);

impl KeyResolver for Keys<'_> {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        if client.as_reference() == Some("registered") {
            return Some(Box::new(self.0?.verifier()));
        }
        let key = &client.as_value()?.key;
        if key.as_reference() == Some("registered-key") {
            return Some(Box::new(self.0?.verifier()));
        }
        let jwk = key.as_value()?.jwk.as_ref()?;
        Some(Box::new(PublicKey::for_httpsig(jwk).ok()?))
    }
}

type Server<'a> = AuthorizationServer<ExamplePolicy, Keys<'a>, MemoryStorage, OsNonces>;

fn server(registered: Option<&Ed25519Signer>) -> Server<'_> {
    AuthorizationServer::new(
        ExamplePolicy,
        Keys(registered),
        MemoryStorage::new(),
        OsNonces,
        Endpoints {
            grant: ENDPOINT.into(),
            continuation: "https://as.example/continue".into(),
            interaction: "https://as.example/i".into(),
            token_management: "https://as.example/manage".into(),
        },
    )
}

struct Capture<'a> {
    server: Server<'a>,
    wire: OnceCell<(Value, Value, u16, Vec<Value>)>,
}

// Visit each top-level name before decoding the object can collapse duplicates.
fn token_members(body: &[u8]) -> Vec<Value> {
    struct Members;
    impl<'de> Visitor<'de> for Members {
        type Value = Vec<Value>;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("a grant object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut members = Vec::new();
            while let Some((name, value)) = map.next_entry::<String, Value>()? {
                if name == "access_token" {
                    members.push(value);
                }
            }
            Ok(members)
        }
    }

    let mut decoder = serde_json::Deserializer::from_slice(body);
    let members = decoder.deserialize_map(Members).unwrap();
    decoder.end().unwrap();
    members
}

impl HttpTransport for Capture<'_> {
    type Error = String;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        assert_eq!(request.method, "POST");
        assert_eq!(request.url, ENDPOINT);
        assert_eq!(
            request.header_value("content-type"),
            Some("application/json")
        );
        assert!(request.header_value("signature").is_some());
        let body = request.body.as_deref().unwrap();
        let members = token_members(body);
        let sent: Value = from_slice(body).unwrap();
        assert!(sent.is_object());
        let response = self.server.handle(&request, NOW);
        assert!(response.has_no_store());
        assert_eq!(
            response.header_value("content-type"),
            Some("application/json")
        );
        let received: Value = from_slice(&response.body).unwrap();
        assert!(received.is_object());
        assert!(
            self.wire
                .set((sent, received, response.status, members))
                .is_ok()
        );
        Ok(response)
    }
}

fn capture(mut fields: Value, status: u16) -> (Value, Value, Vec<Value>) {
    let signer = Ed25519Signer::generate("example").unwrap();
    fields["client"] = json!({"key":{"proof":"httpsig","jwk":signer.public_jwk().unwrap()}});
    let transport = Capture {
        server: server(None),
        wire: OnceCell::new(),
    };
    let result = Session::new(&transport, &signer, ENDPOINT)
        .start(&from_value(fields.clone()).unwrap(), NOW);
    let (sent, received, observed, members) = transport.wire.into_inner().unwrap();
    assert_eq!(observed, status);
    assert_eq!(sent, fields);
    assert_eq!(result.is_ok(), status == 200);
    assert_eq!(received.get("error").is_none(), status == 200);
    (sent, received, members)
}

fn exchange(fields: Value, status: u16) -> (Value, Value) {
    let (sent, received, _) = capture(fields, status);
    (sent, received)
}

#[test]
fn the_redirect_start_reaches_the_interaction_policy() {
    let mut fields = json!({"access_token":{"access":["read"]},"interact":{"start":["redirect"]}});
    let (sent, pending) = exchange(fields.clone(), 200);
    assert_eq!(sent["interact"]["start"], json!(["redirect"]));
    assert!(
        pending["interact"]["redirect"]
            .as_str()
            .unwrap()
            .starts_with("https://as.example/i/")
    );
    assert_eq!(pending["continue"]["uri"], "https://as.example/continue");
    assert!(
        pending["continue"]["access_token"]["value"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(pending["continue"]["access_token"].get("flags").is_none());
    assert!(pending.get("access_token").is_none());
    fields["interact"]["start"] = json!(["user_code"]);
    let (_, refusal) = exchange(fields, 400);
    assert_eq!(refusal["error"]["code"], "invalid_interaction");
}

#[test]
fn resource_and_identity_grants_have_distinct_requests_and_outcomes() {
    let (read, resource) = exchange(json!({"access_token":{"access":["read"]}}), 200);
    assert_eq!(read["access_token"]["access"], json!(["read"]));
    assert!(read.get("subject").is_none());
    assert_eq!(resource["access_token"]["access"], json!(["read"]));
    assert!(resource["access_token"].get("label").is_none());
    assert!(resource.get("subject").is_none());
    assert!(resource.get("continue").is_none());
    let (_, denied) = exchange(json!({"access_token":{"access":["unknown"]}}), 400);
    assert_eq!(denied["error"]["code"], "request_denied");
    assert!(denied.get("access_token").is_none());

    let (identity, released) = exchange(json!({"subject":{"sub_id_formats":["opaque"]}}), 200);
    assert_eq!(identity["subject"]["sub_id_formats"], json!(["opaque"]));
    assert!(identity.get("access_token").is_none());
    assert_eq!(released["subject"]["sub_ids"][0]["format"], "opaque");
    assert!(released.get("access_token").is_none());
}

#[test]
fn a_pair_of_labels_reaches_policy_and_missing_labels_do_not() {
    let pair = json!([{"label":"a","access":["read"]},{"label":"b","access":["write"]}]);
    let (sent, pending, members) = capture(
        json!({"access_token":pair,"interact":{"start":["redirect"]}}),
        200,
    );
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].as_array().unwrap().len(), 2);
    assert_eq!(members[0], pair);
    let repeated = br#"{"access_token":[],"nested":{"access_token":[]},"access\u005ftoken":[1]}"#;
    assert_eq!(token_members(repeated), [json!([]), json!([1])]);
    assert_eq!(sent["access_token"], pair);
    assert!(pending["interact"]["redirect"].is_string());
    let signer = Ed25519Signer::generate("registered").unwrap();
    for label in [None, Some("b")] {
        let mut malformed = pair.clone();
        let first = malformed[0].as_object_mut().unwrap();
        first.remove("label");
        if let Some(label) = label {
            first.insert("label".into(), json!(label));
        }
        let body = json!({"access_token":malformed,"client":"registered","interact":{"start":["redirect"]}});
        let reply = signed(&server(Some(&signer)), &signer, &body);
        assert_eq!(reply.status, 400);
        let wire: Value = from_slice(&reply.body).unwrap();
        assert_eq!(wire["error"]["code"], "invalid_request");
        assert!(wire.get("access_token").is_none());
    }
}

fn signed(as_: &Server<'_>, signer: &Ed25519Signer, body: &Value) -> HttpResponse {
    let request = HttpRequest::new("POST", ENDPOINT).json_body(to_vec(body).unwrap());
    as_.handle(&sign_request(request, signer, None, NOW).unwrap(), NOW)
}

#[test]
fn the_same_reference_depends_on_registration() {
    let body = json!({"client":"registered","access_token":{"access":["read"]}});
    let signer = Ed25519Signer::generate("registered").unwrap();
    let mut text = HttpRequest::new("POST", ENDPOINT).header("Content-Type", "text/plain");
    text.body = Some(to_vec(&body).unwrap());
    let wrong_media = sign_request(text, &signer, None, NOW).unwrap();
    assert_eq!(server(Some(&signer)).handle(&wrong_media, NOW).status, 415);
    let unknown = signed(&server(None), &signer, &body);
    assert_eq!(unknown.status, 400);
    assert_eq!(
        from_slice::<Value>(&unknown.body).unwrap()["error"]["code"],
        "invalid_client"
    );
    let known = server(Some(&signer));
    assert_eq!(signed(&known, &signer, &body).status, 200);
    let other = Ed25519Signer::generate("registered").unwrap();
    assert_eq!(signed(&known, &other, &body).status, 400);
}

#[test]
fn both_key_forms_survive_the_signed_client_exchange() {
    let signer = Ed25519Signer::generate("example").unwrap();
    let inline = json!({"proof":"httpsig","jwk":signer.public_jwk().unwrap()});
    for (key, known) in [
        (inline, true),
        (json!("registered-key"), true),
        (json!("unknown-key"), false),
    ] {
        let client = json!({"key":key,"class_id":"reader","display":{"name":"Reader"}});
        let grant =
            from_value(json!({"client":client,"access_token":{"access":["read"]}})).unwrap();
        let transport = Capture {
            server: server(Some(&signer)),
            wire: OnceCell::new(),
        };
        let result = Session::new(&transport, &signer, ENDPOINT).start(&grant, NOW);
        let (sent, reply, status, _) = transport.wire.into_inner().unwrap();
        assert_eq!(sent["client"], client);
        let decoded: GrantRequest = from_value(sent).unwrap();
        assert_eq!(decoded.client, grant.client);
        let received_key = serde_json::to_value(&decoded.client.as_value().unwrap().key).unwrap();
        assert_eq!(received_key, key);
        assert_eq!(result.is_ok(), known);
        if known {
            assert_eq!(status, 200);
            assert_eq!(reply["access_token"]["access"], json!(["read"]));
        } else {
            assert_eq!(status, 400);
            assert_eq!(reply["error"]["code"], "invalid_client");
        }
    }
}

#[test]
fn only_the_presented_key_and_method_approve_the_request() {
    let signer = Ed25519Signer::generate("example").unwrap();
    let mut body = json!({"client":{"key":{"proof":"httpsig","jwk":signer.public_jwk().unwrap()}},
                          "access_token":{"access":["read"]}});
    let as_ = server(None).with_jose_proofs(true);
    assert_eq!(signed(&as_, &signer, &body).status, 200);
    let other = Ed25519Signer::generate("example").unwrap();
    let wrong = signed(&as_, &other, &body);
    assert_eq!(
        from_slice::<Value>(&wrong.body).unwrap()["error"]["code"],
        "invalid_client"
    );
    body["client"]["key"]["proof"] = json!("jws");
    let mismatch = signed(&as_, &signer, &body);
    assert_eq!(mismatch.status, 400);
    assert_eq!(
        from_slice::<Value>(&mismatch.body).unwrap()["error"]["code"],
        "invalid_client"
    );
}

fn only_error_and_continuation(document: &Value) -> bool {
    document.as_object().is_some_and(|members| {
        members.len() == 2 && members.contains_key("error") && members.contains_key("continue")
    })
}

#[test]
fn a_pending_error_replaces_only_the_continuation() {
    let signer = Ed25519Signer::generate("registered").unwrap();
    let as_ = server(Some(&signer));
    let body = json!({"client":"registered","access_token":{"access":["read"]},
        "interact":{"start":["redirect"]}});
    let initial = signed(&as_, &signer, &body);
    assert_eq!(initial.status, 200);
    let first = from_slice::<gnap_types::GrantResponse>(&initial.body)
        .unwrap()
        .r#continue
        .unwrap();
    let patch = HttpRequest::new("PATCH", &first.uri)
        .json_body(to_vec(&json!({"access_token":{"access":["read"],"flags":["x","x"]}})).unwrap());
    let request = sign_request(patch, &signer, Some(&first.access_token.value), NOW + 10).unwrap();
    let response = as_.handle(&request, NOW + 10);
    assert_eq!(response.status, 400);
    let wire: Value = from_slice(&response.body).unwrap();
    assert_eq!(wire["error"]["code"], "invalid_flag");
    assert!(only_error_and_continuation(&wire));
    for (field, value) in [
        ("subject", json!({"sub_ids":[]})),
        ("access_token", json!({"value":"example","access":["read"]})),
        (
            "interact",
            json!({"redirect":"https://as.example/interaction"}),
        ),
        ("instance_id", json!("example")),
    ] {
        let mut changed = wire.clone();
        changed[field] = value;
        assert!(!only_error_and_continuation(&changed), "{field}");
    }
    let next = from_slice::<gnap_types::GrantResponse>(&response.body)
        .unwrap()
        .r#continue
        .unwrap();
    assert_ne!(first.access_token.value, next.access_token.value);
    let delete = HttpRequest::new("DELETE", next.uri);
    let request = sign_request(delete, &signer, Some(&next.access_token.value), NOW + 20).unwrap();
    let deleted = as_.handle(&request, NOW + 20);
    assert_eq!(deleted.status, 204);
    assert_eq!(deleted.body.len(), 0);
}
