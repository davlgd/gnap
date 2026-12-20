//! A policy disagreement must stay out of the HTTP diagnostic.
use gnap_as::{
    AuthorizationServer, Decision, EncodedToken, Endpoints, KeyResolver, MemoryStorage,
    OpaqueTokenEncoder, OsNonces, Policy, ReleasedSubject, SubjectGround, TokenEncoder,
    TokenEncodingContext, TokenEncodingError,
};
use gnap_client::{HttpRequest, HttpResponse, sign_request};
use gnap_crypto::{Ed25519Signer, Verifier};
use gnap_types::{GrantRequest, access::AccessItem, client::Client, user::SubjectResponse};
use serde_json::{Value, json};
use std::cell::Cell;

struct Release(SubjectResponse);
impl Policy for Release {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::Approve {
            access: vec![AccessItem::Reference("read".into())],
            subject: Some(ReleasedSubject {
                ground: SubjectGround::EstablishedOtherwise("synthetic owner"),
                subject: Box::new(self.0.clone()),
            }),
        }
    }
}

struct ClientKey<'a>(&'a Ed25519Signer);
impl KeyResolver for ClientKey<'_> {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        (client.as_reference() == Some("reader"))
            .then(|| Box::new(self.0.verifier()) as Box<dyn Verifier>)
    }
}

struct Encodings<'a>(&'a Cell<usize>);
impl TokenEncoder for Encodings<'_> {
    fn encode(
        &self,
        context: &TokenEncodingContext<'_>,
    ) -> Result<EncodedToken, TokenEncodingError> {
        self.0.set(self.0.get() + 1);
        OpaqueTokenEncoder.encode(context)
    }
}

fn grant(issuer: &str, first: &str, second: &str) -> (HttpResponse, usize) {
    let subject: SubjectResponse = serde_json::from_value(json!({"sub_ids":[
        {"format":"iss_sub", "iss":issuer, "sub":first},
        {"format":"iss_sub", "iss":issuer, "sub":second}
    ]}))
    .unwrap();
    if first != second {
        let detail = subject.validate().unwrap_err();
        assert!(detail.first.contains(first) && detail.second.contains(second));
    }
    let client = Ed25519Signer::generate("reader").unwrap();
    let endpoints = Endpoints {
        grant: "https://as.example/gnap".into(),
        continuation: "https://as.example/continue".into(),
        interaction: "https://as.example/interact".into(),
        token_management: "https://as.example/token".into(),
    };
    let request = HttpRequest::new("POST", &endpoints.grant).json_body(
        serde_json::to_vec(&json!({
            "client":"reader", "access_token":{"access":["read"]},
            "subject":{"sub_id_formats":["iss_sub"]}
        }))
        .unwrap(),
    );
    let encodings = Cell::new(0);
    let server = AuthorizationServer::new(
        Release(subject),
        ClientKey(&client),
        MemoryStorage::new(),
        OsNonces,
        endpoints,
    )
    .with_token_encoder(Encodings(&encodings));
    let signed = sign_request(request, &client, None, 1000).unwrap();
    (server.handle(&signed, 1000), encodings.get())
}

#[test]
fn conflicting_subject_identifiers_have_one_fixed_http_error() {
    let (approved, encodings) = grant("https://first.example", "river", "river");
    assert_eq!(approved.status, 200);
    assert_eq!(encodings, 1);
    let body: Value = serde_json::from_slice(&approved.body).unwrap();
    assert_eq!(body["subject"]["sub_ids"][0]["sub"], "river");
    assert_eq!(body["access_token"]["access"], json!(["read"]));

    let (first, count) = grant("https://first.example", "river", "sky");
    let (second, other_count) = grant("https://second.example", "north", "south");
    assert_eq!((count, other_count), (0, 0));
    for reply in [&first, &second] {
        assert_eq!(reply.status, 500);
        assert!(reply.has_no_store());
        assert_eq!(
            reply.header_value("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }
    assert!(
        first == second,
        "the response must be independent of both subjects and the issuer"
    );
    assert_eq!(
        first.body.as_slice(),
        b"server configuration: subject identifiers name different parties"
    );
}
