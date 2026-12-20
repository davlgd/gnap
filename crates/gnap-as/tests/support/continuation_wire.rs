//! Inspect requests before the in-memory AS receives them and inspect its wire responses.

use super::*;
use serde_json::{Value, json};

const TARGET: &str = "https://as.example/continue%2Fhere?tenant=blue&n=%2B";

struct Wire<'a> {
    server: &'a Server,
    now: Cell<u64>,
    calls: RefCell<Vec<(HttpRequest, HttpResponse)>>,
}

impl<'a> Wire<'a> {
    const fn new(server: &'a Server) -> Self {
        Self {
            server,
            now: Cell::new(1_000),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn response(&self, n: usize) -> Value {
        let calls = self.calls.borrow();
        let reply = &calls[n].1;
        assert_eq!(reply.status, 200);
        serde_json::from_slice(&reply.body).unwrap()
    }
}

impl HttpTransport for Wire<'_> {
    type Error = String;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let reply = self.server.handle(&request, self.now.get());
        self.calls.borrow_mut().push((request, reply.clone()));
        Ok(reply)
    }
}

fn inspect_call(request: &HttpRequest, offer: &Value, method: &str) {
    assert_eq!(request.method, method);
    assert_eq!(request.url, TARGET);
    let token = offer["access_token"]["value"].as_str().unwrap();
    let authorization = format!("GNAP {token}");
    assert_eq!(
        request.header_value("authorization"),
        Some(authorization.as_str())
    );
    assert!(request.header_value("signature").is_some());
}

#[test]
fn the_current_offer_selects_the_exact_target_for_all_three_methods() {
    let (server, control) = server_with_target(TARGET);
    control.choice.set(Choice::Interact);
    let wire = Wire::new(&server);
    let key = signer();
    let mut client = Session::new(&wire, &key, GRANT);
    let pending = client.start(&request(), 1_000).unwrap();
    let callback = return_from_owner(&server, &pending, 1_001);
    client.accept_callback(&callback, 1_001).unwrap();
    wire.now.set(1_005);
    let invalid = ContinueRequest {
        interact_ref: Some(callback.interact_ref.clone()),
        ..Default::default()
    };
    assert!(
        matches!(client.modify_grant(&invalid, 1_005), Err(ClientError::Usage(reason)) if reason.contains("§5.3"))
    );
    assert_eq!(wire.calls.borrow().len(), 1);

    control.choice.set(Choice::Approve);
    assert!(matches!(
        client.modify_grant(&patch(), 1_005),
        Ok(Step::Approved(_))
    ));
    wire.now.set(1_010);
    assert!(matches!(
        client.continue_grant(1_010),
        Ok(Step::Approved(_))
    ));
    wire.now.set(1_015);
    client.revoke_grant(1_015).unwrap();

    let calls = wire.calls.borrow();
    assert_eq!(calls.len(), 4);
    let mut values = HashSet::new();
    for (n, method) in ["PATCH", "POST", "DELETE"].into_iter().enumerate() {
        let response = wire.response(n);
        let offer = &response["continue"];
        assert_eq!(offer["uri"], TARGET);
        assert_eq!(offer["wait"], 5);
        let token = &offer["access_token"];
        let value = token["value"].as_str().unwrap();
        assert!(!value.is_empty() && values.insert(value.to_owned()));
        assert!(token.get("flags").is_none());
        assert!(token.get("key").is_none());
        assert!(token.get("manage").is_none());
        inspect_call(&calls[n + 1].0, offer, method);
    }
    let changes: Value = serde_json::from_slice(calls[1].0.body.as_ref().unwrap()).unwrap();
    assert_eq!(changes, json!({"access_token":{"access":["read"]}}));
    assert!(changes.get("interact_ref").is_none());
    assert!(wire.response(1)["access_token"]["manage"].is_object());
    assert!(wire.response(1).get("interact").is_none());
    assert!(calls[2].0.body.is_none());
    assert!(wire.response(2).get("access_token").is_none());
    assert!(wire.response(2).get("interact").is_none());
    assert!(calls[3].0.body.is_none());
    assert_eq!(calls[3].1.status, 204);
}

#[test]
fn each_changed_offer_changes_the_callback_post_target() {
    for target in [TARGET.replace("%2F", "%2E"), TARGET.replace("blue", "red")] {
        let (server, control) = server_with_target(&target);
        control.choice.set(Choice::Interact);
        let wire = Wire::new(&server);
        let key = signer();
        let mut client = Session::new(&wire, &key, GRANT);
        let pending = client.start(&request(), 1_000).unwrap();
        let reply = wire.response(0);
        let offered = reply["continue"]["uri"].as_str().unwrap();
        assert_eq!(offered, target);

        let callback = return_from_owner(&server, &pending, 1_001);
        client.accept_callback(&callback, 1_001).unwrap();
        control.choice.set(Choice::Approve);
        wire.now.set(1_005);
        let result = client.continue_grant(1_005);
        let calls = wire.calls.borrow();
        assert_eq!(calls.len(), 2);
        let posted = &calls[1].0;
        assert_eq!(posted.method, "POST");
        assert_eq!(posted.url, offered);
        assert_ne!(posted.url, TARGET);
        assert!(matches!(result, Ok(Step::Approved(_))));
    }
}

#[test]
fn the_pending_offer_requires_both_uri_and_bound_token() {
    let (server, control) = server_with_target(TARGET);
    control.choice.set(Choice::Interact);
    let wire = Wire::new(&server);
    let key = signer();
    let mut client = Session::new(&wire, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let offer = &wire.response(0)["continue"];
    let decoded: Continue = serde_json::from_value(offer.clone()).unwrap();
    assert_eq!(decoded.uri, TARGET);
    assert_eq!(
        decoded.access_token.value.as_str(),
        offer["access_token"]["value"]
    );
    for required in ["uri", "access_token"] {
        let mut incomplete = offer.clone();
        incomplete
            .as_object_mut()
            .unwrap()
            .remove(required)
            .unwrap();
        let error = serde_json::from_value::<Continue>(incomplete).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("missing field `{required}`"))
        );
    }
    let mut bare = offer.clone();
    bare["access_token"] = offer["access_token"]["value"].clone();
    assert!(
        serde_json::from_value::<Continue>(bare)
            .unwrap_err()
            .to_string()
            .contains("invalid type: string")
    );

    let early = call(
        &server,
        "POST",
        TARGET,
        &decoded.access_token.value,
        None,
        1_001,
    );
    let recovery: Value = serde_json::from_slice(&early.body).unwrap();
    assert_eq!(early.status, 400);
    assert_eq!(recovery["error"]["code"], "too_fast");
    assert_eq!(recovery["continue"]["uri"], decoded.uri);
    let fresh = &recovery["continue"]["access_token"];
    assert!(fresh["value"].is_string());
    assert_ne!(fresh["value"], offer["access_token"]["value"]);
    assert!(fresh.get("key").is_none());
    assert!(recovery.get("access_token").is_none());
    assert!(recovery.get("subject").is_none());
}

#[test]
fn repeated_interaction_withholds_results_until_the_second_callback() {
    for open in [true, false] {
        let (server, control) = server_with_target(TARGET);
        control.choice.set(Choice::Interact);
        control.open.set(open);
        let key = signer();
        let wire = Wire::new(&server);
        let mut client = Session::new(&wire, &key, GRANT);
        let first = client.start(&request(), 1_000).unwrap();
        let callback = return_from_owner(&server, &first, 1_001);
        assert!(
            matches!(client.continue_grant(1_005), Err(ClientError::Usage(reason)) if reason.contains("§3.3.5"))
        );
        assert_eq!(wire.calls.borrow().len(), 1);
        client.accept_callback(&callback, 1_005).unwrap();
        wire.now.set(1_005);
        let next = client.continue_grant(1_005).unwrap();
        let pending = wire.response(1);
        let calls = wire.calls.borrow();
        let post = &calls[1].0;
        inspect_call(post, &wire.response(0)["continue"], "POST");
        let body: Value = serde_json::from_slice(post.body.as_ref().unwrap()).unwrap();
        assert_eq!(body, json!({"interact_ref":callback.interact_ref}));
        drop(calls);
        assert!(pending.get("access_token").is_none());
        assert!(pending.get("subject").is_none());
        assert_ne!(
            pending["interact"]["redirect"],
            wire.response(0)["interact"]["redirect"]
        );
        let second = return_from_owner(&server, &next, 1_006);
        client.accept_callback(&second, 1_006).unwrap();
        control.choice.set(Choice::Approve);
        wire.now.set(1_010);
        client.continue_grant(1_010).unwrap();
        let approved = wire.response(2);
        assert!(approved["access_token"]["value"].is_string());
        assert!(approved.get("interact").is_none());
        assert_eq!(approved.get("continue").is_some(), open);
    }
}

#[test]
fn patch_fields_round_trip_independently_of_the_initial_client() {
    let changes = json!({
        "user": {"sub_ids":[{"format":"opaque","id":"owner"}]},
        "interact":{"start":["redirect"],"finish":{"method":"redirect","uri":"https://client.example/new","nonce":"second"}},
        "ext": 1
    });
    let mut decoded: ContinueRequest = serde_json::from_value(changes.clone()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), changes);
    assert_eq!(
        serde_json::to_value(patch()).unwrap(),
        json!({"access_token":{"access":["read"]}})
    );
    decoded.extra.insert("client".into(), json!("other"));
    assert!(
        serde_json::to_value(&decoded)
            .unwrap_err()
            .to_string()
            .contains("client cannot be supplied through extensions")
    );
}

fn requesting_a_subject() -> GrantRequest {
    let mut grant = request();
    grant.subject = Some(serde_json::from_value(json!({"sub_id_formats":["opaque"]})).unwrap());
    grant
}

#[test]
fn requiring_consent_withholds_the_same_initial_grant() {
    let (server, control) = server();
    let wire = Wire::new(&server);
    let key = signer();
    let grant = requesting_a_subject();
    for (index, choice) in [Choice::Approve, Choice::Interact].into_iter().enumerate() {
        control.choice.set(choice);
        let mut client = Session::new(&wire, &key, GRANT);
        let step = client.start(&grant, 1_000).unwrap();
        let reply = wire.response(index);
        assert_eq!(control.contexts.borrow()[index].proposed, grant);
        if matches!(choice, Choice::Approve) {
            assert!(matches!(step, Step::Approved(_)));
            assert_eq!(reply["access_token"]["access"], json!(["read", "write"]));
            assert_eq!(
                reply["subject"]["sub_ids"],
                json!([{"format":"opaque","id":"owner"}])
            );
        } else {
            assert!(matches!(step, Step::Pending(_)));
            assert!(reply["interact"]["redirect"].is_string());
            assert!(reply["continue"]["access_token"]["value"].is_string());
            assert!(reply.get("access_token").is_none());
            assert!(reply.get("subject").is_none());
            assert!(client.usable_tokens(1_000).is_none());
        }
    }
    let calls = wire.calls.borrow();
    assert_eq!(calls[0].0.body, calls[1].0.body);
}

#[test]
fn the_same_patch_reaches_policy_and_preserves_omitted_fields_in_both_states() {
    for (state, choice) in [
        (State::Pending, Choice::Interact),
        (State::Approved, Choice::Approve),
    ] {
        let (server, control) = server();
        control.choice.set(choice);
        let wire = Wire::new(&server);
        let key = signer();
        let mut client = Session::new(&wire, &key, GRANT);
        let grant = requesting_a_subject();
        client.start(&grant, 1_000).unwrap();
        let original = client.continuation().unwrap().access_token.value.as_str();
        let before = server
            .storage()
            .lookup(GrantSelector::Continuation(original))
            .unwrap()
            .unwrap();
        assert_eq!(before.aggregate.record.grant.state(), state);
        assert_eq!(before.aggregate.record.request, grant);

        control.choice.set(Choice::Approve);
        wire.now.set(1_005);
        assert!(matches!(
            client.modify_grant(&patch(), 1_005),
            Ok(Step::Approved(_))
        ));
        let calls = wire.calls.borrow();
        assert_eq!(calls.len(), 2);
        let request = &calls[1].0;
        assert_eq!(request.method, "PATCH");
        let sent: Value = serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
        assert_eq!(sent, json!({"access_token":{"access":["read"]}}));
        assert!(sent.get("subject").is_none());
        let reply = wire.response(1);
        assert_eq!(reply["access_token"]["access"], json!(["read"]));

        let mut expected = grant.clone();
        expected.access_token = patch().access_token;
        let history = control.contexts.borrow();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].modification, Some(state));
        assert_eq!(history[1].id, Some(before.id));
        assert_eq!(history[1].previous, grant);
        assert_eq!(history[1].proposed, expected);
        let after = server
            .storage()
            .lookup(GrantSelector::Id(before.id))
            .unwrap()
            .unwrap();
        assert_ne!(after.revision, before.revision);
        assert_eq!(after.aggregate.record.grant.state(), State::Approved);
        assert_eq!(after.aggregate.record.request.subject, grant.subject);
        assert_eq!(after.aggregate.record.request, expected);
    }
}

#[test]
fn a_new_interaction_on_patch_withholds_new_tokens_and_carries_only_supplied_hints() {
    let capabilities = json!({"start":["user_code_uri"], "finish":{
        "method":"push","uri":"https://client.example/push","nonce":"second"
    }});
    let hint = json!({"sub_ids":[{"format":"opaque","id":"owner"}]});
    for supplied in [false, true] {
        let (server, control) = server();
        let server = server
            .with_user_code_uri("https://as.example/code")
            .unwrap();
        let wire = Wire::new(&server);
        let key = signer();
        let mut client =
            Session::new(&wire, &key, GRANT).supporting(&["redirect", "user_code_uri"]);
        client.start(&request(), 1_000).unwrap();
        let original = client.usable_tokens(1_000).unwrap()[0].clone();
        let mut fields = json!({"interact":capabilities,"access_token":{"access":["read"]}});
        if supplied {
            fields["user"] = hint.clone();
        }
        let edit: ContinueRequest = serde_json::from_value(fields.clone()).unwrap();
        let mut invalid = edit.clone();
        invalid.extra.insert("client".into(), json!("other"));
        wire.now.set(1_005);
        assert!(matches!(client.modify_grant(&invalid, 1_005),
            Err(ClientError::Usage(reason)) if reason.contains("serializing the modification")
                && reason.contains("client cannot be supplied through extensions")));
        assert_eq!(wire.calls.borrow().len(), 1);
        let mut incoming = fields.clone();
        incoming["client"] = json!("other");
        let error = serde_json::from_value::<ContinueRequest>(incoming)
            .unwrap_err()
            .to_string();
        assert!(error.contains("carries `client`") && error.contains("§5.3"));

        control.choice.set(Choice::Interact);
        let step = client.modify_grant(&edit, 1_005).unwrap();
        assert!(matches!(step, Step::Pending(_)));
        let calls = wire.calls.borrow();
        assert_eq!(calls.len(), 2);
        let sent = &calls[1].0;
        assert_eq!(sent.method, "PATCH");
        assert_eq!(sent.url, CONTINUE);
        let posted: Value = serde_json::from_slice(sent.body.as_deref().unwrap()).unwrap();
        assert_eq!(posted["interact"], capabilities);
        assert_eq!(posted.get("user"), supplied.then_some(&hint));
        assert!(posted.get("client").is_none());
        assert_eq!(posted, fields);
        let offer = wire.response(1);
        assert!(offer["interact"]["user_code_uri"]["code"].is_string());
        assert!(offer["interact"]["finish"].is_string());
        assert!(offer.get("access_token").is_none());
        assert!(offer.get("subject").is_none());
        assert_eq!(client.usable_tokens(1_005).unwrap(), [&original]);
        assert!(rs_accepts(&server, &original.value, "write", 1_005));
    }
}

#[test]
fn empty_and_malformed_posts_reach_the_same_open_grant() {
    let (server, _) = server();
    let wire = Wire::new(&server);
    let key = signer();
    let mut client = Session::new(&wire, &key, GRANT);
    client.start(&request(), 1_000).unwrap();
    let first = client.continuation().unwrap().access_token.value.clone();
    wire.now.set(1_005);
    client.continue_grant(1_005).unwrap();
    let calls = wire.calls.borrow();
    assert_eq!(calls[1].0.method, "POST");
    assert!(calls[1].0.body.is_none());
    assert_eq!(calls[1].1.status, 200);
    assert!(wire.response(1).get("error").is_none());
    let offer = client.continuation().unwrap();
    assert_eq!(offer.uri, calls[1].0.url);
    assert_ne!(offer.access_token.value, first);
    let malformed = call(
        &server,
        "POST",
        &offer.uri,
        &offer.access_token.value,
        Some(b"{".to_vec()),
        1_005 + offer.effective_wait(),
    );
    assert_eq!(malformed.status, 400);
    let refused: Value = serde_json::from_slice(&malformed.body).unwrap();
    assert_eq!(refused["error"]["code"], "invalid_request");
    // A well-formed object without a reference gets the same error code.
    // Require the diagnostic from decoding the truncated object.
    assert!(
        refused["error"]["description"]
            .as_str()
            .unwrap()
            .contains("invalid continuation request")
    );
    assert!(refused.get("access_token").is_none());
}

// Observe the session's actual signing input before delegating to its key.
// Only attached JWS carries the JSON itself at this boundary. The other
// methods present a digest and send the original bytes with the request.
struct Observer {
    key: gnap_crypto::Ed25519Signer,
    proof: &'static str,
    expected: RefCell<Option<Vec<u8>>>,
}

fn payload(compact: &[u8]) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD
        .decode(compact.split(|b| *b == b'.').nth(1).unwrap())
        .unwrap()
}

impl gnap_crypto::Signer for Observer {
    fn key_id(&self) -> &str {
        self.key.key_id()
    }
    fn algorithm(&self) -> &'static str {
        self.key.algorithm()
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, gnap_crypto::ProofError> {
        use sha2::{Digest, Sha256};
        if let Some(expected) = self.expected.take() {
            assert!(
                serde_json::from_slice::<Value>(&expected)
                    .unwrap()
                    .is_object()
            );
            match self.proof {
                "httpsig" => {
                    let digest = gnap_crypto::content_digest(
                        &expected,
                        gnap_crypto::DigestAlgorithm::Sha256,
                    );
                    let component = format!(r#""content-digest": {digest}"#);
                    assert!(
                        std::str::from_utf8(data)
                            .unwrap()
                            .lines()
                            .any(|line| line == component)
                    );
                }
                "jws" => assert_eq!(payload(data), expected),
                "jwsd" => assert_eq!(payload(data), Sha256::digest(&expected).to_vec()),
                _ => unreachable!(),
            }
        }
        self.key.sign(data)
    }
}

#[test]
fn callback_and_patch_objects_match_the_input_to_each_session_signer() {
    for proof in ["httpsig", "jws", "jwsd"] {
        let (server, control) = server();
        let server = server.with_jose_proofs(true);
        let wire = Wire::new(&server);
        let signer = Observer {
            key: gnap_crypto::Ed25519Signer::generate("client").unwrap(),
            proof,
            expected: RefCell::default(),
        };
        let mut grant = request();
        grant.client = serde_json::from_value(
            json!({"key":{"proof":proof,"jwk":signer.key.public_jwk().unwrap()}}),
        )
        .unwrap();
        control.choice.set(Choice::Interact);
        let mut client = Session::new(&wire, &signer, GRANT);
        let pending = client.start(&grant, 1_000).unwrap();
        let callback = return_from_owner(&server, &pending, 1_001);
        client.accept_callback(&callback, 1_001).unwrap();
        control.choice.set(Choice::Approve);
        for (index, method, object) in [
            (1, "POST", json!({"interact_ref":callback.interact_ref})),
            (2, "PATCH", json!({"access_token":{"access":["read"]}})),
        ] {
            let at = if index == 1 { 1_005 } else { 1_010 };
            wire.now.set(at);
            let expected = serde_json::to_vec(&object).unwrap();
            signer.expected.replace(Some(expected.clone()));
            let outcome = if method == "POST" {
                client.continue_grant(at)
            } else {
                client.modify_grant(&patch(), at)
            };
            assert!(matches!(outcome.unwrap(), Step::Approved(_)));
            assert!(signer.expected.borrow().is_none());
            let calls = wire.calls.borrow();
            assert_eq!(calls.len(), index + 1);
            let (sent, reply) = &calls[index];
            assert_eq!(sent.method, method);
            assert_eq!(sent.url, CONTINUE);
            assert_eq!(reply.status, 200);
            let body = sent.body.as_deref().unwrap();
            let plain = if proof == "jws" {
                assert_eq!(sent.header_value("content-type"), Some("application/jose"));
                payload(body)
            } else {
                assert_eq!(sent.header_value("content-type"), Some("application/json"));
                assert_eq!(sent.header_value("detached-jws").is_some(), proof == "jwsd");
                body.to_vec()
            };
            assert_eq!(plain, expected);
            assert_eq!(serde_json::from_slice::<Value>(&plain).unwrap(), object);
        }
    }
}

#[test]
fn the_session_keeps_continuation_and_management_credentials_separate() {
    use gnap_registry::ErrorCode::{InvalidClient, InvalidContinuation};
    struct Offers<'a> {
        wire: Wire<'a>,
        crossed: bool,
    }
    impl HttpTransport for Offers<'_> {
        type Error = String;

        fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
            let initial = request.url == GRANT;
            let mut response = self.wire.send(request)?;
            if initial && self.crossed {
                // Change only the two values in the copy supplied to the session.
                let mut body: Value = serde_json::from_slice(&response.body).unwrap();
                let manage = body["access_token"]["manage"]["access_token"]["value"].take();
                body["access_token"]["manage"]["access_token"]["value"] =
                    body["continue"]["access_token"]["value"].take();
                body["continue"]["access_token"]["value"] = manage;
                response.body = serde_json::to_vec(&body).unwrap();
            }
            Ok(response)
        }
    }
    for crossed in [true, false] {
        let (server, _) = server();
        let transport = Offers {
            wire: Wire::new(&server),
            crossed,
        };
        let key = signer();
        let mut client = Session::new(&transport, &key, GRANT);
        client.start(&request(), 1_000).unwrap();
        let issued = transport.wire.response(0);
        let manage = &issued["access_token"]["manage"];
        let management = manage["access_token"]["value"].as_str().unwrap();
        let continuation = issued["continue"]["access_token"]["value"]
            .as_str()
            .unwrap();
        assert_ne!(management, continuation);
        let live = || {
            server
                .storage()
                .lookup(GrantSelector::Continuation(continuation))
                .unwrap()
                .unwrap()
        };
        let before = live();
        transport.wire.now.set(1_005);
        let token_delete = client.revoke_token(None, 1_005);
        let grant_delete = client.revoke_grant(1_005);
        if crossed {
            assert!(matches!(token_delete, Err(ClientError::Server(e)) if e.code == InvalidClient));
            assert!(
                matches!(grant_delete, Err(ClientError::Server(e)) if e.code == InvalidContinuation)
            );
            assert_eq!(live().revision, before.revision);
        } else {
            token_delete.unwrap();
            grant_delete.unwrap();
        }
        let calls = transport.wire.calls.borrow();
        assert_eq!(calls.len(), 3);
        for (index, url, expected) in [
            (
                1,
                manage["uri"].as_str().unwrap(),
                if crossed { continuation } else { management },
            ),
            (2, CONTINUE, if crossed { management } else { continuation }),
        ] {
            let (sent, reply) = &calls[index];
            assert_eq!(sent.method, "DELETE");
            assert_eq!(sent.url, url);
            assert_eq!(
                sent.header_value("authorization"),
                Some(format!("GNAP {expected}").as_str())
            );
            assert!(sent.header_value("signature").is_some());
            assert_eq!(reply.status, if crossed { 400 } else { 204 });
        }
    }
}
