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

fn return_from_owner(server: &Server, pending: &Step, now: u64) -> InteractCallback {
    let redirect = pending
        .response()
        .interact
        .as_ref()
        .unwrap()
        .redirect
        .as_deref()
        .unwrap();
    let Finish::Redirect { uri } = server
        .complete_interaction(redirect.rsplit('/').next().unwrap(), now)
        .unwrap()
    else {
        panic!("missing redirect");
    };
    InteractCallback::from_redirect(&uri).unwrap()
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
