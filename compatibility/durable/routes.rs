//! Exercise a signed redirect grant through the loopback transport in check_delivery.py.
//! Each server request reopens the store. Only the client spans multiple requests.

use super::{FIRST, GRANT, ISSUED, START, issued, server, signer};
use downstream::store::Store;
use gnap_as::{Finish, GrantSelector, GrantStore, Revision};
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_core::State;
use gnap_types::interact::InteractCallback;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, Write};

const OUTCOME: &str = "https://as.example/outcome";
const INTERACTION: &str = "https://as.example/interact/";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct Loopback;

impl HttpTransport for Loopback {
    type Error = String;

    fn send(&self, http: HttpRequest) -> Result<HttpResponse, String> {
        let request = Request {
            method: http.method,
            url: http.url,
            headers: http.headers,
            body: http.body,
        };
        println!("{}", serde_json::to_string(&request).unwrap());
        io::stdout().flush().unwrap();
        let mut line = String::new();
        io::stdin().read_line(&mut line).unwrap();
        let reply: Option<Reply> = serde_json::from_str(&line).unwrap();
        let reply = reply.ok_or("no acknowledgement")?;
        let response = HttpResponse {
            status: reply.status,
            headers: reply.headers,
            body: reply.body,
        };
        assert!(response.has_no_store());
        Ok(response)
    }
}

// This is an application-specific observation for one synthetic grant, outside GNAP.
// The client never reads the database or receives a token through this operation.
fn outcome() -> (u64, usize) {
    let reply = Loopback.send(HttpRequest::new("GET", OUTCOME)).unwrap();
    assert_eq!(reply.status, 200);
    serde_json::from_slice(&reply.body).unwrap()
}

pub(super) fn client() {
    let mut session = Session::new(Loopback, signer(), GRANT);
    let request = serde_json::from_value(json!({
        "client": "fixture",
        "access_token": {"access": ["read"]},
        "interact": {"start": ["redirect"], "finish": {
            "method": "redirect", "uri": "https://client.example/cb", "nonce": "synthetic-client"
        }}
    }))
    .unwrap();
    let step = session.start(&request, START).unwrap();
    let Step::Pending(pending) = step else {
        panic!("expected interaction")
    };
    let redirect = pending.interact.unwrap().redirect.unwrap();
    assert!(redirect.starts_with(INTERACTION));
    let finish = Loopback.send(HttpRequest::new("GET", redirect)).unwrap();
    assert_eq!(finish.status, 303);
    let callback =
        InteractCallback::from_redirect(finish.header_value("location").unwrap()).unwrap();
    session.accept_callback(&callback, START + 1).unwrap();
    assert_eq!(outcome(), (1, 0));
    let previous = session.continuation().unwrap().clone();
    let mut result = session.continue_grant(ISSUED);
    let first = match &result {
        Ok(_) => "initial",
        Err(ClientError::Transport(_)) => "transport",
        Err(ClientError::Protocol(_)) => "protocol",
        Err(_) => panic!("unexpected continuation error"),
    };
    if result.is_err() {
        assert_eq!(session.state(), State::Pending);
        assert!(session.continuation() == Some(&previous));
        assert!(session.usable_tokens(ISSUED).is_none());
        match outcome() {
            (2, 1) => {
                // Issued, receipt lost. A new authorization would require a new grant.
                println!("committed without receipt ({first})");
                return;
            }
            (1, 0) => result = session.continue_grant(ISSUED),
            _ => panic!("inconclusive observation"),
        }
    }
    assert!(matches!(result, Ok(Step::Approved(_))), "missing issuance");
    assert_eq!(session.state(), State::Approved);
    assert!(session.continuation().is_none());
    assert_eq!(session.usable_tokens(ISSUED).unwrap().len(), 1);
    assert_eq!(outcome(), (2, 1));
    println!("received once ({first})");
}

fn observe(store: &Store) -> Vec<u8> {
    let current = store.lookup(GrantSelector::Id(FIRST)).unwrap().unwrap();
    let grant = &current.aggregate;
    match current.revision {
        Revision(1) => {
            assert_eq!(grant.record.grant.state(), State::Pending);
            assert!(grant.record.interaction_completed);
            assert!(grant.record.interact_ref.is_some());
            assert!(grant.record.continuation_token.is_some());
            assert!(grant.tokens.is_empty());
        }
        Revision(2) => {
            let item = grant.tokens.values().next().unwrap();
            issued(store, &item.token, Revision(2), ISSUED);
        }
        _ => panic!("unexpected grant revision"),
    }
    serde_json::to_vec(&(current.revision.0, grant.tokens.len())).unwrap()
}

pub(super) fn handle(action: &str) {
    let request: Request = serde_json::from_slice(&std::fs::read("request.json").unwrap()).unwrap();
    let mut store = Store::open();
    store.interrupt = match action {
        "before" => Some("before"),
        "after" => Some("after"),
        _ => None,
    };
    let server = server(store, true);
    let mut headers = vec![("Cache-Control".into(), "no-store".into())];
    let response = match (request.method.as_str(), request.url.as_str()) {
        ("GET", OUTCOME) => {
            headers.push(("Content-Type".into(), "application/json".into()));
            HttpResponse {
                status: 200,
                headers,
                body: observe(server.storage()),
            }
        }
        ("GET", uri) => {
            let id = uri.strip_prefix(INTERACTION).unwrap();
            let Finish::Redirect { uri } = server.complete_interaction(id, START + 1).unwrap()
            else {
                panic!("expected redirect")
            };
            headers.push(("Location".into(), uri));
            HttpResponse {
                status: 303,
                headers,
                body: Vec::new(),
            }
        }
        ("POST", GRANT | "https://as.example/continue") => {
            let now = if request.url == GRANT { START } else { ISSUED };
            server.handle(
                &HttpRequest {
                    method: request.method,
                    url: request.url,
                    headers: request.headers,
                    body: request.body,
                },
                now,
            )
        }
        _ => panic!("unexpected route"),
    };
    let reply = Reply {
        status: response.status,
        headers: response.headers,
        body: response.body,
    };
    println!("{}", serde_json::to_string(&reply).unwrap());
}
