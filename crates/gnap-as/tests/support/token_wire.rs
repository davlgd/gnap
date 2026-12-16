//! Compare each management offer with its own label, approved right and stored binding.

use super::*;
use gnap_client::{ClientError, HttpTransport, Session};
use gnap_types::token::{AccessToken, AccessTokenError, TokenManage};

#[test]
fn each_issued_slot_matches_its_own_policy_and_management_record() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    let entries = issued["access_token"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let mut handles = std::collections::HashSet::new();
    for (entry, approval) in entries.iter().zip(both().iter().rev()) {
        let token: AccessToken = serde_json::from_value(entry.clone()).unwrap();
        assert_eq!(token.validate(), Ok(()));
        assert_eq!(token.label, approval.requested_label);
        assert_eq!(token.access.as_ref(), Some(&approval.access));
        assert_ne!(entry["value"].as_str().unwrap(), "");
        assert!(entry.get("key").is_none());
        assert!(entry.get("flags").is_none());
        let manage = token.manage.as_ref().unwrap();
        assert!(manage.uri.starts_with("https://as.example/token/"));
        let handle = manage.uri.rsplit('/').next().unwrap();
        assert!(!handle.is_empty() && handles.insert(handle.to_owned()));
        let snapshot = server
            .storage()
            .lookup(GrantSelector::Management(handle))
            .unwrap()
            .unwrap();
        let record = &snapshot.aggregate.tokens[handle];
        assert_eq!(record.token, token);
        assert_eq!(record.management_token, manage.access_token.value.as_str());
        assert_eq!(
            entry["manage"]["access_token"],
            json!({"value": record.management_token})
        );
        assert_ne!(token.value, manage.access_token.value);
    }
}

#[test]
fn decoding_and_validation_reject_distinct_changes_to_an_issued_entry() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    for entry in issued["access_token"].as_array().unwrap() {
        let mut token: AccessToken = serde_json::from_value(entry.clone()).unwrap();
        token.validate().unwrap();
        let mut absent = entry.clone();
        absent.as_object_mut().unwrap().remove("value").unwrap();
        assert!(
            serde_json::from_value::<AccessToken>(absent)
                .unwrap_err()
                .to_string()
                .contains("missing field `value`")
        );
        token.access = None;
        assert_eq!(token.validate(), Err(AccessTokenError::MissingAccess));
        let manage = &entry["manage"];
        for field in ["uri", "access_token"] {
            let mut changed = manage.clone();
            changed.as_object_mut().unwrap().remove(field).unwrap();
            let error = serde_json::from_value::<TokenManage>(changed).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("missing field `{field}`"))
            );
        }
        let mut changed = manage.clone();
        changed["access_token"] = manage["access_token"]["value"].clone();
        assert!(
            serde_json::from_value::<TokenManage>(changed)
                .unwrap_err()
                .to_string()
                .contains("invalid type: string")
        );
        let mut flagged = entry.clone();
        flagged["flags"] = json!(["durable"]);
        let single: AccessToken = serde_json::from_value(flagged.clone()).unwrap();
        assert_eq!(single.validate(), Ok(()));
        flagged["flags"] = json!(["durable", "durable"]);
        let repeated: AccessToken = serde_json::from_value(flagged).unwrap();
        assert_eq!(
            repeated.validate(),
            Err(AccessTokenError::DuplicateFlag("durable".into()))
        );
    }
}

struct Recording {
    server: Server,
    calls: RefCell<Vec<HttpRequest>>,
    omit_manage: bool,
}

impl HttpTransport for Recording {
    type Error = String;

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let mut calls = self.calls.borrow_mut();
        let mut response = self
            .server
            .handle(&request, 1_000 + u64::try_from(calls.len()).unwrap());
        if self.omit_manage && calls.is_empty() {
            let mut body: Value = serde_json::from_slice(&response.body).unwrap();
            body["access_token"][0]
                .as_object_mut()
                .unwrap()
                .remove("manage")
                .unwrap();
            response.body = serde_json::to_vec(&body).unwrap();
        }
        calls.push(request);
        Ok(response)
    }
}

fn check_management(call: &HttpRequest, method: &str, token: &AccessToken) {
    let manage = token.manage.as_ref().unwrap();
    let expected = format!("GNAP {}", manage.access_token.value.as_str());
    assert_eq!(call.method, method);
    assert_eq!(call.url, manage.uri);
    assert_eq!(call.header_value("authorization"), Some(expected.as_str()));
    assert!(call.header_value("signature").is_some());
}

#[test]
fn the_client_follows_the_management_offer_of_the_selected_label() {
    for omit_manage in [false, true] {
        let transport = Recording {
            server: fixture(both(), &[], vec![]).0,
            calls: RefCell::default(),
            omit_manage,
        };
        let signer = Ps256Signer::from_pkcs1_pem(PRIVATE, "test-key").unwrap();
        let mut client = Session::new(&transport, &signer, ENDPOINT);
        client
            .start(&serde_json::from_value(request()).unwrap(), 1_000)
            .unwrap();
        let held = client.usable_tokens(1_000).unwrap();
        assert_eq!(held.len(), 2);
        let documents = held[0].clone();
        let reports = held[1].clone();
        assert_eq!(documents.label.as_deref(), Some("documents"));
        assert_eq!(reports.label.as_deref(), Some("reports"));
        assert!(
            matches!(client.rotate_token(None, 1_001), Err(ClientError::Usage(reason)) if reason.contains("label"))
        );
        assert_eq!(transport.calls.borrow().len(), 1);
        if omit_manage {
            assert!(
                matches!(client.rotate_token(Some("documents"), 1_001), Err(ClientError::Usage(reason)) if reason.contains("manage"))
            );
            assert_eq!(transport.calls.borrow().len(), 1);
            continue;
        }
        let replacement = client.rotate_token(Some("reports"), 1_001).unwrap();
        check_management(&transport.calls.borrow()[1], "POST", &reports);
        assert_eq!(replacement.access, reports.access);
        assert_ne!(replacement.value, reports.value);
        assert_ne!(
            replacement.manage.as_ref().unwrap().uri,
            reports.manage.as_ref().unwrap().uri
        );
        let next = client.rotate_token(Some("reports"), 1_002).unwrap();
        check_management(&transport.calls.borrow()[2], "POST", &replacement);
        client.revoke_token(Some("documents"), 1_003).unwrap();
        check_management(&transport.calls.borrow()[3], "DELETE", &documents);
        assert_eq!(client.usable_tokens(1_003).unwrap(), vec![&next]);
    }
}

#[test]
fn the_store_can_retire_one_live_entry_without_changing_its_sibling() {
    let (server, _) = fixture(both(), &[], vec![]);
    let issued = grant(&server);
    let entries = issued["access_token"].as_array().unwrap();
    let lookup = |entry: &Value| {
        server
            .storage()
            .lookup(GrantSelector::AccessToken(entry["value"].as_str().unwrap()))
            .unwrap()
    };
    let mut before = lookup(&entries[0]).unwrap();
    let handle = entries[0]["manage"]["uri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    let retired = before.aggregate.tokens.remove(handle).unwrap();
    assert!(retired.is_valid_at(1_001));
    let survivor = before.aggregate.tokens.values().next().unwrap().clone();
    server
        .storage()
        .compare_exchange(before.id, before.revision, before.aggregate)
        .unwrap();
    assert!(lookup(&entries[0]).is_none());
    let after = lookup(&entries[1]).unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.aggregate.tokens.len(), 1);
    let kept = after.aggregate.tokens.values().next().unwrap();
    assert_eq!(kept.token, survivor.token);
    assert_eq!(kept.management_token, survivor.management_token);
    assert_eq!(kept.issued_at, survivor.issued_at);
    assert!(kept.is_valid_at(1_001));
}
