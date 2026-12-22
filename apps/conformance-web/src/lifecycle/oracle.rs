//! Assertions over captured HTTP/JSON, not GNAP SDK deserializers or validators.
//! A passing selected profile check is not a complete protocol verdict.
use super::config::{RIGHT, Target, member};
use crate::Check;
use gnap_types::http::HttpResponse;
use serde_json::Value;

const RFC: &str = "https://www.rfc-editor.org/rfc/rfc9635.html";

pub fn assertion(id: &'static str, outcome: bool, detail: &'static str) -> Check {
    Check::new(id, Some(outcome), detail, RFC)
}

// A local parser limit says nothing about the syntax of the remote message.
// Keep the media type independent so a bad header still fails its own check.
struct Json {
    media: bool,
    value: Result<Value, ParseError>,
}

enum ParseError {
    Invalid,
    Limit,
}

fn undecided(id: &'static str, detail: &'static str) -> Check {
    let mut check = Check::new(id, None, detail, RFC);
    check.undecided = true;
    check
}

impl Json {
    fn capture(response: &HttpResponse) -> Self {
        let mut types = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        let media = types.next().is_some_and(|(_, value)| {
            value
                .split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        }) && types.next().is_none();
        let value = serde_json::from_slice(&response.body).map_err(|error| {
            let reason = error.to_string();
            // Only a complete object can leave the profile undecided.
            // IgnoredAny checks the original text without building a tree.
            let limited = reason.starts_with("number out of range")
                || reason.starts_with("recursion limit exceeded");
            if limited
                && std::str::from_utf8(&response.body).is_ok_and(|text| {
                    text.trim_ascii_start().starts_with('{')
                        && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
                })
            {
                ParseError::Limit
            } else {
                ParseError::Invalid
            }
        });
        Self { media, value }
    }

    fn compare_rotation(&self, previous: &str) -> Check {
        const ID: &str = "lifecycle-rotation-changes-value";
        let current = self
            .value
            .as_ref()
            .ok()
            .and_then(|b| b.pointer("/access_token/value"))
            .and_then(token_value);
        match current {
            Some(value) => assertion(
                ID,
                value != previous,
                "Rotation must change the access token value. The report omits both values.",
            ),
            None => undecided(
                ID,
                "The workbench needs a readable token value in the JSON body to compare with the previous one.",
            ),
        }
    }

    fn check(
        &self,
        id: &'static str,
        prerequisites: bool,
        test: impl FnOnce(&Value) -> bool,
        detail: &'static str,
    ) -> Check {
        if prerequisites && matches!(self.value, Err(ParseError::Limit)) {
            return undecided(
                id,
                "The workbench reached its JSON number or nesting limit. It couldn't check this part of the response.",
            );
        }
        assertion(
            id,
            prerequisites && self.value.as_ref().is_ok_and(test),
            detail,
        )
    }
}

fn token_value(value: &Value) -> Option<&str> {
    let value = value.as_str()?;
    let core = value.trim_end_matches('=');
    (!core.is_empty()
        && value.len() <= 4096
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
    .then_some(value)
}

fn management(token: &Value, target: &Target) -> bool {
    let Some(resource) = token.get("value").and_then(token_value) else {
        return false;
    };
    let Some(manage) = token.get("manage") else {
        return false;
    };
    let Some(uri) = manage.get("uri").and_then(Value::as_str) else {
        return false;
    };
    let Some(protector) = manage.get("access_token") else {
        return false;
    };
    member(uri, &target.management)
        && protector
            .get("value")
            .and_then(token_value)
            .is_some_and(|value| {
                value != resource && !uri.contains(value) && !uri.contains(resource)
            })
        && protector.get("key").is_none()
        && protector.get("manage").is_none()
        && protector
            .get("flags")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
}

#[derive(Clone, Copy)]
enum Phase {
    Pending,
    Issued,
    Rotated,
    Denied,
}

// Read the HTTP fields independently of the SDK's no-store check. A comma
// ends a directive only outside a quoted argument, even across field lines.
fn standalone_no_store(response: &HttpResponse) -> bool {
    let field = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
        .map(|(_, value)| value.trim_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join(", ");
    let mut quoted = false;
    let mut escaped = false;
    field
        .split(|c| {
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                ',' if !quoted => return true,
                _ => {}
            }
            false
        })
        .any(|directive| {
            directive
                .trim_matches([' ', '\t'])
                .eq_ignore_ascii_case("no-store")
        })
}

fn headers(response: &HttpResponse, checks: &mut Vec<Check>, phase: Phase) -> Json {
    let (cache_id, json_id) = match phase {
        Phase::Pending => ("lifecycle-pending-no-store", "lifecycle-pending-json"),
        Phase::Issued => ("lifecycle-issued-no-store", "lifecycle-issued-json"),
        Phase::Rotated => ("lifecycle-rotated-no-store", "lifecycle-rotated-json"),
        Phase::Denied => ("lifecycle-denial-no-store", "lifecycle-denial-json"),
    };
    checks.push(assertion(
        cache_id,
        standalone_no_store(response),
        "Look for a separate no-store directive without an argument in Cache-Control.",
    ));
    let body = Json::capture(response);
    checks.push(body.check(
        json_id,
        body.media,
        Value::is_object,
        "The response must contain one JSON object and exactly one application/json Content-Type.",
    ));
    body
}

pub fn pending(response: &HttpResponse, target: &Target, checks: &mut Vec<Check>) -> bool {
    let body = headers(response, checks, Phase::Pending);
    let check = body.check("lifecycle-manual-consent-required", response.status == 200 && body.media, |b| {
        b.get("error").is_none()
            && b.get("access_token").is_none()
            && b.pointer("/continue/uri").and_then(Value::as_str)
                == Some(target.continuation.as_str())
            && b.pointer("/interact/redirect")
                .and_then(Value::as_str)
                .is_some_and(|uri| member(uri, &target.interaction))
            && b.pointer("/interact/finish")
                .and_then(Value::as_str)
                .is_some_and(|nonce| !nonce.is_empty())
    }, "This scenario needs HTTP 200 with JSON, a redirect and finish nonce, the configured continuation endpoint and no access token or error.");
    let valid = check.status == crate::Status::Pass;
    checks.push(check);
    valid
}

pub fn denied(response: &HttpResponse, checks: &mut Vec<Check>) -> Result<(), ()> {
    let body = headers(response, checks, Phase::Denied);
    checks.push(body.check("lifecycle-owner-denial-no-token", true, |b| {
        let error = b.get("error");
        let denied = error.and_then(Value::as_str) == Some("user_denied")
            || error.and_then(|e| e.get("code")).and_then(Value::as_str) == Some("user_denied");
        denied && b.get("access_token").is_none() && b.get("continue").is_none()
    }, "This scenario expects user_denied without a token or continuation. The workbench skips the resource checks."));
    body.value.map(|_| ()).map_err(|_| ())
}

pub fn token(
    response: &HttpResponse,
    target: &Target,
    previous: Option<&str>,
    checks: &mut Vec<Check>,
) -> bool {
    let (phase, profile) = if previous.is_some() {
        (Phase::Rotated, "lifecycle-rotated-token-profile")
    } else {
        (Phase::Issued, "lifecycle-issued-token-profile")
    };
    let body = headers(response, checks, phase);
    let check = body.check(profile, response.status == 200 && body.media, |b| {
        b.get("error").is_none() && b.get("continue").is_none()
            && b.get("access_token").is_some_and(|t| {
                management(t, target)
                    && t.get("access") == Some(&serde_json::json!([RIGHT]))
                    && t.get("expires_in")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| (1..=300).contains(&n))
                    && t.get("key").is_none()
                    && t.get("flags")
                        .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
            })
    }, "This scenario needs one managed token with implicit binding, no flags and just the requested right for 1–300 seconds. The two token68 values must differ and stay out of the management URI. Expect HTTP 200 with JSON and no error or continuation.");
    let valid = check.status == crate::Status::Pass;
    checks.push(check);
    if let Some(previous) = previous {
        checks.push(body.compare_rotation(previous));
    }
    valid
}

pub fn read(response: &HttpResponse, id: &'static str, checks: &mut Vec<Check>) -> Result<(), ()> {
    let body = Json::capture(response);
    let check = body.check(id, response.status == 200 && body.media, |b| {
        b.get("granted_right").and_then(Value::as_str) == Some(RIGHT)
            && b.get("documents").and_then(Value::as_array).is_some_and(|v| !v.is_empty())
    }, "A fresh signed request must return HTTP 200 and one application/json Content-Type. The body must contain the expected right and at least one document.");
    let undecided = check.undecided;
    checks.push(check);
    if undecided { Err(()) } else { Ok(()) }
}

pub fn refusal(response: &HttpResponse, id: &'static str, checks: &mut Vec<Check>) {
    let detail = if id == "lifecycle-replay-refused" {
        "The protected resource refused the identical signed request, with unchanged nonce and creation time, using HTTP 401 or 403. This is this profile's nonce-replay policy; a fresh signature using the same live token is tested separately."
    } else {
        "Selected protected resource refused this negative probe with HTTP 401 or 403. This is an observed deployment-policy check, not a prescribed status for every GNAP resource."
    };
    checks.push(assertion(id, matches!(response.status, 401 | 403), detail));
}

pub fn revoked(response: &HttpResponse, checks: &mut Vec<Check>) {
    checks.push(assertion("lifecycle-token-revocation-response", response.status == 204 && response.body.is_empty(),
        "Token management returned the HTTP 204 empty response expected by the GNAP client after deletion. A subsequent fresh resource request tests the retired token separately."));
}

#[cfg(test)]
mod limits;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_token_uses_an_object_with_a_separate_protecting_token() {
        let target = crate::lifecycle::tests::target();
        let body = serde_json::json!({"access_token":{
            "value":"synthetic-resource-token", "access":[RIGHT], "expires_in":300,
            "manage":{"uri":"https://as.example/token/management-id", "access_token":{"value":"synthetic-management-token"}}
        }});
        let response = |body: &Value| HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: serde_json::to_vec(body).unwrap(),
        };
        let mut checks = Vec::new();
        assert!(token(&response(&body), &target, None, &mut checks));
        assert!(checks.iter().all(|c| c.status == crate::Status::Pass));
        assert!(
            !serde_json::to_string(&checks)
                .unwrap()
                .contains("synthetic-resource-token")
        );
        for invalid in [
            Value::Null,
            Value::String("https://as.example/token/management-id".into()),
            serde_json::json!({"uri":"https://evil.example/token/id","access_token":{"value":"secret"}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":""}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":"synthetic-resource-token"}}),
            serde_json::json!({"uri":"https://as.example/token/secret","access_token":{"value":"secret"}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":"secret", "key":null}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":"secret", "manage":null}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":"secret", "flags":["bearer"]}}),
            serde_json::json!({"uri":"https://as.example/token/id","access_token":{"value":"not a token"}}),
        ] {
            let mut changed = body.clone();
            changed["access_token"]["manage"] = invalid;
            assert!(!token(&response(&changed), &target, None, &mut Vec::new()));
        }
    }

    #[test]
    fn token68_allows_only_trailing_padding_and_nonempty_content() {
        for value in ["token", "-._~+/09azAZ", "a=", "a=="] {
            assert_eq!(token_value(&Value::String(value.into())), Some(value));
        }
        for value in ["", "=", "==", "a=b", "white space", "é", "a\n"] {
            assert_eq!(token_value(&Value::String(value.into())), None);
        }
    }

    #[test]
    fn failures_do_not_reflect_response_values() {
        let response = HttpResponse {
            status: 500,
            headers: vec![],
            body: b"TOP-SECRET".to_vec(),
        };
        let mut checks = Vec::new();
        headers(&response, &mut checks, Phase::Pending);
        read(&response, "lifecycle-valid-token-read", &mut checks).unwrap();
        refusal(&response, "lifecycle-replay-refused", &mut checks);
        revoked(&response, &mut checks);
        assert!(checks.iter().all(|c| c.status == crate::Status::Fail));
        assert!(
            !serde_json::to_string(&checks)
                .unwrap()
                .contains("TOP-SECRET")
        );
    }
}
