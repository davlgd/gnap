use super::{ExitCode, command};
use serde_json::{Value, json};

fn check(kind: &str, message: &Value, status: u8, hint: &str) -> String {
    check_text(kind, &message.to_string(), status, hint)
}

fn check_text(kind: &str, message: &str, status: u8, hint: &str) -> String {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let actual = command(
        [kind.into()].into_iter(),
        message.as_bytes(),
        &mut stdout,
        &mut stderr,
    );
    let text = String::from_utf8(stdout).unwrap();
    assert_eq!(actual, ExitCode::from(status), "{text}");
    assert!(stderr.is_empty(), "a shape report must use stdout");
    assert!(text.contains(hint), "{text}");
    assert!(
        !text.contains("PRIVATE") && !text.contains("CONFORMANT"),
        "{text}"
    );
    if status == 0 {
        assert!(text.starts_with(&format!("Selected {kind} shape checks passed.")));
        assert!(text.contains("Grant state, signatures and authorization are unchecked."));
    } else {
        assert!(text.starts_with("Shape check failed."));
    }
    text
}

#[test]
fn finish_uses_the_method_and_checks_each_supplied_uri() {
    let request = |finish: Value| json!({"client":"PRIVATE","interact":{"finish":finish}});
    let mut finish = json!({"method":"redirect","nonce":"PRIVATE"});
    check(
        "request",
        &request(finish.clone()),
        1,
        "interact.finish.uri: REQUIRED",
    );
    finish["method"] = json!("PRIVATE");
    check(
        "request",
        &request(finish.clone()),
        0,
        "Unknown finish method",
    );
    finish["uri"] = json!("/PRIVATE");
    check(
        "request",
        &request(finish.clone()),
        1,
        "interact.finish.uri: this URI MUST be an absolute URI",
    );
    finish["method"] = json!("redirect");
    check(
        "request",
        &request(finish.clone()),
        1,
        "interact.finish.uri: this URI MUST be an absolute URI",
    );
    finish["uri"] = json!("https://example.test/PRIVATE");
    check(
        "request",
        &request(finish.clone()),
        0,
        "Checked the finish nonce",
    );
    finish["nonce"] = json!("");
    check("request", &request(finish), 1, "interact.finish.nonce");
}

#[test]
fn display_and_continuation_diagnostics_name_the_field_without_its_value() {
    for field in ["uri", "logo_uri"] {
        let mut display = json!({field:"/PRIVATE"});
        let request = |display: Value| json!({"client":{"key":"known","display":display}});
        check(
            "request",
            &request(display.clone()),
            1,
            &format!("client.display.{field} must be an absolute URI"),
        );
        display[field] = json!("https://example.test/PRIVATE");
        check(
            "request",
            &request(display),
            0,
            "Checked the client display URIs",
        );
    }
    let response = json!({"continue":{"uri":"/PRIVATE","access_token":{"value":"PRIVATE"}}});
    check(
        "response",
        &response,
        1,
        "continue.uri must be an absolute URI",
    );
}

#[test]
fn response_conflicts_fail_even_with_a_valid_continuation() {
    let token = json!({"value":"PRIVATE","access":["read"]});
    let offer = json!({"uri":"https://as.example/PRIVATE","access_token":{"value":"PRIVATE"}});
    let interact = json!({"redirect":"https://as.example/PRIVATE"});
    let error = json!("user_denied");
    check(
        "response",
        &json!({"access_token":token}),
        0,
        "Checked issued token fields",
    );
    check(
        "response",
        &json!({"error":error,"continue":offer}),
        0,
        "Checked the continuation URI",
    );
    check(
        "response",
        &json!({"interact":interact,"continue":offer}),
        0,
        "Checked the continuation URI",
    );
    check(
        "response",
        &json!({"access_token":token,"error":error}),
        1,
        "error cannot appear with access_token",
    );
    check(
        "response",
        &json!({"access_token":token,"interact":interact,"continue":offer}),
        1,
        "interact cannot appear with access_token",
    );
    check(
        "response",
        &json!({"interact":interact}),
        1,
        "interact requires continue",
    );
    check(
        "response",
        &json!({"interact":interact,"continue":offer,"subject":{}}),
        1,
        "interact cannot appear",
    );
    for (name, value, field) in [
        ("interact", interact, "interact"),
        ("subject", json!({}), "subject"),
        ("instance_id", json!("PRIVATE"), "instance_id"),
        ("PRIVATE", json!(1), "extension fields"),
    ] {
        check(
            "response",
            &json!({"error":error,name:value,"continue":offer}),
            1,
            &format!("error cannot appear with {field}"),
        );
    }
}

fn check_object_hint(message: &Value, hint: &str) {
    let report = check("response", message, 1, hint);
    assert_eq!(report, format!("Shape check failed.\n{hint}\n"));
}

#[test]
fn manage_must_be_an_object_on_each_issued_token() {
    let other = json!({"label":"other","value":"OTHER","access":["read"]});
    let last = json!({"label":"last","value":"LAST","access":["read"]});
    let mut token = json!({
        "label":"PRIVATE","value":"PRIVATE","access":["read"],
        "extra":{"manage":null},"user_code_uri":"PRIVATE"
    });
    let responses = |token: &Value| {
        [
            json!({"access_token":token}),
            json!({"access_token":[token]}),
            json!({"access_token":[other,token]}),
            json!({"access_token":[token,other]}),
            json!({"access_token":[other,token,last]}),
        ]
    };
    let without_manage = responses(&token);
    let uri = "https://as.example/manage";
    let bound = json!({"value":"PRIVATE-management"});
    token["manage"] = json!({"uri":uri,"access_token":bound});
    for response in responses(&token) {
        check("response", &response, 0, "management constraints");
    }
    for invalid in [json!([uri, bound]), Value::Null, json!("PRIVATE")] {
        token["manage"] = invalid;
        for response in responses(&token) {
            check_object_hint(
                &response,
                "At initial issuance, omit access_token.manage or use an object with uri and access_token. Use a distinct management token (§3.2.1).",
            );
        }
    }
    for (incomplete, missing) in [
        (json!({"uri":uri}), "access_token"),
        (json!({"access_token":bound}), "uri"),
        (
            json!({"uri":uri,"access_token":{"extension":"PRIVATE"}}),
            "value",
        ),
    ] {
        token["manage"] = incomplete;
        for response in responses(&token) {
            check(
                "response",
                &response,
                1,
                &format!("missing field `{missing}`"),
            );
        }
    }
    for field in [
        json!({"flags":["bearer"]}),
        json!({"key":null}),
        json!({"manage":null}),
    ] {
        let mut credential = field;
        credential["value"] = json!("PRIVATE-management");
        token["manage"] = json!({"uri":uri,"access_token":credential});
        for response in responses(&token) {
            check_object_hint(
                &response,
                "Use a bound token for continuation or management. Leave out the bearer flag, key and manage.",
            );
        }
    }
    for flag in ["durable", "PRIVATE-flag"] {
        token["manage"] =
            json!({"uri":uri,"access_token":{"value":"PRIVATE-management","flags":[flag]}});
        for response in responses(&token) {
            check("response", &response, 0, "management constraints");
        }
        token["manage"]["access_token"]["flags"] = json!([flag, flag]);
        for response in responses(&token) {
            check_object_hint(
                &response,
                "Use each flag only once on a continuation or management token (§3.2.1).",
            );
        }
    }
    for response in without_manage {
        let report = check("response", &response, 0, "Checked issued token fields");
        assert!(!report.contains("management"), "{report}");
    }
}

#[test]
fn repeated_continuation_flags_get_the_bound_token_hint() {
    let mut reply = json!({"continue":{"uri":"https://as.example/continue",
        "access_token":{"value":"PRIVATE", "flags":["PRIVATE-flag"]}}});
    check("response", &reply, 0, "Checked the continuation URI");
    reply["continue"]["access_token"]["flags"] = json!(["PRIVATE-flag", "PRIVATE-flag"]);
    check_object_hint(
        &reply,
        "Use each flag only once on a continuation or management token (§3.2.1).",
    );
}

#[test]
fn user_code_uri_must_be_an_object_when_present() {
    let mut response = json!({
        "interact":{"user_code":"PRIVATE","manage":null},
        "continue":{"uri":"https://as.example/continue","access_token":{"value":"PRIVATE"}},
        "user_code_uri":"PRIVATE"
    });
    check("response", &response, 0, "Checked the continuation URI");
    let uri = "https://as.example/code";
    response["interact"]["user_code_uri"] = json!({"code":"PRIVATE","uri":uri});
    check("response", &response, 0, "Checked the continuation URI");
    for invalid in [json!(["PRIVATE", uri]), Value::Null, json!("PRIVATE")] {
        response["interact"]["user_code_uri"] = invalid;
        check_object_hint(
            &response,
            "interact.user_code_uri needs an object with code and uri as strings (§3.3.4).",
        );
    }
    response["interact"]["user_code_uri"] = json!({"uri":uri});
    check("response", &response, 1, "missing field `code`");
    response["interact"]["user_code_uri"] = json!({"code":"PRIVATE"});
    check("response", &response, 1, "missing field `uri`");
}

#[test]
fn ignored_extensions_need_no_number_conversion_or_nested_values() {
    let deep = format!("{}false{}", "[".repeat(130), "]".repeat(130));
    for extension in ["1e309", &deep] {
        for message in [
            r#"{"error":{"code":"user_denied","x":EXT}}"#,
            r#"{"access_token":{"value":"PRIVATE","access":["read"],
                "manage":{"uri":"https://as.example/manage","access_token":{"value":"other"},"x":EXT}}}"#,
            r#"{"continue":{"uri":"https://as.example/continue","access_token":{"value":"PRIVATE"}},
                "interact":{"user_code_uri":{"code":"PRIVATE","uri":"https://as.example/code","x":EXT}}}"#,
        ] {
            check_text(
                "response",
                &message.replace("EXT", extension),
                0,
                "checks passed",
            );
        }
    }
}

#[test]
fn the_typed_response_parser_still_sees_repeated_members() {
    for message in [
        r#"{"access_token":{"value":"PRIVATE","access":["read"],"manage":null,
            "manage":{"uri":"https://as.example/manage","access_token":{"value":"other"}}}}"#,
        r#"{"access_token":[{"label":"one","value":"PRIVATE","access":["read"],
            "manage":null,"ma\u006eage":{"uri":"https://as.example/manage","access_token":{"value":"other"}}}]}"#,
        r#"{"continue":{"uri":"https://as.example/continue","access_token":{"value":"PRIVATE"}},
            "interact":{"user_code_uri":null,
                "user_code_uri":{"code":"PRIVATE","uri":"https://as.example/code"}}}"#,
    ] {
        // The initial null now fails at its own field, before a second
        // occurrence can replace it.
        let (hint, valid) = if message.contains("interact") {
            (
                "interact.user_code_uri",
                r#"{"code":"PRIVATE","uri":"https://as.example/code"}"#,
            )
        } else {
            (
                "access_token.manage",
                r#"{"uri":"https://as.example/manage","access_token":{"value":"other"}}"#,
            )
        };
        check_text("response", message, 1, hint);
        // Ensure only the repetition can explain the second refusal.
        let twice = message.replacen("null", valid, 1);
        let field = hint.rsplit_once('.').unwrap().1;
        let once = twice.replacen(&format!(r#""{field}":{valid},"#), "", 1);
        check_text("response", &once, 0, "checks passed");
        check_text("response", &twice, 1, "check the field types");
    }
}

#[test]
fn conflicts_depend_on_the_field_names_even_when_a_value_is_null() {
    let offer = json!({"uri":"https://example.test/PRIVATE","access_token":{"value":"PRIVATE"}});
    let token = json!({"value":"PRIVATE","access":["read"]});
    let interact = json!({"redirect":"https://example.test/PRIVATE"});
    for (field, value) in [("access_token", token), ("subject", json!({}))] {
        check(
            "response",
            &json!({field:value,"continue":offer}),
            0,
            "checks passed",
        );
        for conflict in [
            json!({field:value,"interact":null,"continue":offer}),
            json!({field:null,"interact":interact,"continue":offer}),
            json!({field:null,"interact":null,"continue":offer}),
        ] {
            check(
                "response",
                &conflict,
                1,
                "interact cannot appear with access_token or subject",
            );
        }
    }
    check(
        "response",
        &json!({"interact":interact,"continue":offer}),
        0,
        "checks passed",
    );
}

#[test]
fn a_null_response_field_is_distinct_from_an_omitted_one() {
    for field in [
        "error",
        "interact",
        "subject",
        "access_token",
        "continue",
        "instance_id",
    ] {
        check(
            "response",
            &json!({field:null}),
            1,
            &format!("{field} must"),
        );
    }
    check("response", &json!({"PRIVATE":null}), 0, "checks passed");
}

#[test]
fn a_null_member_alongside_an_error_still_counts_as_present() {
    let error = json!({"code":"user_denied","description":null});
    check("response", &json!({"error":error}), 0, "checks passed");
    for field in ["access_token", "subject", "interact", "instance_id"] {
        check(
            "response",
            &json!({"error":error, field:null}),
            1,
            &format!("error cannot appear with {field}"),
        );
    }
    check(
        "response",
        &json!({"error":error,"continue":null}),
        1,
        "continue must be an object",
    );
    check(
        "response",
        &json!({"error":error,"PRIVATE":null}),
        1,
        "error cannot appear with extension fields",
    );
}

#[test]
fn unregistered_names_and_parser_errors_stay_private() {
    let request = json!({
        "client":{"key":{"cert":"PRIVATE","proof":"PRIVATE"}},
        "interact":{"start":["PRIVATE"]},
        "access_token":{"access":[{"type":"PRIVATE"}],"flags":["PRIVATE"]},
        "PRIVATE":"PRIVATE"
    });
    check("request", &request, 0, "retains extra fields");
    check(
        "response",
        &json!({"error":"PRIVATE"}),
        0,
        "Unknown error code",
    );
    check(
        "response",
        &json!({"error":{"code":"PRIVATE","description":987_654}}),
        1,
        "error.description must be a string",
    );
    check(
        "response",
        &json!({"error":{"code":987_654}}),
        1,
        "error.code must be a string",
    );
    check(
        "response",
        &json!({"error":{"description":"PRIVATE"}}),
        1,
        "error.code is required",
    );
    check("request", &json!({"client":{}}), 1, "missing field `key`");
    let token_request = json!({"access":["read"],"label":"PRIVATE"});
    let duplicate = json!({"client":"known","access_token":[token_request,token_request]});
    check("request", &duplicate, 1, "needs a distinct label");
    let mut token = json!({"access":["read"],"value":"PRIVATE","flags":["PRIVATE","PRIVATE"]});
    check(
        "response",
        &json!({"access_token":token}),
        1,
        "access_token.flags contains a duplicate",
    );
    token["flags"] = json!([]);
    token["manage"] = json!({"uri":"/PRIVATE","access_token":{"value":"other"}});
    check(
        "response",
        &json!({"access_token":token}),
        1,
        "access_token.manage.uri must be an absolute URI",
    );
    token["expires_in"] = json!("PRIVATE");
    check(
        "response",
        &json!({"access_token":token}),
        1,
        "check the field types",
    );
}

#[test]
fn incomplete_error_strings_point_to_json_syntax() {
    for input in [
        r#"{"error":{"code":"PRIVATE"#,
        r#"{"error":{"code":"user_denied","description":"PRIVATE"#,
    ] {
        check_text("response", input, 1, "check the JSON syntax");
    }
}

#[test]
fn usage_and_unreadable_input_are_separate_from_invalid_json() {
    let directory = std::env::temp_dir();
    let usage = "usage: lint [request|response] [file]";
    let valid = &br#"{"client":"known"}"#[..];
    for (args, input, reason) in [
        (vec!["PRIVATE".into()], valid, usage),
        (
            vec!["request".into(), "PRIVATE".into(), "extra".into()],
            valid,
            usage,
        ),
        (
            vec!["request".into(), directory.into()],
            valid,
            "could not read the file as UTF-8",
        ),
        (
            vec![],
            &[0xff][..],
            "could not read standard input as UTF-8",
        ),
    ] {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = command(args.into_iter(), input, &mut stdout, &mut stderr);
        assert_eq!(code, ExitCode::from(2));
        assert!(stdout.is_empty(), "input errors must leave stdout empty");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("lint: {reason}\n")
        );
    }

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = command(std::iter::empty(), &b"{"[..], &mut stdout, &mut stderr);
    assert_eq!(code, ExitCode::from(1));
    assert!(stderr.is_empty(), "a syntax error must use stdout");
    assert!(
        String::from_utf8(stdout)
            .unwrap()
            .contains("check the JSON syntax")
    );

    let mut full = &mut [][..];
    let code = command(std::iter::empty(), valid, &mut full, &mut stderr);
    assert_eq!(code, ExitCode::from(2));
    assert_eq!(stderr, b"lint: could not write to standard output\n");
}
