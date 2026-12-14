use super::*;

fn run(observe: Observe) -> Report {
    static OTHER: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
    let other = OTHER.get_or_init(|| generate_keys().unwrap());
    device_cases(42, [Some(keys()), Some(other)], observe)
}

fn all(report: &Report, check: &str, expected: Outcome) {
    for mode in ["user_code", "user_code_uri"] {
        for case in ["allow", "deny"] {
            let id = format!("c2-{mode}-{case}-{check}");
            assert_eq!(outcome(report, &id), expected, "{id}");
        }
    }
}

fn redacted_failure(report: &Report) {
    assert_eq!(report.exit_code(), 1);
    assert!(!report.text().contains("PRIVATE_SENTINEL"));
    assert!(
        !serde_json::to_string(report)
            .unwrap()
            .contains("PRIVATE_SENTINEL")
    );
}

#[test]
fn the_two_starts_use_distinct_issuers_and_key_pairs() {
    assert_ne!(Mode::UserCode.issuer(), Mode::UserCodeUri.issuer());
    thread_local! {
        static KEYS: RefCell<Vec<(Mode, String, String)>> = const { RefCell::new(Vec::new()) };
    }
    // Observe the key pairs passed to the two authorization servers by c2.
    let report = device_report(
        42,
        Observe {
            consent: |consent| {
                if consent.allow {
                    KEYS.with_borrow_mut(|pairs| {
                        pairs.push((
                            consent.mode,
                            consent.audience.to_owned(),
                            consent.issuer.thumbprint(),
                        ));
                    });
                }
            },
            ..UNCHANGED
        },
    );
    assert_eq!(report.summary.passed, 72);
    let pairs = KEYS.take();
    let [
        (Mode::UserCode, client, issuer),
        (Mode::UserCodeUri, other_client, other_issuer),
    ] = pairs.as_slice()
    else {
        panic!("expected one approval per start");
    };
    assert!(client != other_client, "client key reused across starts");
    assert!(issuer != other_issuer, "issuer key reused across starts");
}

#[test]
fn each_start_requests_only_its_own_code_mode_and_push() {
    let report = run(Observe {
        after_start: |local| {
            let messages = local.messages.borrow();
            let sent = body(&messages[0].0);
            let mode = match local.mode {
                Mode::UserCode => "user_code",
                Mode::UserCodeUri => "user_code_uri",
                Mode::Redirect => panic!("unexpected redirect"),
            };
            assert_eq!(sent["interact"]["start"], json!([mode]));
            assert_eq!(sent["interact"]["finish"]["method"], "push");
            assert_eq!(sent["interact"]["finish"]["hash_method"], "sha-256");
            assert_eq!(sent["client"]["key"]["proof"], "httpsig");
            assert_eq!(sent["client"]["key"]["jwk"]["alg"], "PS256");
            assert_eq!(sent["subject"]["sub_id_formats"], json!(["opaque"]));
            assert_eq!(sent["subject"]["assertion_formats"], json!(["id_token"]));
        },
        ..UNCHANGED
    });
    assert_eq!(report.summary.passed, 72);
}

#[test]
fn an_unavailable_mode_never_earns_a_pass() {
    let report = device_cases(42, [Some(keys()), None], UNCHANGED);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.summary.inconclusive, 36);
    assert_eq!(report.summary.passed, 36);
    for f in &report.findings {
        assert_eq!(
            f.outcome == Outcome::Passed,
            f.id.starts_with("c2-user_code-")
        );
    }
}

#[test]
fn the_code_uri_must_be_the_agreed_one_without_extra_members() {
    // Modify only the selected mode and leave code-only as a control.
    let changes: [fn(&mut HttpResponse); 2] = [
        |reply| {
            change(reply, |data| {
                if let Some(pair) = data.pointer_mut("/interact/user_code_uri") {
                    pair["uri"] = json!("https://as.example/PRIVATE_SENTINEL");
                }
            });
        },
        |reply| {
            change(reply, |data| {
                if let Some(pair) = data.pointer_mut("/interact/user_code_uri") {
                    pair["extra"] = json!("PRIVATE_SENTINEL");
                }
            });
        },
    ];
    for reply in changes {
        let report = run(Observe { reply, ..UNCHANGED });
        redacted_failure(&report);
        assert_eq!(report.summary.failed, 2);
        for case in ["allow", "deny"] {
            let check = |suffix| outcome(&report, &format!("c2-user_code_uri-{case}-{suffix}"));
            assert_eq!(check("as-start"), Outcome::Failed);
            assert_eq!(check("client-start"), Outcome::Inconclusive);
            assert_eq!(check("as-finish"), Outcome::Inconclusive);
            assert_eq!(check("client-decision"), Outcome::Inconclusive);
        }
        for f in &report.findings {
            if f.id.starts_with("c2-user_code-") {
                assert_eq!(f.outcome, Outcome::Passed, "{}", f.id);
            }
        }
    }
}

#[test]
fn only_one_canonical_code_may_be_offered() {
    let changes: [fn(&mut HttpResponse); 4] = [
        |reply| {
            change(reply, |data| {
                if let Some(interact) = data.get_mut("interact") {
                    let code = if interact.get("user_code").is_some() {
                        &mut interact["user_code"]
                    } else {
                        &mut interact["user_code_uri"]["code"]
                    };
                    let original = code.as_str().unwrap();
                    let first = if original.starts_with('A') { "B" } else { "A" };
                    *code = json!(format!("{first}{}", &original[1..]));
                }
            });
        },
        |reply| {
            change(reply, |data| {
                if let Some(interact) = data.get_mut("interact") {
                    // A user could type this and still resolve the grant.
                    let code = if interact.get("user_code").is_some() {
                        &mut interact["user_code"]
                    } else {
                        &mut interact["user_code_uri"]["code"]
                    };
                    *code = json!(format!("-{}", code.as_str().unwrap()));
                }
            });
        },
        |reply| {
            change(reply, |data| {
                if let Some(interact) = data.get_mut("interact") {
                    interact["redirect"] = json!("https://as.example/PRIVATE_SENTINEL");
                }
            });
        },
        |reply| {
            change(reply, |data| {
                if let Some(interact) = data.get_mut("interact") {
                    // Both forms resolve the same grant. Only the extra mode is wrong.
                    if let Some(code) = interact.get("user_code") {
                        interact["user_code_uri"] =
                            json!({"code":code,"uri":"https://as.example/code"});
                    } else {
                        interact["user_code"] = interact["user_code_uri"]["code"].clone();
                    }
                }
            });
        },
    ];
    for reply in changes {
        let report = run(Observe { reply, ..UNCHANGED });
        redacted_failure(&report);
        all(&report, "as-start", Outcome::Failed);
        all(&report, "client-start", Outcome::Inconclusive);
        all(&report, "as-finish", Outcome::Inconclusive);
        no_role_failure(&report, "-client-");
    }
}

#[test]
fn distinguish_the_push_destination_body_and_hash() {
    let report = run(Observe {
        push: |uri, _| uri.push_str("/PRIVATE_SENTINEL"),
        ..UNCHANGED
    });
    redacted_failure(&report);
    all(&report, "as-finish", Outcome::Failed);
    all(&report, "as-sha256", Outcome::Passed);
    all(&report, "client-sha256", Outcome::Inconclusive);

    let report = run(Observe {
        push: |_, body| {
            let mut payload: Value = serde_json::from_slice(body).unwrap();
            payload["extra"] = json!("PRIVATE_SENTINEL");
            *body = serde_json::to_vec(&payload).unwrap();
        },
        ..UNCHANGED
    });
    redacted_failure(&report);
    all(&report, "as-finish", Outcome::Failed);
    all(&report, "as-sha256", Outcome::Inconclusive);
    no_role_failure(&report, "-client-");

    let report = run(Observe {
        push: |_, body| {
            let mut callback = InteractCallback::from_push(body).unwrap();
            callback.hash = "PRIVATE_SENTINEL".into();
            *body = serde_json::to_vec(&callback).unwrap();
        },
        ..UNCHANGED
    });
    redacted_failure(&report);
    all(&report, "as-finish", Outcome::Passed);
    all(&report, "as-sha256", Outcome::Failed);
    all(&report, "client-sha256", Outcome::Inconclusive);
    all(&report, "as-decision", Outcome::Inconclusive);
    no_role_failure(&report, "-client-");
}

#[test]
fn accepting_an_altered_or_replayed_push_is_a_client_failure() {
    let trials: [ObserveTrial; 2] = [
        |trial, result| {
            if trial == Trial::Altered {
                Ok(())
            } else {
                result
            }
        },
        |trial, result| {
            if trial == Trial::Replay {
                Ok(())
            } else {
                result
            }
        },
    ];
    for trial_result in trials {
        let report = run(Observe {
            trial_result,
            ..UNCHANGED
        });
        assert_eq!(report.exit_code(), 1);
        all(&report, "as-sha256", Outcome::Passed);
        all(&report, "client-sha256", Outcome::Failed);
        all(&report, "as-decision", Outcome::Inconclusive);
        no_role_failure(&report, "-as-");
    }
}

#[test]
fn an_assertion_signed_for_the_other_start_fails_verification() {
    thread_local! {
        static FIRST: RefCell<Option<Value>> = const { RefCell::new(None) };
    }
    let report = run(Observe {
        reply: |reply| {
            change(reply, |data| {
                if let Some(assertion) = data.pointer_mut("/subject/assertions/0/value") {
                    FIRST.with_borrow_mut(|first| {
                        if let Some(saved) = first.take() {
                            *assertion = saved;
                        } else {
                            *first = Some(assertion.clone());
                        }
                    });
                }
            });
        },
        ..UNCHANGED
    });
    assert_eq!(report.summary.failed, 1);
    assert_eq!(
        outcome(&report, "c2-user_code-allow-as-id-token"),
        Outcome::Passed
    );
    assert_eq!(
        outcome(&report, "c2-user_code_uri-allow-as-id-token"),
        Outcome::Failed
    );
    assert_eq!(
        outcome(&report, "c2-user_code_uri-allow-client-id-token"),
        Outcome::Inconclusive
    );
    all(&report, "as-opaque", Outcome::Passed);
    all(&report, "client-opaque", Outcome::Passed);
    all(&report, "as-decision", Outcome::Passed);
}

#[test]
fn a_disclosed_identifier_fails_denial_without_implying_an_assertion() {
    let report = run(Observe {
        reply: |reply| {
            change(reply, |data| {
                if data.get("error").is_some() {
                    data["subject"] =
                        json!({"sub_ids":[{"format":"opaque","id":"PRIVATE_SENTINEL"}]});
                }
            });
        },
        ..UNCHANGED
    });
    redacted_failure(&report);
    for mode in ["user_code", "user_code_uri"] {
        let check = |suffix| outcome(&report, &format!("c2-{mode}-deny-{suffix}"));
        assert_eq!(check("as-opaque"), Outcome::Failed);
        assert_eq!(check("as-id-token"), Outcome::Passed);
        assert_eq!(check("as-decision"), Outcome::Failed);
        assert_eq!(check("client-decision"), Outcome::Inconclusive);
    }
    no_role_failure(&report, "-client-");
}

#[test]
fn the_token_must_match_the_grant_and_reach_the_client_intact() {
    fn substitute(reply: &mut HttpResponse) {
        change(reply, |data| {
            if let Some(value) = data.pointer_mut("/access_token/value") {
                *value = json!("PRIVATE_SENTINEL");
            }
        });
    }
    for (observe, server, client) in [
        (
            Observe {
                reply: substitute,
                ..UNCHANGED
            },
            Outcome::Failed,
            Outcome::Inconclusive,
        ),
        (
            Observe {
                received: substitute,
                ..UNCHANGED
            },
            Outcome::Passed,
            Outcome::Failed,
        ),
    ] {
        let report = run(observe);
        for mode in ["user_code", "user_code_uri"] {
            let check = |suffix| outcome(&report, &format!("c2-{mode}-allow-{suffix}"));
            assert_eq!(check("as-decision"), server);
            assert_eq!(check("client-decision"), client);
        }
        assert_eq!(report.summary.failed, 2);
        redacted_failure(&report);
    }
}
