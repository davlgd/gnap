use super::*;

fn exercise(observe: Observe) -> Report {
    static KEYS: std::sync::OnceLock<(Ps256Signer, Ps256Signer)> = std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        (
            Ps256Signer::generate(KEY_BITS, "client").unwrap(),
            Ps256Signer::generate(KEY_BITS, "issuer").unwrap(),
        )
    });
    run_cases(42, Some(keys), observe)
}

fn both(report: &Report, check: &str, expected: Outcome) {
    for case in ["allow", "deny"] {
        let id = format!("c1-{case}-{check}");
        assert_eq!(outcome(report, &id), expected, "{id}");
    }
}

fn outcome(report: &Report, id: &str) -> Outcome {
    report.findings.iter().find(|f| f.id == id).unwrap().outcome
}

fn change(reply: &mut HttpResponse, edit: impl FnOnce(&mut Value)) {
    let mut data = serde_json::from_slice(&reply.body).unwrap();
    edit(&mut data);
    reply.body = serde_json::to_vec(&data).unwrap();
}

#[test]
fn unavailable_keys_cannot_produce_a_pass() {
    let report = run_cases(42, None, UNCHANGED);
    assert_eq!(report.summary.inconclusive, 36);
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn failures_are_specific_to_the_observations_and_redacted() {
    let run = |reply| exercise(Observe { reply, ..UNCHANGED });

    // A syntactically valid ID Token with a damaged signature still parses.
    let report = run(|reply| {
        change(reply, |data| {
            if let Some(subject) = data.get_mut("subject") {
                let value = &mut subject["assertions"][0]["value"];
                let mut jwt = value.as_str().unwrap().to_owned();
                let start = jwt.rfind('.').unwrap() + 1;
                let replace = if jwt[start..].starts_with('A') {
                    "B"
                } else {
                    "A"
                };
                jwt.replace_range(start..=start, replace);
                *value = json!(jwt);
            }
        });
    });
    assert_eq!(report.exit_code(), 1);
    for id in ["c1-allow-as-id-token", "c1-allow-client-id-token"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(report.summary.failed, 2);
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Passed
    );

    // The signed identity doesn't authenticate an opaque identifier.
    let report = run(|reply| {
        change(reply, |data| {
            if let Some(subject) = data.get_mut("subject") {
                subject["sub_ids"][0]["id"] = json!("PRIVATE_SENTINEL");
            }
            if data.get("error").is_some() {
                data["error"] =
                    json!({"code":"invalid_client","description":"user_denied PRIVATE_SENTINEL"});
            }
        });
    });
    for id in [
        "c1-allow-as-opaque",
        "c1-allow-client-opaque",
        "c1-deny-as-decision",
        "c1-deny-client-decision",
    ] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(report.summary.failed, 4);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Passed
    );
    assert!(!report.text().contains("PRIVATE_SENTINEL"));
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_SENTINEL")
    );

    let report = run(|reply| {
        if reply.status == 400 {
            reply.status = 500;
        }
    });
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
    assert_eq!(report.exit_code(), 1);

    let report = run(|reply| {
        change(reply, |data| {
            if let Some(interact) = data.get_mut("interact") {
                interact["finish"] = json!("differentAsNonce");
            }
        });
    });
    assert_eq!(report.exit_code(), 1);
    for id in ["c1-allow-as-sha256", "c1-deny-as-sha256"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Inconclusive
    );
}

#[test]
fn approval_needs_a_presentation_key_and_denial_distinguishes_identifiers_from_assertions() {
    let report = exercise(Observe {
        reply: |reply| {
            change(reply, |data| {
                if let Some(token) = data.get_mut("access_token") {
                    token["key"] = json!("other-key");
                }
                if data.get("error").is_some() {
                    data["subject"] = json!({"sub_ids":[{"format":"opaque", "id":"other-owner"}]});
                }
            });
        },
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Passed);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Passed
    );
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Failed
    );
    assert_eq!(outcome(&report, "c1-deny-as-opaque"), Outcome::Failed);
    assert_eq!(outcome(&report, "c1-deny-as-id-token"), Outcome::Passed);
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn a_refused_valid_offer_is_a_client_failure() {
    let report = exercise(Observe {
        offer: |result| {
            assert!(matches!(result, Ok(Step::Pending(_))));
            Err(ClientError::Protocol("refused a valid offer".into()))
        },
        ..UNCHANGED
    });
    both(&report, "as-start", Outcome::Passed);
    both(&report, "client-start", Outcome::Failed);
    both(&report, "as-finish", Outcome::Inconclusive);
    assert_eq!(report.summary.failed, 2);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn a_damaged_offer_is_an_as_failure_before_finish() {
    // Change one field of a real pending offer. None of these defects
    // invalidates the client's initial request.
    let damage: &[fn(&mut HttpResponse)] = &[
        |r| r.status = 500,
        |r| {
            r.headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        },
        |r| {
            r.headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("cache-control"));
        },
        |r| {
            change(r, |v| {
                v.as_object_mut().unwrap().remove("continue");
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["finish"] = json!("");
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["expires_in"] = json!(0);
            });
        },
        |r| {
            change(r, |v| {
                v["continue"]["wait"] = json!(u64::MAX);
            });
        },
        |r| {
            change(r, |v| {
                v["error"] = json!("user_denied");
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["redirect"] = json!("https://as.example/consent/unknown");
            });
        },
        |r| {
            // A missed URI check can lead to an empty 404 from /other.
            if r.status == 200 {
                change(r, |v| {
                    v["continue"]["uri"] = json!("https://as.example/other");
                });
            }
        },
        |r| {
            change(r, |v| {
                v["continue"]["access_token"]["value"] = json!("wrong-token");
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["app"] = json!("https://as.example/unrequested");
            });
        },
        |r| {
            change(r, |v| {
                v["subject"] = json!({"sub_ids":[{"format":"opaque","id":"early"}]});
            });
        },
        |r| {
            change(r, |v| {
                v["access_token"] = json!({"value":"early","access":["read"]});
            });
        },
    ];
    for &reply in damage {
        let report = exercise(Observe { reply, ..UNCHANGED });
        both(&report, "as-start", Outcome::Failed);
        both(&report, "client-start", Outcome::Passed);
        both(&report, "as-finish", Outcome::Inconclusive);
        assert_eq!(report.summary.failed, 2);
        assert_eq!(report.exit_code(), 1);
    }
}

#[test]
fn redirect_checks_use_the_sent_requests_and_returned_uri() {
    let sent = |sent| exercise(Observe { sent, ..UNCHANGED });
    let start = sent(|req, _| {
        if req.url == GRANT {
            let mut value = body(req);
            value["interact"]["start"] = json!(["redirect", "app"]);
            req.body = Some(serde_json::to_vec(&value).unwrap());
        }
    });
    both(&start, "client-start", Outcome::Failed);
    both(&start, "as-start", Outcome::Passed);

    let continuation = sent(|req, _| {
        if req.url == CONTINUATION {
            req.body = Some(br#"{"interact_ref":"other"}"#.to_vec());
        }
    });
    both(&continuation, "client-finish", Outcome::Failed);
    both(&continuation, "as-finish", Outcome::Passed);

    let destination = exercise(Observe {
        callback: |uri| uri.replace(CALLBACK, "https://client.example/other"),
        ..UNCHANGED
    });
    both(&destination, "as-finish", Outcome::Failed);
    both(&destination, "as-sha256", Outcome::Passed);
    both(&destination, "client-finish", Outcome::Inconclusive);
}

#[test]
fn each_negative_callback_trial_must_run_and_refuse() {
    let trials: &[ObserveRejection] = &[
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
    for &rejection in trials {
        let report = exercise(Observe {
            rejection,
            ..UNCHANGED
        });
        both(&report, "client-sha256", Outcome::Failed);
        both(&report, "as-sha256", Outcome::Passed);
        both(&report, "client-decision", Outcome::Inconclusive);
        assert_eq!(report.summary.failed, 2);
    }
}

#[test]
fn proof_results_depend_on_the_actual_headers_key_and_verification_counts() {
    let sent = |sent| exercise(Observe { sent, ..UNCHANGED });
    let missing_header = sent(|req, _| {
        if req.url == CONTINUATION {
            req.headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("signature"));
        }
    });
    both(&missing_header, "client-httpsig", Outcome::Failed);
    both(&missing_header, "as-httpsig", Outcome::Passed);
    both(&missing_header, "client-ps256", Outcome::Failed);
    both(&missing_header, "as-ps256", Outcome::Passed);

    let bad_signature = sent(|req, _| {
        if req.url == GRANT {
            let (_, signature) = req
                .headers
                .iter_mut()
                .find(|(name, _)| name.eq_ignore_ascii_case("signature"))
                .unwrap();
            let index = signature.find(':').unwrap() + 1;
            let changed = if signature[index..].starts_with('A') {
                "B"
            } else {
                "A"
            };
            signature.replace_range(index..=index, changed);
        }
    });
    both(&bad_signature, "client-ps256", Outcome::Failed);
    both(&bad_signature, "client-httpsig", Outcome::Passed);
    both(&bad_signature, "as-ps256", Outcome::Passed);
    assert_eq!(bad_signature.summary.failed, 2);

    let wrong_key = sent(|req, _| {
        if req.url == GRANT {
            let mut value = body(req);
            value["client"]["key"]["jwk"]["kid"] = json!("other-key");
            req.body = Some(serde_json::to_vec(&value).unwrap());
        }
    });
    both(&wrong_key, "client-jwk", Outcome::Failed);
    both(&wrong_key, "as-jwk", Outcome::Passed);
    both(&wrong_key, "client-ps256", Outcome::Failed);

    let first = sent(|req, verified| {
        if req.url == GRANT {
            verified.set(0);
        }
    });
    both(&first, "as-jwk", Outcome::Failed);
    both(&first, "client-jwk", Outcome::Passed);

    let second = sent(|req, verified| {
        if req.url == CONTINUATION {
            verified.set(1);
        }
    });
    both(&second, "as-jwk", Outcome::Passed);
    both(&second, "as-httpsig", Outcome::Failed);
    both(&second, "as-ps256", Outcome::Failed);
    both(&second, "client-httpsig", Outcome::Passed);
    both(&second, "client-ps256", Outcome::Passed);
}

#[test]
fn a_denial_cannot_release_access_or_assertions_or_leave_continuation_open() {
    let edits: &[fn(&mut HttpResponse)] = &[
        |r| {
            if r.status == 400 {
                change(r, |v| {
                    v["access_token"] = json!({"access":["read"],"value":"PRIVATE_SENTINEL"});
                });
            }
        },
        |r| {
            if r.status == 400 {
                change(r, |v| {
                    v["continue"] =
                        json!({"uri":CONTINUATION,"access_token":{"value":"PRIVATE_SENTINEL"}});
                });
            }
        },
        |r| {
            if r.status == 400 {
                change(r, |v| {
                    v["subject"] =
                        json!({"assertions":[{"format":"id_token","value":"PRIVATE_SENTINEL"}]});
                });
            }
        },
    ];
    for (index, &reply) in edits.iter().enumerate() {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
        assert_eq!(outcome(&report, "c1-deny-client-decision"), Outcome::Failed);
        assert_eq!(outcome(&report, "c1-deny-as-opaque"), Outcome::Passed);
        let assertion = if index == 2 {
            Outcome::Failed
        } else {
            Outcome::Passed
        };
        assert_eq!(outcome(&report, "c1-deny-as-id-token"), assertion);
        assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Passed);
        assert_eq!(report.exit_code(), 1);
        assert!(!report.text().contains("PRIVATE_SENTINEL"));
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("PRIVATE_SENTINEL")
        );
    }
}
