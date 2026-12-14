mod secondary;

use super::*;

fn keys() -> &'static (Ps256Signer, Ps256Signer) {
    static KEYS: std::sync::OnceLock<(Ps256Signer, Ps256Signer)> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        (
            Ps256Signer::generate(KEY_BITS, "client").unwrap(),
            Ps256Signer::generate(KEY_BITS, "issuer").unwrap(),
        )
    })
}

fn exercise(observe: Observe) -> Report {
    run_cases(42, Some(keys()), observe)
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
    assert!(report.scope.contains("stricter than GNAP"));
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
    assert_eq!(outcome(&report, "c1-allow-as-id-token"), Outcome::Failed);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Inconclusive
    );
    assert_eq!(report.summary.failed, 1);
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
    for id in ["c1-allow-as-opaque", "c1-deny-as-decision"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    for id in ["c1-allow-client-opaque", "c1-deny-client-decision"] {
        assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
    }
    assert_eq!(report.summary.failed, 2);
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
                if data.get("error").is_some() {
                    data["subject"] = json!({"sub_ids":[{"format":"opaque", "id":"other-owner"}]});
                }
            });
        },
        received: |reply| {
            change(reply, |data| {
                if let Some(token) = data.get_mut("access_token") {
                    token["key"] = json!("other-key");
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
fn sending_the_initial_request_twice_is_a_client_failure() {
    let report = exercise(Observe {
        after_start: |local| {
            let first = local.messages.borrow()[0].0.clone();
            assert_eq!(first.url, GRANT);
            assert_eq!(local.verified.get(), 1);
            local.send(first).unwrap();
            assert_eq!(local.messages.borrow().len(), 2);
            assert_eq!(local.verified.get(), 2);
        },
        ..UNCHANGED
    });
    both(&report, "client-start", Outcome::Failed);
    both(&report, "client-sha256", Outcome::Inconclusive);
    both(&report, "as-jwk", Outcome::Inconclusive);
    no_role_failure(&report, "-as-");
    assert_eq!(report.summary.failed, 2);
}

#[test]
fn not_sending_a_valid_request_is_an_observed_client_failure() {
    let report = exercise(Observe {
        // Make the session itself refuse redirect before transport.
        supported: &[],
        before: |_| panic!("unexpected request"),
        ..UNCHANGED
    });
    both(&report, "client-start", Outcome::Failed);
    no_role_failure(&report, "-as-");
    assert_eq!(report.summary.failed, 2);
    assert_eq!(report.summary.inconclusive, 34);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn a_refused_valid_offer_is_a_client_failure() {
    let report = exercise(Observe {
        offer: |result, _| {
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
fn the_pending_step_and_stored_state_must_each_match_the_offer() {
    fn early(r: &mut HttpResponse, field: &str, value: Value) {
        change(r, |v| {
            v.as_object_mut().unwrap().remove("interact");
            v[field] = value;
        });
    }
    fn check(observe: Observe) {
        let report = exercise(observe);
        both(&report, "as-start", Outcome::Passed);
        both(&report, "client-start", Outcome::Failed);
        both(&report, "as-finish", Outcome::Inconclusive);
        assert_eq!(report.summary.failed, 2);
    }
    check(Observe {
        offer: |result, _| {
            let Ok(Step::Pending(mut response)) = result else {
                panic!("expected a pending offer")
            };
            response.interact.as_mut().unwrap().finish = None;
            Ok(Step::Pending(response))
        },
        ..UNCHANGED
    });
    // Restore only the returned step. The session keeps the altered reply.
    check(Observe {
        received: |r| change(r, |v| v["continue"]["wait"] = json!(17)),
        offer: |result, original| {
            let Ok(Step::Pending(changed)) = result else {
                panic!("expected a pending offer")
            };
            assert_ne!(changed.r#continue, original.r#continue);
            Ok(Step::Pending(Box::new(original.clone())))
        },
        ..UNCHANGED
    });
    let edits: [fn(&mut HttpResponse); 2] = [
        |r| {
            early(
                r,
                "subject",
                json!({"sub_ids":[{"format":"opaque","id":"early"}]}),
            );
        },
        |r| early(r, "access_token", json!({"value":"early","access":[RIGHT]})),
    ];
    for received in edits {
        check(Observe {
            received,
            offer: |result, original| {
                let Ok(Step::Approved(changed)) = result else {
                    panic!("expected early approval")
                };
                assert_eq!(changed.r#continue, original.r#continue);
                Ok(Step::Pending(Box::new(original.clone())))
            },
            ..UNCHANGED
        });
    }
}

#[test]
fn the_announced_wait_must_reach_the_server_deadline() {
    fn announce(reply: &mut HttpResponse, wait: Option<u64>) {
        change(reply, |data| {
            if data.get("interact").is_some() {
                assert_eq!(data["continue"]["wait"], 5);
                if let Some(seconds) = wait {
                    data["continue"]["wait"] = json!(seconds);
                } else {
                    data["continue"].as_object_mut().unwrap().remove("wait");
                }
            }
        });
    }
    let controls: [fn(&mut HttpResponse); 3] = [
        |r| announce(r, Some(5)),
        |r| announce(r, Some(6)),
        |r| announce(r, None),
    ];
    for reply in controls {
        let control = exercise(Observe { reply, ..UNCHANGED });
        both(&control, "as-start", Outcome::Passed);
        assert_eq!(control.exit_code(), 0);
    }
    let short = exercise(Observe {
        reply: |r| announce(r, Some(4)),
        ..UNCHANGED
    });
    both(&short, "as-start", Outcome::Failed);
    both(&short, "client-start", Outcome::Inconclusive);
    both(&short, "as-finish", Outcome::Inconclusive);
    both(&short, "as-decision", Outcome::Inconclusive);
    both(&short, "as-opaque", Outcome::Inconclusive);
    both(&short, "as-id-token", Outcome::Inconclusive);
    no_role_failure(&short, "-client-");
    assert_eq!(short.summary.failed, 2);
}

#[test]
fn the_stored_redirect_must_outlast_the_announced_wait() {
    fn extend(r: &mut HttpResponse, before: u64) {
        change(r, |v| {
            if let Some(interact) = v.get_mut("interact") {
                let actual = interact["expires_in"].as_u64().unwrap();
                interact["expires_in"] = json!(actual + 1);
                v["continue"]["wait"] = json!(actual - before);
            }
        });
    }

    let usable = exercise(Observe {
        reply: |r| extend(r, 1),
        ..UNCHANGED
    });
    both(&usable, "as-start", Outcome::Passed);
    assert_eq!(usable.exit_code(), 0);

    let expired = exercise(Observe {
        reply: |r| extend(r, 0),
        ..UNCHANGED
    });
    both(&expired, "as-start", Outcome::Failed);
    both(&expired, "client-start", Outcome::Inconclusive);
    both(&expired, "as-finish", Outcome::Inconclusive);
    assert_eq!(expired.summary.failed, 2);
}

#[test]
fn the_offer_must_outlast_the_announced_wait() {
    fn lifetime(r: &mut HttpResponse, margin: u64) {
        change(r, |v| {
            if let Some(continuation) = v.get("continue") {
                let wait =
                    serde_json::from_value::<gnap_types::message::Continue>(continuation.clone())
                        .unwrap()
                        .effective_wait();
                assert!(wait > 0);
                v["interact"]["expires_in"] = json!(wait + margin);
            }
        });
    }
    let usable = exercise(Observe {
        reply: |r| lifetime(r, 1),
        ..UNCHANGED
    });
    both(&usable, "as-start", Outcome::Passed);
    assert_eq!(usable.exit_code(), 0);

    let expired = exercise(Observe {
        reply: |r| lifetime(r, 0),
        ..UNCHANGED
    });
    both(&expired, "as-start", Outcome::Failed);
    both(&expired, "client-start", Outcome::Inconclusive);
    both(&expired, "as-finish", Outcome::Inconclusive);
    assert_eq!(expired.summary.failed, 2);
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
                if let Some(interact) = v.get_mut("interact") {
                    interact["other_mode"] = json!("unexpected");
                }
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["user_code"] = json!("ABCD");
            });
        },
        |r| {
            change(r, |v| {
                v["interact"]["user_code_uri"] =
                    json!({"code":"ABCD","uri":"https://as.example/code"});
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
        both(&report, "client-start", Outcome::Inconclusive);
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

    let grant_url = sent(|req, _| {
        if req.url == GRANT {
            req.url = "https://as.example/other".into();
        }
    });
    both(&grant_url, "client-start", Outcome::Failed);
    both(&grant_url, "as-start", Outcome::Passed);

    let continuation_url = sent(|req, _| {
        if req.url == CONTINUATION {
            req.url = "https://as.example/other".into();
        }
    });
    both(&continuation_url, "client-finish", Outcome::Failed);
    both(&continuation_url, "as-finish", Outcome::Passed);

    let unreadable = exercise(Observe {
        callback: |uri| uri.replace("hash=", "other="),
        ..UNCHANGED
    });
    both(&unreadable, "as-finish", Outcome::Failed);
    both(&unreadable, "as-sha256", Outcome::Inconclusive);
    both(&unreadable, "client-finish", Outcome::Inconclusive);
}

#[test]
fn each_callback_trial_must_produce_the_expected_result() {
    let trials: &[ObserveTrial] = &[
        |trial, result| {
            if trial == Trial::Altered {
                Ok(())
            } else {
                result
            }
        },
        |trial, result| {
            if trial == Trial::WithoutCallback {
                assert!(matches!(result, Err(ClientError::Usage(_))));
                Ok(())
            } else {
                result
            }
        },
        |trial, result| {
            if trial == Trial::Genuine {
                result.unwrap();
                Err(ClientError::Interaction("genuine callback refused".into()))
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
    for &trial_result in trials {
        let report = exercise(Observe {
            trial_result,
            ..UNCHANGED
        });
        both(&report, "client-sha256", Outcome::Failed);
        both(&report, "as-sha256", Outcome::Passed);
        both(&report, "client-decision", Outcome::Inconclusive);
        assert_eq!(report.summary.failed, 2);
    }
}

fn corrupt_signature(req: &mut HttpRequest) {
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

#[test]
fn callback_trials_send_nothing_and_continuation_is_sent_once() {
    let early = exercise(Observe {
        recorded: |messages| {
            if messages.len() == 1 {
                let (mut request, response) = messages[0].clone();
                request.url = CONTINUATION.into();
                messages.push((request, response));
            }
        },
        ..UNCHANGED
    });
    both(&early, "client-sha256", Outcome::Failed);
    both(&early, "client-finish", Outcome::Inconclusive);
    no_role_failure(&early, "-as-");

    let repeated = exercise(Observe {
        recorded: |messages| {
            if messages.len() == 2 {
                messages.push(messages[1].clone());
            }
        },
        ..UNCHANGED
    });
    both(&repeated, "client-sha256", Outcome::Passed);
    both(&repeated, "client-finish", Outcome::Failed);
    no_role_failure(&repeated, "-as-");
}

fn signed_at(request: &mut HttpRequest, nonce: Option<&str>, skew: u64) {
    use gnap_crypto::{
        Signer,
        httpsig::{Component, Message, SignatureInput, Tag, sign},
    };
    let mut components = vec![
        Component::Method,
        Component::TargetUri,
        Component::ContentDigest,
    ];
    let mut created = START + skew;
    let authorization = request.header_value("Authorization");
    if request.url == CONTINUATION {
        components.push(Component::Authorization);
        created += gnap_types::message::Continue::DEFAULT_WAIT;
    }
    let message = Message {
        method: &request.method,
        target_uri: &request.url,
        content_digest: request.header_value("Content-Digest"),
        authorization,
        other: vec![],
    };
    let input = SignatureInput {
        components,
        created,
        keyid: keys().0.key_id().to_owned(),
        nonce: nonce.map(str::to_owned),
        tag: Tag::Gnap,
    };
    let (params, proof) = sign(&message, &input, &keys().0, "sig").unwrap();
    remove(&mut request.headers, "Signature-Input");
    remove(&mut request.headers, "Signature");
    request.headers.push(("Signature-Input".into(), params));
    request.headers.push(("Signature".into(), proof));
}

fn add_second_signature(request: &mut HttpRequest) {
    let mut next = request.clone();
    signed_at(&mut next, Some("second"), 0);
    for field in ["Signature-Input", "Signature"] {
        let value = next
            .header_value(field)
            .unwrap()
            .replacen("sig=", "second=", 1);
        request.headers.push((field.to_owned(), value));
    }
}

#[test]
fn the_recheck_follows_the_server_when_signature_times_differ() {
    // The AS selects the first valid candidate within its own tolerance.
    // A later exact-time candidate must not change the observed nonce pair.
    let no_nonce = exercise(Observe {
        before: |request| {
            if request.url == GRANT {
                signed_at(request, Some("first"), 0);
            } else {
                signed_at(request, None, 1);
                add_second_signature(request);
            }
        },
        ..UNCHANGED
    });
    let replay = exercise(Observe {
        before: |request| {
            if request.url == GRANT {
                signed_at(request, Some("first"), 1);
                add_second_signature(request);
            } else {
                signed_at(request, Some("first"), 0);
            }
        },
        ..UNCHANGED
    });
    let skewed = exercise(Observe {
        before: |request| {
            let skew = u64::from(request.url == CONTINUATION);
            signed_at(request, Some("first"), skew);
        },
        ..UNCHANGED
    });
    for report in [&no_nonce, &replay, &skewed] {
        both(report, "as-httpsig", Outcome::Inconclusive);
        both(report, "as-ps256", Outcome::Passed);
        no_role_failure(report, "-as-");
        both(report, "client-ps256", Outcome::Passed);
        both(report, "client-httpsig", Outcome::Failed);
        both(report, "as-decision", Outcome::Inconclusive);
    }
}

#[test]
fn the_recheck_respects_the_server_clock_window() {
    let edge = exercise(Observe {
        before: |r| {
            if r.url == CONTINUATION {
                signed_at(r, Some("edge"), gnap_as::MAX_CLOCK_SKEW);
            }
        },
        ..UNCHANGED
    });
    assert_eq!(edge.exit_code(), 0);
    let late = exercise(Observe {
        before: |r| {
            if r.url == CONTINUATION {
                signed_at(r, Some("late"), gnap_as::MAX_CLOCK_SKEW + 1);
            }
        },
        ..UNCHANGED
    });
    both(&late, "client-ps256", Outcome::Failed);
    no_role_failure(&late, "-as-");

    // An unverifiable observation and a short nonce history cannot, by
    // themselves, establish which party failed the nonce requirement.
    let unknown = exercise(Observe {
        sent: |request, _| {
            if request.url == CONTINUATION {
                corrupt_signature(request);
            }
        },
        nonces: |_| Some(1),
        ..UNCHANGED
    });
    both(&unknown, "client-ps256", Outcome::Failed);
    both(&unknown, "as-ps256", Outcome::Passed);
    both(&unknown, "as-httpsig", Outcome::Inconclusive);
    no_role_failure(&unknown, "-as-");
}

#[test]
fn the_client_must_supply_distinct_signature_nonces() {
    fn signed(request: &mut HttpRequest, nonce: Option<&str>) {
        signed_at(request, nonce, 0);
    }
    // A replayed candidate can precede the accepted proof on the same POST.
    let multiple = exercise(Observe {
        before: |request| {
            signed(request, Some("first"));
            if request.url == CONTINUATION {
                add_second_signature(request);
            }
        },
        ..UNCHANGED
    });
    both(&multiple, "as-ps256", Outcome::Passed);
    both(&multiple, "client-httpsig", Outcome::Passed);
    both(&multiple, "as-httpsig", Outcome::Passed);
    assert_eq!(multiple.exit_code(), 0);

    let edits: [fn(&mut HttpRequest); 4] = [
        |r| {
            if r.url == CONTINUATION {
                signed(r, None);
            }
        },
        |r| signed(r, Some("same-nonce")),
        |r| {
            if r.url == CONTINUATION {
                signed(r, Some(""));
            }
        },
        |r| {
            if r.url == GRANT {
                signed(r, None);
            }
        },
    ];
    for before in edits {
        let report = exercise(Observe {
            before,
            ..UNCHANGED
        });
        both(&report, "client-httpsig", Outcome::Failed);
        both(&report, "client-ps256", Outcome::Passed);
        both(&report, "as-httpsig", Outcome::Inconclusive);
        both(&report, "as-ps256", Outcome::Passed);
        both(&report, "as-decision", Outcome::Inconclusive);
        no_role_failure(&report, "-as-");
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
            corrupt_signature(req);
        }
    });
    both(&bad_signature, "client-ps256", Outcome::Failed);
    both(&bad_signature, "client-httpsig", Outcome::Inconclusive);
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

    let forgotten = exercise(Observe {
        nonces: |count| {
            assert_eq!(count, Some(2));
            Some(1)
        },
        ..UNCHANGED
    });
    both(&forgotten, "as-httpsig", Outcome::Failed);
    both(&forgotten, "as-ps256", Outcome::Passed);
    assert_eq!(forgotten.summary.failed, 2);
}

#[test]
fn ambiguous_approvals_cannot_establish_identity() {
    fn duplicate(r: &mut HttpResponse, field: &str, before: bool) {
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        if v.get("access_token").is_none() {
            return;
        }
        let (original, other) = match field {
            "subject" => (
                &v[field],
                json!({"sub_ids":[{"format":"opaque","id":"other"}]}),
            ),
            "id" => (&v["subject"]["sub_ids"][0][field], json!("other")),
            _ => (&v["subject"][field], json!([])),
        };
        assert!(!original.is_null());
        let name = json!(field);
        let source = v.to_string();
        let member = format!("{name}:{original}");
        let extra = format!("{name}:{other}");
        let pair = if before {
            format!("{extra},{member}")
        } else {
            format!("{member},{extra}")
        };
        assert_eq!(source.matches(&member).count(), 1);
        r.body = source.replace(&member, &pair).into_bytes();
    }
    let edits: &[fn(&mut HttpResponse)] = &[
        |r| duplicate(r, "subject", true),
        |r| duplicate(r, "subject", false),
        |r| duplicate(r, "sub_ids", true),
        |r| duplicate(r, "assertions", true),
        |r| duplicate(r, "id", true),
    ];
    for &reply in edits {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Failed);
        for id in [
            "c1-allow-as-opaque",
            "c1-allow-as-id-token",
            "c1-allow-client-opaque",
            "c1-allow-client-id-token",
            "c1-allow-client-decision",
        ] {
            assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
        }
        assert_eq!(report.summary.failed, 1);
    }
}

#[test]
fn repeated_subjects_do_not_prove_withholding() {
    let report = exercise(Observe {
        reply: |r| {
            if r.status == 400 {
                r.body = br#"{"error":"user_denied","subject":{"sub_ids":[{"format":"opaque","id":"owner"}]},"subject":{}}"#.to_vec();
            }
        },
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
    for id in ["c1-deny-as-opaque", "c1-deny-as-id-token"] {
        assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
    }
}

#[test]
fn unreadable_denial_cannot_establish_identity_release() {
    fn replace(r: &mut HttpResponse, body: &[u8]) {
        if r.status == 400 {
            r.status = 500;
            r.body = body.to_vec();
        }
    }
    let replies: &[fn(&mut HttpResponse)] = &[
        |r| replace(r, b""),
        |r| replace(r, b"unavailable"),
        |r| replace(r, b"[]"),
        |r| replace(r, br#"{"subject":null}"#),
    ];
    for &reply in replies {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
        for id in [
            "c1-deny-as-opaque",
            "c1-deny-as-id-token",
            "c1-deny-client-opaque",
            "c1-deny-client-id-token",
            "c1-deny-client-decision",
        ] {
            assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
        }
        assert_eq!(report.summary.failed, 1);
    }
}

#[test]
fn denial_retention_needs_a_refusal_on_the_wire() {
    let replies: &[fn(&mut HttpResponse)] = &[
        |r| {
            if r.status == 400 {
                r.status = 200;
                r.body = serde_json::to_vec(&json!({
                    "access_token":{"value":"read-token","access":[RIGHT],"expires_in":LIFETIME},
                    "subject":{"sub_ids":[{"format":"opaque","id":"owner"}],
                               "assertions":[{"format":"id_token","value":"unexpected"}]}
                }))
                .unwrap();
            }
        },
        |r| {
            if r.status == 400 {
                r.body = br#"{"error":null}"#.to_vec();
            }
        },
        |r| {
            if r.status == 400 {
                r.body = br#"{"error":{}}"#.to_vec();
            }
        },
    ];
    for &reply in replies {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Failed);
        for id in [
            "c1-deny-client-opaque",
            "c1-deny-client-id-token",
            "c1-deny-client-decision",
        ] {
            assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
        }
    }
}

#[test]
fn denial_retention_checks_each_kind_of_identity_separately() {
    fn retain(r: &mut HttpResponse, ids: bool, assertions: bool) {
        if r.status == 400 {
            let mut subject = json!({});
            if ids {
                subject["sub_ids"] = json!([{"format":"opaque","id":"owner"}]);
            }
            if assertions {
                subject["assertions"] = json!([{"format":"id_token","value":"unexpected"}]);
            }
            r.status = 200;
            r.body = serde_json::to_vec(&json!({"subject":subject})).unwrap();
        }
    }
    let edits: [fn(&mut HttpResponse); 3] = [
        |r| retain(r, true, false),
        |r| retain(r, false, true),
        |r| retain(r, true, true),
    ];
    for (received, (opaque, assertion)) in edits.into_iter().zip([
        (Outcome::Failed, Outcome::Passed),
        (Outcome::Passed, Outcome::Failed),
        (Outcome::Failed, Outcome::Failed),
    ]) {
        let report = exercise(Observe {
            received,
            ..UNCHANGED
        });
        for id in [
            "c1-deny-as-decision",
            "c1-deny-as-opaque",
            "c1-deny-as-id-token",
        ] {
            assert_eq!(outcome(&report, id), Outcome::Passed, "{id}");
        }
        assert_eq!(outcome(&report, "c1-deny-client-opaque"), opaque);
        assert_eq!(outcome(&report, "c1-deny-client-id-token"), assertion);
    }

    // Even an illegal release alongside the error is still a refusal.
    let leaked = exercise(Observe {
        reply: |r| {
            if r.status == 400 {
                change(r, |v| {
                    v["subject"] = json!({"sub_ids":[{"format":"opaque","id":"owner"}]});
                });
            }
        },
        received: |r| retain(r, true, false),
        ..UNCHANGED
    });
    assert_eq!(outcome(&leaked, "c1-deny-as-opaque"), Outcome::Failed);
    assert_eq!(outcome(&leaked, "c1-deny-client-opaque"), Outcome::Failed);
}

#[test]
fn approval_compares_the_received_identifier_with_the_owner() {
    fn edit(r: &mut HttpResponse, alter: fn(&mut Value)) {
        change(r, |v| {
            if let Some(subject) = v.get_mut("subject") {
                alter(&mut subject["sub_ids"]);
            }
        });
    }
    let changes: [fn(&mut HttpResponse); 3] = [
        |r| edit(r, |ids| ids[0]["id"] = json!("different")),
        |r| edit(r, |ids| ids[0]["format"] = json!("account")),
        |r| {
            edit(r, |ids| {
                let extra = ids[0].clone();
                ids.as_array_mut().unwrap().push(extra);
            });
        },
    ];
    for (index, received) in changes.into_iter().enumerate() {
        let report = exercise(Observe {
            received,
            ..UNCHANGED
        });
        assert_eq!(
            outcome(&report, "c1-allow-client-opaque"),
            Outcome::Failed,
            "identifier edit {index}"
        );
        assert_eq!(
            outcome(&report, "c1-allow-client-id-token"),
            Outcome::Passed
        );
        assert_eq!(report.summary.failed, 1);
    }
}

#[test]
fn the_approved_step_is_required_even_with_a_usable_token() {
    let report = exercise(Observe {
        continued: |result, reply| {
            if reply.status != 200 {
                return result;
            }
            assert!(matches!(result, Ok(Step::Approved(_))));
            Err(ClientError::Protocol("missing approval".into()))
        },
        ..UNCHANGED
    });
    assert_eq!(
        outcome(&report, "c1-allow-client-decision"),
        Outcome::Failed,
        "missing approval"
    );
    assert_eq!(report.summary.failed, 1);
}

#[test]
fn malformed_identifiers_do_not_hide_assertions_or_conflicts() {
    fn damage(r: &mut HttpResponse, conflict: bool, malformed: bool) {
        change(r, |v| {
            if let Some(subject) = v.get_mut("subject") {
                let ids = subject["sub_ids"].as_array_mut().unwrap();
                if malformed {
                    ids[0].as_object_mut().unwrap().remove("format");
                }
                if conflict {
                    ids.push(json!({"format":"iss_sub","iss":ISSUER,"sub":"different"}));
                }
            }
        });
    }
    let report = exercise(Observe {
        reply: |r| damage(r, false, true),
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-allow-as-opaque"), Outcome::Failed);
    assert_eq!(outcome(&report, "c1-allow-as-id-token"), Outcome::Passed);
    assert_eq!(report.summary.failed, 1);
    let conflicts: [fn(&mut HttpResponse); 2] =
        [|r| damage(r, true, false), |r| damage(r, true, true)];
    for reply in conflicts {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-allow-as-id-token"), Outcome::Failed);
        no_role_failure(&report, "-client-");
    }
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
        |r| {
            if r.status == 400 {
                r.status = 403;
            }
        },
        |r| {
            if r.status == 400 {
                change(r, |v| v["extra"] = json!("local"));
            }
        },
    ];
    for (index, &reply) in edits.iter().enumerate() {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(
            outcome(&report, "c1-deny-as-decision"),
            Outcome::Failed,
            "denial edit {index}"
        );
        assert_eq!(
            outcome(&report, "c1-deny-client-decision"),
            Outcome::Inconclusive
        );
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

fn no_role_failure(report: &Report, role: &str) {
    for finding in &report.findings {
        if finding.id.contains(role) {
            assert_ne!(finding.outcome, Outcome::Failed, "{}", finding.id);
        }
    }
}

#[test]
fn the_expected_jwk_itself_must_specify_ps256() {
    let report = exercise(Observe {
        // Change both observations after the SDK validated the original key.
        jwk: |key| {
            assert_eq!(key.remove("alg"), Some(json!("PS256")));
        },
        sent: |request, _| {
            if request.url == GRANT {
                let mut sent = body(request);
                let jwk = sent["client"]["key"]["jwk"].as_object_mut().unwrap();
                assert_eq!(jwk.remove("alg"), Some(json!("PS256")));
                request.body = Some(serde_json::to_vec(&sent).unwrap());
            }
        },
        ..UNCHANGED
    });
    both(&report, "client-jwk", Outcome::Failed);
    no_role_failure(&report, "-as-");
}

#[test]
fn repeated_request_members_cannot_establish_client_success() {
    fn duplicate(request: &mut HttpRequest, name: &str) {
        let mut data = request.body.clone().unwrap();
        let value = body(request)[name].clone();
        assert!(!value.is_null());
        let member = format!(r#""{name}":{value},"#);
        data.splice(1..1, member.bytes());
        request.body = Some(data);
    }
    let grant = exercise(Observe {
        sent: |request, _| {
            if request.url == GRANT {
                duplicate(request, "subject");
            }
        },
        ..UNCHANGED
    });
    both(&grant, "client-start", Outcome::Failed);
    no_role_failure(&grant, "-as-");

    let continuation = exercise(Observe {
        sent: |request, _| {
            if request.url == CONTINUATION {
                duplicate(request, "interact_ref");
            }
        },
        ..UNCHANGED
    });
    both(&continuation, "client-finish", Outcome::Failed);
    no_role_failure(&continuation, "-as-");
}

#[test]
fn a_different_signing_key_does_not_make_its_signature_invalid() {
    let report = exercise(Observe {
        before: |request| {
            assert_eq!(request.url, GRANT);
            let mut sent = body(request);
            let other = &keys().1;
            sent["client"]["key"]["jwk"] = Value::Object(other.public_jwk().unwrap());
            *request = gnap_client::sign_request(
                HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&sent).unwrap()),
                other,
                None,
                START,
            )
            .unwrap();
        },
        ..UNCHANGED
    });
    both(&report, "client-jwk", Outcome::Failed);
    both(&report, "client-ps256", Outcome::Inconclusive);
    both(&report, "client-start", Outcome::Inconclusive);
    both(&report, "as-jwk", Outcome::Inconclusive);
    no_role_failure(&report, "-as-");
    assert_eq!(report.summary.failed, 2);
}

#[test]
fn extra_grant_fields_are_attributed_to_the_client() {
    fn add(request: &mut HttpRequest, edit: fn(&mut Value)) {
        if request.url == GRANT {
            let mut sent = body(request);
            edit(&mut sent);
            *request = gnap_client::sign_request(
                HttpRequest::new("POST", GRANT).json_body(serde_json::to_vec(&sent).unwrap()),
                &keys().0,
                None,
                START,
            )
            .unwrap();
        }
    }
    let changes: [fn(&mut HttpRequest); 3] = [
        |r| add(r, |v| v["user"] = json!("some-reference")),
        |r| add(r, |v| v["existing_access_token"] = json!("other")),
        |r| add(r, |v| v["access_token"]["flags"] = json!(["extra"])),
    ];
    let combined = exercise(Observe {
        before: |r| {
            add(r, |v| {
                v["user"] = json!("some-reference");
                v["subject"]["sub_id_formats"] = json!(["email"]);
            });
        },
        ..UNCHANGED
    });
    both(&combined, "client-start", Outcome::Failed);
    both(&combined, "client-opaque", Outcome::Failed);
    no_role_failure(&combined, "-as-");

    let extra_key = exercise(Observe {
        before: |r| add(r, |v| v["client"]["key"]["jwk"]["extra"] = json!(true)),
        ..UNCHANGED
    });
    both(&extra_key, "client-start", Outcome::Failed);
    both(&extra_key, "client-jwk", Outcome::Failed);
    both(&extra_key, "as-jwk", Outcome::Passed);
    both(&extra_key, "client-ps256", Outcome::Inconclusive);
    no_role_failure(&extra_key, "-as-");
    assert_eq!(extra_key.summary.failed, 4);

    for before in changes {
        let report = exercise(Observe {
            before,
            ..UNCHANGED
        });
        both(&report, "client-start", Outcome::Failed);
        both(&report, "client-jwk", Outcome::Passed);
        no_role_failure(&report, "-as-");
        assert_eq!(report.summary.failed, 2);
    }
}

#[test]
fn the_grant_must_request_each_feature() {
    fn alter(request: &mut HttpRequest, pointer: &str, value: Value) {
        if request.url == GRANT {
            let mut sent = body(request);
            *sent.pointer_mut(pointer).unwrap() = value;
            request.body = Some(serde_json::to_vec(&sent).unwrap());
        }
    }
    type Sent = fn(&mut HttpRequest, &Cell<usize>);
    let edits: &[(&str, Sent)] = &[
        ("client-opaque", |r, _| {
            alter(r, "/subject/sub_id_formats", json!(["email"]));
        }),
        ("client-id-token", |r, _| {
            alter(r, "/subject/assertion_formats", json!(["saml2"]));
        }),
        ("client-sha256", |r, _| {
            alter(r, "/interact/finish/hash_method", json!("sha3-512"));
        }),
        ("client-finish", |r, _| {
            alter(r, "/interact/finish/method", json!("push"));
        }),
        ("client-finish", |r, _| {
            alter(
                r,
                "/interact/finish/uri",
                json!("https://client.example/other"),
            );
        }),
        ("client-finish", |r, _| {
            alter(r, "/interact/finish/nonce", json!("different"));
        }),
        ("client-httpsig", |r, _| {
            alter(r, "/client/key/proof", json!({"method":"httpsig"}));
        }),
        ("client-start", |r, _| {
            alter(r, "/access_token/access", json!(["write"]));
        }),
    ];
    for &(id, sent) in edits {
        let report = exercise(Observe { sent, ..UNCHANGED });
        both(&report, id, Outcome::Failed);
        if id != "client-start" {
            both(&report, "client-start", Outcome::Inconclusive);
        }
        no_role_failure(&report, "-as-");
    }
}

fn remove(headers: &mut Vec<(String, String)>, header: &str) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(header));
}

#[test]
fn the_continuation_must_be_a_post_with_signature_input() {
    let method = exercise(Observe {
        before: |request| {
            if request.url == CONTINUATION {
                request.method = "PUT".into();
                signed_at(request, Some("other-method"), 0);
            }
        },
        ..UNCHANGED
    });
    both(&method, "client-ps256", Outcome::Passed);
    let missing_input = exercise(Observe {
        before: |request| {
            if request.url == CONTINUATION {
                remove(&mut request.headers, "Signature-Input");
            }
        },
        ..UNCHANGED
    });
    both(&missing_input, "client-ps256", Outcome::Failed);
    for report in [&method, &missing_input] {
        both(report, "client-start", Outcome::Passed);
        both(report, "client-httpsig", Outcome::Failed);
        both(report, "as-decision", Outcome::Inconclusive);
        no_role_failure(report, "-as-");
    }
}

#[test]
fn bad_requests_delivered_to_the_server_do_not_fail_its_checks() {
    let run = |before| {
        exercise(Observe {
            before,
            ..UNCHANGED
        })
    };
    let bad_grant = run(|request| {
        if request.url == GRANT {
            remove(&mut request.headers, "Signature");
        }
    });
    both(&bad_grant, "client-ps256", Outcome::Failed);
    both(&bad_grant, "client-httpsig", Outcome::Failed);
    both(&bad_grant, "as-jwk", Outcome::Inconclusive);
    both(&bad_grant, "as-start", Outcome::Inconclusive);
    no_role_failure(&bad_grant, "-as-");

    let grant_type = run(|request| {
        if request.url == GRANT {
            remove(&mut request.headers, "Content-Type");
        }
    });
    both(&grant_type, "client-start", Outcome::Failed);
    no_role_failure(&grant_type, "-as-");

    let bad_proof = run(|request| {
        if request.url == CONTINUATION {
            remove(&mut request.headers, "Signature");
        }
    });
    both(&bad_proof, "client-ps256", Outcome::Failed);
    both(&bad_proof, "client-httpsig", Outcome::Failed);
    both(&bad_proof, "client-finish", Outcome::Passed);
    let invalid_input = run(|request| {
        if request.url == CONTINUATION {
            remove(&mut request.headers, "Signature-Input");
            request
                .headers
                .push(("Signature-Input".into(), "unreadable".into()));
        }
    });
    both(&invalid_input, "client-httpsig", Outcome::Inconclusive);
    both(&invalid_input, "client-ps256", Outcome::Failed);
    no_role_failure(&invalid_input, "-as-");
    let invalid_signature = run(|request| {
        if request.url == CONTINUATION {
            corrupt_signature(request);
        }
    });
    both(&invalid_signature, "client-httpsig", Outcome::Inconclusive);
    both(&invalid_signature, "client-ps256", Outcome::Failed);
    let bad_type = run(|request| {
        if request.url == CONTINUATION {
            remove(&mut request.headers, "Content-Type");
        }
    });
    both(&bad_type, "client-finish", Outcome::Failed);
    both(&bad_type, "client-ps256", Outcome::Passed);
    for report in [&bad_proof, &bad_type, &invalid_signature] {
        no_role_failure(report, "-as-");
        for id in [
            "as-httpsig",
            "as-ps256",
            "as-decision",
            "as-opaque",
            "as-id-token",
        ] {
            both(report, id, Outcome::Inconclusive);
        }
    }
}

#[test]
fn a_signed_bad_reference_or_credential_is_a_client_failure() {
    use gnap_types::token::TokenValue;

    fn resign(request: &mut HttpRequest, wrong_reference: bool) {
        if request.url != CONTINUATION {
            return;
        }
        let (token, body) = if wrong_reference {
            let auth = request.header_value("Authorization").unwrap();
            (
                auth.strip_prefix("GNAP ").unwrap(),
                br#"{"interact_ref":"other"}"#.to_vec(),
            )
        } else {
            ("other", request.body.clone().unwrap())
        };
        let token = TokenValue::new(token).unwrap();
        *request = gnap_client::sign_request(
            HttpRequest::new("POST", CONTINUATION).json_body(body),
            &keys().0,
            Some(&token),
            START + gnap_types::message::Continue::DEFAULT_WAIT,
        )
        .unwrap();
    }
    let run = |before| {
        exercise(Observe {
            before,
            ..UNCHANGED
        })
    };
    let wrong_reference = run(|req| resign(req, true));
    let wrong_token = run(|req| resign(req, false));
    for report in [&wrong_reference, &wrong_token] {
        both(report, "client-ps256", Outcome::Passed);
        both(report, "client-finish", Outcome::Failed);
        both(report, "as-decision", Outcome::Inconclusive);
        no_role_failure(report, "-as-");
    }
    both(&wrong_reference, "as-ps256", Outcome::Passed);
    both(&wrong_reference, "as-httpsig", Outcome::Passed);
    both(&wrong_token, "as-ps256", Outcome::Inconclusive);
}

fn final_only(reply: &mut HttpResponse, header: &str) {
    let data: Value = serde_json::from_slice(&reply.body).unwrap();
    if data.get("interact").is_none() {
        remove(&mut reply.headers, header);
    }
}

#[test]
fn the_final_reply_needs_json_and_no_store_in_both_cases() {
    let edits: &[fn(&mut HttpResponse)] = &[
        |r| final_only(r, "Content-Type"),
        |r| final_only(r, "Cache-Control"),
    ];
    for &reply in edits {
        let report = exercise(Observe { reply, ..UNCHANGED });
        both(&report, "as-start", Outcome::Passed);
        both(&report, "as-decision", Outcome::Failed);
        both(&report, "client-decision", Outcome::Inconclusive);
        no_role_failure(&report, "-client-");
        assert_eq!(report.exit_code(), 1);
    }
    let repeated = exercise(Observe {
        reply: |reply| {
            if reply.status == 400 {
                reply.body = br#"{"error":"user_denied","error":"user_denied"}"#.to_vec();
            }
        },
        ..UNCHANGED
    });
    assert_eq!(outcome(&repeated, "c1-deny-as-decision"), Outcome::Failed);
    no_role_failure(&repeated, "-client-");
    for id in ["c1-deny-client-opaque", "c1-deny-client-id-token"] {
        assert_eq!(outcome(&repeated, id), Outcome::Inconclusive, "{id}");
    }

    // The same refusal of a correctly delivered response is a client defect.
    let report = exercise(Observe {
        received: |r| final_only(r, "Content-Type"),
        ..UNCHANGED
    });
    both(&report, "as-decision", Outcome::Passed);
    both(&report, "client-decision", Outcome::Failed);
    for id in ["c1-allow-client-opaque", "c1-allow-client-id-token"] {
        assert_eq!(outcome(&report, id), Outcome::Failed, "{id}");
    }
    no_role_failure(&report, "-as-");
}

#[test]
fn approval_requires_http_200_and_a_final_response() {
    fn add(r: &mut HttpResponse, field: &str, value: Value) {
        change(r, |v| {
            if v.get("access_token").is_some() {
                v[field] = value;
            }
        });
    }
    let edits: &[fn(&mut HttpResponse)] = &[
        |r| {
            if serde_json::from_slice::<Value>(&r.body)
                .unwrap()
                .get("access_token")
                .is_some()
            {
                r.status = 202;
            }
        },
        |r| add(r, "error", json!("user_denied")),
        |r| {
            add(
                r,
                "continue",
                json!({"uri":CONTINUATION,"access_token":{"value":"more"}}),
            );
        },
        |r| add(r, "interact", json!({"redirect":INTERACTION})),
    ];
    for (index, &reply) in edits.iter().enumerate() {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(
            outcome(&report, "c1-allow-as-decision"),
            Outcome::Failed,
            "edit {index}"
        );
        assert_eq!(
            outcome(&report, "c1-allow-client-decision"),
            Outcome::Inconclusive
        );
        assert_eq!(report.summary.failed, 1);
    }
}

#[test]
fn the_approved_token_is_bound_and_expires() {
    fn token(reply: &mut HttpResponse, field: &str, value: Value) {
        change(reply, |data| {
            if let Some(token) = data.get_mut("access_token") {
                assert_eq!(token["expires_in"], LIFETIME);
                token[field] = value;
            }
        });
    }
    let edits: &[fn(&mut HttpResponse)] = &[
        |r| token(r, "value", json!("different")),
        |r| token(r, "expires_in", json!(0)),
        |r| token(r, "expires_in", json!(LIFETIME - 1)),
        |r| token(r, "expires_in", json!(LIFETIME + 1)),
        |r| token(r, "key", json!("other-key")),
        |r| token(r, "flags", json!(["bearer"])),
        |r| token(r, "flags", json!(["durable", "durable"])),
        |r| {
            change(r, |data| {
                if data.get("access_token").is_some() {
                    data["instance_id"] = json!(false);
                }
            });
        },
        |r| token(r, "access", json!(["write"])),
    ];
    for &reply in edits {
        let report = exercise(Observe { reply, ..UNCHANGED });
        assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Failed);
        assert_eq!(
            outcome(&report, "c1-allow-client-decision"),
            Outcome::Inconclusive
        );
        no_role_failure(&report, "-client-");
    }

    // Change only what the client receives, leaving the AS verdict intact.
    let shifted: &[fn(&mut HttpResponse)] = &[
        |r| token(r, "expires_in", json!(LIFETIME - 1)),
        |r| token(r, "expires_in", json!(LIFETIME + 1)),
        |r| token(r, "value", json!("different")),
        |r| token(r, "access", json!(["write"])),
    ];
    for &received in shifted {
        let report = exercise(Observe {
            received,
            ..UNCHANGED
        });
        assert_eq!(outcome(&report, "c1-allow-as-decision"), Outcome::Passed);
        assert_eq!(
            outcome(&report, "c1-allow-client-decision"),
            Outcome::Failed
        );
    }
}

#[test]
fn the_client_cannot_retain_access_or_continuation_after_recognizing_denial() {
    fn retain(r: &mut HttpResponse, body: &Value) {
        if r.status == 400 {
            r.status = 200;
            r.body = serde_json::to_vec(body).unwrap();
        }
    }
    let changes: [fn(&mut HttpResponse); 2] = [
        |r| {
            retain(
                r,
                &json!({"access_token":{"value":"kept","access":[RIGHT],"expires_in":30}}),
            );
        },
        |r| {
            retain(
                r,
                &json!({"continue":{"uri":CONTINUATION,"access_token":{"value":"next"}}}),
            );
        },
    ];
    for received in changes {
        let report = exercise(Observe {
            received,
            continued: |result, wire| {
                if wire.status != 400 {
                    return result;
                }
                // Restore the refusal result only after the session accepted
                // the substituted response and retained exactly one credential.
                let step = result.unwrap();
                let response = step.response();
                assert_ne!(
                    response.access_token.is_some(),
                    response.r#continue.is_some()
                );
                Err(ClientError::Server(gnap_types::GnapError::new(
                    ErrorCode::UserDenied,
                )))
            },
            ..UNCHANGED
        });
        assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Passed);
        assert_eq!(
            outcome(&report, "c1-deny-client-decision"),
            Outcome::Failed,
            "retained credential"
        );
        assert_eq!(report.summary.failed, 1);
    }
}

#[test]
fn the_client_must_recognize_the_specific_refusal() {
    let report = exercise(Observe {
        received: |r| {
            if r.status == 400 {
                r.body = br#"{"error":"request_denied"}"#.to_vec();
            }
        },
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-deny-as-decision"), Outcome::Passed);
    assert_eq!(outcome(&report, "c1-deny-client-decision"), Outcome::Failed);
    assert_eq!(report.summary.failed, 1);
}

#[test]
fn a_valid_assertion_for_another_owner_is_attributed_to_the_changed_side() {
    const NONCE: &str = "local-test-finish-nonce";
    fn replace(r: &mut HttpResponse) {
        change(r, |v| {
            if let Some(subject) = v.get_mut("subject") {
                let at = START + gnap_types::message::Continue::DEFAULT_WAIT;
                let audience = keys().0.thumbprint();
                let assertion = gnap_subject::issue(
                    &keys().1,
                    &Issuance {
                        issuer: ISSUER,
                        subject: "another-owner",
                        audience: &audience,
                        nonce: NONCE,
                        authenticated_at: at,
                        issued_at: at,
                        expires_at: at + LIFETIME,
                    },
                )
                .unwrap();
                subject["assertions"] = json!([assertion]);
                let trust = Trust {
                    as_endpoint: GRANT,
                    issuer: ISSUER,
                    key: &keys().1.verifier(),
                    max_age: LIFETIME,
                    clock_skew: 0,
                };
                let decoded = serde_json::from_value(subject.clone()).unwrap();
                let verified = trust
                    .verify_subject(&decoded, GRANT, &audience, NONCE, at)
                    .unwrap();
                assert_eq!(verified.subject(), "another-owner");
            }
        });
    }
    let base = Observe {
        finish_nonce: || Ok(NONCE.to_owned()),
        ..UNCHANGED
    };
    let server = exercise(Observe {
        reply: replace,
        ..base
    });
    assert_eq!(outcome(&server, "c1-allow-as-id-token"), Outcome::Failed);
    assert_eq!(
        outcome(&server, "c1-allow-client-id-token"),
        Outcome::Inconclusive
    );
    assert_eq!(server.summary.failed, 1);
    let client = exercise(Observe {
        received: replace,
        ..base
    });
    assert_eq!(outcome(&client, "c1-allow-as-id-token"), Outcome::Passed);
    assert_eq!(
        outcome(&client, "c1-allow-client-id-token"),
        Outcome::Failed
    );
    assert_eq!(client.summary.failed, 1);
}

#[test]
fn accepting_an_assertion_the_reply_cannot_verify_fails_both_roles() {
    fn edit(r: &mut HttpResponse, repair: bool) {
        change(r, |v| {
            if let Some(subject) = v.get_mut("subject") {
                let value = &mut subject["assertions"][0]["value"];
                let jwt = value.as_str().unwrap();
                *value = if repair {
                    json!(jwt.strip_prefix('!').unwrap())
                } else {
                    json!(format!("!{jwt}"))
                };
            }
        });
    }
    let report = exercise(Observe {
        reply: |r| edit(r, false),
        received: |r| edit(r, true),
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-allow-as-id-token"), Outcome::Failed);
    assert_eq!(
        outcome(&report, "c1-allow-client-id-token"),
        Outcome::Failed
    );
    assert_eq!(report.summary.failed, 2);
}

#[test]
fn rejecting_an_unreadable_assertion_is_not_a_client_failure() {
    let report = exercise(Observe {
        reply: |reply| {
            change(reply, |data| {
                if let Some(subject) = data.get_mut("subject") {
                    subject["assertions"][0]["value"] = json!(false);
                }
            });
        },
        ..UNCHANGED
    });
    assert_eq!(outcome(&report, "c1-allow-as-opaque"), Outcome::Passed);
    assert_eq!(outcome(&report, "c1-allow-as-id-token"), Outcome::Failed);
    for id in [
        "c1-allow-client-decision",
        "c1-allow-client-id-token",
        "c1-allow-client-opaque",
    ] {
        assert_eq!(outcome(&report, id), Outcome::Inconclusive, "{id}");
    }
    assert_eq!(report.summary.failed, 1);
}
