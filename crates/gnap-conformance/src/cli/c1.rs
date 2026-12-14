//! Exercise the two SDK roles through serialized HTTP messages in memory.

mod interaction;

use super::{Finding, Outcome, Report};
use gnap_as::{
    AuthorizationServer, Decision, Endpoints, Finish, GrantSelector, GrantStore, KeyResolver,
    MemoryStorage, OsNonces, Policy, ReleasedSubject, SubjectGround,
};
use gnap_client::{ClientError, HttpRequest, HttpResponse, HttpTransport, Session, Step};
use gnap_crypto::{
    Expectations, HashMethod, InteractionHashInput, ProofError, Ps256Signer, Ps256Verifier,
    SignedRequest, Verifier, httpsig::fresh_nonce, interaction_hash, verify_request,
};
use gnap_registry::ErrorCode;
use gnap_subject::{Issuance, Trust};
use gnap_types::{
    GrantRequest, GrantResponse, access::AccessItem, client::Client, interact::InteractCallback,
    token::AccessToken, user::SubjectResponse,
};
use interaction::{Delivery, Mode};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::num::NonZeroU64;
use std::rc::Rc;

const GRANT: &str = "https://as.example/gnap";
const ISSUER: &str = "https://as.example";
const INTERACTION: &str = "https://as.example/consent";
const CONTINUATION: &str = "https://as.example/continue";
const CALLBACK: &str = "https://client.example/return";
const RIGHT: &str = "read";
const KEY_BITS: usize = 2048;
const LIFETIME: u64 = 300;
const START: u64 = 1_700_000_000;
const C1: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.1";
const C2: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#appendix-C.2";
const TOKEN: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.1";
const DENIAL: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6";

/// Run local Web redirection checks with synthetic approval and denial.
/// `started` timestamps the report. The exchanges use a virtual clock,
/// isolated in-memory grants and fresh proof and assertion keys.
#[must_use]
pub fn c1(started: u64) -> Report {
    run_cases(started, generate_keys().as_ref(), UNCHANGED)
}

/// Exercise both Secondary Device starts, with approval and denial.
///
/// Each start uses fresh client and issuer keys. Push delivery is an
/// in-memory call with the original AS body, without an HTTP listener.
/// `started` is the Unix timestamp of the report in seconds.
#[must_use]
pub fn c2(started: u64) -> Report {
    device_report(started, UNCHANGED)
}

fn device_report(started: u64, observe: Observe) -> Report {
    let code = generate_keys();
    let pair = generate_keys();
    device_cases(started, [code.as_ref(), pair.as_ref()], observe)
}

type Keys = (Ps256Signer, Ps256Signer);

fn generate_keys() -> Option<Keys> {
    Some((
        Ps256Signer::generate(KEY_BITS, "client").ok()?,
        Ps256Signer::generate(KEY_BITS, "issuer").ok()?,
    ))
}

// Alter the request delivered to the AS or just the local observation.
// The latter preserves signatures and grants while testing a single criterion.
#[derive(Clone, Copy)]
struct Observe {
    supported: &'static [&'static str],
    before: fn(&mut HttpRequest),
    sent: fn(&mut HttpRequest, &Cell<usize>),
    reply: fn(&mut HttpResponse),
    offer: fn(Result<Step, ClientError>, &GrantResponse) -> Result<Step, ClientError>,
    received: fn(&mut HttpResponse),
    callback: fn(String) -> String,
    #[cfg(test)]
    push: fn(&mut String, &mut Vec<u8>),
    nonces: fn(Option<usize>) -> Option<usize>,
    finish_nonce: fn() -> Result<String, ProofError>,
    trial_result: ObserveTrial,
    #[cfg(test)]
    consent: fn(&Consent<'_>),
    #[cfg(test)]
    after_start: fn(&Local<'_>),
    #[cfg(test)]
    recorded: fn(&mut Vec<(HttpRequest, HttpResponse)>),
    #[cfg(test)]
    jwk: fn(&mut serde_json::Map<String, Value>),
    #[cfg(test)]
    continued: fn(Result<Step, ClientError>, &HttpResponse) -> Result<Step, ClientError>,
}

type ObserveTrial = fn(Trial, Result<(), ClientError>) -> Result<(), ClientError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trial {
    Altered,
    WithoutCallback,
    Genuine,
    Replay,
}

const UNCHANGED: Observe = Observe {
    supported: &["redirect"],
    before: |_| {},
    sent: |_, _| {},
    reply: |_| {},
    offer: |result, _| result,
    received: |_| {},
    callback: std::convert::identity,
    #[cfg(test)]
    push: |_, _| {},
    nonces: std::convert::identity,
    finish_nonce: fresh_nonce,
    trial_result: |_, result| result,
    #[cfg(test)]
    consent: |_| {},
    #[cfg(test)]
    after_start: |_| {},
    #[cfg(test)]
    recorded: |_| {},
    #[cfg(test)]
    jwk: |_| {},
    #[cfg(test)]
    continued: |result, _| result,
};

fn run_cases(started: u64, keys: Option<&Keys>, observe: Observe) -> Report {
    local_report("c1", started, [(Mode::Redirect, keys)], observe)
}

fn device_cases(started: u64, [code, pair]: [Option<&Keys>; 2], observe: Observe) -> Report {
    local_report(
        "c2",
        started,
        [(Mode::UserCode, code), (Mode::UserCodeUri, pair)],
        Observe {
            supported: &["user_code", "user_code_uri"],
            ..observe
        },
    )
}

fn local_report<'a>(
    command: &'static str,
    started: u64,
    modes: impl IntoIterator<Item = (Mode, Option<&'a Keys>)>,
    observe: Observe,
) -> Report {
    let mut findings = Vec::new();
    for (mode, keys) in modes {
        for allow in [true, false] {
            let mut case = Case::default();
            if let Some((client, issuer)) = keys {
                let _ = case.run(client, issuer, allow, observe, mode);
            }
            case.report(mode, allow, &mut findings);
        }
    }
    let mut report = Report::new(command, "local-sdk-in-memory", started, findings);
    report.scope = "Selected local SDK checks with simulated consent and a single public JWK. \
        A failure concerns a scenario requirement, which can be stricter than GNAP. \
        No browser, network, independent peer or certification.";
    report
}

// Keep one slot per criterion, even when setup or an earlier step stops the run.
// Only observations can earn a pass. Unobserved steps keep the exit code nonzero.
macro_rules! checks {
    ($($field:ident => $id:literal, $yes:literal $(, $no:literal)? $(=> $token:ident, $denial:ident)?;)+) => {
        #[derive(Default)]
        struct Case { $($field: Option<bool>,)+ }

        impl Case {
            fn report(&self, mode: Mode, allow: bool, out: &mut Vec<Finding>) {
                $(out.push(Finding {
                    id: match (mode, allow) {
                        (Mode::Redirect, true) => concat!("c1-allow-", $id),
                        (Mode::Redirect, false) => concat!("c1-deny-", $id),
                        (Mode::UserCode, true) => concat!("c2-user_code-allow-", $id),
                        (Mode::UserCode, false) => concat!("c2-user_code-deny-", $id),
                        (Mode::UserCodeUri, true) => concat!("c2-user_code_uri-allow-", $id),
                        (Mode::UserCodeUri, false) => concat!("c2-user_code_uri-deny-", $id),
                    },
                    outcome: match self.$field {
                        Some(true) => Outcome::Passed,
                        Some(false) => Outcome::Failed,
                        None => Outcome::Inconclusive,
                    },
                    reference: checks!(@reference mode, allow $(, $token, $denial)?),
                    detail: mode.detail($id, checks!(@detail allow, $yes $(, $no)?)),
                });)+
            }
        }
    };
    (@reference $mode:ident, $allow:ident) => { if $mode == Mode::Redirect { C1 } else { C2 } };
    (@reference $mode:ident, $allow:ident, $token:ident, $denial:ident) => { if $allow { $token } else { $denial } };
    (@detail $allow:ident, $yes:literal, $no:literal) => { if $allow { $yes } else { $no } };
    (@detail $allow:ident, $both:literal) => { $both };
}

checks! {
    client_start => "client-start", "Send the intended redirect request once without extra fields and accept a valid offer.";
    as_start => "as-start", "Return HTTP 200 with a JSON Content-Type and Cache-Control: no-store. \
        Offer only redirect, with a finish nonce, no interaction extensions and the expected continuation URI and credential. \
        Honor the announced wait, keep the redirect usable then and withhold identity and access.";
    client_finish => "client-finish", "Request redirect finish and continue once with the returned reference.";
    as_finish => "as-finish", "Send the callback to the exact requested URI.";
    client_hash => "client-sha256", "Reject an altered hash, refuse to continue locally before a valid callback, \
        accept the SHA-256 callback once and reject its replay. Send no request during these checks.";
    as_hash => "as-sha256", "Bind both nonces, the reference and the grant endpoint with SHA-256.";
    client_proof => "client-httpsig", "Send the string proof httpsig and sign both POSTs with distinct nonces.";
    as_proof => "as-httpsig", "Accept both HTTP proofs and remember their nonces.";
    client_key => "client-jwk", "Present the client's single public JWK with alg PS256.";
    as_key => "as-jwk", "Import the presented JWK as the client's PS256 key.";
    client_algorithm => "client-ps256", "Produce verifiable PS256 signatures on both requests.";
    as_algorithm => "as-ps256", "Verify both signatures with the presented PS256 key.";
    client_subject => "client-opaque", "Request and retain this AS's opaque identifier for the scenario owner.",
        "Request opaque but retain no identifier on denial.";
    as_subject => "as-opaque", "Release the expected opaque identifier.", "Withhold subject identifiers on denial.";
    client_assertion => "client-id-token", "Request id_token and verify the identity with pinned trust and the session nonce.",
        "Request id_token but retain no assertion on denial.";
    as_assertion => "as-id-token", "Issue one valid ID Token for this subject, client and interaction.",
        "Withhold assertions on denial.";
    client_decision => "client-decision", "Accept one read token with a known signing key until its expiry.",
        "Recognize user_denied and retain neither usable access nor a continuation." => TOKEN, DENIAL;
    as_decision => "as-decision", "Return HTTP 200 with a JSON Content-Type and Cache-Control: no-store. \
        Issue one client-bound read token with the local lifetime and a value in the AS store. Include no error, interaction or continuation.",
        "Return HTTP 400 with a JSON Content-Type and Cache-Control: no-store. \
        Include only the user_denied error, without a continuation, access or identity." => TOKEN, DENIAL;
}

/// Import only the key presented in the grant. Observe successful PS256
/// verifications inside the AS, independently of the HTTP response status.
struct PresentedKey {
    thumbprint: String,
    verified: Rc<Cell<usize>>,
}

impl KeyResolver for PresentedKey {
    fn resolve(&self, client: &Client) -> Option<Box<dyn Verifier>> {
        let key = client.as_value()?.key.as_value()?;
        let public = Ps256Verifier::from_public_jwk(key.jwk.as_ref()?).ok()?;
        (public.thumbprint() == self.thumbprint)
            .then(|| Box::new(Observed(public, self.verified.clone())) as Box<dyn Verifier>)
    }
}

struct Observed(Ps256Verifier, Rc<Cell<usize>>);

impl Verifier for Observed {
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), ProofError> {
        self.0.verify(data, signature)?;
        self.1.set(self.1.get() + 1);
        Ok(())
    }

    fn algorithm(&self) -> &'static str {
        self.0.algorithm()
    }

    fn expected_key_id(&self) -> Option<&str> {
        self.0.expected_key_id()
    }
}

struct Consent<'a> {
    mode: Mode,
    allow: bool,
    issuer: &'a Ps256Signer,
    owner: &'a str,
    audience: &'a str,
    now: &'a Cell<u64>,
}

impl Policy for Consent<'_> {
    fn evaluate(&self, _: &GrantRequest) -> Decision {
        Decision::RequireInteraction
    }

    fn token_lifetime(&self, _: &GrantRequest) -> Option<NonZeroU64> {
        NonZeroU64::new(LIFETIME)
    }

    fn evaluate_after_interaction(&self, request: &GrantRequest) -> Decision {
        if !self.allow {
            return Decision::Deny(ErrorCode::UserDenied);
        }
        let Some(finish) = request.interact.as_ref().and_then(|i| i.finish.as_ref()) else {
            return Decision::Deny(ErrorCode::RequestDenied);
        };
        let now = self.now.get();
        let assertion = gnap_subject::issue(
            self.issuer,
            &Issuance {
                issuer: self.mode.issuer(),
                subject: self.owner,
                audience: self.audience,
                nonce: &finish.nonce,
                authenticated_at: now,
                issued_at: now,
                expires_at: now.saturating_add(LIFETIME),
            },
        );
        let Some(subject) = assertion.ok().and_then(|assertion| {
            serde_json::from_value(json!({
                "sub_ids": [{"format": "opaque", "id": self.owner}],
                "assertions": [assertion]
            }))
            .ok()
        }) else {
            return Decision::Deny(ErrorCode::RequestDenied);
        };
        Decision::Approve {
            access: vec![AccessItem::Reference(RIGHT.into())],
            subject: Some(ReleasedSubject {
                ground: SubjectGround::RoInteractedHere,
                subject: Box::new(subject),
            }),
        }
    }
}

struct Local<'a> {
    mode: Mode,
    server: AuthorizationServer<Consent<'a>, PresentedKey, MemoryStorage, OsNonces>,
    now: &'a Cell<u64>,
    messages: RefCell<Vec<(HttpRequest, HttpResponse)>>,
    observe: Observe,
    verified: Rc<Cell<usize>>,
}

impl Local<'_> {
    fn offer(&self) -> Option<(GrantResponse, String)> {
        let messages = self.messages.borrow();
        let (_, reply) = messages.first()?;
        if reply.status != 200 || !reply.has_json_content_type() || !reply.has_no_store() {
            return None;
        }
        let offer: GrantResponse = serde_json::from_slice(&reply.body).ok()?;
        let interact = offer.interact.as_ref()?;
        if self.mode != Mode::Redirect
            && message_object(&reply.body)?["interact"] != serde_json::to_value(interact).ok()?
        {
            return None;
        }
        let continuation = offer.r#continue.as_ref()?;
        let at = START.checked_add(continuation.effective_wait())?;
        let handle = self.resolve(interact, at)?;
        let snapshot = self
            .server
            .storage()
            .lookup(GrantSelector::Interaction(&handle))
            .ok()??;
        let record = snapshot.aggregate.record;
        (offer.error.is_none()
            && offer.access_token.is_none()
            && offer.subject.is_none()
            && interact.app.is_none()
            && interact.extra.is_empty()
            && interact
                .finish
                .as_deref()
                .is_some_and(|nonce| !nonce.is_empty())
            && continuation.uri == CONTINUATION
            && record.continuation_token.as_deref()
                == Some(continuation.access_token.value.as_str())
            && record.grant.check_continuation(at).is_ok()
            && record.interact_expires_at.is_none_or(|end| at < end)
            && interact
                .expires_in
                .is_none_or(|ttl| ttl > continuation.effective_wait()))
        .then_some((offer, handle))
    }
}

impl HttpTransport for Local<'_> {
    type Error = std::convert::Infallible;

    fn send(&self, mut request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        (self.observe.before)(&mut request);
        // Count requests with a verified signature. The AS can try more
        // than one candidate on a single request before accepting a nonce.
        let prior = self.verified.get();
        let mut response = self.server.handle(&request, self.now.get());
        if self.verified.get() > prior {
            self.verified.set(prior + 1);
        }
        (self.observe.sent)(&mut request, &self.verified);
        (self.observe.reply)(&mut response);
        self.messages.borrow_mut().push((request, response.clone()));
        (self.observe.received)(&mut response);
        Ok(response)
    }
}

impl Case {
    fn run(
        &mut self,
        signer: &Ps256Signer,
        issuer: &Ps256Signer,
        allow: bool,
        observe: Observe,
        mode: Mode,
    ) -> Option<()> {
        let now = Cell::new(START);
        let owner = fresh_nonce().ok()?;
        let nonce = (observe.finish_nonce)().ok()?;
        let audience = signer.thumbprint();
        let verified = Rc::new(Cell::new(0));
        let consent = Consent {
            mode,
            allow,
            issuer,
            owner: &owner,
            audience: &audience,
            now: &now,
        };
        #[cfg(test)]
        (observe.consent)(&consent);
        let server = AuthorizationServer::new(
            consent,
            PresentedKey {
                thumbprint: audience.clone(),
                verified: verified.clone(),
            },
            MemoryStorage::new(),
            OsNonces,
            Endpoints {
                grant: GRANT.into(),
                continuation: CONTINUATION.into(),
                interaction: INTERACTION.into(),
                token_management: "https://as.example/manage".into(),
            },
        );
        let local = Local {
            mode,
            server: if mode == Mode::Redirect {
                server
            } else {
                server.with_user_code_uri(interaction::ENTRY).ok()?
            },
            now: &now,
            messages: RefCell::default(),
            observe,
            verified,
        };
        let mut session = Session::new(&local, signer, GRANT).supporting(observe.supported);
        let jwk = signer.public_jwk().ok()?;
        let intended = json!({
            "client": {"key": {"proof": "httpsig", "jwk": jwk}},
            "access_token": {"access": [RIGHT]},
            "subject": {"sub_id_formats": ["opaque"], "assertion_formats": ["id_token"]},
            "interact": {"start": [mode.start()], "finish": {
                "method": mode.method(), "uri": CALLBACK, "nonce": nonce, "hash_method": "sha-256"
            }}
        });
        let request = serde_json::from_value(intended.clone()).ok()?;
        let pending = session.start(&request, START);
        #[cfg(test)]
        (observe.after_start)(&local);
        #[cfg(test)]
        let jwk = {
            let mut key = jwk;
            (observe.jwk)(&mut key);
            key
        };
        let sent = self.initial(&local, &jwk, &nonce, &intended)?;
        let (reply, result) = self.complete(&local, &mut session, pending, &sent)?;
        // A last-wins JSON map cannot establish what identity the AS sent.
        // Apply the same recursive ambiguity check to both final outcomes.
        let Some(response) = message_object(&reply.body) else {
            self.as_decision = Some(false);
            return None;
        };
        let at = now.get();
        let trust = Trust {
            as_endpoint: GRANT,
            issuer: mode.issuer(),
            key: &issuer.verifier(),
            max_age: LIFETIME,
            clock_skew: 0,
        };
        let outcome = Final {
            session: &session,
            reply: &reply,
            response,
            result,
            owner: &owner,
            at,
        };
        if allow {
            self.approval(&outcome, &trust, &audience, &nonce, local.server.storage());
        } else {
            self.denial(&outcome);
        }
        Some(())
    }

    // A bad declaration is observable even when the AS refuses the grant.
    // The client earns a pass on a multi-step check only after completing it.
    fn initial(
        &mut self,
        local: &Local<'_>,
        jwk: &serde_json::Map<String, Value>,
        nonce: &str,
        intended: &Value,
    ) -> Option<Value> {
        let messages = local.messages.borrow();
        // This transport records every request. Once start was attempted,
        // require one readable request before attributing any AS result.
        self.client_start = Some(false);
        let [(first, _)] = messages.as_slice() else {
            return None;
        };
        let sent = message_object(first.body.as_deref().unwrap_or_default())?;
        let key = &sent["client"]["key"];
        let finish = &sent["interact"]["finish"];
        let start = first.url == GRANT
            && first.has_json_content_type()
            && sent["interact"]["start"] == json!([local.mode.start()])
            && sent["access_token"]["access"] == json!([RIGHT])
            && !extra_fields(&sent, intended);
        let public =
            key["jwk"].as_object() == Some(jwk) && jwk.get("alg").is_some_and(|alg| alg == "PS256");
        self.client_start = (!start).then_some(false);
        self.client_key = Some(public);
        self.client_proof = (key["proof"] != "httpsig" || !signed_post(first)).then_some(false);
        self.client_finish = (finish["method"] != local.mode.method()
            || finish["uri"] != CALLBACK
            || finish["nonce"] != nonce)
            .then_some(false);
        self.client_hash = (finish["hash_method"] != "sha-256").then_some(false);
        self.client_subject =
            (sent["subject"]["sub_id_formats"] != json!(["opaque"])).then_some(false);
        self.client_assertion =
            (sent["subject"]["assertion_formats"] != json!(["id_token"])).then_some(false);
        let verified = local.verified.get() == 1;
        // A different key can still verify the signature on this request.
        let confirmed = public && verified;
        if !confirmed && signature_nonces([(first, START)], &key["jwk"]).is_none() {
            self.client_algorithm = Some(false);
        }
        if !start
            || [
                self.client_key,
                self.client_algorithm,
                self.client_proof,
                self.client_finish,
                self.client_hash,
                self.client_subject,
                self.client_assertion,
            ]
            .contains(&Some(false))
        {
            self.as_key = verified.then_some(true);
            self.as_start = local.offer().is_some().then_some(true);
            return None;
        }
        self.as_key = Some(verified);
        Some(sent)
    }

    fn complete(
        &mut self,
        local: &Local<'_>,
        session: &mut ClientSession<'_>,
        pending: Result<Step, ClientError>,
        sent: &Value,
    ) -> Option<(HttpResponse, Result<Step, ClientError>)> {
        self.as_start = Some(false);
        let (offer, handle) = local.offer()?;
        self.as_start = Some(true);
        // Judge the server from the wire, even if a client regression makes
        // the session reject or change a valid offer.
        let pending = (local.observe.offer)(pending, &offer);
        if !matches!(pending, Ok(Step::Pending(response)) if *response == offer)
            || session.continuation() != offer.r#continue.as_ref()
            || session.subject().is_some()
            || session.usable_tokens(START).is_some()
        {
            self.client_start = Some(false);
            return None;
        }
        self.client_start = Some(true);
        let interact = offer.interact?;
        let continuation = offer.r#continue?;
        let at = START.checked_add(continuation.effective_wait())?;
        local.now.set(at);
        self.as_finish = Some(false);
        let finish = &sent["interact"]["finish"];
        let (delivery, callback, destination) = local.finish(&handle, at)?;
        self.as_finish = Some(destination);
        self.as_hash = Some(false);
        let expected = interaction_hash(
            &InteractionHashInput {
                client_nonce: finish["nonce"].as_str()?,
                as_nonce: interact.finish.as_deref()?,
                interact_ref: &callback.interact_ref,
                grant_endpoint: GRANT,
            },
            HashMethod::Sha256,
        )
        .ok()?;
        self.as_hash = Some(callback.hash == expected);
        if self.as_finish != Some(true) || self.as_hash != Some(true) {
            return None;
        }

        self.client_hash = Some(false);
        if !validates_once(session, &callback, &delivery, at, local.observe) {
            return None;
        }
        #[cfg(test)]
        (local.observe.recorded)(&mut local.messages.borrow_mut());
        if local.messages.borrow().len() != 1 {
            return None;
        }
        self.client_hash = Some(true);
        let result = session.continue_grant(at);
        #[cfg(test)]
        (local.observe.recorded)(&mut local.messages.borrow_mut());
        let messages = local.messages.borrow();
        self.client_finish = Some(false);
        let [(first, _), (second, reply)] = messages.as_slice() else {
            return None;
        };
        let authorization = format!("GNAP {}", continuation.access_token.value.as_str());
        let continued = second.url == continuation.uri
            && second.has_json_content_type()
            && second
                .header_values("Authorization")
                .eq([authorization.as_str()]);
        let reference = message_object(second.body.as_deref().unwrap_or_default())
            == Some(json!({"interact_ref": callback.interact_ref}));
        self.client_finish = Some(continued && reference);
        let nonces = signature_nonces(
            [(first, START), (second, at)],
            &sent["client"]["key"]["jwk"],
        );
        let signed = nonces.is_some();
        let distinct = nonces.map(|count| count == 2);
        let nonce_defect = distinct == Some(false);
        self.client_proof = if signed_post(second) {
            distinct
        } else {
            Some(false)
        };
        self.client_algorithm = Some(signed);
        // An invalid proof or credential can legitimately stop verification.
        // A signed but wrong reference still lets us observe the AS proofs.
        let verified = local.verified.get() == 2;
        let valid = continued && signed_post(second) && signed;
        if verified || valid {
            // The server cannot remember two distinct nonces unless the
            // client supplied them. A replay can still verify cryptographically.
            if !nonce_defect {
                let remembered =
                    (local.observe.nonces)(local.server.storage().remembered_nonces().ok());
                let accepted = verified && remembered == Some(2);
                // A failed recheck can hide a missing or repeated client nonce.
                self.as_proof = (accepted || distinct == Some(true)).then_some(accepted);
            }
            self.as_algorithm = Some(self.as_key == Some(true) && verified);
        }
        if !valid || !reference || nonce_defect {
            return None;
        }
        #[cfg(test)]
        let result = (local.observe.continued)(result, reply);
        Some((reply.clone(), result))
    }

    fn approval(
        &mut self,
        outcome: &Final<'_>,
        trust: &Trust<'_>,
        audience: &str,
        nonce: &str,
        storage: &MemoryStorage,
    ) {
        let Final {
            session,
            reply,
            response,
            result,
            owner,
            at,
        } = outcome;
        let issued = serde_json::from_value::<AccessToken>(response["access_token"].clone()).ok();
        self.as_decision = Some(
            reply.status == 200
                && reply.has_json_content_type()
                && reply.has_no_store()
                && response.get("error").is_none()
                && response.get("continue").is_none()
                && response.get("interact").is_none()
                && issued.as_ref().is_some_and(|t| {
                    t.validate().is_ok()
                        && t.access.as_deref() == Some(&[AccessItem::Reference(RIGHT.into())])
                        && t.expires_in == Some(LIFETIME)
                        && t.key.is_none()
                        && !t.is_bearer()
                        // Each local store has a single grant. Check the issued
                        // value independently of the response the client sees.
                        && matches!(storage.lookup(GrantSelector::AccessToken(t.value.as_str())), Ok(Some(_)))
                }),
        );
        self.as_subject =
            Some(response["subject"]["sub_ids"] == json!([{"format":"opaque", "id":owner}]));
        let identity = assertion_subject(&response["subject"])
            .and_then(|s| trust.verify_subject(&s, GRANT, audience, nonce, *at).ok());
        self.as_assertion = Some(identity.as_ref().is_some_and(|id| id.subject() == *owner));
        // Field checks cannot detect every malformed envelope.
        // Attribute a bad subject to its own check even if it prevents parsing.
        if self.as_decision == Some(true)
            && serde_json::from_slice::<GrantResponse>(&reply.body).is_err()
        {
            self.as_decision =
                (self.as_subject == Some(true) && self.as_assertion == Some(true)).then_some(false);
        }
        if result.is_err()
            && [self.as_decision, self.as_subject, self.as_assertion].contains(&Some(false))
        {
            return;
        }
        if self.as_decision == Some(true) {
            self.client_decision = Some(
                matches!(result, Ok(Step::Approved(_)))
                    && session.signer_for(None).is_ok()
                    && matches!(session.usable_tokens(*at).as_deref(), Some([token])
                        if issued.as_ref().is_some_and(|t| t.value == token.value && t.access == token.access))
                    && session
                        .usable_tokens(at.saturating_add(LIFETIME - 1))
                        .is_some()
                    && session.usable_tokens(at.saturating_add(LIFETIME)).is_none(),
            );
        }
        if self.as_subject == Some(true) {
            self.client_subject = Some(session.subject().is_some_and(|subject| {
                let Some([id]) = subject.subject.sub_ids.as_deref() else {
                    return false;
                };
                subject.as_endpoint == GRANT
                    && id.format == "opaque"
                    && id.value.get("id").is_some_and(|value| value == *owner)
            }));
        }
        let verified = session.verify_subject(trust, *at);
        self.client_assertion = if self.as_assertion == Some(true) {
            Some(verified.is_ok_and(|v| {
                v.as_endpoint == GRANT
                    && v.identity.issuer() == trust.issuer
                    && v.identity.subject() == *owner
            }))
        } else {
            // The client has no independent knowledge of the simulated owner.
            (identity.is_none() && verified.is_ok()).then_some(false)
        };
    }

    fn denial(&mut self, outcome: &Final<'_>) {
        let Final {
            session,
            reply,
            response,
            result,
            at,
            ..
        } = outcome;
        self.as_decision = Some(
            reply.status == 400
                && reply.has_json_content_type()
                && reply.has_no_store()
                && response.as_object().is_some_and(|fields| fields.len() == 1)
                && serde_json::from_slice::<GrantResponse>(&reply.body)
                    .is_ok_and(|r| r.error.is_some_and(|e| e.code == ErrorCode::UserDenied)),
        );
        if self.as_decision == Some(true) {
            self.client_decision = Some(
                matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::UserDenied)
                    && session.usable_tokens(*at).is_none()
                    && session.continuation().is_none(),
            );
        }
        let withheld = |field: &str| match response.get("subject") {
            None => Some(true),
            Some(subject) => Some(!subject.as_object()?.contains_key(field)),
        };
        self.as_subject = withheld("sub_ids");
        self.as_assertion = withheld("assertions");
        // A readable refusal can still leak identity beside the error.
        if serde_json::from_value::<gnap_types::GnapError>(response["error"].clone()).is_err() {
            return;
        }
        self.client_subject = Some(
            session
                .subject()
                .is_none_or(|s| s.subject.sub_ids.is_none()),
        );
        self.client_assertion = Some(
            session
                .subject()
                .is_none_or(|s| s.subject.assertions.is_none()),
        );
    }
}

// Additional members can legitimately change the AS decision. Leave
// substitutions to the feature that checks the value. The only arrays in
// this request are lists of strings, compared in full by those checks.
fn extra_fields(sent: &Value, intended: &Value) -> bool {
    let (Some(actual), Some(expected)) = (sent.as_object(), intended.as_object()) else {
        return false;
    };
    actual.iter().any(|(name, value)| {
        expected
            .get(name)
            .is_none_or(|original| extra_fields(value, original))
    })
}

fn message_object(bytes: &[u8]) -> Option<Value> {
    let raw = std::str::from_utf8(bytes).ok()?;
    if !crate::rs_import::unambiguous(raw) {
        return None;
    }
    let response: Value = serde_json::from_str(raw).ok()?;
    response.is_object().then_some(response)
}

// Only the report can recover a partial subject. The session still receives
// the original reply. Keep every readable iss_sub for the consistency check.
fn assertion_subject(subject: &Value) -> Option<SubjectResponse> {
    serde_json::from_value(subject.clone()).ok().or_else(|| {
        let mut partial: SubjectResponse =
            serde_json::from_value(json!({"assertions":subject["assertions"]})).ok()?;
        partial.sub_ids = subject["sub_ids"].as_array().map(|ids| {
            ids.iter()
                .filter_map(|id| serde_json::from_value(id.clone()).ok())
                .collect()
        });
        Some(partial)
    })
}

type ClientSession<'a> = Session<&'a Local<'a>, &'a Ps256Signer>;

struct Final<'a> {
    session: &'a ClientSession<'a>,
    reply: &'a HttpResponse,
    response: Value,
    result: Result<Step, ClientError>,
    owner: &'a str,
    at: u64,
}

fn signed_post(request: &HttpRequest) -> bool {
    request.method == "POST"
        && request.header_value("Signature").is_some()
        && request.header_value("Signature-Input").is_some()
}

// An AS verification counter alone cannot establish what the client sent.
// Recheck signatures individually for PS256. Count distinct authenticated
// nonces separately for this scenario's stricter HTTP proof criterion.
fn signature_nonces<const N: usize>(
    requests: [(&HttpRequest, u64); N],
    jwk: &Value,
) -> Option<usize> {
    let key = Ps256Verifier::from_public_jwk(jwk.as_object()?).ok()?;
    let seen = RefCell::new(HashSet::new());
    for (req, now) in requests {
        let replay = Cell::new(false);
        let result = verify_request(
            &SignedRequest {
                method: &req.method,
                target_uri: &req.url,
                headers: &req.headers,
                body: req.body.as_deref(),
            },
            &key,
            &Expectations {
                now,
                // Match the AS so both checks select the same signature
                // when several candidates carry different creation times.
                max_clock_skew: gnap_as::MAX_CLOCK_SKEW,
                key_id: key.expected_key_id(),
            },
            &|nonce: &str, _: u64| {
                // Only authenticated candidates reach nonce consumption.
                // Let the verifier try another label after a replay.
                let fresh = seen.borrow_mut().insert(nonce.to_owned());
                replay.set(!fresh);
                fresh
            },
        );
        if result.is_err() && !replay.get() {
            return None;
        }
    }
    let mut seen = seen.into_inner();
    seen.remove("");
    Some(seen.len())
}

#[cfg(test)]
fn body(request: &HttpRequest) -> Value {
    serde_json::from_slice(request.body.as_deref().unwrap_or_default()).unwrap_or_default()
}

// Try the bad callback only once the wait has elapsed, so a premature
// continuation cannot be refused merely because it arrived too early.
fn validates_once(
    session: &mut ClientSession<'_>,
    callback: &InteractCallback,
    delivery: &Delivery,
    at: u64,
    observe: Observe,
) -> bool {
    let mut altered = callback.clone();
    let first = if altered.hash.starts_with('A') {
        "B"
    } else {
        "A"
    };
    altered.hash.replace_range(..1, first);
    matches!(
        (observe.trial_result)(Trial::Altered, delivery.altered(session, &altered, at)),
        Err(ClientError::Interaction(_))
    ) && matches!(
        (observe.trial_result)(
            Trial::WithoutCallback,
            session.continue_grant(at).map(|_| ())
        ),
        Err(ClientError::Usage(_))
    ) && (observe.trial_result)(Trial::Genuine, delivery.accept(session, at)).is_ok()
        && matches!(
            (observe.trial_result)(Trial::Replay, delivery.accept(session, at)),
            Err(ClientError::Interaction(_))
        )
}

#[cfg(test)]
mod tests;
