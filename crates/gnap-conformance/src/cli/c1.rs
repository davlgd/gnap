//! Exercise the two SDK roles through serialized HTTP messages in memory.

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
    user::SubjectResponse,
};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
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

const TOKEN: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.2.1";
const DENIAL: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-3.6";

/// Run local Web redirection checks with synthetic approval and denial.
/// `started` timestamps the report. The exchanges use a virtual clock,
/// isolated in-memory grants and fresh proof and assertion keys.
#[must_use]
pub fn c1(started: u64) -> Report {
    let keys = Ps256Signer::generate(KEY_BITS, "client").and_then(|client| {
        Ps256Signer::generate(KEY_BITS, "issuer").map(|issuer| (client, issuer))
    });
    run_cases(started, keys.as_ref().ok(), UNCHANGED)
}

// Private observation points for negative controls. Requests are inspected
// only after the AS handles them, preserving the real signatures and grants.
#[derive(Clone, Copy)]
struct Observe {
    sent: fn(&mut HttpRequest, &Cell<usize>),
    reply: fn(&mut HttpResponse),
    offer: fn(Result<Step, ClientError>) -> Result<Step, ClientError>,
    callback: fn(String) -> String,
    rejection: ObserveRejection,
}

type ObserveRejection = fn(Trial, Result<(), ClientError>) -> Result<(), ClientError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trial {
    Altered,
    Replay,
}

const UNCHANGED: Observe = Observe {
    sent: |_, _| {},
    reply: |_| {},
    offer: std::convert::identity,
    callback: std::convert::identity,
    rejection: |_, result| result,
};

fn run_cases(started: u64, keys: Option<&(Ps256Signer, Ps256Signer)>, observe: Observe) -> Report {
    let mut findings = Vec::new();
    for allow in [true, false] {
        let mut case = Case::default();
        if let Some((client, issuer)) = keys {
            let _ = case.run(client, issuer, allow, observe);
        }
        case.report(allow, &mut findings);
    }
    let mut report = Report::new("c1", "local-sdk-in-memory", started, findings);
    report.scope = "Selected local SDK checks with simulated consent and a single public JWK. \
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
            fn report(&self, allow: bool, out: &mut Vec<Finding>) {
                $(out.push(Finding {
                    id: if allow { concat!("c1-allow-", $id) } else { concat!("c1-deny-", $id) },
                    outcome: match self.$field {
                        Some(true) => Outcome::Passed,
                        Some(false) => Outcome::Failed,
                        None => Outcome::Inconclusive,
                    },
                    reference: checks!(@reference allow $(, $token, $denial)?),
                    detail: checks!(@detail allow, $yes $(, $no)?),
                });)+
            }
        }
    };
    (@reference $allow:ident) => { C1 };
    (@reference $allow:ident, $token:ident, $denial:ident) => { if $allow { $token } else { $denial } };
    (@detail $allow:ident, $yes:literal, $no:literal) => { if $allow { $yes } else { $no } };
    (@detail $allow:ident, $both:literal) => { $both };
}

checks! {
    client_start => "client-start", "Request redirect alone and accept the offer when valid.";
    as_start => "as-start", "Offer a redirect usable at the first allowed continuation without releasing identity or access.";
    client_finish => "client-finish", "Request redirect finish and continue once with the returned reference.";
    as_finish => "as-finish", "Send the callback to the exact requested URI.";
    client_hash => "client-sha256", "Reject an altered hash and accept the SHA-256 callback once.";
    as_hash => "as-sha256", "Bind both nonces, the reference and the grant endpoint with SHA-256.";
    client_proof => "client-httpsig", "Send the string proof httpsig and signed POST requests.";
    as_proof => "as-httpsig", "Accept both HTTP proofs and remember their nonces.";
    client_key => "client-jwk", "Present the client's single public JWK with alg PS256.";
    as_key => "as-jwk", "Import the presented JWK as the client's PS256 key.";
    client_algorithm => "client-ps256", "Produce verifiable PS256 signatures on both requests.";
    as_algorithm => "as-ps256", "Verify both signatures with the presented PS256 key.";
    client_subject => "client-opaque", "Request and recognize the expected opaque identifier at this AS.",
        "Request opaque but retain no identifier on denial.";
    as_subject => "as-opaque", "Release the expected opaque identifier.", "Withhold subject identifiers on denial.";
    client_assertion => "client-id-token", "Request id_token and verify the identity with pinned trust and the session nonce.",
        "Request id_token but retain no assertion on denial.";
    as_assertion => "as-id-token", "Issue one valid ID Token for this subject, client and interaction.",
        "Withhold assertions on denial.";
    client_decision => "client-decision", "Accept one unexpired read token with a known signing key.",
        "Recognize user_denied and retain no access token." => TOKEN, DENIAL;
    as_decision => "as-decision", "Return HTTP 200 with a read token after consent.",
        "Return HTTP 400 with user_denied and no access or identity." => TOKEN, DENIAL;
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
                issuer: ISSUER,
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
    server: AuthorizationServer<Consent<'a>, PresentedKey, MemoryStorage, OsNonces>,
    now: &'a Cell<u64>,
    messages: RefCell<Vec<(HttpRequest, HttpResponse)>>,
    observe: Observe,
    verified: Rc<Cell<usize>>,
}

fn interaction_handle(interact: &gnap_types::interact::InteractResponse) -> Option<&str> {
    interact
        .redirect
        .as_deref()?
        .strip_prefix(INTERACTION)?
        .strip_prefix('/')
}

impl Local<'_> {
    fn offer(&self) -> Option<GrantResponse> {
        let messages = self.messages.borrow();
        let (_, reply) = messages.first()?;
        if reply.status != 200 || !reply.has_json_content_type() || !reply.has_no_store() {
            return None;
        }
        let offer: GrantResponse = serde_json::from_slice(&reply.body).ok()?;
        let interact = offer.interact.as_ref()?;
        let continuation = offer.r#continue.as_ref()?;
        let handle = interaction_handle(interact)?;
        let snapshot = self
            .server
            .storage()
            .lookup(GrantSelector::Interaction(handle))
            .ok()??;
        let record = snapshot.aggregate.record;
        (offer.error.is_none()
            && offer.access_token.is_none()
            && offer.subject.is_none()
            && interact.app.is_none()
            && interact.user_code.is_none()
            && interact.user_code_uri.is_none()
            && interact
                .finish
                .as_deref()
                .is_some_and(|nonce| !nonce.is_empty())
            && continuation.uri == CONTINUATION
            && record.continuation_token.as_deref()
                == Some(continuation.access_token.value.as_str())
            && START.checked_add(continuation.effective_wait()).is_some()
            && interact
                .expires_in
                .is_none_or(|ttl| ttl > continuation.effective_wait()))
        .then_some(offer)
    }
}

impl HttpTransport for Local<'_> {
    type Error = std::convert::Infallible;

    fn send(&self, mut request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let mut response = self.server.handle(&request, self.now.get());
        (self.observe.sent)(&mut request, &self.verified);
        (self.observe.reply)(&mut response);
        self.messages.borrow_mut().push((request, response.clone()));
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
    ) -> Option<()> {
        let now = Cell::new(START);
        let owner = fresh_nonce().ok()?;
        let nonce = fresh_nonce().ok()?;
        let audience = signer.thumbprint();
        let verified = Rc::new(Cell::new(0));
        let consent = Consent {
            allow,
            issuer,
            owner: &owner,
            audience: &audience,
            now: &now,
        };
        let local = Local {
            server: AuthorizationServer::new(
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
            ),
            now: &now,
            messages: RefCell::default(),
            observe,
            verified,
        };
        let mut session = Session::new(&local, signer, GRANT).supporting(&["redirect"]);
        let jwk = signer.public_jwk().ok()?;
        let request = serde_json::from_value(json!({
            "client": {"key": {"proof": "httpsig", "jwk": jwk}},
            "access_token": {"access": [RIGHT]},
            "subject": {"sub_id_formats": ["opaque"], "assertion_formats": ["id_token"]},
            "interact": {"start": ["redirect"], "finish": {
                "method": "redirect", "uri": CALLBACK, "nonce": nonce, "hash_method": "sha-256"
            }}
        }))
        .ok()?;
        let pending = (observe.offer)(session.start(&request, START));
        let sent = {
            let messages = local.messages.borrow();
            let (initial, _) = messages.first()?;
            body(initial)
        };
        self.client_start = Some(sent["interact"]["start"] == json!(["redirect"]));
        self.client_key = Some(
            sent["client"]["key"]["jwk"].as_object() == Some(&jwk)
                && jwk.get("alg").is_some_and(|alg| alg == "PS256"),
        );
        self.as_key = Some(local.verified.get() == 1);
        let (reply, result) = self.redirect(&local, &mut session, &pending, &sent)?;
        let at = now.get();
        let trust = Trust {
            as_endpoint: GRANT,
            issuer: ISSUER,
            key: &issuer.verifier(),
            max_age: LIFETIME,
            clock_skew: 0,
        };
        let outcome = Final {
            session: &session,
            reply: &reply,
            result,
            owner: &owner,
            at,
        };
        if allow {
            self.approval(&outcome, &trust, &audience, &nonce);
        } else {
            self.denial(&outcome);
        }
        self.client_subject =
            Some(self.client_subject? && sent["subject"]["sub_id_formats"] == json!(["opaque"]));
        self.client_assertion = Some(
            self.client_assertion? && sent["subject"]["assertion_formats"] == json!(["id_token"]),
        );
        Some(())
    }

    fn redirect(
        &mut self,
        local: &Local<'_>,
        session: &mut ClientSession<'_>,
        pending: &Result<Step, ClientError>,
        sent: &Value,
    ) -> Option<(HttpResponse, Result<Step, ClientError>)> {
        self.as_start = Some(false);
        let offer = local.offer()?;
        self.as_start = Some(true);
        // Judge the server from the wire, even if a client regression makes
        // the session reject or change a valid offer.
        if !matches!(pending, Ok(Step::Pending(response)) if **response == offer)
            || session.continuation() != offer.r#continue.as_ref()
            || session.subject().is_some()
            || session.usable_tokens(START).is_some()
        {
            self.client_start = Some(false);
            return None;
        }
        let interact = offer.interact?;
        let handle = interaction_handle(&interact)?;
        let continuation = offer.r#continue?;
        let at = START.checked_add(continuation.effective_wait())?;
        local.now.set(at);
        self.as_finish = Some(false);
        let Finish::Redirect { uri } = local.server.complete_interaction(handle, at).ok()? else {
            return None;
        };
        let uri = (local.observe.callback)(uri);
        let callback = InteractCallback::from_redirect(&uri).ok()?;
        let finish = &sent["interact"]["finish"];
        self.as_finish = Some(uri.split_once('?')?.0 == CALLBACK && finish["uri"] == CALLBACK);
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
        if !validates_once(session, &callback, &uri, at, local.observe)
            || local.messages.borrow().len() != 1
        {
            return None;
        }
        self.client_hash = Some(finish["hash_method"] == "sha-256");
        let result = session.continue_grant(at);
        let messages = local.messages.borrow();
        self.client_finish = Some(false);
        let [(first, _), (second, reply)] = messages.as_slice() else {
            return None;
        };
        self.client_finish = Some(
            finish["method"] == "redirect"
                && first.url == GRANT
                && second.url == continuation.uri
                && body(second)["interact_ref"] == callback.interact_ref,
        );
        self.client_proof = Some(
            sent["client"]["key"]["proof"] == "httpsig"
                && [first, second].iter().all(|req| {
                    req.method == "POST"
                        && req.header_value("Signature").is_some()
                        && req.header_value("Signature-Input").is_some()
                }),
        );
        self.as_proof =
            Some(local.verified.get() == 2 && local.server.storage().remembered_nonces() == Ok(2));
        self.as_algorithm = Some(self.as_key == Some(true) && local.verified.get() == 2);
        self.client_algorithm = Some(
            self.client_key == Some(true)
                && valid_signatures(first, second, &sent["client"]["key"]["jwk"], at),
        );

        Some((reply.clone(), result))
    }

    fn approval(&mut self, outcome: &Final<'_>, trust: &Trust<'_>, audience: &str, nonce: &str) {
        let Final {
            session,
            reply,
            result,
            owner,
            at,
        } = outcome;
        let response = serde_json::from_slice::<Value>(&reply.body).unwrap_or_default();
        self.as_decision = Some(
            reply.status == 200
                && response.get("error").is_none()
                && response.get("continue").is_none()
                && response["access_token"]["access"] == json!([RIGHT])
                && response["access_token"]["value"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty()),
        );
        self.client_decision = Some(
            matches!(result, Ok(Step::Approved(_)))
                && session.signer_for(None).is_ok()
                && matches!(session.usable_tokens(*at).as_deref(), Some([token])
                if token.access.as_deref() == Some(&[AccessItem::Reference(RIGHT.into())])),
        );
        self.as_subject =
            Some(response["subject"]["sub_ids"] == json!([{"format":"opaque", "id":owner}]));
        self.as_assertion = Some(
            serde_json::from_value::<SubjectResponse>(response["subject"].clone()).is_ok_and(|s| {
                trust
                    .verify_subject(&s, GRANT, audience, nonce, *at)
                    .is_ok_and(|id| id.subject() == *owner)
            }),
        );
        self.client_subject = Some(session.subject().is_some_and(|subject| {
            let Some([id]) = subject.subject.sub_ids.as_deref() else {
                return false;
            };
            subject.as_endpoint == GRANT
                && id.format == "opaque"
                && id.value.get("id").is_some_and(|value| value == *owner)
        }));
        self.client_assertion = Some(session.verify_subject(trust, *at).is_ok_and(|v| {
            v.as_endpoint == GRANT
                && v.identity.issuer() == ISSUER
                && v.identity.subject() == *owner
        }));
    }

    fn denial(&mut self, outcome: &Final<'_>) {
        let Final {
            session,
            reply,
            result,
            at,
            ..
        } = outcome;
        let response = serde_json::from_slice::<Value>(&reply.body).unwrap_or_default();
        self.as_decision = Some(
            reply.status == 400
                && serde_json::from_value::<gnap_types::GnapError>(response["error"].clone())
                    .is_ok_and(|e| e.code == ErrorCode::UserDenied)
                && response.get("access_token").is_none()
                && response.get("subject").is_none()
                && response.get("continue").is_none(),
        );
        self.client_decision = Some(
            matches!(result, Err(ClientError::Server(e)) if e.code == ErrorCode::UserDenied)
                && session.usable_tokens(*at).is_none()
                && session.continuation().is_none(),
        );
        let withheld = |field: &str| {
            response.is_object()
                && response
                    .get("subject")
                    .is_none_or(|subject| subject.is_object() && subject.get(field).is_none())
        };
        self.as_subject = Some(withheld("sub_ids"));
        self.as_assertion = Some(withheld("assertions"));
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

type ClientSession<'a> = Session<&'a Local<'a>, &'a Ps256Signer>;

struct Final<'a> {
    session: &'a ClientSession<'a>,
    reply: &'a HttpResponse,
    result: Result<Step, ClientError>,
    owner: &'a str,
    at: u64,
}

// An AS verification counter alone cannot establish what the client sent.
// Recheck the two recorded requests with a separate nonce history.
fn valid_signatures(first: &HttpRequest, second: &HttpRequest, jwk: &Value, at: u64) -> bool {
    let Some(key) = jwk
        .as_object()
        .and_then(|jwk| Ps256Verifier::from_public_jwk(jwk).ok())
    else {
        return false;
    };
    let seen = RefCell::new(HashSet::new());
    [(first, START), (second, at)]
        .into_iter()
        .all(|(req, now)| {
            verify_request(
                &SignedRequest {
                    method: &req.method,
                    target_uri: &req.url,
                    headers: &req.headers,
                    body: req.body.as_deref(),
                },
                &key,
                &Expectations {
                    now,
                    max_clock_skew: 0,
                    key_id: key.expected_key_id(),
                },
                &|nonce: &str, _: u64| seen.borrow_mut().insert(nonce.to_owned()),
            )
            .is_ok()
        })
}

fn body(request: &HttpRequest) -> Value {
    serde_json::from_slice(request.body.as_deref().unwrap_or_default()).unwrap_or_default()
}

// Try the bad callback only once the wait has elapsed, so a premature
// continuation cannot be refused merely because it arrived too early.
fn validates_once(
    session: &mut ClientSession<'_>,
    callback: &InteractCallback,
    uri: &str,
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
        (observe.rejection)(Trial::Altered, session.accept_callback(&altered, at)),
        Err(ClientError::Interaction(_))
    ) && matches!(session.continue_grant(at), Err(ClientError::Usage(_)))
        && session.accept_redirect(uri, at).is_ok()
        && matches!(
            (observe.rejection)(Trial::Replay, session.accept_redirect(uri, at)),
            Err(ClientError::Interaction(_))
        )
}

#[cfg(test)]
mod tests;
