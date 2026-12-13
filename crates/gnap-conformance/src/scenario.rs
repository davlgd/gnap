//! The command line's `lifecycle` scenario: one grant, from request to
//! revocation, with a key the scenario generates and the proof method it is
//! told to use.
//!
//! The scenario sends only what its plan names and what the responses it
//! accepted point to, through an [`Admission`] that the transport enforces.
//! It never follows an interaction link: it shows the link to the operator
//! and polls. Each step reports what it observed; a step the server or its
//! policy declined, such as an unknown client or a missing management API,
//! is a limit of the scenario, not a deviation from the RFC.

use crate::cli::{Finding, Outcome, Profile, Report};
use gnap_client::{
    ClientError, HttpRequest, HttpTransport, Session, Step, sign_jose_request, sign_request,
};
use gnap_crypto::jws::JwsMethod;
use gnap_crypto::{Ed25519Signer, Es256Signer, JwkSigner, Ps256Signer, Rs256Signer};
use gnap_registry::ErrorCode;
use gnap_types::access::AccessItem;
use gnap_types::token::{AccessToken, TokenValue};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

/// Most access entries a plan carries.
pub const MAX_ACCESS: usize = 8;
/// Longest access entry, in bytes.
pub const MAX_ACCESS_BYTES: usize = 512;
/// Longest wait for an operator's interaction, in seconds.
pub const MAX_WAIT: u64 = 600;
/// Longest wait for a second at which a resource read signs a fresh proof:
/// a wall clock set back further leaves the read inconclusive.
pub const FRESH_PROOF_WAIT: u64 = 5;
/// Maximum extra seconds to let a backward wall-clock step catch up for a poll.
const POLL_CLOCK_TOLERANCE: u64 = 5;
/// Resolution of the default whole-second monotonic clock.
const CLOCK_GRANULARITY: Duration = Duration::from_secs(1);
/// Scheduling slack at the end of the polling window, never per poll.
const POLL_WAKE_SLACK: Duration = Duration::from_millis(50);
/// Longest wait before cleanup's first request, in seconds: cleanup takes
/// at most this wait, then the network budget of `Limits::CLEANUP`.
pub const CLEANUP_WAIT: u64 = 10;

/// The proof method the scenario's key declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// HTTP message signatures.
    Httpsig,
    /// An attached or detached JWS.
    Jose(JwsMethod),
}

/// The algorithm of the scenario's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// RSASSA-PSS with SHA-256, for `httpsig`.
    Ps256,
    /// RSASSA-PKCS1-v1_5 with SHA-256, for JOSE.
    Rs256,
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// Ed25519.
    EdDsa,
}

/// What a `lifecycle` run does.
///
/// [`Plan::new`] validates the method, the algorithm, the access entries,
/// and the wait before any network work. It doesn't validate the endpoint
/// or the resource URL: the caller's transport and admissions do, as the
/// command line's do with [`crate::net::endpoint`]. The fields stay public,
/// so a plan changed after `new` is the caller's to check.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The grant endpoint.
    pub endpoint: String,
    /// The proof method of the generated key.
    pub proof: Proof,
    /// The algorithm of the generated key.
    pub alg: Alg,
    /// The rights the grant requests, one to eight.
    pub access: Vec<AccessItem>,
    /// A resource to read with the token, before and after revocation.
    pub resource: Option<String>,
    /// Whether to change the token's key, when the AS announces it.
    pub rotate_key: bool,
    /// The longest wait for the interaction, in seconds.
    pub wait: u64,
}

impl Plan {
    /// A plan, or the reason it is refused; nothing in the reason repeats
    /// the input.
    ///
    /// # Errors
    ///
    /// Fails for an unknown method or algorithm, a pair that the method
    /// doesn't take, too many or too long access entries, an entry that
    /// isn't a GNAP access entry, or a wait beyond [`MAX_WAIT`].
    pub fn new(
        endpoint: &str,
        proof: &str,
        alg: &str,
        access: &[String],
        resource: Option<&str>,
        rotate_key: bool,
        wait: u64,
    ) -> Result<Self, &'static str> {
        let proof = match proof {
            "httpsig" => Proof::Httpsig,
            "jws" => Proof::Jose(JwsMethod::Jws),
            "jwsd" => Proof::Jose(JwsMethod::Jwsd),
            _ => return Err("the proof method is httpsig, jws, or jwsd"),
        };
        let alg = match alg {
            "PS256" => Alg::Ps256,
            "RS256" => Alg::Rs256,
            "ES256" => Alg::Es256,
            "EdDSA" => Alg::EdDsa,
            _ => return Err("the algorithm is PS256, RS256, ES256, or EdDSA"),
        };
        match (proof, alg) {
            (Proof::Httpsig, Alg::Rs256) => return Err("httpsig takes PS256, ES256, or EdDSA"),
            (Proof::Jose(_), Alg::Ps256) => return Err("jws and jwsd take RS256, ES256, or EdDSA"),
            _ => {}
        }
        if access.is_empty() || access.len() > MAX_ACCESS {
            return Err("give one to eight --access entries");
        }
        let access = access
            .iter()
            .map(|entry| {
                if entry.len() > MAX_ACCESS_BYTES {
                    return Err("an access entry is too long");
                }
                // RFC 8259 §2 — JSON whitespace may come before an object.
                if entry
                    .trim_start_matches([' ', '\t', '\n', '\r'])
                    .starts_with('{')
                {
                    // Read whole, so that serde refuses a known member given
                    // twice, such as `type`.
                    serde_json::from_str(entry)
                        .map_err(|_| "an access object isn't a GNAP access entry")
                } else {
                    // A reference, kept byte for byte.
                    serde_json::from_value(json!(entry))
                        .map_err(|_| "an access entry isn't a GNAP access entry")
                }
            })
            .collect::<Result<Vec<AccessItem>, _>>()?;
        if wait > MAX_WAIT {
            return Err("the wait is at most 600 seconds");
        }
        Ok(Self {
            endpoint: endpoint.to_owned(),
            proof,
            alg,
            access,
            resource: resource.map(ToOwned::to_owned),
            rotate_key,
            wait,
        })
    }
}

/// The scenario's time: the clock it signs with, and the waits it makes.
pub trait Clock {
    /// The current time, in seconds since the Unix epoch.
    fn now(&self) -> u64;
    /// Waits until `at`, and returns `false` if the operator interrupted.
    fn sleep_until(&self, at: u64) -> bool;
    /// Waits for a polling or resource delay in seconds. Return false on interruption.
    /// The default targets a whole Unix second, which can wake early.
    /// Override this with an interruptible monotonic timer for full delays.
    fn sleep_for(&self, seconds: u64) -> bool {
        self.sleep_until(self.now().saturating_add(seconds))
    }
    /// Whether differences between [`Self::elapsed_duration`] readings can
    /// measure full waits and token lifetimes across second boundaries.
    /// Leave this false for readings truncated to seconds. Polling then
    /// requests the full delay after notification and cleanup discounts one
    /// second of uncertain elapsed time. With whole-second readings, also
    /// override [`Self::sleep_for`] with a full relative wait. Polling can't
    /// detect a fractional early wake on that clock. The CLI uses precise
    /// readings and interruptible monotonic timers.
    fn precise_elapsed_time(&self) -> bool {
        false
    }
    /// Waits for the remaining part of a polling delay. Returns false on
    /// interruption. The default rounds up to whole seconds and calls
    /// [`Self::sleep_for`]. Override it with a monotonic timer to fit a
    /// fractional wait into a tight polling window.
    fn sleep_duration(&self, delay: Duration) -> bool {
        let seconds = delay
            .as_secs()
            .saturating_add(u64::from(delay.subsec_nanos() != 0));
        self.sleep_for(seconds)
    }
    /// Whether the operator interrupted.
    fn interrupted(&self) -> bool;
    /// Waits until `at` even after an interruption. Cleanup can correct
    /// an early wake on a second boundary only within its remaining budget.
    fn pause(&self, at: u64);
    /// Seconds elapsed since an origin of the clock's choosing, which a
    /// change of the wall clock doesn't move: deadlines use it.
    fn elapsed(&self) -> u64;
    /// Monotonic time since the same origin as [`Self::elapsed`]. If your
    /// clock measures fractions of a second, override this and return true
    /// from [`Self::precise_elapsed_time`] to use that precision for polling
    /// and cleanup. Otherwise cleanup can skip a grant DELETE when it
    /// cannot confirm the wait within its budget.
    fn elapsed_duration(&self) -> Duration {
        Duration::from_secs(self.elapsed())
    }
}

/// What the scenario may add to the requests its transport sends.
pub trait Admission {
    /// Admits `method` to a URI a response supplied; `false` if the
    /// scenario's profile doesn't let it go there.
    fn admit(&self, method: &'static str, url: &str) -> bool;
    /// Moves to the reserved cleanup budget.
    fn clean_up(&self);
}

type Key = Arc<dyn JwkSigner + Send + Sync>;

fn generate(alg: Alg, kid: &str) -> Result<Key, gnap_crypto::ProofError> {
    Ok(match alg {
        Alg::Ps256 => Arc::new(Ps256Signer::generate(2048, kid)?),
        Alg::Rs256 => Arc::new(Rs256Signer::generate(2048, kid)?),
        Alg::Es256 => Arc::new(Es256Signer::generate(kid)?),
        Alg::EdDsa => Arc::new(Ed25519Signer::generate(kid)?),
    })
}

const fn method_name(proof: Proof) -> &'static str {
    match proof {
        Proof::Httpsig => "httpsig",
        Proof::Jose(method) => method.name(),
    }
}

const fn alg_name(alg: Alg) -> &'static str {
    match alg {
        Alg::Ps256 => "PS256",
        Alg::Rs256 => "RS256",
        Alg::Es256 => "ES256",
        Alg::EdDsa => "EdDSA",
    }
}

impl Plan {
    /// What the report says the scenario was asked to run.
    #[must_use]
    pub const fn profile(&self) -> Profile {
        Profile {
            proof: method_name(self.proof),
            alg: alg_name(self.alg),
            access: self.access.len(),
            resource: self.resource.is_some(),
            rotate_key: self.rotate_key,
            wait: self.wait,
        }
    }
}

/// The scenario's steps, in order: a step it didn't reach is reported as
/// skipped, so that every run lists the same checks.
const STEPS: [&str; 8] = [
    "grant-request",
    "token-issued",
    "resource-access",
    "token-rotation",
    "key-rotation",
    "resource-access-before-revocation",
    "token-revocation",
    "revoked-token-refused",
];

const RFC: &str = "https://www.rfc-editor.org/rfc/rfc9635.html";
const GRANT: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-2";
const CONTINUATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-5";
const ROTATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-6.1";
const KEY_ROTATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-6.1.1";
const REVOCATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-6.2";
const GRANT_REVOCATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-5.4";
const PRESENTATION: &str = "https://www.rfc-editor.org/rfc/rfc9635.html#section-7.2";

/// Reports each step the scenario didn't reach as skipped, so that every run
/// lists the same checks.
fn skip_unreached(findings: &mut Vec<Finding>) {
    for id in STEPS {
        if findings.iter().all(|finding| finding.id != id) {
            findings.push(finding(
                id,
                Outcome::Skipped,
                RFC,
                "The scenario ended before this step, as an earlier finding explains.",
            ));
        }
    }
}

const fn finding(
    id: &'static str,
    outcome: Outcome,
    reference: &'static str,
    detail: &'static str,
) -> Finding {
    Finding {
        id,
        outcome,
        reference,
        detail,
    }
}

/// The outcome of a client operation the AS may decline: its refusal is a
/// limit of the scenario, a response the client must refuse is a deviation.
const fn judged(result: &Result<impl Sized, ClientError>) -> Outcome {
    match result {
        Ok(_) => Outcome::Passed,
        Err(ClientError::Protocol(_) | ClientError::Parse(_)) => Outcome::Failed,
        Err(_) => Outcome::Inconclusive,
    }
}

const NO_PRESENTATION_KEY: &str = "The client couldn't establish a presentation key for this token. The scenario sent no resource request for this check.";

const UNCERTAIN_ROTATION: &str = "The scenario couldn't confirm rotation. A replacement token may remain active even if the previous token expires. Check its status at the AS.";

const MAX_LINK_BYTES: usize = 2048;

/// An interaction link fit to show an operator: HTTPS, or HTTP loopback in
/// a local run. Check the original bytes the terminal will display before
/// the URL parser can normalize spaces or encode invisible characters.
fn showable(link: &str, local: bool) -> bool {
    if link.len() > MAX_LINK_BYTES || !link.bytes().all(|byte| byte.is_ascii_graphic()) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(link) else {
        return false;
    };
    let loopback = local && url.scheme() == "http" && crate::net::loopback(&url);
    url.username().is_empty() && url.password().is_none() && (url.scheme() == "https" || loopback)
}

/// Subtracting two truncated readings can miss almost a second either way.
fn clock_uncertainty(clock: &dyn Clock) -> Duration {
    if clock.precise_elapsed_time() {
        Duration::ZERO
    } else {
        CLOCK_GRANULARITY
    }
}

/// Cleanup needs a lower bound before declaring expiry or sending a DELETE.
fn cleanup_elapsed(clock: &dyn Clock, since: Duration) -> Duration {
    clock
        .elapsed_duration()
        .saturating_sub(since)
        .saturating_sub(clock_uncertainty(clock))
}

/// Session validity starts at the request. Cleanup must also account
/// for the full advertised lifetime measured from response receipt.
#[derive(Clone, Copy)]
struct Lifetime {
    session_deadline: u64,
    sent: Duration,
    received: Duration,
    ttl: Duration,
}

#[derive(Clone)]
struct Held {
    value: TokenValue,
    key: Option<Key>,
    management: Option<String>,
    lifetime: Option<Lifetime>,
}

impl Held {
    fn presentable(&self, clock: &dyn Clock) -> bool {
        self.lifetime.is_none_or(|life| {
            clock.now() < life.session_deadline
                && clock.elapsed_duration().saturating_sub(life.sent) < life.ttl
        })
    }

    fn lifetime_elapsed(&self, clock: &dyn Clock) -> bool {
        self.lifetime
            .is_some_and(|life| cleanup_elapsed(clock, life.received) >= life.ttl)
    }
}

/// Keep the last link and the one warning independent across all polls.
#[derive(Default)]
struct InteractionNotices {
    last_link: Option<String>,
    warned: bool,
}

impl InteractionNotices {
    fn show(
        &mut self,
        response: &gnap_types::message::GrantResponse,
        local: bool,
        notify: &dyn Fn(&str),
    ) {
        let Some(interact) = &response.interact else {
            return;
        };
        let link = interact
            .redirect
            .as_deref()
            .filter(|link| showable(link, local));
        match link {
            Some(link) if self.last_link.as_deref() != Some(link) => {
                notify(&format!(
                    "Open this link to approve the scenario's request, then wait: {link}"
                ));
                self.last_link = Some(link.to_owned());
            }
            None if !self.warned => {
                notify(
                    "The AS asked for an interaction this scenario can't show. Polling continues.",
                );
                self.warned = true;
            }
            _ => {}
        }
    }
}

const UNMANAGED: &str = "The token has no management API. The scenario sent no token DELETE. The token may remain active.";

enum TokenCleanup {
    OutsideProfile,
    RepeatedSecond,
    Attempt(Outcome),
}

impl TokenCleanup {
    const fn finding(self, expired: bool) -> Finding {
        let outcome = match self {
            Self::Attempt(outcome) => outcome,
            _ => Outcome::Inconclusive,
        };
        let detail = match (self, expired) {
            (Self::OutsideProfile, true) => {
                "The management URI is outside the scenario's profile. The last token accepted by the client has expired."
            }
            (Self::OutsideProfile, false) => {
                "The management URI is outside the scenario's profile. The token may remain active."
            }
            (Self::RepeatedSecond, true) => {
                "The clock rollback prevented a fresh proof. The last token accepted by the client has expired."
            }
            (Self::RepeatedSecond, false) => {
                "The clock rollback prevented a fresh proof. The token may remain active."
            }
            (Self::Attempt(Outcome::Passed), _) => {
                "The AS confirmed token revocation with HTTP 204."
            }
            (Self::Attempt(_), true) => {
                "The scenario couldn't confirm token revocation. The last token accepted by the client has expired."
            }
            (Self::Attempt(_), false) => {
                "The scenario couldn't confirm token revocation. The token may remain active."
            }
        };
        finding("token-cleanup", outcome, REVOCATION, detail)
    }
}

const READ_INTERRUPTED: &str =
    "The operator interrupted the scenario before sending this resource request.";

/// What a resource read observed.
enum Read {
    NotRequested,
    NoPresentationKey,
    Interrupted,
    Unavailable,
    Expired,
    LateAcceptance,
    Status(u16),
}

/// A policy may refuse the next poll but allow cleanup at the same URI.
#[derive(Default)]
struct Refused {
    post: bool,
    delete: bool,
}

/// The state the scenario keeps besides the session.
struct Run<'a, T: HttpTransport> {
    session: Session<&'a T, Key>,
    plan: &'a Plan,
    admission: &'a dyn Admission,
    /// A poll or rotation can replace the current destinations.
    continuation_refused: Refused,
    management_refused: Refused,
    clock: &'a dyn Clock,
    findings: Vec<Finding>,
    /// The token the scenario presents, and the key that presents it.
    token: Option<Held>,
    /// Wall time passed to the session for the request that obtained this offer.
    requested_at: u64,
    /// Monotonic time at receipt of the current continuation.
    continued_at: Duration,
    /// Whether the AS answered the grant request, so that it may hold state
    /// the scenario has to clean up.
    obtained: bool,
    current: Key,
    /// The second the last resource proof was signed at: the next one has
    /// to be later, so that it never repeats a proof's replay identity.
    last_read: std::cell::Cell<u64>,
    /// The second the scenario's own token revocation was signed at, which
    /// a retry at cleanup has to come after.
    last_revocation: std::cell::Cell<Option<u64>>,
}

impl<T: HttpTransport> Run<'_, T> {
    fn push(
        &mut self,
        id: &'static str,
        outcome: Outcome,
        reference: &'static str,
        detail: &'static str,
    ) {
        self.findings.push(finding(id, outcome, reference, detail));
    }

    fn seconds_since_receipt(&self) -> u64 {
        self.clock
            .elapsed_duration()
            .saturating_sub(self.continued_at)
            .as_secs()
    }

    fn cleanup_wait(&self, wait: u64) -> u64 {
        wait.saturating_sub(cleanup_elapsed(self.clock, self.continued_at).as_secs())
    }

    /// Time spent showing the interaction also counts toward the AS's wait.
    fn poll_delay(&self, wait: u64, deadline: Duration) -> Option<Duration> {
        let now = self.clock.elapsed_duration();
        let from = if self.clock.precise_elapsed_time() {
            self.continued_at
        } else {
            now
        };
        let ready = from.checked_add(Duration::from_secs(wait.max(1)))?;
        (now <= deadline && ready <= deadline).then(|| ready.saturating_sub(now))
    }

    /// Wait at least a second per poll. If the wall clock moved back
    /// before or during sleep, allow one bounded catch-up within the plan.
    fn poll_time(&mut self, wait: u64, deadline: Duration) -> Option<u64> {
        let delay = wait.max(1);
        let clock = self.clock;
        let Some(remaining) = self.poll_delay(wait, deadline) else {
            self.push(
                "interaction-outcome",
                Outcome::Inconclusive,
                CONTINUATION,
                "The next poll didn't fit in the remaining time, including any time spent showing the interaction. The scenario sent no poll for this offer.",
            );
            return None;
        };
        if !remaining.is_zero() && !clock.sleep_duration(remaining) {
            return None;
        }
        let mut now = clock.now();
        // Even with wait = 0, repeating the previous second can repeat
        // a JOSE proof when the continuation URI and token are unchanged.
        let earliest = u128::from(self.requested_at) + u128::from(delay);
        // An absolute-second timer can wake partway through the final
        // second of the relative wait. Cover that and any wall-clock gap
        // with one correction, only if it fits in the original window.
        let short = delay.saturating_sub(self.seconds_since_receipt());
        let gap = earliest
            .saturating_sub(u128::from(now))
            .max(u128::from(short));
        let allowance =
            POLL_CLOCK_TOLERANCE.min(deadline.saturating_sub(clock.elapsed_duration()).as_secs());
        if let Ok(seconds) = u64::try_from(gap)
            && (1..=allowance).contains(&seconds)
        {
            if !clock.sleep_for(seconds) {
                return None;
            }
            now = clock.now();
        }
        if clock.interrupted() {
            return None;
        }
        if clock.elapsed_duration() > deadline || self.seconds_since_receipt() < delay {
            self.push(
                "interaction-outcome",
                Outcome::Inconclusive,
                CONTINUATION,
                "The timer woke outside the polling window. The scenario sent no poll for this step.",
            );
            return None;
        }
        if u128::from(now) < earliest {
            self.push(
                "interaction-outcome",
                Outcome::Inconclusive,
                CONTINUATION,
                "The wall clock fell behind the continuation deadline. The scenario sent no poll for this step.",
            );
            return None;
        }
        Some(now)
    }

    /// Admits the exact continuation and management URIs the session holds.
    fn admit_held(&mut self) {
        let refusals = |uri: &str| Refused {
            post: !self.admission.admit("POST", uri),
            delete: !self.admission.admit("DELETE", uri),
        };
        self.continuation_refused = self
            .session
            .continuation()
            .map(|offer| refusals(&offer.uri))
            .unwrap_or_default();
        // The plan requests a single token.
        let management = self
            .token
            .as_ref()
            .and_then(|token| token.management.as_deref())
            .map(refusals)
            .unwrap_or_default();
        let outside_profile = self.continuation_refused.post
            || self.continuation_refused.delete
            || management.post
            || management.delete;
        self.management_refused = management;
        if outside_profile && self.findings.iter().all(|f| f.id != "destination-profile") {
            self.push(
                "destination-profile",
                Outcome::Inconclusive,
                CONTINUATION,
                "The AS named a continuation or management URI outside this scenario's \
                 profile: another origin, or a form the bounded transport refuses. This \
                 is a limit of the command line, not a deviation from the RFC.",
            );
        }
    }

    /// Only an explicit refusal settles the outcome of an admitted
    /// rotation whose answer we could not otherwise validate.
    const fn uncertain_rotation(&self, result: &Result<AccessToken, ClientError>) -> bool {
        !self.management_refused.post
            && matches!(
                result,
                Err(ClientError::Transport(_) | ClientError::Protocol(_) | ClientError::Parse(_))
            )
    }

    /// Revoke a token still held after the scenario's own attempt. Defer
    /// the lifetime assessment until the grant exchange has also finished.
    fn cleanup_token(&mut self) -> TokenCleanup {
        let retry_at = self.clock.now();
        if self.management_refused.delete {
            TokenCleanup::OutsideProfile
        } else if self.last_revocation.get().is_some_and(|at| retry_at <= at) {
            // Reusing the previous proof second could repeat its replay identity.
            TokenCleanup::RepeatedSecond
        } else {
            TokenCleanup::Attempt(judged(&self.session.revoke_token(None, retry_at)))
        }
    }

    fn report_token(&mut self, cleanup: Option<TokenCleanup>) {
        let Some(held) = &self.token else { return };
        let expired = held.lifetime_elapsed(self.clock);
        if let Some(result) = cleanup {
            self.findings.push(result.finding(expired));
        } else if held.management.is_none() {
            if self.last_revocation.get().is_some() {
                // Keep one finding in its original place in the report.
                if let Some(step) = self
                    .findings
                    .iter_mut()
                    .find(|f| f.id == "token-revocation")
                {
                    step.detail = if expired {
                        "The token has no management API. The scenario sent no token DELETE. The advertised lifetime has expired."
                    } else {
                        UNMANAGED
                    };
                }
            } else if !expired {
                self.push(
                    "token-cleanup",
                    Outcome::Inconclusive,
                    REVOCATION,
                    UNMANAGED,
                );
            }
        }
    }

    /// Remember even a token received after the presentation cutoff.
    /// Its management API can still be needed for cleanup.
    fn hold_token(&mut self, token: &AccessToken, at: u64, sent: Duration) {
        self.token = Some(Held {
            value: token.value.clone(),
            // The session has one requested token. Keep its presentation
            // decision with the key for the read after revocation, when
            // signer_for can no longer look up the token.
            key: self
                .session
                .signer_for(None)
                .ok()
                .map(|_| Arc::clone(&self.current)),
            management: token.manage.as_ref().map(|manage| manage.uri.clone()),
            lifetime: token.expires_in.map(|seconds| Lifetime {
                session_deadline: at.saturating_add(seconds),
                sent,
                received: self.clock.elapsed_duration(),
                ttl: Duration::from_secs(seconds),
            }),
        });
    }

    fn receive_grant(&mut self, step: &Result<Step, ClientError>, sent: Duration) {
        if let Ok(Step::Approved(answer)) = step
            && let Some(token) = answer.access_token.as_ref().and_then(|t| t.tokens.first())
        {
            self.hold_token(token, self.requested_at, sent);
        }
        self.admit_held();
    }

    /// Wait for a fresh proof second before reading the resource.
    fn present(&self, transport: &T, held: &Held, after: u64) -> Read {
        let Some(resource) = self.plan.resource.as_ref() else {
            return Read::NotRequested;
        };
        let Some(key) = &held.key else {
            return Read::NoPresentationKey;
        };
        let token = &held.value;
        let after = after.max(self.last_read.get());
        let fresh = after.saturating_add(1);
        if self.clock.interrupted() {
            return Read::Interrupted;
        }
        // A second wall-clock read inside an absolute wait could undo the cap.
        let delay = fresh.saturating_sub(self.clock.now());
        if delay > FRESH_PROOF_WAIT {
            return Read::Unavailable;
        }
        if !self.clock.sleep_for(delay) {
            return Read::Interrupted;
        }
        let now = self.clock.now();
        // A wall clock set back would repeat a second the resource saw, and
        // the wait may outlast the token.
        if now <= after {
            return Read::Unavailable;
        }
        if !held.presentable(self.clock) {
            return Read::Expired;
        }
        self.last_read.set(now);
        let request = HttpRequest::new("GET", resource.as_str());
        let signed = match self.plan.proof {
            Proof::Httpsig => sign_request(request, key.as_ref(), Some(token), now),
            Proof::Jose(method) => {
                sign_jose_request(request, method, key.as_ref(), Some(token), now)
            }
        };
        if self.clock.interrupted() {
            return Read::Interrupted;
        }
        let Ok(signed) = signed else {
            return Read::Unavailable;
        };
        if !held.presentable(self.clock) {
            return Read::Expired;
        }
        match transport.send(signed) {
            Err(_) => Read::Unavailable,
            Ok(response) if held.presentable(self.clock) => Read::Status(response.status),
            // Expiration can account for a refusal, but it can't explain a
            // successful read sent after the AS confirmed revocation.
            Ok(response) if (200..=299).contains(&response.status) => Read::LateAcceptance,
            Ok(_) => Read::Expired,
        }
    }

    /// Reads the resource with `token` and `key`, expecting it accepted, and
    /// records the finding; returns whether it was accepted.
    fn witness(&mut self, transport: &T, id: &'static str, held: &Held) -> bool {
        let read = self.present(transport, held, self.clock.now());
        let (outcome, detail) = match read {
            Read::NotRequested => (Outcome::Skipped, "The plan didn't request a resource read."),
            Read::NoPresentationKey => (Outcome::Inconclusive, NO_PRESENTATION_KEY),
            Read::Interrupted => (Outcome::Inconclusive, READ_INTERRUPTED),
            Read::Status(200..=299) => (
                Outcome::Passed,
                "The resource answered 2xx to a request signed with the token's presentation key.",
            ),
            Read::Status(_) => (
                Outcome::Inconclusive,
                "The resource didn't accept the token with a 2xx response.",
            ),
            Read::Unavailable => (
                Outcome::Inconclusive,
                "The scenario couldn't complete the resource exchange. Check the proof clock, signing and transport.",
            ),
            Read::Expired | Read::LateAcceptance => (
                Outcome::Inconclusive,
                "The scenario couldn't obtain a usable resource response within the token's presentation window.",
            ),
        };
        self.push(id, outcome, PRESENTATION, detail);
        outcome == Outcome::Passed
    }
}

/// RFC 9635 §9. Omission means false only in a usable discovery document.
fn rotation_support(transport: &impl HttpTransport, endpoint: &str, local: bool) -> Option<bool> {
    let response = transport
        .send(HttpRequest::new("OPTIONS", endpoint).header("Accept", "application/json"))
        .ok()?;
    if response.status != 200
        || !response.has_json_content_type()
        || response.body.len() > crate::net::Limits::DIAGNOSTIC.response_body
    {
        return None;
    }
    let metadata: gnap_types::message::AsDiscovery = serde_json::from_slice(&response.body).ok()?;
    if local {
        metadata.validate_for_local_development(endpoint).ok()?;
    } else {
        metadata.validate_for(endpoint).ok()?;
    }
    Some(metadata.key_rotation_supported.unwrap_or(false))
}

/// Runs the `lifecycle` scenario and reports what each step observed.
///
/// `transport` enforces `admission`; `notify` shows the operator what it
/// has to do, and never receives a credential.
#[allow(
    clippy::too_many_lines,
    reason = "The scenario reads as one sequence of steps, each with its finding"
)]
pub fn lifecycle<T: HttpTransport>(
    transport: &T,
    admission: &dyn Admission,
    clock: &dyn Clock,
    notify: &dyn Fn(&str),
    plan: &Plan,
    local: bool,
) -> Report {
    let started = clock.now();
    let kid = format!(
        "gnap-conformance-{}",
        gnap_crypto::httpsig::fresh_nonce().unwrap_or_default()
    );
    let Ok(key) = generate(plan.alg, &kid) else {
        let mut findings = vec![finding(
            "key-generation",
            Outcome::Inconclusive,
            RFC,
            "The scenario couldn't generate its key: the system's random source is unavailable.",
        )];
        skip_unreached(&mut findings);
        return Report::scenario(&plan.endpoint, started, plan.profile(), findings);
    };
    let mut run = Run {
        session: Session::new(transport, Arc::clone(&key), plan.endpoint.as_str()),
        plan,
        admission,
        continuation_refused: Refused::default(),
        management_refused: Refused::default(),
        clock,
        findings: Vec::new(),
        token: None,
        requested_at: started,
        continued_at: clock.elapsed_duration(),
        obtained: false,
        current: Arc::clone(&key),
        last_read: std::cell::Cell::new(0),
        last_revocation: std::cell::Cell::new(None),
    };

    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    let announces_rotation = if plan.rotate_key {
        let support = rotation_support(transport, &plan.endpoint, local);
        if support.is_none() {
            run.push(
                "key-rotation",
                Outcome::Inconclusive,
                KEY_ROTATION,
                "Discovery failed or returned unusable metadata. The scenario couldn't determine key rotation support.",
            );
        }
        support
    } else {
        None
    };

    // §2 — the grant request, offering a redirect start and no finish.
    let jwk = key.public_jwk().unwrap_or_default();
    let request = serde_json::from_value(json!({
        "client": {"key": {"proof": method_name(plan.proof), "jwk": jwk}},
        "access_token": {"access": plan.access},
        "interact": {"start": ["redirect"]}
    }));
    let Ok(request) = request else {
        run.push(
            "grant-request",
            Outcome::Inconclusive,
            GRANT,
            "The scenario couldn't build its grant request.",
        );
        return finish(run, transport, started);
    };
    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    run.requested_at = clock.now();
    let sent = clock.elapsed_duration();
    let result = run.session.start(&request, run.requested_at);
    run.continued_at = clock.elapsed_duration();
    run.obtained = result.is_ok();
    run.receive_grant(&result, sent);
    // §3.6 — an error with a continuation lets the scenario poll, but the
    // request itself wasn't granted.
    let (answered, detail) = match &result {
        Ok(Step::Approved(_)) => (Outcome::Passed, "The AS approved the grant request."),
        Ok(Step::Pending(response)) if response.r#continue.is_none() => (
            Outcome::Inconclusive,
            "The grant response contains no approval, continuation or GNAP error. Check the grant status at the AS.",
        ),
        Ok(Step::Pending(_)) => (Outcome::Passed, "The AS returned a pending grant."),
        Ok(Step::Recoverable(_)) => (
            Outcome::Inconclusive,
            "The AS returned a GNAP error with a continuation.",
        ),
        Err(ClientError::Server(_)) => (
            Outcome::Inconclusive,
            "The AS returned a GNAP error. Its policy may have declined the request.",
        ),
        Err(ClientError::Parse(_) | ClientError::Protocol(_)) => (
            Outcome::Failed,
            "The client rejected the grant response. Check the grant status at the AS.",
        ),
        Err(_) => (
            Outcome::Inconclusive,
            "The client couldn't complete the grant exchange. Check the grant status at the AS.",
        ),
    };
    run.push("grant-request", answered, GRANT, detail);
    let mut issued = false;
    let mut notices = InteractionNotices::default();
    let mut pending = None;
    let mut approved = match result {
        Ok(Step::Approved(response)) => {
            issued = response.access_token.is_some();
            true
        }
        Ok(Step::Pending(response)) => {
            pending = Some(response);
            false
        }
        Ok(Step::Recoverable(_)) => false,
        Err(_) => return finish(run, transport, started),
    };

    // §5.2 — poll until approved, denied, or out of time.
    let deadline = run
        .continued_at
        .saturating_add(Duration::from_secs(plan.wait))
        .saturating_add(POLL_WAKE_SLACK);
    while !approved {
        if run.continuation_refused.post {
            run.push(
                "interaction-outcome",
                Outcome::Inconclusive,
                CONTINUATION,
                "Polling this continuation is outside the scenario's profile. The scenario sent no poll for this offer.",
            );
            return finish(run, transport, started);
        }
        let Some(wait) = run
            .session
            .continuation()
            .map(gnap_types::message::Continue::effective_wait)
        else {
            run.push(
                "interaction-outcome",
                Outcome::Inconclusive,
                CONTINUATION,
                "The AS supplied no continuation for another request. The scenario couldn't determine the interaction outcome.",
            );
            return finish(run, transport, started);
        };
        // The first offer and replacements share the same checks. A
        // callback can take time, so poll_time rechecks before sleeping.
        if let Some(response) = pending.take()
            && run.poll_delay(wait, deadline).is_some()
            && !clock.interrupted()
        {
            notices.show(&response, local, notify);
        }
        let Some(requested_at) = run.poll_time(wait, deadline) else {
            return finish(run, transport, started);
        };
        let sent = clock.elapsed_duration();
        let polled = run.session.continue_grant(requested_at);
        if polled.is_ok() {
            run.requested_at = requested_at;
            run.continued_at = clock.elapsed_duration();
        }
        run.receive_grant(&polled, sent);
        match polled {
            Ok(Step::Approved(response)) => {
                issued = response.access_token.is_some();
                approved = true;
            }
            Ok(Step::Pending(response)) => pending = Some(response),
            Ok(Step::Recoverable(_)) => {
                // §3.6 — even if the scenario can poll again, the error
                // leaves the interaction's outcome inconclusive.
                if run.findings.iter().all(|f| f.id != "continuation-error") {
                    run.push(
                        "continuation-error",
                        Outcome::Inconclusive,
                        CONTINUATION,
                        "The AS answered a poll with a GNAP error and a new continuation.",
                    );
                }
            }
            Err(ClientError::Server(error)) if error.code == ErrorCode::UserDenied => {
                run.push(
                    "interaction-outcome",
                    Outcome::NotApplicable,
                    CONTINUATION,
                    "The resource owner denied the request (user_denied): a result of the \
                     scenario, not a deviation. The later steps don't apply.",
                );
                return finish(run, transport, started);
            }
            Err(ClientError::Server(_)) => {
                run.push(
                    "interaction-outcome",
                    Outcome::Inconclusive,
                    CONTINUATION,
                    "The AS answered the continuation with a GNAP error other than \
                     user_denied, which doesn't show how the interaction ended.",
                );
                return finish(run, transport, started);
            }
            Err(error) => {
                let outcome = judged(&Err::<(), _>(error));
                run.push(
                    "interaction-outcome",
                    outcome,
                    CONTINUATION,
                    "The continuation answer was refused by the client, or the exchange failed.",
                );
                return finish(run, transport, started);
            }
        }
    }
    let Some(held) = run.token.clone().filter(|token| token.presentable(clock)) else {
        if issued {
            run.push(
                "token-issued",
                Outcome::Inconclusive,
                GRANT,
                "The token reached the client's presentation deadline before the scenario could use it.",
            );
        } else {
            run.push(
                "token-issued",
                Outcome::Inconclusive,
                GRANT,
                "The AS approved the grant without the requested access token. The scenario couldn't check the token lifecycle.",
            );
        }
        return finish(run, transport, started);
    };
    run.push(
        "token-issued",
        Outcome::Passed,
        GRANT,
        "The approved grant carries an access token.",
    );

    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    // §7.2 — the resource accepts the token, proven with its key.
    run.witness(transport, "resource-access", &held);

    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    // §6.1 — the token's value changes; the rights don't.
    let at = clock.now();
    let sent = clock.elapsed_duration();
    let rotated = run.session.rotate_token(None, at);
    if let Ok(token) = &rotated {
        run.hold_token(token, at, sent);
    }
    run.push(
        "token-rotation",
        judged(&rotated),
        ROTATION,
        if rotated.is_ok() {
            "The AS rotated the token's value, with the same rights, through its management API."
        } else if run.uncertain_rotation(&rotated) {
            UNCERTAIN_ROTATION
        } else {
            "The scenario couldn't confirm token rotation through a management API."
        },
    );
    run.admit_held();

    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    // §6.1.1 — the token's key changes, when asked for.
    match announces_rotation {
        Some(false) => run.push(
            "key-rotation",
            Outcome::Skipped,
            KEY_ROTATION,
            "The AS doesn't announce key rotation in its discovery document.",
        ),
        Some(true) if run.token.as_ref().is_some_and(|token| token.key.is_none()) => run.push(
            "key-rotation",
            Outcome::Inconclusive,
            KEY_ROTATION,
            "The client couldn't establish a presentation key to change. The scenario sent no key rotation request.",
        ),
        Some(true) => {
            match generate(plan.alg, &format!("{kid}-next")) {
                Ok(replacement) => {
                    // Generating an RSA key takes long enough for an interrupt.
                    if run.clock.interrupted() {
                        return finish(run, transport, started);
                    }
                    let presented = serde_json::from_value(json!({
                        "proof": method_name(plan.proof),
                        "jwk": replacement.public_jwk().unwrap_or_default()
                    }));
                    let at = clock.now();
                    let sent = clock.elapsed_duration();
                    let changed = presented.map_or_else(
                        |_| Err(ClientError::Usage("the new key".into())),
                        |presented| {
                            run.session.rotate_key(
                                None,
                                Arc::clone(&replacement) as gnap_client::SharedSigner,
                                &presented,
                                at,
                            )
                        },
                    );
                    let adopted = changed.is_ok();
                    if let Ok(token) = &changed {
                        run.current = replacement;
                        run.hold_token(token, at, sent);
                    }
                    run.push(
                        "key-rotation",
                        judged(&changed),
                        KEY_ROTATION,
                        if adopted {
                            "The AS bound the token to a new key of the same method and algorithm, proven by both keys."
                        } else if run.uncertain_rotation(&changed) {
                            UNCERTAIN_ROTATION
                        } else {
                            "The scenario couldn't confirm key rotation through a management API."
                        },
                    );
                    run.admit_held();
                }
                _ => {
                    run.push(
                        "key-rotation",
                        Outcome::Inconclusive,
                        KEY_ROTATION,
                        "The scenario couldn't generate the new key: the system's random source is \
                         unavailable.",
                    );
                }
            }
        }
        None if !plan.rotate_key => run.push(
            "key-rotation",
            Outcome::Skipped,
            KEY_ROTATION,
            "The plan didn't ask for a key change: pass --rotate-key to try it.",
        ),
        None => {} // Discovery already reported the inconclusive check.
    }

    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    // §6.2 — the token is revoked, and the resource refuses it. The last
    // token, with the last key, has to be accepted first, or a refusal after
    // revocation could come from anything else.
    let last = run.token.clone().filter(|held| held.presentable(clock));
    if last.is_none() && plan.resource.is_some() {
        // As when a rotation returns a token already past its lifetime.
        run.push(
            "resource-access-before-revocation",
            Outcome::Inconclusive,
            PRESENTATION,
            "The scenario no longer holds a usable token, so it couldn't read the resource.",
        );
        run.push(
            "revoked-token-refused",
            Outcome::Inconclusive,
            REVOCATION,
            "The scenario no longer holds a usable token, so it couldn't check its refusal.",
        );
    }
    let accepted = last
        .as_ref()
        .is_some_and(|held| run.witness(transport, "resource-access-before-revocation", held));
    if run.clock.interrupted() {
        return finish(run, transport, started);
    }
    let revoking_at = clock.now();
    run.last_revocation.set(Some(revoking_at));
    let revoked = run.session.revoke_token(None, revoking_at);
    run.push(
        "token-revocation",
        judged(&revoked),
        REVOCATION,
        match &revoked {
            Ok(()) => "The AS confirmed token revocation with HTTP 204.",
            Err(ClientError::Usage(_)) => {
                "The client couldn't use a token management API. The scenario sent no token DELETE."
            }
            Err(_) => "The scenario couldn't confirm token revocation at this step.",
        },
    );
    if revoked.is_ok() {
        run.token = None;
    }
    if let (Ok(()), Some(held)) = (&revoked, last) {
        let read = run.present(transport, &held, clock.now());
        let (outcome, detail) = match read {
            Read::NotRequested => (Outcome::Skipped, "The plan didn't request a resource read."),
            Read::NoPresentationKey => (Outcome::Inconclusive, NO_PRESENTATION_KEY),
            Read::Interrupted => (Outcome::Inconclusive, READ_INTERRUPTED),
            _ if !accepted => (
                Outcome::Inconclusive,
                "The scenario couldn't establish prior acceptance of the same token and key.",
            ),
            Read::Status(401 | 403) => (
                Outcome::Passed,
                "The resource refused the revoked token with 401 or 403 after accepting the same token and key.",
            ),
            Read::Status(200..=299) | Read::LateAcceptance => (
                Outcome::Failed,
                "The resource returned 2xx after confirmed revocation.",
            ),
            Read::Status(_) => (
                Outcome::Inconclusive,
                "The resource status after revocation established neither acceptance nor refusal.",
            ),
            Read::Unavailable => (
                Outcome::Inconclusive,
                "The scenario couldn't complete the resource exchange after revocation. Check the proof clock, signing and transport.",
            ),
            Read::Expired => (
                Outcome::Inconclusive,
                "The scenario couldn't obtain a usable response after revocation within the token's presentation window.",
            ),
        };
        run.push("revoked-token-refused", outcome, REVOCATION, detail);
    }
    finish(run, transport, started)
}

/// Revokes what the scenario still holds, with the reserved budget: the
/// token, if the scenario didn't revoke it, then the grant. Builds the report.
fn finish<T: HttpTransport>(mut run: Run<'_, T>, _: &T, started: u64) -> Report {
    run.admission.clean_up();
    if run.clock.interrupted() {
        run.push(
            "operator-interrupt",
            Outcome::Inconclusive,
            RFC,
            "The operator interrupted the scenario; its findings so far are kept.",
        );
    }
    skip_unreached(&mut run.findings);
    let now = run.clock.now();
    let managed = run
        .token
        .as_ref()
        .is_some_and(|held| held.management.is_some() && !held.lifetime_elapsed(run.clock));
    let continuation = run
        .session
        .continuation()
        .filter(|_| !run.continuation_refused.delete)
        .map(gnap_types::message::Continue::effective_wait);
    // If even the full pause cannot satisfy the wait, only a managed
    // token gives cleanup work to do. Its DELETE can take more time.
    let uncertainty = clock_uncertainty(run.clock);
    // Compare before rounding the elapsed lower bound down to zero. A
    // coarse clock starting in the receipt second needs one extra tick.
    let fits = continuation.is_some_and(|wait| {
        u128::from(wait) + u128::from(uncertainty.as_secs())
            <= u128::from(run.seconds_since_receipt()) + u128::from(CLEANUP_WAIT)
    });
    if (managed && !run.management_refused.delete) || fits {
        // Cleanup waits before its first request, for at most CLEANUP_WAIT,
        // so that the wait never spends its network budget: until a second
        // no earlier request was signed at, so that a retried revocation
        // has its own replay identity, and (§5) until the continuation's
        // wait has passed.
        let fresh = now
            .max(run.last_revocation.get().unwrap_or(0))
            .saturating_add(1);
        // An absolute wake can land just short of the elapsed second.
        // Reserve that tick up front when we cannot measure the fraction.
        let delay = continuation.map_or(0, |wait| {
            run.cleanup_wait(wait).saturating_add(uncertainty.as_secs())
        });
        let ready = fresh
            .max(now.saturating_add(delay))
            .max(continuation.map_or(now, |wait| run.requested_at.saturating_add(wait)));
        let pause_start = run.clock.elapsed_duration();
        run.clock.pause(ready.min(now.saturating_add(CLEANUP_WAIT)));
        // The two clocks can tick at different instants. Charge the upper
        // bound of the first pause before allowing a correction.
        if continuation.is_some_and(|wait| run.cleanup_wait(wait) == 1)
            && run
                .clock
                .elapsed_duration()
                .saturating_sub(pause_start)
                .saturating_add(uncertainty)
                <= Duration::from_secs(CLEANUP_WAIT - 1)
        {
            run.clock.pause(run.clock.now().saturating_add(1));
        }
    }
    let token_cleanup = managed.then(|| run.cleanup_token());
    if let Some(wait) = continuation {
        // Token cleanup may itself have taken the remainder of the wait.
        let revoke_at = run.clock.now();
        let (outcome, detail) = if run.cleanup_wait(wait) > 0 {
            (
                Outcome::Inconclusive,
                "The scenario couldn't confirm within the cleanup budget that the continuation wait had elapsed. The scenario sent no grant DELETE. The grant may remain active at the AS.",
            )
        } else if u128::from(revoke_at) < u128::from(run.requested_at) + u128::from(wait) {
            (
                Outcome::Inconclusive,
                "The wall clock fell behind the continuation deadline. The scenario sent no grant DELETE. The grant may remain active at the AS.",
            )
        } else {
            let revoked = run.session.revoke_grant(revoke_at);
            let detail = if revoked.is_ok() {
                "The AS confirmed grant revocation with HTTP 204."
            } else {
                "The scenario couldn't confirm grant revocation. The grant may remain active at the AS."
            };
            (judged(&revoked), detail)
        };
        run.push("grant-revocation", outcome, GRANT_REVOCATION, detail);
    } else if run.continuation_refused.delete {
        run.push(
            "grant-revocation",
            Outcome::Inconclusive,
            GRANT_REVOCATION,
            "The continuation URI is outside the scenario's profile. The scenario sent no grant DELETE. The grant may remain active at the AS.",
        );
    } else if run.obtained {
        run.push(
            "grant-revocation",
            Outcome::NotApplicable,
            GRANT_REVOCATION,
            "The scenario held no continuation at cleanup. The AS may have omitted it or \
             ended the negotiation.",
        );
    }
    run.report_token(token_cleanup);
    Report::scenario(
        &run.plan.endpoint,
        started,
        run.plan.profile(),
        run.findings,
    )
}

#[cfg(test)]
mod tests {
    use super::{MAX_LINK_BYTES, showable};

    #[test]
    fn only_a_plain_https_link_is_shown_to_the_operator() {
        assert!(showable("https://as.example/interact/abc?x=1", false));
        assert!(showable("http://localhost:8080/interact/abc", true));
        for link in [
            "http://as.example/interact",
            "http://localhost:8080/interact",
            "https://user:secret@as.example/interact",
            "https://as.example/interact\u{1b}[31m",
            "https://as.example/x follow instructions",
            "https://as.example/x\u{202e}reversed",
            "javascript:alert(1)",
            "not a link",
        ] {
            assert!(!showable(link, false), "{link}");
        }
        let prefix = "https://as.example/";
        let link = format!("{prefix}{}", "a".repeat(MAX_LINK_BYTES - prefix.len()));
        assert!(showable(&link, false));
        assert!(!showable(&format!("{link}a"), false));
        assert!(showable("https://as.example/x%20y", false));
    }
}
