//! `gnap-conformance`: selected GNAP checks from a terminal.
//!
//! Imports and the C.1 and C.2 commands run offline. Network commands use
//! this crate's bounded transport. Reports go to stdout as text or JSON.
//! A failed check gives exit 1. Otherwise an undecided check or zero passes
//! gives 2. Other reports give 0. Usage, input and output errors also give 2.

mod import;

use gnap_conformance::net::{self, Admitted, Bounded, Exact, Limits, Phased};
use gnap_conformance::{cli, scenario};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
Usage: gnap-conformance <command> <grant-endpoint> [options]
       gnap-conformance analyze [--json] < import.json
       gnap-conformance c1 [--json]
       gnap-conformance c2 [--json]

Commands:
  analyze    check one workbench import envelope from standard input (no network)
  c1         check Web redirection with local SDK roles, approval and denial (no network)
  c2         check both Secondary Device starts and push with local SDK roles (no network)
  discover   send OPTIONS to the grant endpoint and check its discovery document (RFC 9635 §9)
  probe      send a malformed initial grant request and check the refusal (RFC 9635 §3.6)
  lifecycle  run one grant with a generated key: request, interaction by polling, token
             rotation, optional key rotation, revocation, and optional resource access

Options:
  --json                 print the workbench import report for analyze
                         or a gnap-conformance/1 report for other commands
  --allow-loopback-http  send HTTP to localhost, 127.0.0.1 or [::1] for local tests
                         discovery still checks for an HTTPS endpoint
  -h, --help             print this help
  -V, --version          print the version

Lifecycle options:
  --proof <method>       httpsig, jws or jwsd (default httpsig)
  --alg <algorithm>      PS256, ES256 or EdDSA for httpsig; RS256, ES256 or EdDSA for JOSE
                         (default ES256)
  --access <right>       a nonempty string or a JSON object, repeated up to 8 times
  --access=<right>       use this form for a right matching an option
                         (for example, --access=--rotate-key)
  --resource <url>       a resource to read with the token, before and after revocation
  --rotate-key           also change the token's key, when the AS announces it
  --wait <seconds>       how long to wait for the interaction (default 120, at most 600)

For analyze, write one JSON object with kind and a body string, for example
  {\"kind\":\"continue_request\",\"body\":\"{}\"}
This example exits with 0. Missing evidence can give not_tested without
changing that result. JSON also uses not_tested for undecided checks.
If no check fails, an undecided check gives exit code 2.
Omit --json to see which checks say not_tested (undecided).

Keep the original body bytes. Omit headers if unknown.
Otherwise add headers as an array of [name, value] pairs in the original order.
Supply the captured digest as the content_digest string.
A single message cannot establish grant state. An invalid import exits with 2
and prints no report.

Kinds without extra context fields:
  grant_request, grant_response, continue_request, introspection_request
  resource_registration_request, resource_registration_response
  derivation_request, derivation_response, token_exchange
For token_exchange, omit headers and content_digest.

Only as_discovery accepts queried_endpoint and http_status at the top level.
The as_discovery profile skips the digest check.

Only these kinds accept an optional rs_context object:
  rs_discovery            grant_request_endpoint, discovery_url or both
  introspection_response  token_binding (\"bound\" or \"bearer\")
  rs_error_response       http_status (integer from 100 through 599)
For rs_error_response with HTTP 400, add \"rs_context\":{\"http_status\":400}.

For discover, probe and lifecycle, use an HTTPS URL for <grant-endpoint>.
Use a public DNS name and a path, as in https://as.example/gnap.
The same URL rules apply to --resource. Limit each URL to 2048 bytes.

Use / for the root. Omit the port, even :443.
HTTPS parsing adds a missing / and removes :443. The CLI rejects both changes.
Use a lowercase host. Avoid . and .. path segments.
Leave out credentials, the query string and the fragment.

Use Punycode (xn--) for non-ASCII domain labels.
Use / between path segments and %5C for a literal backslash.
Percent-encode spaces and non-ASCII characters in the path.
Also encode braces, double quotes, angle brackets, carets and backticks.
Write \"https://café.example/a b\" as \"https://xn--caf-dma.example/a%20b\".

If a check fails, the command exits with 1. If none fails, it exits with 2
when any check is inconclusive or none passed. Otherwise it exits with 0.
Usage and output errors also give 2. Passing is not certification.";

/// A command's checks, which send through the bounded transport.
type Command = fn(&Bounded<Exact>, &str, u64) -> cli::Report;

fn main() -> ExitCode {
    // `args_os`: an argument that isn't Unicode is refused without being
    // shown, where `args` would panic and print it.
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect();
    let Some(arguments) = arguments else {
        usage_error("an argument isn't valid Unicode");
        return ExitCode::from(2);
    };
    match run(arguments) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            usage_error(&message);
            ExitCode::from(2)
        }
    }
}

fn usage_error(message: &str) {
    diagnostic(&format!(
        "{message}\nRun gnap-conformance --help for usage."
    ));
}

fn diagnostic(message: &str) {
    // A closed diagnostic stream must not interrupt cleanup.
    let _ = writeln!(io::stderr().lock(), "gnap-conformance: {message}");
}

fn output(args: std::fmt::Arguments<'_>) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_fmt(args)
        .and_then(|()| stdout.flush())
        .map_err(|_| "could not write to standard output".to_owned())
}

fn print_json(report: &impl serde::Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(report)
        .map_err(|_| "the report could not be serialized".to_owned())?;
    output(format_args!("{text}\n"))
}

fn print_report(report: &cli::Report, json: bool) -> Result<u8, String> {
    if json {
        print_json(report)?;
    } else {
        output(format_args!("{}", report.text()))?;
    }
    Ok(report.exit_code())
}

/// Use the same option names for parsing and for detecting missing values.
/// Other strings starting with a dash can still be literal access references.
enum Argument<'a> {
    Proof,
    Alg,
    Access,
    InlineAccess(&'a str),
    Resource,
    RotateKey,
    Wait,
    Help,
    Version,
    Json,
    AllowLoopbackHttp,
    Other,
}

fn classify(argument: &str) -> Argument<'_> {
    match argument {
        "--proof" => Argument::Proof,
        "--alg" => Argument::Alg,
        "--access" => Argument::Access,
        "--resource" => Argument::Resource,
        "--rotate-key" => Argument::RotateKey,
        "--wait" => Argument::Wait,
        "-h" | "--help" => Argument::Help,
        "-V" | "--version" => Argument::Version,
        "--json" => Argument::Json,
        "--allow-loopback-http" => Argument::AllowLoopbackHttp,
        _ => argument
            .strip_prefix("--access=")
            .map_or(Argument::Other, Argument::InlineAccess),
    }
}

fn run(arguments: Vec<String>) -> Result<u8, String> {
    let mut json = false;
    let mut local = false;
    let mut positional = Vec::new();
    let mut options = None::<Lifecycle>;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .filter(|next| !next.is_empty() && matches!(classify(next), Argument::Other))
                .ok_or_else(|| "an option needs a value".to_owned())
        };
        match classify(&argument) {
            Argument::Proof => options.get_or_insert_default().proof = value()?,
            Argument::Alg => options.get_or_insert_default().alg = value()?,
            Argument::Access => options.get_or_insert_default().access.push(value()?),
            Argument::InlineAccess("") => return Err("an option needs a value".into()),
            Argument::InlineAccess(right) => options
                .get_or_insert_default()
                .access
                .push(right.to_owned()),
            Argument::Resource => options.get_or_insert_default().resource = Some(value()?),
            Argument::RotateKey => options.get_or_insert_default().rotate_key = true,
            Argument::Wait => {
                options.get_or_insert_default().wait = value()?
                    .parse()
                    .map_err(|_| "the wait is a number of seconds".to_owned())?;
            }
            Argument::Help => {
                output(format_args!("{USAGE}\n"))?;
                return Ok(0);
            }
            Argument::Version => {
                output(format_args!(
                    "gnap-conformance {}\n",
                    env!("CARGO_PKG_VERSION")
                ))?;
                return Ok(0);
            }
            Argument::Json => json = true,
            Argument::AllowLoopbackHttp => local = true,
            // Refusals never repeat their input, which may hold a secret or
            // terminal control characters.
            Argument::Other if argument.starts_with('-') => return Err("unknown option".into()),
            Argument::Other => positional.push(argument),
        }
    }
    if let Some(command @ ("analyze" | "c1" | "c2")) = positional.first().map(String::as_str) {
        if positional.len() != 1 || local || options.is_some() {
            let hint = if command == "analyze" {
                ". Use standard input, for example gnap-conformance analyze < import.json"
            } else {
                ""
            };
            return Err(format!(
                "{command} runs locally and accepts only --json{hint}"
            ));
        }
        if command == "analyze" {
            return import::run(json);
        }
        let local_check = if command == "c1" { cli::c1 } else { cli::c2 };
        return print_report(&local_check(unix_time()), json);
    }
    let [command, endpoint] = positional.as_slice() else {
        return Err("use analyze, c1 or c2 without an endpoint or supply one grant endpoint for discover, probe or lifecycle".into());
    };
    let (method, check): (&'static str, Command) = match command.as_str() {
        "lifecycle" => return lifecycle(endpoint, &options.unwrap_or_default(), local, json),
        "discover" => ("OPTIONS", |t, e, s| cli::discover(t, e, s)),
        "probe" => ("POST", |t, e, s| cli::probe(t, e, s)),
        _ => return Err("unknown command".into()),
    };
    if options.is_some() {
        return Err("a scenario option requires lifecycle".into());
    }
    net::endpoint(endpoint, local)
        .map_err(|reason| format!("{command} refused the endpoint. {reason}"))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|_| "the network runtime is unavailable".to_owned())?;
    let transport = Bounded::with_limits(
        Exact {
            method,
            url: endpoint.clone(),
        },
        Limits::DIAGNOSTIC,
        local,
        runtime.handle().clone(),
    );
    let report = check(&transport, endpoint, unix_time());
    // A resolution that outlived its deadline still holds a blocking thread:
    // leave it behind rather than wait for it.
    runtime.shutdown_background();
    print_report(&report, json)
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The options of `lifecycle`, before validation.
struct Lifecycle {
    proof: String,
    alg: String,
    access: Vec<String>,
    resource: Option<String>,
    rotate_key: bool,
    wait: u64,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            proof: "httpsig".into(),
            alg: "ES256".into(),
            access: Vec::new(),
            resource: None,
            rotate_key: false,
            wait: 120,
        }
    }
}

/// Wall time for protocol timestamps and a monotonic origin for deadlines.
struct SystemClock(
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::time::Instant,
);

impl scenario::Clock for SystemClock {
    fn now(&self) -> u64 {
        unix_time()
    }
    fn sleep_until(&self, at: u64) -> bool {
        self.sleep_for(at.saturating_sub(self.now()))
    }
    fn sleep_for(&self, seconds: u64) -> bool {
        self.sleep_duration(std::time::Duration::from_secs(seconds))
    }
    fn precise_elapsed_time(&self) -> bool {
        true
    }
    fn sleep_duration(&self, delay: std::time::Duration) -> bool {
        let cap = std::time::Duration::from_secs(scenario::MAX_WAIT);
        let until = std::time::Instant::now() + delay.min(cap);
        while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
            if left.is_zero() || self.interrupted() {
                break;
            }
            std::thread::sleep(left.min(TICK));
        }
        !self.interrupted()
    }
    fn interrupted(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn elapsed(&self) -> u64 {
        self.1.elapsed().as_secs()
    }
    fn elapsed_duration(&self) -> std::time::Duration {
        self.1.elapsed()
    }
    fn pause(&self, at: u64) {
        let until = self.deadline(at, scenario::CLEANUP_WAIT);
        while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(TICK));
        }
    }
}

/// How often a wait looks for an interrupt.
const TICK: std::time::Duration = std::time::Duration::from_millis(200);

impl SystemClock {
    /// The monotonic instant a wait for the wall-clock second `at` ends,
    /// at most `cap` seconds away: setting the wall clock back doesn't
    /// lengthen a wait.
    fn deadline(&self, at: u64, cap: u64) -> std::time::Instant {
        let seconds = at.saturating_sub(scenario::Clock::now(self)).min(cap);
        std::time::Instant::now() + std::time::Duration::from_secs(seconds)
    }
}

/// The admissions of the scenario's two transports, which share them.
struct Shared<'a> {
    admitted: &'a Admitted,
    transport: &'a Phased<Bounded<Arc<Admitted>>, Bounded<Arc<Admitted>>>,
}

impl scenario::Admission for Shared<'_> {
    fn admit(&self, method: &'static str, url: &str) -> bool {
        self.admitted.admit_same_origin(method, url)
    }
    fn clean_up(&self) {
        self.transport.clean_up();
    }
}

fn lifecycle(endpoint: &str, options: &Lifecycle, local: bool, json: bool) -> Result<u8, String> {
    let plan = scenario::Plan::new(
        endpoint,
        &options.proof,
        &options.alg,
        &options.access,
        options.resource.as_deref(),
        options.rotate_key,
        options.wait,
    )?;
    if let Some(resource) = &plan.resource {
        net::endpoint(resource, local)
            .map_err(|reason| format!("lifecycle refused the resource. {reason}"))?;
    }
    let admitted = Arc::new(
        Admitted::new(endpoint, local)
            .map_err(|reason| format!("lifecycle refused the endpoint. {reason}"))?,
    );
    admitted.allow("POST", endpoint);
    if plan.rotate_key {
        admitted.allow("OPTIONS", endpoint);
    }
    if let Some(resource) = &plan.resource {
        admitted.allow("GET", resource);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|_| "the network runtime is unavailable".to_owned())?;
    let interrupted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&interrupted);
    // The first interrupt stops the scenario and lets cleanup run; a second
    // one gives up on cleanup.
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            diagnostic("interrupted; cleaning up (interrupt again to quit)");
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(2);
            }
        }
    });
    let transport = Phased::new(
        Bounded::for_scenario(
            Arc::clone(&admitted),
            std::time::Duration::from_secs(plan.wait),
            local,
            runtime.handle().clone(),
        ),
        Bounded::with_limits(
            Arc::clone(&admitted),
            Limits::CLEANUP,
            local,
            runtime.handle().clone(),
        ),
    );
    let admission = Shared {
        admitted: &admitted,
        transport: &transport,
    };
    let clock = SystemClock(interrupted, std::time::Instant::now());
    let report = scenario::lifecycle(&transport, &admission, &clock, &diagnostic, &plan, local);
    // As for the other commands, a late resolution doesn't hold the process.
    runtime.shutdown_background();
    print_report(&report, json)
}

#[cfg(test)]
mod tests {
    use super::SystemClock;
    use gnap_conformance::scenario::Clock as _;
    use std::time::{Duration, Instant};

    /// A wait ends on a monotonic instant, within its cap, whatever second
    /// the wall clock asks for.
    #[test]
    fn a_wait_is_capped_on_the_monotonic_clock() {
        let clock = SystemClock(std::sync::Arc::default(), Instant::now());
        let now = gnap_conformance::scenario::Clock::now(&clock);
        let before = Instant::now();
        let far = clock.deadline(now + 100_000, 5);
        assert!(far <= Instant::now() + Duration::from_secs(5));
        assert!(far >= before + Duration::from_secs(4));
        assert!(clock.deadline(now.saturating_sub(100), 5) <= Instant::now());
    }

    #[test]
    fn a_pending_interrupt_cancels_the_wait_immediately() {
        let clock = SystemClock(std::sync::Arc::default(), Instant::now());
        clock.0.store(true, std::sync::atomic::Ordering::SeqCst);
        let before = Instant::now();
        assert!(!clock.sleep_for(5));
        assert!(before.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_timer_waits_for_a_fraction_of_a_second() {
        let clock = SystemClock(std::sync::Arc::default(), Instant::now());
        assert!(clock.precise_elapsed_time());
        let delay = Duration::from_millis(25);
        let before = Instant::now();
        assert!(clock.sleep_duration(delay));
        let waited = before.elapsed();
        assert!(waited >= delay, "timer woke early after {waited:?}");
        assert!(
            waited < Duration::from_secs(1),
            "timer rounded up to {waited:?}"
        );
    }

    #[test]
    fn the_clock_keeps_subsecond_precision() {
        let origin = Instant::now()
            .checked_sub(Duration::from_millis(1500))
            .unwrap();
        let clock = SystemClock(std::sync::Arc::default(), origin);
        let before = origin.elapsed();
        let measured = clock.elapsed_duration();
        let after = origin.elapsed();
        assert!(
            (before..=after).contains(&measured),
            "{before:?}..={after:?}, got {measured:?}"
        );
        assert_ne!(measured.subsec_nanos(), 0);
    }
}
