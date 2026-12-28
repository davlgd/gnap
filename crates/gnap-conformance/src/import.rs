//! Offline workbench imports have their own checks and JSON format.

use gnap_conformance::{Import, MAX_UPLOAD, Report, Status, analyze};
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read};

const INVALID_ENVELOPE: &str = "\
invalid import envelope. Use a known kind and a body string.
Check for unknown or repeated fields in the JSON object.

For token_exchange, omit headers and content_digest.
Other kinds accept headers as an array of [name, value] pairs
and content_digest as a string. The as_discovery profile skips the digest check.

Use top-level queried_endpoint and http_status only for as_discovery.
Use rs_context only for rs_discovery, introspection_response or rs_error_response.
Put grant_request_endpoint, discovery_url and token_binding inside rs_context.
For rs_error_response, put http_status inside rs_context.

Write http_status as an integer from 100 through 599, without quotes.
Set token_binding to \"bound\" or \"bearer\" in lowercase.";

fn read_import(reader: impl Read) -> Result<Import, String> {
    // One extra byte distinguishes an exact fit from a truncated envelope.
    let mut bytes = Vec::new();
    reader
        .take(MAX_UPLOAD as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read the import from standard input".to_owned())?;
    if bytes.len() > MAX_UPLOAD {
        return Err(format!("import envelope exceeds {MAX_UPLOAD} bytes"));
    }
    // Share the workbench's Import decoder. Parsing directly preserves the
    // header pairs and duplicate-field errors. Never echo parser diagnostics.
    serde_json::from_slice(&bytes).map_err(|_| INVALID_ENVELOPE.into())
}

fn exit_code(report: &Report) -> u8 {
    if report.checks.iter().any(|c| c.status == Status::Fail) {
        1
    } else if report.checks.iter().any(|c| c.undecided)
        || !report.checks.iter().any(|c| c.status == Status::Pass)
    {
        2
    } else {
        0
    }
}

fn text(report: &Report) -> String {
    let mut text = format!(
        "Offline import — {}\n{}\n\n",
        report.profile, report.independence
    );
    for check in &report.checks {
        let status = match check.status {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::NotTested if check.undecided => "not_tested (undecided)",
            Status::NotTested => "not_tested",
        };
        let _ = writeln!(text, "{status}  {}\n  {}", check.id, check.detail);
        if let Some(advice) = check.remediation {
            let _ = writeln!(text, "  {advice}");
        }
        let _ = writeln!(text, "  {}", check.reference);
    }
    text
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "The binary's dispatcher calls this function. unreachable_pub rejects pub here."
)]
pub(super) fn run(json: bool) -> Result<u8, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let eof = if cfg!(windows) {
            "Ctrl-Z then Enter"
        } else {
            "Ctrl-D"
        };
        super::diagnostic(&format!(
            "Terminals can cut long lines. Redirect a file or paste a short JSON import, \
             then press {eof} on an empty line."
        ));
    }
    let input = read_import(stdin.lock())?;
    let report = analyze(&input).map_err(|reason| format!("invalid import. {reason}"))?;
    if json {
        super::print_json(&report)?;
    } else {
        super::output(format_args!("{}", text(&report)))?;
    }
    Ok(exit_code(&report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unobserved_checks_alone_do_not_make_a_pass() {
        let valid = br#"{"kind":"grant_response","body":"{}"}"#;
        let mut report = analyze(&read_import(valid.as_slice()).unwrap()).unwrap();
        assert_eq!(exit_code(&report), 0);
        report.checks.retain(|c| c.status == Status::NotTested);
        assert!(!report.checks.is_empty() && report.checks.iter().all(|c| !c.undecided));
        assert_eq!(exit_code(&report), 2);
    }

    #[test]
    fn a_long_stream_stops_at_the_first_excess_byte() {
        let mut input = io::Cursor::new(vec![b' '; MAX_UPLOAD * 2]);
        let error = read_import(&mut input).unwrap_err();
        assert!(error.contains("envelope exceeds"));
        assert_eq!(input.position(), MAX_UPLOAD as u64 + 1);
    }

    #[test]
    fn a_read_error_does_not_accept_a_valid_prefix_or_echo_the_reason() {
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("synthetic read error"))
            }
        }
        let valid = br#"{"kind":"grant_response","body":"{}"}"#;
        assert!(read_import(valid.as_slice()).is_ok());
        let error = read_import(valid.as_slice().chain(Interrupted)).unwrap_err();
        assert_eq!(error, "could not read the import from standard input");
    }
}
