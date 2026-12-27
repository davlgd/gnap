//! Keep pipe creation and child launches separate from other CLI tests.

use std::io::{PipeWriter, Write};
use std::process::Command;
use std::sync::Mutex;

const BINARY: &str = env!("CARGO_BIN_EXE_gnap-conformance");
// No other child should be able to inherit the reader, even briefly.
// The lock guards no data, so a panic should not invalidate the next test.
static SPAWNS: Mutex<()> = Mutex::new(());

fn closed_pipe() -> PipeWriter {
    let (reader, mut writer) = std::io::pipe().unwrap();
    drop(reader);
    let error = writer.write_all(b"x").expect_err("pipe still has a reader");
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    writer
}

#[test]
fn a_closed_report_pipe_exits_with_two_without_panicking() {
    let _guard = SPAWNS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for command in ["analyze", "discover", "probe", "lifecycle"] {
        for json in [true, false] {
            let mut process = Command::new(BINARY);
            process.arg(command);
            if command == "analyze" {
                let (reader, mut writer) = std::io::pipe().unwrap();
                writer
                    .write_all(br#"{"kind":"grant_response","body":"{}"}"#)
                    .unwrap();
                process.stdin(reader);
            } else {
                process.args(["http://127.0.0.1:0/gnap", "--allow-loopback-http"]);
            }
            if command == "lifecycle" {
                process.args(["--access", "read"]);
            }
            if json {
                process.arg("--json");
            }
            let writer = closed_pipe();
            let output = process.stdout(writer).output().unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(2),
                "{command} json={json}: {error}"
            );
            assert!(
                error.contains("could not write to standard output"),
                "{command} json={json}: {error}"
            );
            assert!(!error.contains("panicked"));
        }
    }
}

#[test]
fn an_unwritable_diagnostic_does_not_mask_an_output_error() {
    let _guard = SPAWNS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for flag in ["--help", "--version"] {
        let writer = closed_pipe();
        let output = Command::new(BINARY)
            .arg(flag)
            .stdout(writer.try_clone().unwrap())
            .stderr(writer)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag}");
    }
}
