//! Test the executable without changing the environment of the test process.
#![cfg(unix)]

use std::{ffi::OsStr, os::unix::ffi::OsStrExt, process::Command};

#[test]
fn startup_reports_non_utf8_settings_without_printing_values() {
    for name in [
        "GNAP_TEST_TARGETS",
        "GNAP_RS_TEST_TARGETS",
        "GNAP_LIFECYCLE_TARGETS",
        "GNAP_WORKBENCH_ORIGIN",
        "PORT",
    ] {
        // A second, syntactically invalid setting prevents a listener even if
        // the program accidentally treats the non-Unicode value as absent.
        let mut command = Command::new(env!("CARGO_BIN_EXE_gnap-conformance-web"));
        command.env_clear().env("TOKIO_WORKER_THREADS", "1");
        if name == "PORT" {
            command.env("GNAP_TEST_TARGETS", "[");
        } else {
            command.env("PORT", "invalid");
        }
        let output = command
            .env(name, OsStr::from_bytes(b"PRIVATE-\xff"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim(),
            format!("Error: \"{name} must be valid UTF-8.\"")
        );
    }
}
