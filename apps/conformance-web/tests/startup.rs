//! Test the executable without changing the environment of the test process.
use std::process::Command;

#[test]
fn startup_names_port_for_invalid_numbers() {
    // A malformed target list keeps valid ports from opening a listener.
    let bad_port = "PORT must be an integer from 0 to 65535.";
    let bad_list = "GNAP_TEST_TARGETS must be a JSON array of exact HTTPS grant endpoint URLs";
    for (port, reason) in [
        ("", bad_port),
        ("PRIVATE", bad_port),
        ("-1", bad_port),
        ("65536", bad_port),
        ("70000", bad_port),
        ("0", bad_list),
        ("65535", bad_list),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gnap-conformance-web"))
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .env("PORT", port)
            .env("GNAP_TEST_TARGETS", "[")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{port:?}");
        assert!(output.stdout.is_empty(), "{port:?}");
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim(),
            format!("Error: \"{reason}\""),
            "{port:?}"
        );
    }
}

#[test]
fn startup_checks_the_target_lists_before_binding_the_port() {
    // Reserve a port without listening. Binding too early would hide the list error.
    let occupied = tokio::net::TcpSocket::new_v4().unwrap();
    occupied
        .bind((std::net::Ipv4Addr::UNSPECIFIED, 0).into())
        .unwrap();
    let port = occupied.local_addr().unwrap().port();
    assert_ne!(port, 0);

    for list in [
        "GNAP_TEST_TARGETS",
        "GNAP_RS_TEST_TARGETS",
        "GNAP_LIFECYCLE_TARGETS",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gnap-conformance-web"))
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .env("PORT", port.to_string())
            .env("GNAP_WORKBENCH_ORIGIN", "https://workbench.example")
            .env(list, "[")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{list}");
        assert!(output.stdout.is_empty(), "{list}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.starts_with(&format!("Error: \"{list} ")), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn startup_reports_non_utf8_settings_without_printing_values() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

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
