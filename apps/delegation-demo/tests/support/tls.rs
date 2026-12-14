//! A fresh certificate and private key for one test listener.
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

const KEY_BITS: &str = "rsa:2048";

pub(super) fn supports_piped_pem(version: &[u8]) -> bool {
    std::str::from_utf8(version)
        .ok()
        .and_then(|v| v.strip_prefix("OpenSSL "))
        .and_then(|v| v.split_once('.'))
        .and_then(|(major, _)| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 3)
}

// Both calls must fit the fixture startup budget, including the pipe read.
const TOOL_TIMEOUT: Duration = Duration::from_secs(5);
const OUTPUT_LIMIT: u64 = 8192;

fn openssl(args: &[&str]) -> Vec<u8> {
    run(Command::new("openssl").args(args), TOOL_TIMEOUT)
}

fn run(command: &mut Command, timeout: Duration) -> Vec<u8> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|_| panic!("OpenSSL 3 or later is required on PATH"));
    let deadline = Instant::now() + timeout;
    let mut pipe = child.stdout.take().unwrap().take(OUTPUT_LIMIT + 1);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = tx.send(pipe.read_to_end(&mut bytes).map(|_| bytes));
    });
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                assert!(status.success(), "OpenSSL failed");
                let bytes = rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(|_| panic!("OpenSSL output deadline"))
                    .unwrap_or_else(|_| panic!("OpenSSL output read failed"));
                assert!(
                    bytes.len() as u64 <= OUTPUT_LIMIT,
                    "unexpected OpenSSL output"
                );
                return bytes;
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                child.wait().expect("reap OpenSSL");
                panic!("OpenSSL did not finish in time");
            }
        }
    }
}

pub(super) fn ephemeral(subject_alt_name: &'static str) -> (TlsAcceptor, CertificateDer<'static>) {
    // Check the implementation before relying on "-" for both output streams.
    let version = openssl(&["version"]);
    assert!(
        supports_piped_pem(&version),
        "the local HTTPS tests require OpenSSL 3 or later"
    );
    // OpenSSL writes the ephemeral key and leaf only to a private pipe.
    let output = openssl(&[
        "req",
        "-newkey",
        KEY_BITS,
        "-nodes",
        "-x509",
        "-days",
        "1",
        "-subj",
        "/CN=Local GNAP test",
        "-addext",
        subject_alt_name,
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-out",
        "-",
        "-keyout",
        "-",
    ]);
    let cert = CertificateDer::from_pem_slice(&output).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&output).unwrap();
    let config = ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key)
    .unwrap();
    (TlsAcceptor::from(Arc::new(config)), cert)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "OpenSSL did not finish in time")]
    fn stalled_command() {
        run(Command::new("sleep").arg("2"), Duration::from_millis(100));
    }

    #[test]
    #[should_panic(expected = "OpenSSL output deadline")]
    fn output_held_open_after_exit() {
        // The shell exits successfully while its child still owns stdout.
        run(
            Command::new("sh").args(["-c", "sleep 3 &"]),
            Duration::from_secs(1),
        );
    }

    #[test]
    #[should_panic(expected = "OpenSSL failed")]
    fn nonzero_exit() {
        run(&mut Command::new("false"), TOOL_TIMEOUT);
    }

    fn output(bytes: usize) -> Vec<u8> {
        run(
            Command::new("head").args(["-c", &bytes.to_string(), "/dev/zero"]),
            TOOL_TIMEOUT,
        )
    }

    #[test]
    fn accepts_the_full_buffer() {
        assert_eq!(output(8192).len(), 8192);
    }

    #[test]
    #[should_panic(expected = "unexpected OpenSSL output")]
    fn rejects_one_more_byte() {
        output(8193);
    }
}
