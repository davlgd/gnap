//! A fresh certificate and private key for one test listener.
use std::{process::Command, sync::Arc};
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

pub(super) fn ephemeral(subject_alt_name: &'static str) -> (TlsAcceptor, CertificateDer<'static>) {
    // Check the implementation before relying on "-" for both output streams.
    let version = Command::new("openssl")
        .arg("version")
        .output()
        .expect("OpenSSL 3 or later");
    assert!(
        version.status.success() && supports_piped_pem(&version.stdout),
        "the local HTTPS tests require OpenSSL 3 or later"
    );
    // OpenSSL writes the ephemeral key and leaf only to a private pipe.
    let output = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            KEY_BITS,
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=Local callback test",
            "-addext",
            subject_alt_name,
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-out",
            "-",
            "-keyout",
            "-",
        ])
        .output()
        .expect("OpenSSL 3 or later");
    assert!(output.status.success(), "certificate generation failed");
    let cert = CertificateDer::from_pem_slice(&output.stdout).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&output.stdout).unwrap();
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
