use std::env::{self, VarError};

fn setting(name: &str, fallback: &str) -> Result<String, String> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(VarError::NotPresent) => Ok(fallback.to_owned()),
        Err(VarError::NotUnicode(_)) => Err(format!("{name} must be valid UTF-8.")),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let grants = setting("GNAP_TEST_TARGETS", "[]")?;
    let resources = setting("GNAP_RS_TEST_TARGETS", "[]")?;
    let targets = setting("GNAP_LIFECYCLE_TARGETS", "[]")?;
    let origin = setting("GNAP_WORKBENCH_ORIGIN", "")?;
    let port: u16 = setting("PORT", "8080")?
        .parse()
        .map_err(|_| "PORT must be an integer from 0 to 65535.")?;

    let probes = gnap_conformance_web::probe::Probes::from_json(&grants)?
        .with_resource_targets(&resources)?;
    let lifecycle =
        gnap_conformance_web::lifecycle::Lifecycle::from_json(&targets, &origin, probes.clone())?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?;
    let port = listener.local_addr()?.port();
    eprintln!(
        "GNAP diagnostics listening on port {port}; no request/body logging; only explicitly configured probe targets"
    );
    axum::serve(
        listener,
        gnap_conformance_web::app_with_lifecycle(probes, lifecycle),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
