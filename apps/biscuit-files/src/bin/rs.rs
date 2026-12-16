use gnap_biscuit_files::{
    config::{self, Config},
    resource::{self, App, Resources},
    resource_check::LiveCheck,
};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let c = Config::load(config::Role::Rs)?;
    let origin = c.rs_origin.clone();
    let resources = Resources::new(
        c.rs_origin.clone(),
        format!("{}/gnap", c.as_origin.value),
        c.roots()?,
    );
    // Only send needs a blocking worker, as it drives a private Tokio runtime.
    let check = LiveCheck::new(
        c.as_origin.clone(),
        c.signer("rs").map_err(|_| "RS key unavailable")?,
    )?;
    drop(c);
    config::serve(resource::router(App::new(resources, check)), origin).await
}
