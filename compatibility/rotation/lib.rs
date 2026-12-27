//! Reuse the HTTPS starter's transport tests in the temporary application.
use gnap::client as sdk;
#[cfg(test)]
use gnap::crypto;

pub const BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

pub type Result<T> = std::result::Result<T, &'static str>;
pub mod checkpoint;
pub mod https;
#[cfg(test)]
mod messages;
pub mod sqlite;
pub mod transport;
pub mod worker;

impl Default for worker::Worker {
    fn default() -> Self {
        Self::new()
    }
}
