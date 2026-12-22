//! Data model for the GNAP protocol.
//!
//! Parse and serialize messages from RFC [9635] and RFC [9767]. The types
//! check selected shape constraints without I/O or cryptography.
//!
//! [Read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read)
//! with all three roles, or [see what survives a JSON round trip](https://github.com/davlgd/gnap/blob/main/docs/support-matrix.md#rust-and-json-compatibility).
//!
//! # Read a diagnostic
//!
//! Dedicated visitors distinguish references from objects and single tokens
//! from arrays. Some errors name the field, RFC section and GNAP code.
//! Others come from Serde. For example, a missing client key gives a
//! missing-field error without an RFC reference. Parser errors can contain input.
//!
//! In a new binary project, run `cargo add gnap-types serde_json`.
//! Replace `src/main.rs` with this code. Run `cargo run` to check the assertions.
//!
//! ```rust
//! use gnap_types::message::GrantRequest;
//!
//! fn main() {
//!     let e = serde_json::from_str::<GrantRequest>(
//!         r#"{"client":"c","access_token":[{"access":["a"]},{"access":["b"]}]}"#
//!     ).unwrap_err();
//!     assert!(e.to_string().contains("invalid_request"));
//! }
//! ```
//!
//! # Check extensions before relaying a message
//!
//! [`GrantRequest::extra`] retains unknown top-level fields such as `x-project`.
//! [`GnapError`] keeps unregistered codes but drops unknown object members.
//! A code without a description serializes as a string.
//!
//! Use a client session to check the response against the grant's state (§1.5).
//! Check transport requirements such as `Cache-Control: no-store` (§3) on the HTTP response.
//!
//! [9635]: https://www.rfc-editor.org/rfc/rfc9635
//! [9767]: https://www.rfc-editor.org/rfc/rfc9767

pub mod access;
pub mod client;
pub mod error;
pub mod http;
pub mod interact;
pub mod key;
pub mod message;
pub mod polymorphic;
use polymorphic::object_or_reference;
pub mod rs;
pub mod token;
pub mod uri;
pub mod user;

pub use error::GnapError;
pub use message::{ContinueRequest, GrantRequest, GrantResponse};
pub use token::Cardinality;

/// The current time, in seconds since the Unix epoch.
///
/// Every function in these crates that needs the time takes it as a `u64` of
/// Unix **seconds**, rather than reading a clock itself. That is what makes the
/// state machine testable: a test drives the wait periods of §5 by passing the
/// numbers it wants, with no sleeping and no flakiness.
///
/// This helper is for callers who just want the real clock.
///
/// # Panics
///
/// Panics if the system clock is set before the Unix epoch.
///
/// ```
/// use gnap_types::unix_now;
///
/// assert!(unix_now() > 1_700_000_000, "the clock should be past 2023");
/// ```
#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the system clock is set before the Unix epoch")
        .as_secs()
}
