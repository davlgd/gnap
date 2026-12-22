//! The GNAP grant state machine — RFC 9635 §1.5.
//!
//! [Follow a grant through approval](https://github.com/davlgd/gnap/blob/main/docs/getting-started.md#run-a-grant) or [read a protected note](https://github.com/davlgd/gnap/blob/main/starters/read/README.md#run-your-first-read) and check what changes after revocation.
//!
//! A grant request moves through four states, and most of the RFC's rules are
//! guards on the transitions between them. This crate holds that machine, and
//! nothing else: no I/O, no cryptography, no HTTP.
//!
//! The machine is specified as data in `vectors/state-machine.json`, derived
//! from the normative requirements of §3, §4 and §5. The test suite reads that
//! file and checks this implementation against it, so the two cannot drift
//! apart unnoticed.
//!
//! In a new binary project, run `cargo add gnap-core`.
//! Replace `src/main.rs` with this code. Run `cargo run` to check the assertions.
//!
//! ```rust
//! use gnap_core::{Event, Grant, State};
//!
//! fn main() {
//!     let mut grant = Grant::new();
//!     assert_eq!(grant.state(), State::Processing);
//!
//!     // The AS decides interaction is needed, and offers a continuation.
//!     grant.apply(Event::AsRequiresInteraction, 0).unwrap();
//!     assert_eq!(grant.state(), State::Pending);
//!     assert!(!grant.allowed().access_token, "no token is released while pending");
//! }
//! ```

pub mod event;
pub mod grant;
pub mod response;
pub mod state;

pub use event::Event;
pub use grant::{Allowed, DEFAULT_WAIT, Grant, TransitionError};
pub use response::{Violation, check_response};
pub use state::State;

pub use gnap_types::unix_now;
