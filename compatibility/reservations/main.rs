//! Test process used only in the supervisor's private, synthetic directory.

mod proof;
mod sqlite;
mod store;

use gnap_as::{MAX_CLOCK_SKEW, NonceStore, RotationNonceStore};
use sqlite::{NONCE_BYTES, WINDOW};
use store::{CAPACITY, Store};

const _: () = assert!(WINDOW >= 2 * MAX_CLOCK_SKEW);

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if args == ["init"] {
        Store::create().expect("cannot initialize verifier");
        proof::create();
        println!("skew={MAX_CLOCK_SKEW} window={WINDOW} rows={CAPACITY} bytes={NONCE_BYTES}");
        return;
    }
    if args == ["reinitialize"] {
        if Store::create().is_ok() {
            println!("Reinitialized");
        } else {
            println!("AlreadyExists");
        }
        return;
    }
    let [mode @ ("run" | "hold" | "wait"), clock, action @ ..] = args.as_slice() else {
        panic!("missing test mode or clock");
    };
    let Ok(store) = Store::open(mode) else {
        println!("CannotOpen");
        return;
    };
    let now = clock.parse().unwrap();
    match action {
        [
            fixture @ ("initial" | "fresh"),
            kind @ ("single" | "linked"),
        ] => {
            proof::verify(&store, now, fixture, *kind == "linked");
        }
        ["single", nonce] => {
            let accepted = store.remember_nonce(nonce, now);
            println!("{:?}", store.decision(accepted));
        }
        ["pair", a, b] => {
            let accepted = store.remember_nonce_pair(
                (*a != "-").then_some(*a),
                (*b != "-").then_some(*b),
                now,
            );
            println!("{:?}", store.decision(accepted));
        }
        ["cleanup"] => println!("removed={}", store.cleanup(now).unwrap()),
        ["timeout"] => println!("busy_ms={}", store.busy_timeout().unwrap()),
        _ => panic!("unknown test action"),
    }
}
