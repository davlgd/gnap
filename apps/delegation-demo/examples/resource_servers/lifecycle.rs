//! Exercise one parent and two independently managed children per case.
use super::{
    Cluster, Result, Role, access::Answer, delegation::Action, now, registration::LIFETIME,
};
use gnap_crypto::Ed25519Signer;
use gnap_types::token::TokenValue;

const REMAINING: u64 = 11;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Expiry,
    Rotate,
    Token,
    Grant,
    Child,
}

fn parent(c: &Cluster, key: &Ed25519Signer, value: &TokenValue, answer: Answer) -> Result<()> {
    let files = &c.peers.files;
    let status = match answer {
        Answer::Active => 200,
        Answer::Inactive => 401,
        Answer::Offline => 503,
        _ => unreachable!(),
    };
    c.peers
        .expect(files, files.signed(key, value)?, status, answer)
}

fn both(c: &mut Cluster, status: u16, answer: Answer) -> Result<()> {
    for i in [0, 1] {
        c.derived_read(Action::Child(i), status, answer)?;
    }
    Ok(())
}

fn deletions(c: &Cluster, expected: [usize; 2]) -> Result<()> {
    let response = c.peers.authority.get("/deletes")?;
    if response.status != 200
        || serde_json::from_slice::<[usize; 3]>(&response.body).ok()
            != Some([expected[0], expected[1], 1 - expected[0]])
    {
        return Err("unexpected retirement route");
    }
    Ok(())
}

fn cycle(change: Change) -> Result<()> {
    use Answer::{Active, Inactive, Offline};
    let mut c = Cluster::start(|_| {})?;
    let key = Ed25519Signer::generate("reader").map_err(|_| "client key")?;
    let reference = c.peers.files.register("/register")?;
    let mut grant = c.consent(&key, &reference, Role::Files)?;
    let value = grant.session.usable_tokens(now()).ok_or("missing parent")?[0]
        .value
        .clone();
    if change == Change::Expiry {
        c.configure(|s| s.instant += LIFETIME - REMAINING)?;
    }
    for i in [0, 1] {
        c.derive(&key, &value, 201)?;
        c.lifetime(
            i,
            if change == Change::Expiry {
                REMAINING
            } else {
                super::delegation::MAX_CHILD
            },
        )?;
    }
    if change == Change::Expiry {
        c.configure(|s| s.instant += REMAINING - 1)?
    }
    if change == Change::Grant {
        c.configure(|s| s.instant += grant.continuation.effective_wait())?
    }
    parent(&c, &key, &value, Active)?;
    both(&mut c, 200, Active)?;
    match change {
        Change::Expiry => c.configure(|s| s.instant += 1)?,
        Change::Rotate => {
            let new = grant
                .session
                .rotate_token(None, now())
                .map_err(|_| "parent rotation")?;
            if new.value == value {
                return Err("unchanged parent value");
            }
            parent(&c, &key, &new.value, Active)?;
        }
        Change::Token => grant
            .session
            .revoke_token(None, now())
            .map_err(|_| "parent token revocation")?,
        Change::Grant => grant
            .session
            .revoke_grant(now())
            .map_err(|_| "parent grant revocation")?,
        Change::Child => {
            c.exercise_status(Action::RotateChild, 400)?;
            c.configure(|s| s.answer = Offline)?;
            parent(&c, &key, &value, Offline)?;
            both(&mut c, 503, Offline)?;
            c.configure(|s| s.answer = Active)?;
            parent(&c, &key, &value, Active)?;
            both(&mut c, 200, Active)?;
            c.configure(|s| s.answer = Answer::Capture)?;
            c.derived_read(Action::Child(0), 200, Active)?;
            c.exercise_status(Action::DeleteChild, 204)?;
            // The RS cannot know that a plausible AS answer is stale.
            // The supervisor must reject the observation even on a successful read.
            c.configure(|s| s.answer = Answer::Stale)?;
            if c.derived_read(Action::Child(0), 401, Inactive)
                != Err(super::delegation::STALE_ACTIVE)
            {
                return Err("missing stale response control");
            }
            c.configure(|s| s.answer = Active)?;
            parent(&c, &key, &value, Active)?;
            c.derived_read(Action::Child(0), 401, Inactive)?;
            c.derived_read(Action::Child(1), 200, Active)?;
            deletions(&c, [0, 1])?;
            return c.shutdown();
        }
    }
    deletions(
        &c,
        [
            usize::from(change == Change::Grant),
            usize::from(change == Change::Token),
        ],
    )?;
    if grant.session.continuation().is_none() != (change == Change::Grant) {
        return Err("unexpected continuation state");
    }
    parent(&c, &key, &value, Inactive)?;
    both(&mut c, 401, Inactive)?;
    c.shutdown()
}

pub fn scenarios() -> Result<()> {
    for (change, label) in [
        (Change::Expiry, "parent expiry"),
        (Change::Rotate, "parent value rotation"),
        (Change::Token, "parent token revocation"),
        (Change::Grant, "grant revocation"),
        (
            Change::Child,
            "child deletion, sibling survival, outage, recovery and stale response control",
        ),
    ] {
        cycle(change)?;
        println!("PASS {label}");
    }
    Ok(())
}
