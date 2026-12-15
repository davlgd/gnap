//! Public APIs only. All references and records in these examples are synthetic.
use gnap_as::{GrantAggregate, GrantRecord, GrantSelector, GrantStore, MemoryStorage};
use gnap_core::{Event, Grant, State};

fn restore(grant: &Grant) -> Grant {
    let bytes = grant.checkpoint().expect("encode");
    Grant::from_checkpoint(&bytes).expect("decode")
}

#[test]
fn a_store_can_restore_the_machine_without_the_event_history() {
    let mut grant = Grant::new();
    grant.apply(Event::AsRequiresInteraction, 10).unwrap();
    grant.offer_continuation(10, None);
    let store = MemoryStorage::new();
    let record = GrantRecord {
        grant,
        request: serde_json::from_str(r#"{"client":"example"}"#).unwrap(),
        continuation_token: Some("example".into()),
        as_nonce: None,
        interact_handle: None,
        user_code: None,
        interact_expires_at: None,
        interact_ref: None,
        interaction_completed: false,
    };
    let id = store.create(GrantAggregate::new(record)).unwrap().id;
    let snapshot = store.lookup(GrantSelector::Id(id)).unwrap().unwrap();
    let bytes = snapshot.aggregate.record.grant.checkpoint().unwrap();
    drop(snapshot);
    drop(store);
    let mut grant = Grant::from_checkpoint(&bytes).unwrap();
    assert_eq!(grant.state(), State::Pending);
    assert_eq!(
        grant.check_continuation(14).unwrap_err().code.as_str(),
        "too_fast"
    );
    assert_eq!(grant.apply(Event::ContinuePoll, 15), Ok(State::Pending));
}

// Only a caller that owns the complete sequence can use this alternative.
// It must retain the original times, response decisions and refused events.
enum Step {
    Apply(Event, u64),
    Offer(u64, Option<u64>),
    Withhold,
    Finalize,
}

impl Step {
    fn run(&self, grant: &mut Grant) -> Result<State, gnap_core::TransitionError> {
        match self {
            Self::Apply(event, now) => return grant.apply(event.clone(), *now),
            Self::Offer(now, wait) => grant.offer_continuation(*now, *wait),
            Self::Withhold => grant.withhold_continuation(),
            Self::Finalize => grant.finalize_on_error(),
        }
        Ok(grant.state())
    }
}

#[test]
fn restored_grants_agree_with_uninterrupted_and_replayed_transitions() {
    use Event::*;
    use State::*;
    use Step::*;
    let complete = |mode: &str| Apply(InteractionStartCompleted(mode.into()), 11);
    let present = |value: &str| Apply(ContinueWithInteractRef(value.into()), 15);
    let steps = [
        (Apply(AsRequiresInteraction, 10), Ok(Pending)),
        (Offer(10, None), Ok(Pending)),
        (complete("redirect"), Ok(Pending)),
        (complete("user_code"), Err("invalid_interaction")),
        (Apply(ContinuePoll, 14), Err("too_fast")),
        (present("second"), Ok(Processing)),
        (Apply(AsRequiresInteraction, 15), Ok(Pending)),
        (present("second"), Err("invalid_interaction")),
        (present("first"), Ok(Processing)),
        (Apply(AsRequiresInteraction, 15), Ok(Pending)),
        (present("second"), Err("invalid_interaction")),
        (present("first"), Err("invalid_interaction")),
        (present("fresh"), Ok(Processing)),
        (Apply(AsNeedsNoInteraction, 15), Ok(Approved)),
        (Withhold, Ok(Approved)),
        (Apply(ContinuePoll, 15), Err("invalid_continuation")),
        (Offer(15, Some(0)), Ok(Approved)),
        (present("other"), Err("too_many_attempts")),
        (Apply(ContinuePoll, 15), Err("invalid_continuation")),
    ];

    let mut uninterrupted = Grant::new();
    for (index, (step, expected)) in steps.iter().enumerate() {
        let mut replayed = Grant::new();
        for (prior, _) in &steps[..index] {
            let _ = prior.run(&mut replayed);
        }
        let mut restored = restore(&uninterrupted);
        let result = step.run(&mut uninterrupted);
        assert!(
            result.as_ref().map_err(|e| e.code.as_str()) == expected.as_ref().map_err(|s| *s),
            "unexpected transition at step {index}"
        );
        for candidate in [&mut restored, &mut replayed] {
            assert!(step.run(candidate) == result, "transition at step {index}");
            assert!(*candidate == uninterrupted, "state after step {index}");
        }
    }
    assert_eq!(uninterrupted.state(), Finalized);
    assert!(restore(&uninterrupted) == uninterrupted);

    let mut terminal = Grant::new();
    terminal.offer_continuation(10, Some(0));
    Finalize.run(&mut terminal).unwrap();
    let mut restored = restore(&terminal);
    assert_eq!(restored.state(), Finalized);
    assert!(restored.apply(AsRequiresInteraction, 11).is_err());
    assert!(restored == terminal);
}

#[test]
fn waits_keep_their_full_range() {
    for (now, wait, remaining) in [
        (u64::MAX - 2, 2, 0),
        (u64::MAX - 2, 3, 1),
        (u64::MAX, u64::MAX, u64::MAX),
    ] {
        let mut grant = Grant::new();
        grant.apply(Event::AsRequiresInteraction, now).unwrap();
        grant.offer_continuation(now, Some(wait));
        let restored = restore(&grant);
        let result = restored.check_continuation(u64::MAX);
        assert!(result == grant.check_continuation(u64::MAX));
        if remaining == 0 {
            assert!(result.is_ok());
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code.as_str(), "too_fast");
            assert!(error.reason.contains(&format!(" {remaining} s remaining")));
        }
        assert!(restored == grant);
    }
}

// This adapter reserves eight bytes for a revision alongside the opaque
// checkpoint. The two fields represent one atomic write in this example.
struct Slot {
    capacity: usize,
    record: Option<(u64, Vec<u8>)>,
}

impl Slot {
    const REVISION_BYTES: usize = 8;

    fn fits(&self, bytes: &[u8]) -> bool {
        bytes
            .len()
            .checked_add(Self::REVISION_BYTES)
            .is_some_and(|cost| cost <= self.capacity)
    }

    fn save(&mut self, revision: u64, grant: &Grant) -> Option<()> {
        let bytes = grant.checkpoint()?;
        if !self.fits(&bytes) {
            return None;
        }
        self.record = Some((revision, bytes));
        Some(())
    }

    fn read(&self) -> Option<&[u8]> {
        let (_, bytes) = self.record.as_ref()?;
        if !self.fits(bytes) {
            return None;
        }
        Some(bytes)
    }
}

#[test]
fn the_adapter_checks_the_same_budget_before_commit_and_restore() {
    // A fixture-specific record size. Only this test adjusts a synthetic
    // ASCII reference to hit the exact limit of the version one encoding.
    const RECORD_BYTES: usize = 256;
    let mut pending = Grant::new();
    pending.apply(Event::AsRequiresInteraction, 10).unwrap();
    pending.offer_continuation(10, None);
    let interact = |length| {
        let mut grant = pending.clone();
        grant
            .apply(Event::ContinueWithInteractRef("x".repeat(length)), 15)
            .unwrap();
        grant
    };
    let used = Slot::REVISION_BYTES + interact(1).checkpoint().unwrap().len();
    let grant = interact(1 + RECORD_BYTES - used);
    let bytes = grant.checkpoint().unwrap();
    assert_eq!(2_u64.to_be_bytes().len() + bytes.len(), RECORD_BYTES);

    let mut exact = Slot {
        capacity: RECORD_BYTES,
        record: None,
    };
    exact.save(2, &grant).expect("exact fit must commit");
    assert!(
        exact
            .read()
            .and_then(Grant::from_checkpoint)
            .is_some_and(|saved| saved == grant)
    );

    let mut smaller = Slot {
        capacity: RECORD_BYTES - 1,
        record: None,
    };
    smaller.save(1, &pending).unwrap();
    assert!(
        smaller.save(2, &grant).is_none(),
        "must reject before committing"
    );
    assert_eq!(smaller.record.as_ref().unwrap().0, 1);
    assert!(
        smaller
            .read()
            .and_then(Grant::from_checkpoint)
            .is_some_and(|saved| saved == pending)
    );

    // Simulate lowering the budget without migrating a valid old record.
    smaller.record = exact.record;
    assert!(smaller.read().is_none(), "must reject before decoding");
}
