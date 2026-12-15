//! Private, versioned storage for a single state machine.
use super::{Grant, State};

const VERSION: u8 = 1;
// The deadline is the sum of an offer time and a wait, both u64.
const MAX_DEADLINE: u128 = 2 * u64::MAX as u128;

// A fixed tuple requires all six slots, including an explicit absent mode.
// Decode directly into u128. A JSON Value intermediary could lose precision.
type Checkpoint = (u8, String, bool, u128, Vec<String>, Option<String>);

impl Grant {
    /// Encodes this grant's state machine for private storage.
    ///
    /// The opaque bytes include spent interaction references. Keep them
    /// confidential and protect their integrity, freshness and association
    /// with the rest of the grant. Never use them as a wire representation.
    /// Store the request, credentials, indexes and revision separately in
    /// the same transaction. Returns `None` if encoding fails.
    ///
    /// Spent references can accumulate without a fixed limit, so there is
    /// no universal maximum checkpoint size. Choose a byte budget your
    /// store can read back. If this encoding exceeds it, reject the entire
    /// write before committing the aggregate. Never truncate the bytes.
    #[must_use]
    pub fn checkpoint(&self) -> Option<Vec<u8>> {
        let mut references: Vec<_> = self.spent_refs.iter().collect();
        references.sort_unstable();
        serde_json::to_vec(&(
            VERSION,
            self.state.name(),
            self.continuation_offered,
            self.not_before,
            references,
            &self.completed_start_mode,
        ))
        .ok()
    }

    /// Restores a state machine saved by [`Self::checkpoint`].
    ///
    /// Accepts version 1. Returns `None` for malformed or unsupported data.
    /// Use only trusted storage. Apply the same byte budget as on write
    /// before decoding. Migrate existing records before reducing it.
    /// Verify integrity separately. A different valid state can also decode.
    #[must_use]
    pub fn from_checkpoint(bytes: &[u8]) -> Option<Self> {
        let (VERSION, name, continuation_offered, not_before, references, completed_start_mode):
            Checkpoint = serde_json::from_slice(bytes).ok()?
        else {
            return None;
        };
        if not_before > MAX_DEADLINE || !references.windows(2).all(|pair| pair[0] < pair[1]) {
            return None;
        }
        // Withholding an offer preserves its deadline. Any state can follow
        // earlier interactions, including a return to processing or pending.
        Some(Self {
            state: State::from_name(&name)?,
            continuation_offered,
            not_before,
            spent_refs: references.into_iter().collect(),
            completed_start_mode,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Grant;
    use crate::{Event, State};

    #[test]
    fn version_one_requires_all_fields_including_an_absent_mode() {
        let bytes = br#"[1,"pending",true,8,[],null]"#;
        let mut grant = Grant::new();
        assert_eq!(
            grant.apply(Event::AsRequiresInteraction, 3),
            Ok(State::Pending)
        );
        grant.offer_continuation(3, None);
        assert!(grant.checkpoint().is_some_and(|encoded| encoded == bytes));
        assert!(Grant::from_checkpoint(bytes).is_some_and(|decoded| decoded == grant));

        let fields: Vec<serde_json::Value> = serde_json::from_slice(bytes).unwrap();
        for index in 0..fields.len() {
            let mut short = fields.clone();
            short.remove(index);
            assert!(
                Grant::from_checkpoint(&serde_json::to_vec(&short).unwrap()).is_none(),
                "accepted missing field {index}"
            );
        }
    }

    #[test]
    fn reject_unknown_versions_states_invalid_deadlines_and_reference_lists() {
        for (case, input) in [
            ("version", r#"[2,"pending",true,8,[],null]"#),
            ("state", r#"[1,"unknown",true,8,[],null]"#),
            (
                "deadline",
                r#"[1,"pending",true,36893488147419103231,[],null]"#,
            ),
            ("repeated", r#"[1,"pending",true,8,["a","a"],null]"#),
            ("order", r#"[1,"pending",true,8,["b","a"],null]"#),
            ("extra", r#"[1,"pending",true,8,[],null,false]"#),
            ("trailing", r#"[1,"pending",true,8,[],null]0"#),
        ] {
            assert!(Grant::from_checkpoint(input.as_bytes()).is_none(), "{case}");
        }
    }
}
