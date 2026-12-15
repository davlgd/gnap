//! Observe committed creations. MemoryStorage::len counts only continuations.
use gnap_as::{
    DerivedGrantStore, GrantAggregate, GrantId, GrantSelector, GrantSnapshot, GrantStore,
    MemoryStorage, NonceStore, Revision, StoreError,
};
use gnap_types::token::TokenValue;
use std::cell::Cell;

#[derive(Default)]
pub struct Store {
    inner: MemoryStorage,
    pub children: Cell<usize>,
    pub limits: Cell<usize>,
}
impl Store {
    pub fn continuations(&self) -> usize {
        self.inner.len().expect("continuation count")
    }
}
impl GrantStore for Store {
    fn create(&self, aggregate: GrantAggregate) -> Result<GrantSnapshot, StoreError> {
        self.inner.create(aggregate)
    }
    fn lookup(&self, selector: GrantSelector<'_>) -> Result<Option<GrantSnapshot>, StoreError> {
        self.inner.lookup(selector)
    }
    fn compare_exchange(
        &self,
        id: GrantId,
        revision: Revision,
        replacement: GrantAggregate,
    ) -> Result<GrantSnapshot, StoreError> {
        self.inner.compare_exchange(id, revision, replacement)
    }
    fn remove(&self, id: GrantId, revision: Revision) -> Result<(), StoreError> {
        self.inner.remove(id, revision)
    }
}
impl NonceStore for Store {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.inner.remember_nonce(nonce, now)
    }
}
impl DerivedGrantStore for Store {
    fn create_derived(
        &self,
        parent: GrantId,
        revision: Revision,
        value: &TokenValue,
        child: GrantAggregate,
        clock: &dyn Fn() -> u64,
    ) -> Result<GrantSnapshot, StoreError> {
        let committed = self
            .inner
            .create_derived(parent, revision, value, child, clock)
            .inspect_err(|error| {
                if matches!(error, StoreError::DerivationLimit) {
                    self.limits.set(self.limits.get() + 1);
                }
            })?;
        self.children.set(self.children.get() + 1);
        Ok(committed)
    }
}

#[cfg(test)]
#[path = "../../../../crates/gnap-as/tests/support/volatile.rs"]
mod volatile;
#[cfg(test)]
type ContractStore = Store;
