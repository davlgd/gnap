//! Stop two authenticated continuations at the same publication boundary.

use super::{FIRST, ISSUED, decision, poll, server};
use downstream::store::{DEADLINE, Store};
use gnap_as::{
    GrantAggregate, GrantId, GrantSelector, GrantSnapshot, GrantStore, NonceStore, Revision,
    StoreError,
};
use gnap_client::HttpResponse;
use gnap_core::State;
use std::{
    cell::Cell,
    sync::mpsc::{Receiver, Sender, channel},
    thread::{self, JoinHandle},
};

struct Publication {
    inner: Store,
    ready: Sender<(GrantId, Revision, State, usize)>,
    gate: Receiver<()>,
    result: Cell<Option<Result<Revision, StoreError>>>,
}

impl NonceStore for Publication {
    fn remember_nonce(&self, nonce: &str, now: u64) -> bool {
        self.inner.remember_nonce(nonce, now)
    }
}

impl GrantStore for Publication {
    fn create(&self, _: GrantAggregate) -> Result<GrantSnapshot, StoreError> {
        panic!("continuation attempted to create another grant")
    }

    fn remove(&self, _: GrantId, _: Revision) -> Result<(), StoreError> {
        panic!("continuation attempted to remove the grant")
    }

    fn lookup(&self, selector: GrantSelector<'_>) -> Result<Option<GrantSnapshot>, StoreError> {
        self.inner.lookup(selector)
    }

    fn compare_exchange(
        &self,
        id: GrantId,
        revision: Revision,
        aggregate: GrantAggregate,
    ) -> Result<GrantSnapshot, StoreError> {
        assert!(self.result.get().is_none(), "publication retried");
        let state = aggregate.record.grant.state();
        self.ready
            .send((id, revision, state, aggregate.tokens.len()))
            .unwrap();
        self.gate.recv_timeout(DEADLINE).unwrap();
        let outcome = self.inner.compare_exchange(id, revision, aggregate);
        self.result.set(Some(
            outcome.as_ref().map(|saved| saved.revision).map_err(|e| *e),
        ));
        outcome
    }
}

struct Writer {
    release: Sender<()>,
    thread: JoinHandle<(HttpResponse, Result<Revision, StoreError>)>,
}

impl Writer {
    fn pause(approve: bool) -> Self {
        let (ready, observed) = channel();
        let (release, gate) = channel();
        let storage = Publication {
            inner: Store::open(),
            ready,
            gate,
            result: Cell::new(None),
        };
        let thread = thread::spawn(move || {
            let server = server(storage, approve);
            let response = server.handle(&poll(), ISSUED);
            (response, server.storage().result.get().unwrap())
        });
        let expected = if approve {
            State::Approved
        } else {
            State::Finalized
        };
        assert_eq!(
            observed.recv_timeout(DEADLINE),
            Ok((FIRST, Revision(1), expected, usize::from(approve))),
            "wrong candidate or stale input"
        );
        Self { release, thread }
    }

    fn publish(self, expected: Result<Revision, StoreError>) -> HttpResponse {
        self.release.send(()).unwrap();
        let (response, result) = self.thread.join().unwrap();
        assert_eq!(result, expected, "unexpected publication outcome");
        assert_eq!(response.header_value("cache-control"), Some("no-store"));
        response
    }
}

pub(super) fn race(approve: bool) {
    let winner = Writer::pause(approve);
    let loser = Writer::pause(!approve);
    // Both policies have finished. Neither grant update has started its transaction.
    let received = winner.publish(Ok(Revision(2)));
    let conflict = loser.publish(Err(StoreError::Conflict));
    assert_eq!(conflict.status, 503);
    assert!(
        conflict.body.is_empty(),
        "losing response exposed a decision"
    );
    decision(&received, approve);
}
