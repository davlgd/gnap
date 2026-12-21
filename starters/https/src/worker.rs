//! Run synchronous SDK calls away from the runtime threads. Reject excess work.
use crate::Result;
use std::sync::Arc;
use tokio::sync::{Semaphore, oneshot};

const SLOTS: usize = 1;

#[derive(Clone)]
pub struct Worker(Arc<Semaphore>);

impl Worker {
    pub fn new() -> Self {
        Self(Arc::new(Semaphore::new(SLOTS)))
    }

    pub async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .0
            .clone()
            .try_acquire_owned()
            .map_err(|_| "worker busy")?;
        tokio::task::spawn_blocking(move || {
            // Dropping the waiting future cannot stop a blocking task in progress.
            let _slot = permit;
            operation()
        })
        .await
        .map_err(|_| "worker stopped")
    }
}

/// Hold a real job open until the test caller explicitly lets it finish.
pub async fn exercise() -> Result<()> {
    let worker = Worker::new();
    let first = worker.clone();
    let (started, running) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let caller = tokio::spawn(async move {
        first
            .run(move || {
                let _ = started.send(());
                let _ = gate.blocking_recv();
            })
            .await
    });
    running.await.map_err(|_| "job did not start")?;
    caller.abort();
    if !matches!(caller.await, Err(e) if e.is_cancelled()) {
        return Err("caller did not stop waiting");
    }
    let second = worker.run(|| ()).await;
    release.send(()).map_err(|()| "job stopped early")?;
    if second != Err("worker busy") {
        return Err("another job started before the first finished");
    }

    // Wait for the worker itself to release the slot before checking reuse.
    drop(worker.0.acquire().await.map_err(|_| "worker closed")?);
    worker.run(|| ()).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn cancellation_keeps_the_slot_until_completion() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let worker = super::Worker::new();
        let (ready, entered) = super::oneshot::channel();
        let (finish, gate) = super::oneshot::channel();
        runtime.block_on(async {
            tokio::time::timeout(crate::BUDGET, super::exercise())
                .await
                .unwrap()
                .unwrap();

            let held = worker.clone();
            let caller = tokio::spawn(async move {
                held.run(move || {
                    ready.send(()).unwrap();
                    gate.blocking_recv().unwrap();
                })
                .await
            });
            tokio::time::timeout(crate::BUDGET, entered)
                .await
                .unwrap()
                .unwrap();
            drop(caller);
        });
        // A runtime can stop waiting while its blocking work continues.
        runtime.shutdown_background();
        assert_eq!(worker.0.available_permits(), 0);
        finish.send(()).unwrap();
        let next = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        next.block_on(async {
            let slot = tokio::time::timeout(crate::BUDGET, worker.0.acquire())
                .await
                .unwrap()
                .unwrap();
            drop(slot);
            worker.run(|| ()).await.unwrap();
        });
    }
}
