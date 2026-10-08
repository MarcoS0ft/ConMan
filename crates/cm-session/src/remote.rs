//! Byte-capacity-accounted FIFO for terminal bytes received from a peer.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub(crate) const REMOTE_QUEUE_ITEMS: usize = 16;
pub(crate) const REMOTE_QUEUE_BYTES: usize = 128 * 1024;
pub(crate) const REMOTE_CHUNK_BYTES: usize = 8 * 1024;

struct State {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
}

struct Shared {
    state: Mutex<State>,
    ready: Condvar,
}

#[derive(Clone)]
pub(crate) struct RemoteSender(Arc<Shared>);

impl std::fmt::Debug for RemoteSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSender").finish_non_exhaustive()
    }
}

pub(crate) struct RemoteReceiver(Arc<Shared>);

pub(crate) fn channel() -> (RemoteSender, RemoteReceiver) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            queue: VecDeque::with_capacity(REMOTE_QUEUE_ITEMS),
            queued_bytes: 0,
            closed: false,
        }),
        ready: Condvar::new(),
    });
    (RemoteSender(Arc::clone(&shared)), RemoteReceiver(shared))
}

impl RemoteSender {
    /// Transfer one bounded chunk into the FIFO, waiting only on the dedicated
    /// transport reader thread until the owner consumes capacity or closes it.
    /// While waiting, `bytes` is the separately accounted producer-held chunk.
    pub(crate) fn send(&self, bytes: Vec<u8>) -> Result<(), Vec<u8>> {
        if bytes.is_empty() {
            return Ok(());
        }
        let capacity = bytes.capacity();
        if bytes.len() > REMOTE_CHUNK_BYTES || capacity > REMOTE_CHUNK_BYTES {
            return Err(bytes);
        }
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !state.closed
            && (state.queue.len() == REMOTE_QUEUE_ITEMS
                || state
                    .queued_bytes
                    .checked_add(capacity)
                    .is_none_or(|total| total > REMOTE_QUEUE_BYTES))
        {
            state = self
                .0
                .ready
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if state.closed {
            return Err(bytes);
        }
        state.queued_bytes += capacity;
        state.queue.push_back(bytes);
        self.0.ready.notify_all();
        Ok(())
    }

    /// Async-driver variant: keep the Condvar wait off the single-thread Tokio
    /// executor and let session shutdown cancel the driver promptly. The
    /// bounded blocking task owns only this one producer-held chunk.
    pub(crate) async fn send_async(
        &self,
        bytes: Vec<u8>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        if *shutdown.borrow() {
            return false;
        }
        let sender = self.clone();
        let mut task = tokio::task::spawn_blocking(move || sender.send(bytes));
        tokio::select! {
            result = &mut task => matches!(result, Ok(Ok(()))),
            _ = shutdown.changed() => false,
        }
    }

    pub(crate) fn close(&self) {
        close_shared(&self.0);
    }

    /// Stop future sends but allow already queued terminal output to drain.
    pub(crate) fn finish(&self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        self.0.ready.notify_all();
    }
}

impl RemoteReceiver {
    pub(crate) fn try_recv(&self) -> Option<Vec<u8>> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = state.queue.pop_front()?;
        state.queued_bytes = state.queued_bytes.saturating_sub(bytes.capacity());
        self.0.ready.notify_all();
        Some(bytes)
    }

    pub(crate) fn recv_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.queue.is_empty() {
            drop(state);
            return self.try_recv();
        }
        if state.closed {
            return None;
        }
        let (state, _) = self
            .0
            .ready
            .wait_timeout(state, timeout)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(state);
        self.try_recv()
    }

    pub(crate) fn is_finished(&self) -> bool {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed && state.queue.is_empty()
    }
}

impl Drop for RemoteReceiver {
    fn drop(&mut self) {
        close_shared(&self.0);
    }
}

fn close_shared(shared: &Shared) {
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.closed = true;
    state.queue.clear();
    state.queued_bytes = 0;
    shared.ready.notify_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Instant;

    fn chunk(label: u8) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(REMOTE_CHUNK_BYTES);
        bytes.resize(REMOTE_CHUNK_BYTES, label);
        bytes
    }

    #[test]
    fn queue_enforces_item_and_actual_capacity_ledgers_and_preserves_fifo() {
        let (tx, rx) = channel();
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            tx.send(chunk(label)).unwrap();
        }
        {
            let state = tx.0.state.lock().unwrap();
            assert_eq!(state.queue.len(), REMOTE_QUEUE_ITEMS);
            assert_eq!(state.queued_bytes, REMOTE_QUEUE_BYTES);
            assert!(
                state
                    .queue
                    .iter()
                    .all(|item| item.capacity() == REMOTE_CHUNK_BYTES)
            );
        }
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            assert_eq!(rx.try_recv().unwrap(), vec![label; REMOTE_CHUNK_BYTES]);
        }
        assert_eq!(tx.0.state.lock().unwrap().queued_bytes, 0);
    }

    #[test]
    fn one_owner_held_chunk_does_not_return_its_allocation_or_break_fifo() {
        let (tx, rx) = channel();
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            tx.send(chunk(label)).unwrap();
        }
        let held = rx.try_recv().unwrap();
        assert_eq!(held[0], 0);
        assert_eq!(held.capacity(), REMOTE_CHUNK_BYTES);
        let producer_tx = tx.clone();
        let producer = thread::spawn(move || producer_tx.send(chunk(16)));
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if tx.0.state.lock().unwrap().queue.len() == REMOTE_QUEUE_ITEMS {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "producer did not use released queue slot"
            );
            thread::yield_now();
        }
        assert_eq!(producer.join().unwrap(), Ok(()));
        for expected in 1..REMOTE_QUEUE_ITEMS as u8 {
            assert_eq!(rx.try_recv().unwrap()[0], expected);
        }
        assert_eq!(rx.try_recv().unwrap()[0], 16);
        assert_eq!(held[0], 0);
    }

    #[test]
    fn receiver_drop_releases_queue_and_unblocks_producer() {
        let (tx, rx) = channel();
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            tx.send(chunk(label)).unwrap();
        }
        let blocked_tx = tx.clone();
        let producer = thread::spawn(move || blocked_tx.send(chunk(16)));
        drop(rx);
        assert!(producer.join().unwrap().is_err());
        let state = tx.0.state.lock().unwrap();
        assert!(state.closed);
        assert_eq!(state.queued_bytes, 0);
        assert!(state.queue.is_empty());
    }

    #[tokio::test]
    async fn async_producer_shutdown_cancels_wait_without_blocking_executor() {
        let (tx, rx) = channel();
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            tx.send(chunk(label)).unwrap();
        }
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let sender = tx.clone();
        let waiter =
            tokio::spawn(async move { sender.send_async(chunk(16), &mut shutdown_rx).await });
        tokio::task::yield_now().await;
        shutdown_tx.send(true).unwrap();
        assert!(
            !tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("shutdown should interrupt async send")
                .unwrap()
        );
        tx.close();
        drop(rx);
    }
}
