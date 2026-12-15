//! Byte-capacity-accounted FIFO for terminal bytes received from a peer.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub(crate) const REMOTE_QUEUE_ITEMS: usize = 16;
pub(crate) const REMOTE_QUEUE_BYTES: usize = 128 * 1024;
pub(crate) const REMOTE_CHUNK_BYTES: usize = 8 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TrySendError {
    Full(Vec<u8>),
    Closed(Vec<u8>),
}

struct State {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
    cancelled: bool,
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
            cancelled: false,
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

    /// Attempt to enqueue one bounded chunk inline without blocking.
    ///
    /// Returns `Ok(())` when the chunk was accepted (or was empty),
    /// `Err(TrySendError::Full(bytes))` when either the item or byte-capacity
    /// ledger is full, and `Err(TrySendError::Closed(bytes))` when the channel
    /// is closed or the chunk exceeds [`REMOTE_CHUNK_BYTES`].
    pub(crate) fn try_send(&self, bytes: Vec<u8>) -> Result<(), TrySendError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let capacity = bytes.capacity();
        if bytes.len() > REMOTE_CHUNK_BYTES || capacity > REMOTE_CHUNK_BYTES {
            return Err(TrySendError::Closed(bytes));
        }
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(TrySendError::Closed(bytes));
        }
        if state.queue.len() < REMOTE_QUEUE_ITEMS
            && let Some(total) = state.queued_bytes.checked_add(capacity)
            && total <= REMOTE_QUEUE_BYTES
        {
            state.queued_bytes = total;
            state.queue.push_back(bytes);
            self.0.ready.notify_all();
            return Ok(());
        }
        Err(TrySendError::Full(bytes))
    }

    /// Async-driver variant: enqueue inline via [`Self::try_send`] whenever the
    /// bounded FIFO has capacity, and fall back to a single blocking task only
    /// on backpressure so the Condvar wait stays off the Tokio executor while
    /// session shutdown still cancels promptly.
    pub(crate) async fn send_async(
        &self,
        bytes: Vec<u8>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        if *shutdown.borrow() {
            return false;
        }
        let bytes = match self.try_send(bytes) {
            Ok(()) => return true,
            Err(TrySendError::Closed(_)) => return false,
            Err(TrySendError::Full(bytes)) => bytes,
        };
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

    pub(crate) fn is_cancelled(&self) -> bool {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cancelled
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
    state.cancelled = true;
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

    #[test]
    fn try_send_enforces_limits_preserves_payload_on_full_and_rejects_closed_or_oversized() {
        let (tx, rx) = channel();
        // Empty chunks succeed as no-ops without consuming queue capacity.
        assert_eq!(tx.try_send(Vec::new()), Ok(()));
        {
            let state = tx.0.state.lock().unwrap();
            assert!(state.queue.is_empty());
            assert_eq!(state.queued_bytes, 0);
        }

        // Oversized length and oversized capacity fail closed with payload intact.
        let oversized_len = vec![0x5a; REMOTE_CHUNK_BYTES + 1];
        let oversized_len_cap = oversized_len.capacity();
        match tx.try_send(oversized_len) {
            Err(TrySendError::Closed(returned)) => {
                assert_eq!(returned.len(), REMOTE_CHUNK_BYTES + 1);
                assert_eq!(returned.capacity(), oversized_len_cap);
                assert!(returned.iter().all(|&b| b == 0x5a));
            }
            other => panic!("expected Closed for oversized len, got {other:?}"),
        }
        let mut oversized_cap = Vec::with_capacity(REMOTE_CHUNK_BYTES + 1);
        oversized_cap.push(0xa5);
        let expected_cap = oversized_cap.capacity();
        match tx.try_send(oversized_cap) {
            Err(TrySendError::Closed(returned)) => {
                assert_eq!(returned, vec![0xa5]);
                assert_eq!(returned.capacity(), expected_cap);
            }
            other => panic!("expected Closed for oversized capacity, got {other:?}"),
        }

        // Fill up to both REMOTE_QUEUE_ITEMS and REMOTE_QUEUE_BYTES inline.
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            assert_eq!(tx.try_send(chunk(label)), Ok(()));
        }
        {
            let state = tx.0.state.lock().unwrap();
            assert_eq!(state.queue.len(), REMOTE_QUEUE_ITEMS);
            assert_eq!(state.queued_bytes, REMOTE_QUEUE_BYTES);
        }

        // One more chunk returns Full with payload and capacity intact.
        let overflow = chunk(99);
        let overflow_cap = overflow.capacity();
        match tx.try_send(overflow) {
            Err(TrySendError::Full(returned)) => {
                assert_eq!(returned.len(), REMOTE_CHUNK_BYTES);
                assert_eq!(returned.capacity(), overflow_cap);
                assert!(returned.iter().all(|&b| b == 99));
            }
            other => panic!("expected Full when queue is saturated, got {other:?}"),
        }

        // Draining one item restores capacity inline.
        assert_eq!(rx.try_recv().unwrap()[0], 0);
        assert_eq!(tx.try_send(chunk(16)), Ok(()));

        // Item-limit enforcement with tiny chunks (below REMOTE_QUEUE_BYTES).
        let (small_tx, small_rx) = channel();
        for label in 0..REMOTE_QUEUE_ITEMS as u8 {
            assert_eq!(small_tx.try_send(vec![label]), Ok(()));
        }
        let mut extra = Vec::with_capacity(4);
        extra.extend_from_slice(b"abc");
        let extra_cap = extra.capacity();
        match small_tx.try_send(extra) {
            Err(TrySendError::Full(returned)) => {
                assert_eq!(returned, b"abc");
                assert_eq!(returned.capacity(), extra_cap);
            }
            other => panic!("expected Full on item limit, got {other:?}"),
        }
        drop(small_rx);

        // finish() stops future sends with Closed while preserving queued items
        // and keeping is_cancelled() == false.
        tx.finish();
        assert!(!rx.is_cancelled());
        assert!(!rx.is_finished());
        match tx.try_send(chunk(17)) {
            Err(TrySendError::Closed(returned)) => {
                assert_eq!(returned.len(), REMOTE_CHUNK_BYTES);
                assert_eq!(returned.capacity(), REMOTE_CHUNK_BYTES);
                assert_eq!(returned[0], 17);
            }
            other => panic!("expected Closed after finish(), got {other:?}"),
        }
        for _ in 0..REMOTE_QUEUE_ITEMS {
            assert!(rx.try_recv().is_some());
        }
        assert!(rx.is_finished());
        assert!(!rx.is_cancelled());

        // close() marks cancelled and rejects sends with Closed.
        let (cancel_tx, cancel_rx) = channel();
        cancel_tx.try_send(chunk(1)).unwrap();
        cancel_tx.close();
        assert!(cancel_rx.is_cancelled());
        assert!(cancel_rx.is_finished());
        assert!(matches!(
            cancel_tx.try_send(chunk(2)),
            Err(TrySendError::Closed(_))
        ));
    }

    #[test]
    fn send_async_fast_path_skips_blocking_pool_and_handles_backpressure_and_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("build single-blocking-thread runtime");

        rt.block_on(async {
            let (tx, rx) = channel();
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

            // Occupy the sole blocking-pool worker so any spawn_blocking call
            // would stall until `release_tx` fires.
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                let _ = release_rx.recv();
            });
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("blocking worker should start");

            let sent = tokio::time::timeout(
                Duration::from_millis(250),
                tx.send_async(chunk(0), &mut shutdown_rx),
            )
            .await
            .expect("send_async must take inline fast path without spawn_blocking");
            assert!(sent);

            release_tx.send(()).unwrap();
            blocker.await.unwrap();

            // Fill remaining capacity so the next send_async must block on backpressure.
            for label in 1..REMOTE_QUEUE_ITEMS as u8 {
                assert_eq!(tx.try_send(chunk(label)), Ok(()));
            }
            let sender = tx.clone();
            let mut waiter_shutdown = shutdown_rx.clone();
            let waiter =
                tokio::spawn(
                    async move { sender.send_async(chunk(16), &mut waiter_shutdown).await },
                );
            tokio::time::sleep(Duration::from_millis(15)).await;
            assert!(
                !waiter.is_finished(),
                "send_async should backpressure while FIFO is full"
            );

            assert_eq!(rx.try_recv().unwrap()[0], 0);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), waiter)
                    .await
                    .expect("consumer drain should unblock send_async")
                    .unwrap()
            );

            // Refill to full, then verify shutdown interrupts promptly.
            let sender = tx.clone();
            let mut cancel_shutdown = shutdown_rx.clone();
            let waiter =
                tokio::spawn(
                    async move { sender.send_async(chunk(17), &mut cancel_shutdown).await },
                );
            tokio::time::sleep(Duration::from_millis(15)).await;
            shutdown_tx.send(true).unwrap();
            assert!(
                !tokio::time::timeout(Duration::from_secs(1), waiter)
                    .await
                    .expect("shutdown should interrupt blocked send_async")
                    .unwrap()
            );
            tx.close();
            drop(rx);
        });
    }
}
