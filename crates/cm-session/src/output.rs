//! Capacity-accounted chunks for ordered SSH/TELNET socket output.

use std::sync::{Arc, Condvar, Mutex};

use tokio::sync::mpsc::Sender;

pub(crate) const OUTPUT_QUEUE_ITEMS: usize = 16;
pub(crate) const OUTPUT_QUEUE_BYTES: usize = 256 * 1024;
pub(crate) const OUTPUT_CHUNK_BYTES: usize = 32 * 1024;

/// One owned driver record. Its byte permit stays alive until the socket
/// writer drops the record after completing or abandoning the write.
pub(crate) struct OutputChunk {
    bytes: Vec<u8>,
    _credit: OutputPermit,
}

impl OutputChunk {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, OutputPermit) {
        (self.bytes, self._credit)
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

struct CreditState {
    available: usize,
}

struct CreditPool {
    state: Mutex<CreditState>,
    ready: Condvar,
}

#[derive(Clone)]
pub(crate) struct OutputCredits(Arc<CreditPool>);

pub(crate) struct OutputPermit {
    pool: Arc<CreditPool>,
    bytes: usize,
}

impl Drop for OutputPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.pool.state.lock() {
            state.available += self.bytes;
            self.pool.ready.notify_all();
        }
    }
}

impl OutputCredits {
    pub(crate) fn new() -> Self {
        Self(Arc::new(CreditPool {
            state: Mutex::new(CreditState {
                available: OUTPUT_QUEUE_BYTES,
            }),
            ready: Condvar::new(),
        }))
    }

    /// Split one source slice into 32 KiB-or-smaller actual-capacity records
    /// and send them in order. The caller is a dedicated non-Tokio owner
    /// thread, so waiting here provides backpressure without blocking the UI.
    pub(crate) fn send<T>(
        &self,
        sender: &Sender<T>,
        bytes: &[u8],
        mut wrap: impl FnMut(OutputChunk, bool) -> T,
    ) -> bool {
        let chunks = bytes.chunks(OUTPUT_CHUNK_BYTES);
        let count = chunks.len();
        for (index, part) in chunks.enumerate() {
            let mut owned = Vec::with_capacity(part.len());
            owned.extend_from_slice(part);
            let capacity = owned.capacity();
            if capacity > OUTPUT_CHUNK_BYTES || capacity > u32::MAX as usize {
                return false;
            }
            let permit = self.acquire(capacity);
            if sender
                .blocking_send(wrap(
                    OutputChunk {
                        bytes: owned,
                        _credit: permit,
                    },
                    index + 1 == count,
                ))
                .is_err()
            {
                return false;
            }
        }
        true
    }

    fn acquire(&self, bytes: usize) -> OutputPermit {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.available < bytes {
            state = self
                .0
                .ready
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.available -= bytes;
        OutputPermit {
            pool: Arc::clone(&self.0),
            bytes,
        }
    }

    #[cfg(test)]
    fn available(&self) -> usize {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .available
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn output_lane_charges_actual_capacities_until_driver_releases_chunks() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(OUTPUT_QUEUE_ITEMS);
        let credits = OutputCredits::new();
        let producer_credits = credits.clone();
        let payload = vec![7; OUTPUT_CHUNK_BYTES * 9];
        let finished = Arc::new(AtomicBool::new(false));
        let producer_finished = Arc::clone(&finished);
        let producer = thread::spawn(move || {
            let sent = producer_credits.send(&sender, &payload, |chunk, _| chunk);
            producer_finished.store(sent, Ordering::Release);
        });

        let mut held = Vec::with_capacity(OUTPUT_QUEUE_BYTES / OUTPUT_CHUNK_BYTES);
        for _ in 0..(OUTPUT_QUEUE_BYTES / OUTPUT_CHUNK_BYTES) {
            let chunk = receiver.blocking_recv().expect("producer fills byte lane");
            assert_eq!(chunk.capacity(), OUTPUT_CHUNK_BYTES);
            held.push(chunk);
        }
        assert_eq!(credits.available(), 0);
        assert!(!finished.load(Ordering::Acquire));
        drop(held.remove(0));
        let ninth = receiver
            .blocking_recv()
            .expect("one released chunk admits next");
        assert_eq!(ninth.capacity(), OUTPUT_CHUNK_BYTES);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !finished.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "producer failed to finish");
            thread::yield_now();
        }
        assert!(finished.load(Ordering::Acquire));
        producer.join().unwrap();
        drop(ninth);
        drop(held);
        assert_eq!(credits.available(), OUTPUT_QUEUE_BYTES);
    }
}
