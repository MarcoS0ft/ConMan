//! Generation-counted unified wakeup primitive shared across an engine-owner
//! loop's admission, control, remote-byte, and shutdown sources.

use std::sync::{Condvar, Mutex};
#[cfg(any(test, feature = "engine-libghostty"))]
use std::time::Duration;

/// Unified wake notification shared by every input source feeding an engine
/// owner loop (`admission`, `remote`, control channel, and shutdown/cancel).
///
/// Producers advance a monotonic generation counter and signal the condvar
/// after publishing work. The owner captures [`Self::generation`] *before*
/// non-blocking source polls and only sleeps in
/// [`Self::wait_timeout_if_unchanged`] while the generation has not changed,
/// preventing lost wakeups without holding source locks across waits.
#[derive(Debug, Default)]
pub(crate) struct OwnerWake {
    generation: Mutex<u64>,
    condvar: Condvar,
}

impl OwnerWake {
    #[cfg(any(test, feature = "engine-libghostty"))]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Capture the current wake generation before polling any source queue.
    #[cfg(any(test, feature = "engine-libghostty"))]
    pub(crate) fn generation(&self) -> u64 {
        *self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Advance the generation and wake any waiting owner thread immediately.
    pub(crate) fn notify(&self) {
        let mut generation = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *generation = generation.wrapping_add(1);
        self.condvar.notify_all();
    }

    /// Sleep up to `timeout` only if `generation` has not changed since
    /// `observed`. Returns immediately if any source notified in the interim.
    #[cfg(any(test, feature = "engine-libghostty"))]
    pub(crate) fn wait_timeout_if_unchanged(&self, observed: u64, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        let guard = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard != observed {
            return;
        }
        let _ = self
            .condvar
            .wait_timeout(guard, timeout)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn notify_before_wait_prevents_lost_wakeup() {
        let wake = OwnerWake::new();
        let observed = wake.generation();
        wake.notify();
        let started = Instant::now();
        wake.wait_timeout_if_unchanged(observed, Duration::from_secs(2));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "generation change must skip waiting, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn notify_wakes_blocked_waiter_promptly() {
        let wake = Arc::new(OwnerWake::new());
        let observed = wake.generation();
        let notifier_wake = Arc::clone(&wake);
        let notifier = thread::spawn(move || {
            thread::sleep(Duration::from_millis(10));
            notifier_wake.notify();
        });
        let started = Instant::now();
        wake.wait_timeout_if_unchanged(observed, Duration::from_secs(2));
        let elapsed = started.elapsed();
        notifier.join().unwrap();
        assert!(
            elapsed < Duration::from_millis(250),
            "notify should wake waiter well before timeout, took {elapsed:?}"
        );
    }
}
