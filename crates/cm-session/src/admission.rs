//! Bounded, sequenced native admission for user-visible session commands.
//!
//! Admission may briefly wait for this private mutex while another thread
//! updates queue bookkeeping. The mutex is never held across engine, network,
//! or caller processing; configured queue limits still reject immediately.
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

use cm_core::StagingCredit;
use cm_core::session::{AdmissionResult, SessionCommand, SessionCommandKind, SessionKind};

use crate::wake::OwnerWake;

pub(crate) const MAX_ITEMS: usize = 256;
pub(crate) const MAX_QUEUE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_COMMAND_BYTES: usize = 1024 * 1024;
const MAX_OVERFLOW_BYTES: usize = 2 * 1024 * 1024;
const MAX_FIXED_BYTES: usize = MAX_ITEMS * std::mem::size_of::<Entry>()
    + std::mem::size_of::<Option<Entry>>()
    + std::mem::size_of::<State>()
    + std::mem::size_of::<Mutex<State>>()
    + std::mem::size_of::<Condvar>()
    + std::mem::size_of::<OnceLock<Arc<OwnerWake>>>()
    + std::mem::size_of::<AdmittedCommand>();

#[derive(Debug)]
struct Entry {
    sequence: u64,
    command: SessionCommand,
    bytes: usize,
    retention: Option<StagingCredit>,
}
#[derive(Debug)]
struct State {
    queue: VecDeque<Entry>,
    overflow: Option<Entry>,
    queued_bytes: usize,
    overflow_bytes: usize,
    in_flight_bytes: usize,
    in_flight_fixed_bytes: usize,
    next_sequence: Option<u64>,
    closed: bool,
    in_flight: bool,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    ready: Condvar,
    wake: OnceLock<Arc<OwnerWake>>,
    fixed_bytes: usize,
}

fn notify_wake(shared: &Shared) {
    if let Some(wake) = shared.wake.get() {
        wake.notify();
    }
}

/// The producer half of one session's bounded command FIFO.
#[derive(Clone, Debug)]
pub(crate) struct AdmissionProducer(Arc<Shared>);

/// A command admitted to the consumer. Its capacity credit lives until drop,
/// including while the engine or protocol driver is processing it.
pub(crate) struct AdmittedCommand {
    pub sequence: u64,
    pub command: Option<SessionCommand>,
    /// Optional staging charge transferred with the command to its retained owner.
    pub retention: Option<StagingCredit>,
    shared: Weak<Shared>,
    bytes: usize,
}

#[derive(Debug)]
pub(crate) struct AdmissionConsumer(Arc<Shared>);

pub(crate) fn channel() -> (AdmissionProducer, AdmissionConsumer) {
    channel_inner(OnceLock::new())
}

#[cfg(feature = "engine-libghostty")]
pub(crate) fn channel_with_wake(wake: Arc<OwnerWake>) -> (AdmissionProducer, AdmissionConsumer) {
    let cell = OnceLock::new();
    let _ = cell.set(wake);
    channel_inner(cell)
}

fn channel_inner(wake: OnceLock<Arc<OwnerWake>>) -> (AdmissionProducer, AdmissionConsumer) {
    let queue = VecDeque::with_capacity(MAX_ITEMS);
    let fixed_bytes = queue.capacity() * std::mem::size_of::<Entry>()
        + std::mem::size_of::<Option<Entry>>()
        + std::mem::size_of::<State>()
        + std::mem::size_of::<Mutex<State>>()
        + std::mem::size_of::<Condvar>()
        + std::mem::size_of::<OnceLock<Arc<OwnerWake>>>()
        + std::mem::size_of::<AdmittedCommand>();
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            queue,
            overflow: None,
            queued_bytes: 0,
            overflow_bytes: 0,
            in_flight_bytes: 0,
            in_flight_fixed_bytes: 0,
            next_sequence: Some(1),
            closed: false,
            in_flight: false,
        }),
        ready: Condvar::new(),
        wake,
        fixed_bytes,
    });
    (AdmissionProducer(shared.clone()), AdmissionConsumer(shared))
}

impl AdmissionProducer {
    #[cfg(test)]
    fn fixed_bytes(&self) -> usize {
        self.0.fixed_bytes
    }
    #[cfg(any(test, feature = "engine-libghostty"))]
    pub(crate) fn try_admit(&self, command: SessionCommand, kind: SessionKind) -> AdmissionResult {
        self.try_admit_with_retention(command, kind, None)
    }

    pub(crate) fn try_admit_with_retention(
        &self,
        command: SessionCommand,
        kind: SessionKind,
        retention: Option<StagingCredit>,
    ) -> AdmissionResult {
        debug_assert!(
            self.0.fixed_bytes <= MAX_FIXED_BYTES,
            "fixed envelope ledger exceeds its configured ceiling"
        );
        let command_kind = match &command {
            SessionCommand::Input(_) => SessionCommandKind::Input,
            SessionCommand::ResizeCells { .. } => SessionCommandKind::ResizeCells,
            SessionCommand::ResizePixels { .. } => SessionCommandKind::ResizePixels,
            SessionCommand::RefreshSurface => SessionCommandKind::RefreshSurface,
        };
        if !supported(&command, kind) {
            return AdmissionResult::Unsupported {
                command: command_kind,
                session: kind,
            };
        }
        let Some(bytes) = command.payload_capacity() else {
            return AdmissionResult::ResourceLimit {
                limit_bytes: MAX_COMMAND_BYTES,
            };
        };
        if bytes > MAX_COMMAND_BYTES {
            return AdmissionResult::ResourceLimit {
                limit_bytes: MAX_COMMAND_BYTES,
            };
        }
        // This private lock protects only bounded in-memory bookkeeping. It
        // never spans engine, network, or caller code. Waiting briefly for
        // the consumer's pop/drop bookkeeping is preferable to reporting a
        // spurious capacity failure and dropping an otherwise admissible key.
        let mut state = match self.0.state.lock() {
            Ok(state) => state,
            Err(_) => return AdmissionResult::Closed,
        };
        if state.closed {
            return AdmissionResult::Closed;
        }
        let Some(sequence) = state.next_sequence else {
            return AdmissionResult::SequenceExhausted;
        };
        if state.overflow.is_some() {
            return AdmissionResult::Full;
        }
        let next = sequence.checked_add(1);
        let Some(total) = state.queued_bytes.checked_add(bytes) else {
            return AdmissionResult::ResourceLimit {
                limit_bytes: MAX_QUEUE_BYTES,
            };
        };
        if state.queue.len() < MAX_ITEMS && total <= MAX_QUEUE_BYTES {
            state.next_sequence = next;
            state.queued_bytes = total;
            state.queue.push_back(Entry {
                sequence,
                command,
                bytes,
                retention,
            });
            self.0.ready.notify_one();
            drop(state);
            notify_wake(&self.0);
            return AdmissionResult::Accepted { sequence };
        }
        if (state.queue.len() >= MAX_ITEMS || total > MAX_QUEUE_BYTES)
            && state.overflow.is_none()
            && bytes <= MAX_COMMAND_BYTES
            && bytes <= MAX_OVERFLOW_BYTES
        {
            state.next_sequence = next;
            state.overflow_bytes = bytes;
            state.overflow = Some(Entry {
                sequence,
                command,
                bytes,
                retention,
            });
            self.0.ready.notify_one();
            drop(state);
            notify_wake(&self.0);
            return AdmissionResult::Accepted { sequence };
        }
        AdmissionResult::Full
    }

    pub(crate) fn close(&self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.closed = true;
            let queued = std::mem::take(&mut state.queue);
            let overflow = state.overflow.take();
            state.queued_bytes = 0;
            state.overflow_bytes = 0;
            self.0.ready.notify_all();
            drop(state);
            notify_wake(&self.0);
            // Payload destruction may deallocate bounded but large buffers;
            // keep that work outside the queue bookkeeping critical section.
            drop((queued, overflow));
        }
    }
}

impl AdmissionConsumer {
    #[cfg(feature = "engine-libghostty")]
    pub(crate) fn get_or_install_wake(
        &self,
        make: impl FnOnce() -> Arc<OwnerWake>,
    ) -> Arc<OwnerWake> {
        Arc::clone(self.0.wake.get_or_init(make))
    }

    #[cfg(any(test, feature = "engine-libghostty"))]
    pub(crate) fn has_pending(&self) -> bool {
        match self.0.state.lock() {
            Ok(state) => !state.queue.is_empty() || state.overflow.is_some() || state.closed,
            Err(_) => true,
        }
    }

    #[cfg(feature = "engine-libghostty")]
    pub(crate) fn try_recv(&self) -> Option<AdmittedCommand> {
        self.recv_if_ready()
    }

    #[cfg(test)]
    pub(crate) fn recv_timeout(&self, timeout: std::time::Duration) -> Option<AdmittedCommand> {
        let state = self.0.state.lock().ok()?;
        if !state.in_flight && (!state.queue.is_empty() || state.overflow.is_some()) {
            drop(state);
            return self.recv();
        }
        if state.closed {
            return None;
        }
        let (state, _) = self.0.ready.wait_timeout(state, timeout).ok()?;
        drop(state);
        self.recv_if_ready()
    }

    #[cfg(any(test, feature = "engine-libghostty"))]
    fn recv_if_ready(&self) -> Option<AdmittedCommand> {
        let mut state = self.0.state.lock().ok()?;
        if state.in_flight {
            return None;
        }
        let entry = state.queue.pop_front().or_else(|| state.overflow.take())?;
        if state.overflow.is_none() {
            state.overflow_bytes = 0;
        }
        if state.queue.len() < MAX_ITEMS
            && let Some(overflow) = state.overflow.as_ref()
            && state
                .queued_bytes
                .checked_add(overflow.bytes)
                .is_some_and(|n| n <= MAX_QUEUE_BYTES)
        {
            let overflow = state.overflow.take().expect("checked above");
            state.queued_bytes += overflow.bytes;
            state.queue.push_back(overflow);
            state.overflow_bytes = 0;
        }
        state.queued_bytes = state.queued_bytes.saturating_sub(entry.bytes);
        state.in_flight_bytes = entry.bytes;
        state.in_flight_fixed_bytes = std::mem::size_of::<AdmittedCommand>();
        state.in_flight = true;
        Some(AdmittedCommand {
            sequence: entry.sequence,
            command: Some(entry.command),
            retention: entry.retention,
            shared: Arc::downgrade(&self.0),
            bytes: entry.bytes,
        })
    }

    pub(crate) fn recv(&self) -> Option<AdmittedCommand> {
        let mut state = self.0.state.lock().ok()?;
        loop {
            if !state.in_flight {
                if let Some(entry) = state.queue.pop_front() {
                    state.in_flight = true;
                    state.queued_bytes = state.queued_bytes.saturating_sub(entry.bytes);
                    state.in_flight_bytes = entry.bytes;
                    state.in_flight_fixed_bytes = std::mem::size_of::<AdmittedCommand>();
                    return Some(AdmittedCommand {
                        sequence: entry.sequence,
                        command: Some(entry.command),
                        retention: entry.retention,
                        shared: Arc::downgrade(&self.0),
                        bytes: entry.bytes,
                    });
                }
                if let Some(entry) = state.overflow.take() {
                    state.in_flight = true;
                    state.overflow_bytes = 0;
                    state.in_flight_bytes = entry.bytes;
                    state.in_flight_fixed_bytes = std::mem::size_of::<AdmittedCommand>();
                    return Some(AdmittedCommand {
                        sequence: entry.sequence,
                        command: Some(entry.command),
                        retention: entry.retention,
                        shared: Arc::downgrade(&self.0),
                        bytes: entry.bytes,
                    });
                }
            }
            if state.closed {
                return None;
            }
            state = self.0.ready.wait(state).ok()?;
        }
    }
}

impl Drop for AdmissionConsumer {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.closed = true;
            let queued = std::mem::take(&mut state.queue);
            let overflow = state.overflow.take();
            state.queued_bytes = 0;
            state.overflow_bytes = 0;
            self.0.ready.notify_all();
            drop(state);
            drop((queued, overflow));
        }
    }
}

impl Drop for AdmittedCommand {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.upgrade()
            && let Ok(mut state) = shared.state.lock()
        {
            state.in_flight_bytes = state.in_flight_bytes.saturating_sub(self.bytes);
            state.in_flight_fixed_bytes = 0;
            state.in_flight = false;
            if state.queue.len() < MAX_ITEMS
                && state.overflow.as_ref().is_some_and(|entry| {
                    state
                        .queued_bytes
                        .checked_add(entry.bytes)
                        .is_some_and(|n| n <= MAX_QUEUE_BYTES)
                })
            {
                let entry = state.overflow.take().expect("checked above");
                state.queued_bytes += entry.bytes;
                state.queue.push_back(entry);
                state.overflow_bytes = 0;
            }
            let should_wake = !state.queue.is_empty() || state.overflow.is_some() || state.closed;
            shared.ready.notify_all();
            drop(state);
            if should_wake {
                notify_wake(&shared);
            }
        }
    }
}

fn supported(command: &SessionCommand, session: SessionKind) -> bool {
    match session {
        SessionKind::Terminal => matches!(
            command,
            SessionCommand::Input(
                cm_core::session::SessionInput::Key(_)
                    | cm_core::session::SessionInput::Mouse(_)
                    | cm_core::session::SessionInput::Paste(_)
                    | cm_core::session::SessionInput::Scroll(_)
            ) | SessionCommand::ResizeCells { .. }
                | SessionCommand::ResizePixels { .. }
                | SessionCommand::RefreshSurface
        ),
        SessionKind::Rdp => matches!(
            command,
            SessionCommand::Input(
                cm_core::session::SessionInput::Rdp(_)
                    | cm_core::session::SessionInput::RdpClipboard(_)
            ) | SessionCommand::ResizePixels { .. }
        ),
        SessionKind::Failed => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::session::SessionInput;
    use std::sync::mpsc;

    fn resize() -> SessionCommand {
        SessionCommand::ResizeCells { cols: 80, rows: 24 }
    }

    fn key() -> SessionCommand {
        SessionCommand::Input(SessionInput::Key(cm_core::KeyEvent {
            key: cm_core::Key::Enter,
            mods: cm_core::terminal::KeyModifiers::default(),
        }))
    }

    #[test]
    fn key_admission_waits_for_short_bookkeeping_lock_instead_of_rejecting() {
        let (tx, rx) = channel();
        let state_guard = tx.0.state.lock().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let producer = tx.clone();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let result = producer.try_admit(key(), SessionKind::Terminal);
            result_tx.send(result).unwrap();
        });

        started_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("producer thread should start");
        assert!(matches!(
            result_rx.recv_timeout(std::time::Duration::from_millis(25)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(state_guard);

        assert_eq!(
            result_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap(),
            AdmissionResult::Accepted { sequence: 1 }
        );
        worker.join().unwrap();
        assert_eq!(rx.recv().unwrap().sequence, 1);
    }

    #[test]
    fn ordered_reserve_keeps_sequence_and_rejects_after_reserve() {
        let (tx, rx) = channel();
        for sequence in 1..=MAX_ITEMS as u64 {
            assert_eq!(
                tx.try_admit(resize(), SessionKind::Terminal),
                AdmissionResult::Accepted { sequence }
            );
        }
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 257 }
        );
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Full
        );
        for sequence in 1..=257 {
            let item = rx.recv().unwrap();
            assert_eq!(item.sequence, sequence);
            drop(item);
        }
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 258 }
        );
    }

    #[test]
    fn actual_payload_capacity_and_session_kind_are_checked_before_admission() {
        let (tx, rx) = channel();
        let mut paste = Vec::with_capacity(MAX_COMMAND_BYTES + 1);
        paste.push(7);
        assert_eq!(
            tx.try_admit(
                SessionCommand::Input(SessionInput::Paste(paste)),
                SessionKind::Terminal
            ),
            AdmissionResult::ResourceLimit {
                limit_bytes: MAX_COMMAND_BYTES
            }
        );
        assert_eq!(
            tx.try_admit(
                SessionCommand::Input(SessionInput::Key(cm_core::KeyEvent {
                    key: cm_core::Key::Enter,
                    mods: cm_core::terminal::KeyModifiers::default()
                })),
                SessionKind::Rdp
            ),
            AdmissionResult::Unsupported {
                command: SessionCommandKind::Input,
                session: SessionKind::Rdp
            }
        );
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        assert_eq!(rx.recv().unwrap().sequence, 1);
    }

    #[test]
    fn refresh_surface_is_zero_payload_terminal_only_admission() {
        let (tx, rx) = channel();
        assert_eq!(
            tx.try_admit(SessionCommand::RefreshSurface, SessionKind::Rdp),
            AdmissionResult::Unsupported {
                command: SessionCommandKind::RefreshSurface,
                session: SessionKind::Rdp,
            }
        );
        assert_eq!(
            tx.try_admit(SessionCommand::RefreshSurface, SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        let admitted = rx.recv().unwrap();
        assert_eq!(admitted.sequence, 1);
        assert!(matches!(
            admitted.command,
            Some(SessionCommand::RefreshSurface)
        ));
        assert_eq!(admitted.bytes, 0);
    }

    #[test]
    fn payload_lane_and_reserve_use_separate_capacity_ledgers() {
        let (tx, rx) = channel();
        assert!(tx.fixed_bytes() >= MAX_ITEMS * std::mem::size_of::<Entry>());
        for sequence in 1..=3 {
            let mut payload = Vec::with_capacity(MAX_COMMAND_BYTES);
            payload.resize(MAX_COMMAND_BYTES, sequence as u8);
            assert_eq!(
                tx.try_admit(
                    SessionCommand::Input(SessionInput::Paste(payload)),
                    SessionKind::Terminal
                ),
                AdmissionResult::Accepted { sequence }
            );
        }
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Full
        );
        for sequence in 1..=3 {
            let item = rx.recv().unwrap();
            assert_eq!(item.sequence, sequence);
            assert_eq!(
                item.command.as_ref().unwrap().payload_capacity(),
                Some(MAX_COMMAND_BYTES)
            );
            drop(item);
        }
    }

    #[test]
    fn full_payload_lane_keeps_accepted_overflow_until_it_fits_in_fifo_order() {
        let (tx, rx) = channel();
        let payload = || {
            let mut bytes = Vec::with_capacity(MAX_COMMAND_BYTES);
            bytes.resize(MAX_COMMAND_BYTES, 7);
            SessionCommand::Input(SessionInput::Paste(bytes))
        };

        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        for sequence in 2..=3 {
            assert_eq!(
                tx.try_admit(payload(), SessionKind::Terminal),
                AdmissionResult::Accepted { sequence }
            );
        }
        assert_eq!(
            tx.try_admit(payload(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 4 }
        );

        for sequence in 1..=4 {
            let item = rx.recv().unwrap();
            assert_eq!(item.sequence, sequence);
            if sequence == 1 || sequence == 2 {
                // The reserve does not fit yet. It must stay accepted while
                // queue payload credits are still occupied.
                assert_eq!(tx.0.state.lock().unwrap().overflow_bytes, MAX_COMMAND_BYTES);
            }
            drop(item);
        }
        let state = tx.0.state.lock().unwrap();
        assert_eq!(state.queued_bytes, 0);
        assert_eq!(state.overflow_bytes, 0);
        assert_eq!(state.in_flight_bytes, 0);
    }

    #[test]
    fn close_releases_queued_commands_and_rejects_new_ones() {
        let (tx, rx) = channel();
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        tx.close();
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Closed
        );
        assert!(rx.recv().is_none());
    }

    #[test]
    fn retention_credit_moves_to_the_admitted_owner_and_releases_on_drop() {
        let (tx, rx) = channel();
        let budget = cm_core::StreamStagingBudget::with_limit(128);
        let credit = budget.try_reserve(96).unwrap().commit();
        assert_eq!(
            tx.try_admit_with_retention(resize(), SessionKind::Terminal, Some(credit)),
            AdmissionResult::Accepted { sequence: 1 }
        );
        let mut admitted = rx.recv().unwrap();
        assert_eq!(budget.used_bytes(), 96);
        let retained = admitted
            .retention
            .take()
            .expect("retention moves with command");
        drop(admitted);
        assert_eq!(budget.used_bytes(), 96);
        drop(retained);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn rejected_admission_releases_untransferred_retention() {
        let (tx, _rx) = channel();
        tx.close();
        let budget = cm_core::StreamStagingBudget::with_limit(128);
        let credit = budget.try_reserve(96).unwrap().commit();
        assert_eq!(
            tx.try_admit_with_retention(resize(), SessionKind::Terminal, Some(credit)),
            AdmissionResult::Closed
        );
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn consumer_drop_closes_admission_and_releases_queued_payloads() {
        let (tx, rx) = channel();
        let mut bytes = Vec::with_capacity(4096);
        bytes.resize(4096, 7);
        assert_eq!(
            tx.try_admit(
                SessionCommand::Input(SessionInput::Paste(bytes)),
                SessionKind::Terminal
            ),
            AdmissionResult::Accepted { sequence: 1 }
        );

        drop(rx);
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Closed
        );
        let state = tx.0.state.lock().unwrap();
        assert!(state.closed);
        assert_eq!(state.queued_bytes, 0);
        assert_eq!(state.overflow_bytes, 0);
        assert!(state.queue.is_empty());
        assert!(state.overflow.is_none());
    }

    #[test]
    fn close_keeps_in_flight_credit_until_lease_drop_without_underflow() {
        let (tx, rx) = channel();
        let payload = SessionCommand::Input(SessionInput::Paste(vec![9; 128]));
        assert_eq!(
            tx.try_admit(payload, SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        let lease = rx.recv().unwrap();
        assert_eq!(tx.0.state.lock().unwrap().in_flight_bytes, 128);

        tx.close();
        {
            let state = tx.0.state.lock().unwrap();
            assert!(state.closed);
            assert_eq!(state.in_flight_bytes, 128);
            assert_eq!(
                state.in_flight_fixed_bytes,
                std::mem::size_of::<AdmittedCommand>()
            );
            assert_eq!(state.queued_bytes, 0);
            assert_eq!(state.overflow_bytes, 0);
        }
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Closed
        );

        drop(lease);
        let state = tx.0.state.lock().unwrap();
        assert_eq!(state.in_flight_bytes, 0);
        assert_eq!(state.in_flight_fixed_bytes, 0);
        assert!(!state.in_flight);
        assert_eq!(state.queued_bytes, 0);
        assert_eq!(state.overflow_bytes, 0);
    }

    #[test]
    fn final_sequence_is_admitted_once_and_never_wraps() {
        let (tx, rx) = channel();
        for sequence in 1..=MAX_ITEMS as u64 {
            assert_eq!(
                tx.try_admit(resize(), SessionKind::Terminal),
                AdmissionResult::Accepted { sequence }
            );
        }
        tx.0.state.lock().unwrap().next_sequence = Some(u64::MAX);
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: u64::MAX }
        );
        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::SequenceExhausted
        );
        for expected in 1..=MAX_ITEMS as u64 {
            let item = rx.recv().unwrap();
            assert_eq!(item.sequence, expected);
            drop(item);
        }
        assert_eq!(rx.recv().unwrap().sequence, u64::MAX);
    }

    #[test]
    fn has_pending_reports_queued_overflow_and_closed_without_consuming() {
        let (tx, rx) = channel();
        assert!(!rx.has_pending());

        assert_eq!(
            tx.try_admit(resize(), SessionKind::Terminal),
            AdmissionResult::Accepted { sequence: 1 }
        );
        assert!(rx.has_pending());
        // Checking `has_pending` must never consume the queued command.
        assert!(rx.has_pending());
        let first = rx.recv().unwrap();
        assert_eq!(first.sequence, 1);
        drop(first);
        assert!(!rx.has_pending());

        // Fill the primary queue plus the overflow reserve, then verify
        // `has_pending` stays true until both lanes are empty.
        for _ in 0..=MAX_ITEMS {
            assert!(matches!(
                tx.try_admit(resize(), SessionKind::Terminal),
                AdmissionResult::Accepted { .. }
            ));
        }
        for _ in 0..MAX_ITEMS {
            let item = rx.recv().unwrap();
            assert!(rx.has_pending());
            drop(item);
        }
        assert!(rx.has_pending());
        let last = rx.recv().unwrap();
        drop(last);
        assert!(!rx.has_pending());

        tx.close();
        assert!(rx.has_pending());
    }
}
