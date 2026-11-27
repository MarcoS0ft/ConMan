//! Single-owner registry for live sessions.
//!
//! The actor bounds open, active, and retiring sessions together. It never
//! joins a provider thread on an owner path: retirement moves the session to
//! one bounded worker, and the slot is released only after `shutdown` returns.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};

use cm_core::StagedArc;
use cm_core::application::{AppCommand, ChallengeDto, SessionId};
use cm_core::latest::SurfaceClosed;
use cm_core::session::{
    AdmissionResult, FrameUpdate, RdpClipboardEvent, Session, SessionCommand, SessionStatus,
    Surface,
};
use cm_core::terminal::GridSnapshot;

use crate::{ChallengeClock, ChallengeIdAllocator, ChallengeRouterError, SessionChallengeRouter};

pub const MAX_SESSION_ACTOR_SLOTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub id: SessionId,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionActorError {
    InvalidKey,
    Capacity,
    Duplicate,
    StaleGeneration,
    ReservationExpired,
    GenerationExhausted,
    ReaperUnavailable,
}

pub struct SessionCommitError {
    pub reason: SessionActorError,
    pub session: Box<dyn Session>,
}

impl std::fmt::Debug for SessionCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCommitError")
            .field("reason", &self.reason)
            .field("session", &"<owned session returned>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionReservation {
    key: SessionKey,
    token: u64,
}

impl SessionReservation {
    #[must_use]
    pub fn key(self) -> SessionKey {
        self.key
    }
}

#[derive(Debug)]
pub enum SessionActorSurface {
    Terminal(StagedArc<GridSnapshot>),
    Framebuffer(StagedArc<FrameUpdate>),
}

#[derive(Debug)]
pub enum SessionActorEvent {
    Surface {
        key: SessionKey,
        surface: SessionActorSurface,
    },
    Status {
        key: SessionKey,
        status: SessionStatus,
    },
    Challenge {
        key: SessionKey,
        challenge: ChallengeDto,
    },
    RdpResizeReady {
        key: SessionKey,
    },
    RdpClipboard {
        key: SessionKey,
        event: RdpClipboardEvent,
    },
}

enum SlotState {
    Opening {
        token: u64,
        router: SessionChallengeRouter,
    },
    Active {
        session: Box<dyn Session>,
        router: SessionChallengeRouter,
        last_status: SessionStatus,
        cancellation_signalled: bool,
    },
    Retiring,
}

struct Slot {
    key: SessionKey,
    state: SlotState,
}

struct RetireJob {
    key: SessionKey,
    session: Box<dyn Session>,
}

enum ReaperCommand {
    Retire(RetireJob),
    Stop,
}

pub struct SessionActor {
    slots: [Option<Slot>; MAX_SESSION_ACTOR_SLOTS],
    ids: Arc<ChallengeIdAllocator>,
    clock: Arc<dyn ChallengeClock>,
    next_token: u64,
    cursor: usize,
    pending_clipboard: Option<(SessionKey, RdpClipboardEvent)>,
    reaper_tx: SyncSender<ReaperCommand>,
    reaped_rx: Receiver<SessionKey>,
    reaper_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for SessionActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionActor")
            .field(
                "occupied",
                &self.slots.iter().filter(|s| s.is_some()).count(),
            )
            .finish_non_exhaustive()
    }
}

impl SessionActor {
    #[must_use]
    pub fn new(ids: Arc<ChallengeIdAllocator>, clock: Arc<dyn ChallengeClock>) -> Self {
        let (reaper_tx, reaper_rx) = mpsc::sync_channel::<ReaperCommand>(MAX_SESSION_ACTOR_SLOTS);
        let (reaped_tx, reaped_rx) = mpsc::sync_channel::<SessionKey>(MAX_SESSION_ACTOR_SLOTS);
        let reaper_thread = thread::Builder::new()
            .name("session-retirement".to_owned())
            .spawn(move || reaper_loop(reaper_rx, reaped_tx))
            .expect("session retirement worker must start");
        Self {
            slots: std::array::from_fn(|_| None),
            ids,
            clock,
            next_token: 1,
            cursor: 0,
            pending_clipboard: None,
            reaper_tx,
            reaped_rx,
            reaper_thread: Some(reaper_thread),
        }
    }

    /// Reserve one of the fixed slots before provider creation begins.
    pub fn reserve(&mut self, key: SessionKey) -> Result<SessionReservation, SessionActorError> {
        if key.id.0 == 0 || key.generation == 0 {
            return Err(SessionActorError::InvalidKey);
        }
        if self
            .slots
            .iter()
            .flatten()
            .any(|slot| slot.key.id == key.id)
        {
            return Err(
                if self
                    .slots
                    .iter()
                    .flatten()
                    .any(|slot| slot.key.id == key.id && slot.key.generation == key.generation)
                {
                    SessionActorError::Duplicate
                } else {
                    SessionActorError::StaleGeneration
                },
            );
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(SessionActorError::Capacity)?;
        let token = self.next_token;
        self.next_token = self
            .next_token
            .checked_add(1)
            .ok_or(SessionActorError::GenerationExhausted)?;
        let router = SessionChallengeRouter::new(
            key.id,
            key.generation,
            Arc::clone(&self.ids),
            Arc::clone(&self.clock),
        );
        self.slots[index] = Some(Slot {
            key,
            state: SlotState::Opening { token, router },
        });
        Ok(SessionReservation { key, token })
    }

    /// Get the challenge bridge for the exact outstanding reservation so it
    /// can be passed to the provider before the session is committed.
    pub fn challenge_router(
        &self,
        reservation: SessionReservation,
    ) -> Result<&SessionChallengeRouter, SessionActorError> {
        let slot = self
            .find(reservation.key)
            .ok_or(SessionActorError::ReservationExpired)?;
        match &slot.state {
            SlotState::Opening { token, router } if *token == reservation.token => Ok(router),
            _ => Err(SessionActorError::ReservationExpired),
        }
    }

    pub fn commit(
        &mut self,
        reservation: SessionReservation,
        session: Box<dyn Session>,
    ) -> Result<(), SessionCommitError> {
        let Some(slot) = self.find_mut(reservation.key) else {
            return Err(SessionCommitError {
                reason: SessionActorError::ReservationExpired,
                session,
            });
        };
        if !matches!(&slot.state, SlotState::Opening { token, .. } if *token == reservation.token) {
            return Err(SessionCommitError {
                reason: SessionActorError::ReservationExpired,
                session,
            });
        }
        let SlotState::Opening { token, router } =
            std::mem::replace(&mut slot.state, SlotState::Retiring)
        else {
            unreachable!("reservation state was checked")
        };
        debug_assert_eq!(token, reservation.token);
        let last_status = session.status();
        slot.state = SlotState::Active {
            session,
            router,
            last_status,
            cancellation_signalled: false,
        };
        Ok(())
    }

    pub fn abort(&mut self, reservation: SessionReservation) -> Result<(), SessionActorError> {
        let index = self
            .slot_index(reservation.key)
            .ok_or(SessionActorError::ReservationExpired)?;
        match &self.slots[index].as_ref().expect("index found").state {
            SlotState::Opening { token, .. } if *token == reservation.token => {
                if let Some(slot) = self.slots[index].take()
                    && let SlotState::Opening { router, .. } = slot.state
                {
                    router.close();
                }
                Ok(())
            }
            _ => Err(SessionActorError::ReservationExpired),
        }
    }

    pub fn try_admit(&mut self, key: SessionKey, command: SessionCommand) -> AdmissionResult {
        match self.find_mut(key).map(|slot| &mut slot.state) {
            Some(SlotState::Active {
                session,
                cancellation_signalled: false,
                ..
            }) => session.try_admit(command),
            _ => AdmissionResult::Closed,
        }
    }

    /// Forward one typed terminal-search operation to the exact active
    /// session generation. The reply channel owns only a bounded page or a
    /// fixed typed outcome; the engine-owner keeps query/scanner state local.
    pub fn search_terminal(
        &mut self,
        key: SessionKey,
        operation: cm_core::TerminalSearchOperation,
        reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
    ) -> Result<(), SessionActorError> {
        match self.find_mut(key).map(|slot| &mut slot.state) {
            Some(SlotState::Active {
                session,
                cancellation_signalled: false,
                ..
            }) => {
                session.search_terminal(operation, reply);
                Ok(())
            }
            _ => Err(SessionActorError::StaleGeneration),
        }
    }

    /// Current readiness snapshot for this exact active session generation.
    /// Opening, retiring, stale and non-existent keys have no snapshot.
    pub fn rdp_resize_ready(&self, key: SessionKey) -> Option<bool> {
        let slot = self.find(key)?;
        match &slot.state {
            SlotState::Active { session, .. } => Some(session.rdp_resize_ready()),
            SlotState::Opening { .. } | SlotState::Retiring => None,
        }
    }

    /// Return the current lifecycle status for this exact active generation.
    /// Opening, retiring, stale and non-existent keys have no snapshot.
    pub fn status(&self, key: SessionKey) -> Option<SessionStatus> {
        let slot = self.find(key)?;
        match &slot.state {
            SlotState::Active { session, .. } => Some(session.status()),
            SlotState::Opening { .. } | SlotState::Retiring => None,
        }
    }

    /// Request a fresh terminal surface from this exact live session without
    /// changing its current viewport. The owner applies the request through
    /// its existing bounded command admission lane.
    pub fn refresh_surface(&mut self, key: SessionKey) -> AdmissionResult {
        self.try_admit(key, SessionCommand::RefreshSurface)
    }

    pub fn respond_challenge(&mut self, command: AppCommand) -> Result<(), ChallengeRouterError> {
        let AppCommand::RespondChallenge {
            session_id,
            session_generation,
            ..
        } = &command
        else {
            return Err(ChallengeRouterError::Validation);
        };
        let key = SessionKey {
            id: *session_id,
            generation: *session_generation,
        };
        match self.find_mut(key).map(|slot| &mut slot.state) {
            Some(SlotState::Active { router, .. } | SlotState::Opening { router, .. }) => {
                router.respond(command)
            }
            _ => Err(ChallengeRouterError::StaleSession),
        }
    }

    /// Fail closed for one exact challenge when C1 cannot retain its critical
    /// notification. A stale session generation or challenge ID cannot wake
    /// another driver's callback.
    pub fn cancel_challenge(
        &mut self,
        key: SessionKey,
        challenge_id: cm_core::application::ChallengeId,
    ) -> Result<bool, ChallengeRouterError> {
        match self.find_mut(key).map(|slot| &mut slot.state) {
            Some(SlotState::Active { router, .. } | SlotState::Opening { router, .. }) => {
                Ok(router.cancel(challenge_id))
            }
            _ => Err(ChallengeRouterError::StaleSession),
        }
    }

    /// Poll fairly, returning at most one full owned surface, status change,
    /// or authentication challenge for this call.
    pub fn try_poll_event(&mut self) -> Option<SessionActorEvent> {
        if let Some((key, event)) = self.pending_clipboard.take() {
            let mut changed_status = None;
            let active = if let Some(slot) = self.find_mut(key) {
                if let SlotState::Active {
                    session,
                    last_status,
                    cancellation_signalled: false,
                    ..
                } = &mut slot.state
                {
                    let status = session.status();
                    if status == SessionStatus::ResourceLimit || status != *last_status {
                        *last_status = status.clone();
                        changed_status = Some(status);
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if let Some(status) = changed_status {
                let should_cancel = status == SessionStatus::ResourceLimit;
                let event = SessionActorEvent::Status { key, status };
                if should_cancel {
                    let _ = self.cancel(key);
                }
                return Some(event);
            }
            if active {
                return Some(SessionActorEvent::RdpClipboard { key, event });
            }
        }
        for offset in 0..MAX_SESSION_ACTOR_SLOTS {
            let index = (self.cursor + offset) % MAX_SESSION_ACTOR_SLOTS;
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            let SlotState::Active {
                session,
                router,
                last_status,
                cancellation_signalled,
            } = &mut slot.state
            else {
                continue;
            };
            if *cancellation_signalled {
                continue;
            }
            let key = slot.key;
            router.expire_due();
            if let Some(challenge) = router.try_take_pending() {
                self.cursor = (index + 1) % MAX_SESSION_ACTOR_SLOTS;
                return Some(SessionActorEvent::Challenge { key, challenge });
            }
            if session.take_rdp_resize_ready_event() {
                self.cursor = (index + 1) % MAX_SESSION_ACTOR_SLOTS;
                return Some(SessionActorEvent::RdpResizeReady { key });
            }
            let status = session.status();
            if status == SessionStatus::ResourceLimit || status != *last_status {
                *last_status = status.clone();
                self.cursor = (index + 1) % MAX_SESSION_ACTOR_SLOTS;
                let event = SessionActorEvent::Status { key, status };
                if matches!(
                    &event,
                    SessionActorEvent::Status {
                        status: SessionStatus::ResourceLimit,
                        ..
                    }
                ) {
                    let _ = self.cancel(key);
                }
                return Some(event);
            }
            let mut clipboard_events = session.drain_rdp_clipboard_events().into_iter();
            if let Some(event) = clipboard_events.next() {
                // The session mailbox has exactly two latest slots (advertise
                // result and remote content), so at most one event can remain
                // actor-owned after this poll.
                self.pending_clipboard = clipboard_events.next().map(|event| (key, event));
                self.cursor = (index + 1) % MAX_SESSION_ACTOR_SLOTS;
                return Some(SessionActorEvent::RdpClipboard { key, event });
            }
            let surface = match session.surface() {
                Surface::TerminalGrid(rx) => match rx.try_recv_latest() {
                    Ok(Some(value)) => Some(SessionActorSurface::Terminal(value)),
                    Ok(None) | Err(SurfaceClosed) => None,
                },
                Surface::Framebuffer(rx) => match rx.try_recv_latest() {
                    Ok(Some(value)) => Some(SessionActorSurface::Framebuffer(value)),
                    Ok(None) | Err(SurfaceClosed) => None,
                },
            };
            if let Some(surface) = surface {
                self.cursor = (index + 1) % MAX_SESSION_ACTOR_SLOTS;
                return Some(SessionActorEvent::Surface { key, surface });
            }
        }
        None
    }

    /// Close the challenge bridge before signalling provider cancellation,
    /// then transfer teardown to the bounded reaper. Slot release occurs only
    /// after its `shutdown` join finishes and `try_recv_retired_session`
    /// observes the completion event.
    pub fn cancel(&mut self, key: SessionKey) -> Result<(), SessionActorError> {
        let index = self
            .slot_index(key)
            .ok_or(SessionActorError::StaleGeneration)?;
        if self
            .pending_clipboard
            .as_ref()
            .is_some_and(|(pending_key, _)| *pending_key == key)
        {
            self.pending_clipboard = None;
        }
        let slot = self.slots[index].as_mut().expect("index found");
        let state = std::mem::replace(&mut slot.state, SlotState::Retiring);
        match state {
            SlotState::Opening { router, .. } => {
                router.close();
                self.slots[index] = None;
                Ok(())
            }
            SlotState::Active {
                session,
                router,
                last_status,
                cancellation_signalled: _,
            } => {
                router.close();
                session.cancel_handle().cancel();
                match self
                    .reaper_tx
                    .try_send(ReaperCommand::Retire(RetireJob { key, session }))
                {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(ReaperCommand::Retire(job)))
                    | Err(TrySendError::Disconnected(ReaperCommand::Retire(job))) => {
                        slot.state = SlotState::Active {
                            session: job.session,
                            router,
                            last_status,
                            cancellation_signalled: true,
                        };
                        Err(SessionActorError::ReaperUnavailable)
                    }
                    Err(TrySendError::Full(ReaperCommand::Stop))
                    | Err(TrySendError::Disconnected(ReaperCommand::Stop)) => {
                        unreachable!("only retire commands are sent by the actor")
                    }
                }
            }
            SlotState::Retiring => Err(SessionActorError::ReservationExpired),
        }
    }

    /// Receive one distinct retirement completion after the reaper has
    /// returned from `Session::shutdown` and dropped the session handle.
    /// Reading this event releases the matching slot; until then a retiring
    /// session continues to count against the fixed actor limit.
    pub fn try_recv_retired_session(&mut self) -> Option<SessionKey> {
        let key = match self.reaped_rx.try_recv() {
            Ok(key) => key,
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return None,
        };
        let index = self.slot_index(key)?;
        if matches!(
            self.slots[index].as_ref().map(|slot| &slot.state),
            Some(SlotState::Retiring)
        ) {
            self.slots[index] = None;
            Some(key)
        } else {
            None
        }
    }

    #[must_use]
    pub fn occupied_slots(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    fn slot_index(&self, key: SessionKey) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.key == key))
    }
    fn find(&self, key: SessionKey) -> Option<&Slot> {
        self.slot_index(key)
            .and_then(|index| self.slots[index].as_ref())
    }
    fn find_mut(&mut self, key: SessionKey) -> Option<&mut Slot> {
        let index = self.slot_index(key)?;
        self.slots[index].as_mut()
    }
}

fn reaper_loop(rx: Receiver<ReaperCommand>, completed: SyncSender<SessionKey>) {
    while let Ok(command) = rx.recv() {
        match command {
            ReaperCommand::Retire(job) => {
                job.session.shutdown();
                drop(job.session);
                if completed.send(job.key).is_err() {
                    break;
                }
            }
            ReaperCommand::Stop => break,
        }
    }
}

impl Drop for SessionActor {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            let Some(slot_value) = slot.take() else {
                continue;
            };
            if let SlotState::Active {
                session, router, ..
            } = slot_value.state
            {
                router.close();
                session.cancel_handle().cancel();
                let _ = self.reaper_tx.try_send(ReaperCommand::Retire(RetireJob {
                    key: slot_value.key,
                    session,
                }));
            } else if let SlotState::Opening { router, .. } = slot_value.state {
                router.close();
            }
        }
        let _ = self.reaper_tx.send(ReaperCommand::Stop);
        drop(self.reaper_tx.clone());
        if let Some(thread) = self.reaper_thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};

    use cm_core::application::ChallengeId;
    use cm_core::latest::latest_channel;
    use cm_core::rdp::{CertDecision, CertInfo, CertSituation, KnownCertSource};
    use cm_core::session::{
        ClipboardPublishResult, LocalClipboardRevision, RdpClipboardEvent, RemoteClipboardContent,
        RemoteClipboardRevision,
    };
    use cm_core::session::{SessionCancelHandle, SessionCommandKind, SessionInput};
    use cm_core::ssh::{HostKeyDecision, HostKeyInfo, HostKeySituation};
    use cm_core::terminal::{Cell, CursorShape, CursorState, GridSnapshot, TerminalSize};
    use cm_core::{AdmissionResult, SessionCommand, SessionKind};

    use crate::ProcessChallengeClock;
    use crate::SessionStatus;
    #[cfg(all(unix, feature = "engine-libghostty"))]
    use crate::test_support::{LoopbackSshServer, SshServerConfig};
    #[cfg(all(unix, feature = "engine-libghostty"))]
    use crate::{KnownHosts, SshTerminalSession};
    #[cfg(all(unix, feature = "engine-libghostty"))]
    use cm_core::ssh::SshAuthInput;

    struct FakeSession {
        surface: Surface,
        status: SessionStatus,
        cancellation: SessionCancelHandle,
        stopped: Arc<AtomicBool>,
        callback: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
        shutdown_gate: Mutex<Option<mpsc::Receiver<()>>>,
        resize_ready: AtomicBool,
        resize_ready_event: AtomicBool,
        clipboard_events: Mutex<VecDeque<RdpClipboardEvent>>,
    }

    impl FakeSession {
        #[allow(clippy::type_complexity)]
        fn new() -> (
            Self,
            cm_core::latest::LatestSender<StagedArc<GridSnapshot>>,
            Arc<AtomicBool>,
            Arc<AtomicBool>,
            Arc<Mutex<Option<thread::JoinHandle<()>>>>,
        ) {
            let (tx, rx) = latest_channel::<StagedArc<GridSnapshot>>();
            let stopped = Arc::new(AtomicBool::new(false));
            let signalled = Arc::new(AtomicBool::new(false));
            let signal_clone = Arc::clone(&signalled);
            let callback = Arc::new(Mutex::new(None));
            (
                Self {
                    surface: Surface::TerminalGrid(rx),
                    status: SessionStatus::Connected,
                    cancellation: SessionCancelHandle::new(move || {
                        signal_clone.store(true, Ordering::Release);
                    }),
                    stopped: Arc::clone(&stopped),
                    callback: Arc::clone(&callback),
                    shutdown_gate: Mutex::new(None),
                    resize_ready: AtomicBool::new(false),
                    resize_ready_event: AtomicBool::new(false),
                    clipboard_events: Mutex::new(VecDeque::with_capacity(2)),
                },
                tx,
                stopped,
                signalled,
                callback,
            )
        }

        fn hold_shutdown(&mut self) -> mpsc::Sender<()> {
            let (release_tx, release_rx) = mpsc::channel();
            *self.shutdown_gate.lock().unwrap() = Some(release_rx);
            release_tx
        }
    }

    impl Session for FakeSession {
        fn surface(&self) -> &Surface {
            &self.surface
        }
        fn status(&self) -> SessionStatus {
            self.status.clone()
        }
        fn shutdown(&self) {
            if let Some(release) = self.shutdown_gate.lock().unwrap().take() {
                release
                    .recv()
                    .expect("test releases the blocked teardown worker");
            }
            if let Some(callback) = self.callback.lock().unwrap().take() {
                callback
                    .join()
                    .expect("challenge driver should exit before teardown completes");
            }
            self.stopped.store(true, Ordering::Release);
        }
        fn cancel_handle(&self) -> &SessionCancelHandle {
            &self.cancellation
        }
        fn try_admit(&self, command: SessionCommand) -> AdmissionResult {
            match command {
                SessionCommand::Input(SessionInput::Key(_)) => {
                    AdmissionResult::Accepted { sequence: 1 }
                }
                SessionCommand::Input(_) => AdmissionResult::Unsupported {
                    command: SessionCommandKind::Input,
                    session: SessionKind::Terminal,
                },
                SessionCommand::ResizeCells { .. } => AdmissionResult::Accepted { sequence: 1 },
                SessionCommand::ResizePixels { .. } => AdmissionResult::Accepted { sequence: 1 },
                SessionCommand::RefreshSurface => AdmissionResult::Accepted { sequence: 1 },
            }
        }
        fn search_terminal(
            &self,
            operation: cm_core::TerminalSearchOperation,
            reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
        ) {
            let response = match operation {
                cm_core::TerminalSearchOperation::Start {
                    search_id, from, ..
                }
                | cm_core::TerminalSearchOperation::Continue { search_id, from } => {
                    cm_core::TerminalSearchReply::Result {
                        search_id,
                        owner_content_revision: from.owner_content_revision,
                        outcome: cm_core::TerminalSearchOutcome::NotTerminal,
                    }
                }
                cm_core::TerminalSearchOperation::Cancel { search_id } => {
                    cm_core::TerminalSearchReply::Rejected {
                        search_id,
                        outcome: cm_core::TerminalSearchOutcome::NotTerminal,
                    }
                }
            };
            let _ = reply.send(response);
        }

        fn request_terminal_buffer_export(
            &self,
            reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
        ) {
            let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
        }

        fn rdp_resize_ready(&self) -> bool {
            self.resize_ready.load(Ordering::Acquire)
        }

        fn take_rdp_resize_ready_event(&self) -> bool {
            self.resize_ready_event.swap(false, Ordering::AcqRel)
        }

        fn drain_rdp_clipboard_events(&self) -> Vec<RdpClipboardEvent> {
            self.clipboard_events.lock().unwrap().drain(..).collect()
        }
    }

    fn key(id: u64, generation: u64) -> SessionKey {
        SessionKey {
            id: SessionId(id),
            generation,
        }
    }

    #[test]
    fn resize_readiness_snapshot_and_latched_event_are_generation_scoped() {
        let mut actor = actor();
        let session_key = key(700, 3);
        let reservation = actor.reserve(session_key).unwrap();
        let (session, _, _, _, _) = FakeSession::new();

        // The DVC callback can run after provider creation but before commit.
        session.resize_ready.store(true, Ordering::Release);
        session.resize_ready_event.store(true, Ordering::Release);
        actor.commit(reservation, Box::new(session)).unwrap();

        assert_eq!(actor.rdp_resize_ready(session_key), Some(true));
        assert_eq!(actor.rdp_resize_ready(key(700, 2)), None);
        assert!(matches!(
            actor.try_poll_event(),
            Some(SessionActorEvent::RdpResizeReady { key: event_key }) if event_key == session_key
        ));
        assert!(actor.try_poll_event().is_none());
    }

    #[test]
    fn pending_clipboard_credit_is_released_on_retirement_and_not_delivered_to_replacement() {
        let mut actor = actor();
        let old_key = key(701, 1);
        let reservation = actor.reserve(old_key).unwrap();
        let (session, _, _, _, _) = FakeSession::new();
        let staging = cm_core::StreamStagingBudget::with_limit(1024);
        let text = String::from("staged remote clipboard");
        let credit_bytes = std::mem::size_of::<String>() + text.capacity();
        let credit = staging.try_reserve(credit_bytes).unwrap().commit();
        session.clipboard_events.lock().unwrap().extend([
            RdpClipboardEvent::LocalAdvertiseResult {
                revision: LocalClipboardRevision(1),
                result: ClipboardPublishResult::Advertised,
            },
            RdpClipboardEvent::RemoteContent {
                revision: RemoteClipboardRevision(1),
                content: RemoteClipboardContent::Text(StagedArc::new(text, credit)),
            },
        ]);
        actor.commit(reservation, Box::new(session)).unwrap();

        assert!(matches!(
            actor.try_poll_event(),
            Some(SessionActorEvent::RdpClipboard {
                key: event_key,
                event: RdpClipboardEvent::LocalAdvertiseResult { .. },
            }) if event_key == old_key
        ));
        assert_eq!(staging.used_bytes(), credit_bytes);

        actor.cancel(old_key).unwrap();
        assert_eq!(
            staging.used_bytes(),
            0,
            "retirement drops the pending staged payload"
        );
        wait_reaped(&mut actor, old_key);

        let new_key = key(old_key.id.0, old_key.generation + 1);
        let reservation = actor.reserve(new_key).unwrap();
        let (session, _, _, _, _) = FakeSession::new();
        actor.commit(reservation, Box::new(session)).unwrap();
        assert!(actor.try_poll_event().is_none());
        actor.cancel(new_key).unwrap();
        wait_reaped(&mut actor, new_key);
    }

    fn actor() -> SessionActor {
        SessionActor::new(
            Arc::new(ChallengeIdAllocator::default()),
            Arc::new(ProcessChallengeClock),
        )
    }

    #[test]
    fn reservation_bounds_all_open_active_and_retiring_slots_and_checks_generation() {
        let mut actor = actor();
        assert_eq!(actor.reserve(key(0, 1)), Err(SessionActorError::InvalidKey));
        assert_eq!(actor.reserve(key(1, 0)), Err(SessionActorError::InvalidKey));
        let mut reservations = Vec::new();
        for raw in 0..MAX_SESSION_ACTOR_SLOTS as u64 {
            reservations.push(actor.reserve(key(raw + 1, 1)).unwrap());
        }
        assert_eq!(actor.occupied_slots(), MAX_SESSION_ACTOR_SLOTS);
        assert_eq!(actor.reserve(key(99, 1)), Err(SessionActorError::Capacity));
        assert_eq!(actor.reserve(key(1, 1)), Err(SessionActorError::Duplicate));
        assert_eq!(
            actor.reserve(key(1, 2)),
            Err(SessionActorError::StaleGeneration)
        );
        for reservation in reservations {
            actor.abort(reservation).unwrap();
        }
        assert_eq!(actor.occupied_slots(), 0);
    }

    #[test]
    fn committed_session_admits_only_exact_generation_and_polls_full_surface() {
        let mut actor = actor();
        let session_key = key(10, 3);
        let reservation = actor.reserve(session_key).unwrap();
        let (session, tx, _, _, _) = FakeSession::new();
        let staging = cm_core::StreamStagingBudget::with_limit(1024);
        let snapshot = GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::MIN,
            ),
            size: TerminalSize { rows: 1, cols: 1 },
            cells: vec![Cell {
                grapheme: "x".into(),
                ..Cell::default()
            }],
            cursor: CursorState {
                row: 0,
                col: 0,
                visible: true,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        };
        let snapshot_bytes = std::mem::size_of::<GridSnapshot>()
            + 2 * std::mem::size_of::<usize>()
            + snapshot.cells.capacity() * std::mem::size_of::<Cell>()
            + snapshot
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>();
        let credit = staging.try_reserve(snapshot_bytes).unwrap().commit();
        let staged = StagedArc::new(snapshot, credit);
        let (expected_arc, expected_credit) = staged.clone().into_parts();
        tx.publish(staged).unwrap();
        actor.commit(reservation, Box::new(session)).unwrap();
        assert_eq!(
            actor.cancel(key(10, 2)),
            Err(SessionActorError::StaleGeneration)
        );
        assert_eq!(
            actor.try_admit(
                key(10, 2),
                SessionCommand::ResizeCells { cols: 80, rows: 24 }
            ),
            AdmissionResult::Closed
        );
        assert_eq!(
            actor.try_admit(
                session_key,
                SessionCommand::ResizeCells { cols: 80, rows: 24 }
            ),
            AdmissionResult::Accepted { sequence: 1 }
        );
        assert_eq!(
            actor.refresh_surface(key(10, 2)),
            AdmissionResult::Closed,
            "a stale generation cannot refresh another session"
        );
        assert_eq!(
            actor.refresh_surface(session_key),
            AdmissionResult::Accepted { sequence: 1 }
        );
        let (second, _, _, _, _) = FakeSession::new();
        let failed = actor
            .commit(reservation, Box::new(second))
            .expect_err("a consumed reservation cannot replace its active session");
        assert_eq!(failed.reason, SessionActorError::ReservationExpired);
        failed.session.shutdown();
        match actor.try_poll_event().expect("published surface") {
            SessionActorEvent::Surface {
                key: got,
                surface: SessionActorSurface::Terminal(grid),
            } => {
                assert_eq!(got, session_key);
                assert_eq!(grid.cells[0].grapheme, "x");
                let (actual_arc, actual_credit) = grid.into_parts();
                assert!(Arc::ptr_eq(&expected_arc, &actual_arc));
                assert_eq!(actual_credit.bytes(), expected_credit.bytes());
                assert!(actual_credit.belongs_to(&staging));
            }
            other => panic!("unexpected actor event: {other:?}"),
        }
        actor.cancel(session_key).unwrap();
        wait_reaped(&mut actor, session_key);
    }

    #[test]
    fn actor_cancel_closes_router_then_signals_and_reaps_before_releasing_slot() {
        let mut actor = actor();
        let key = key(11, 1);
        let reservation = actor.reserve(key).unwrap();
        let router = actor.challenge_router(reservation).unwrap();
        let verifier = router.host_key_verifier();
        let (mut session, _, stopped, signalled, callback_slot) = FakeSession::new();
        let release_shutdown = session.hold_shutdown();
        actor.commit(reservation, Box::new(session)).unwrap();

        let (result_tx, result_rx) = mpsc::channel();
        let callback = thread::spawn(move || {
            result_tx
                .send(verifier.decide(&HostKeyInfo {
                    host: "example.test".into(),
                    port: 22,
                    algorithm: "ssh-ed25519".into(),
                    fingerprint: "SHA256:test".into(),
                    situation: HostKeySituation::Unknown,
                }))
                .unwrap();
        });
        *callback_slot.lock().unwrap() = Some(callback);

        let deadline = Instant::now() + Duration::from_secs(2);
        let challenge = loop {
            if let Some(SessionActorEvent::Challenge { challenge, .. }) = actor.try_poll_event() {
                break challenge;
            }
            assert!(
                Instant::now() < deadline,
                "challenge was not exposed by actor"
            );
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(challenge.challenge_id, ChallengeId(1));
        assert!(matches!(
            result_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        // The actor's frozen cancellation sequence is bridge close, provider
        // signal, then explicit teardown on the bounded reaper. The stop
        // handle alone cannot wake this synchronous verifier callback.
        actor.cancel(key).unwrap();
        assert!(
            signalled.load(Ordering::Acquire),
            "provider stop signal was not invoked"
        );
        let callback_result = result_rx.recv_timeout(Duration::from_secs(2));
        let no_early_retirement = actor.try_recv_retired_session().is_none();
        let occupied_while_teardown_blocked = actor.occupied_slots();
        release_shutdown.send(()).unwrap();
        assert_eq!(callback_result.unwrap(), HostKeyDecision::Reject);
        assert!(no_early_retirement);
        assert_eq!(
            occupied_while_teardown_blocked, 1,
            "retiring slot remains reserved until teardown actually completes"
        );
        wait_reaped(&mut actor, key);
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(actor.occupied_slots(), 0);
    }

    #[test]
    fn actor_routes_rdp_certificate_decision_for_exact_session_generation() {
        let mut actor = actor();
        let session_key = key(13, 7);
        let reservation = actor.reserve(session_key).unwrap();
        let verifier = actor
            .challenge_router(reservation)
            .unwrap()
            .rdp_cert_verifier();
        let (session, _, _, _, _) = FakeSession::new();
        actor.commit(reservation, Box::new(session)).unwrap();

        let (result_tx, result_rx) = mpsc::channel();
        let callback = thread::spawn(move || {
            result_tx
                .send(verifier.decide(&CertInfo {
                    host: "rdp.example.test".into(),
                    port: 3389,
                    fingerprint: "SHA256:actor-test".into(),
                    subject: "CN=rdp.example.test".into(),
                    situation: CertSituation::Mismatch {
                        stored_fingerprint: "SHA256:previous".into(),
                        source: KnownCertSource::ConManStore,
                    },
                }))
                .unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        let challenge = loop {
            if let Some(SessionActorEvent::Challenge { key, challenge }) = actor.try_poll_event() {
                assert_eq!(key, session_key);
                break challenge;
            }
            assert!(
                Instant::now() < deadline,
                "RDP certificate challenge was not exposed by actor"
            );
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(challenge.session_id, session_key.id);
        assert_eq!(challenge.session_generation, session_key.generation);
        assert!(matches!(
            &challenge.kind,
            cm_core::application::ChallengeKind::RdpCertificate {
                host,
                fingerprint,
                changed: true,
            } if host == "rdp.example.test" && fingerprint == "SHA256:actor-test"
        ));

        assert_eq!(
            actor.respond_challenge(cm_core::application::AppCommand::RespondChallenge {
                session_id: session_key.id,
                session_generation: session_key.generation - 1,
                challenge_id: challenge.challenge_id,
                response: cm_core::application::ChallengeResponse::AcceptRdpCertificate,
            }),
            Err(ChallengeRouterError::StaleSession)
        );
        actor
            .respond_challenge(cm_core::application::AppCommand::RespondChallenge {
                session_id: session_key.id,
                session_generation: session_key.generation,
                challenge_id: challenge.challenge_id,
                response: cm_core::application::ChallengeResponse::AcceptRdpCertificate,
            })
            .unwrap();
        assert_eq!(
            result_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            CertDecision::AcceptAndRemember
        );
        callback.join().unwrap();
        actor.cancel(session_key).unwrap();
        wait_reaped(&mut actor, session_key);
    }

    #[test]
    fn resource_limit_status_is_published_before_exact_session_retirement() {
        let mut actor = actor();
        let session_key = key(12, 1);
        let reservation = actor.reserve(session_key).unwrap();
        let (mut session, _surface_tx, stopped, signalled, _) = FakeSession::new();
        session.status = SessionStatus::ResourceLimit;
        actor.commit(reservation, Box::new(session)).unwrap();

        assert!(matches!(
            actor.try_poll_event(),
            Some(SessionActorEvent::Status {
                key,
                status: SessionStatus::ResourceLimit,
            }) if key == session_key
        ));
        assert!(signalled.load(Ordering::Acquire));
        wait_reaped(&mut actor, session_key);
        assert!(stopped.load(Ordering::Acquire));
    }

    #[test]
    fn failed_challenge_publication_cancels_only_exact_session_and_challenge() {
        let mut actor = actor();
        let session_key = key(12, 4);
        let reservation = actor.reserve(session_key).unwrap();
        let router = actor.challenge_router(reservation).unwrap();
        let verifier = router.host_key_verifier();
        let (session, _, _, _, callback_slot) = FakeSession::new();
        actor.commit(reservation, Box::new(session)).unwrap();
        let (result_tx, result_rx) = mpsc::channel();
        *callback_slot.lock().unwrap() = Some(thread::spawn(move || {
            result_tx
                .send(verifier.decide(&HostKeyInfo {
                    host: "example.test".into(),
                    port: 22,
                    algorithm: "ssh-ed25519".into(),
                    fingerprint: "SHA256:test".into(),
                    situation: HostKeySituation::Unknown,
                }))
                .unwrap();
        }));
        let deadline = Instant::now() + Duration::from_secs(2);
        let challenge = loop {
            if let Some(SessionActorEvent::Challenge { challenge, .. }) = actor.try_poll_event() {
                break challenge;
            }
            assert!(
                Instant::now() < deadline,
                "challenge was not exposed by actor"
            );
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(
            actor.cancel_challenge(key(12, 3), challenge.challenge_id),
            Err(ChallengeRouterError::StaleSession)
        );
        assert_eq!(
            actor.cancel_challenge(session_key, ChallengeId(challenge.challenge_id.0 + 1)),
            Ok(false)
        );
        assert!(matches!(
            result_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert_eq!(
            actor.cancel_challenge(session_key, challenge.challenge_id),
            Ok(true)
        );
        assert_eq!(
            result_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            HostKeyDecision::Reject
        );
        actor.cancel(session_key).unwrap();
        wait_reaped(&mut actor, session_key);
    }

    #[cfg(all(unix, feature = "engine-libghostty"))]
    #[test]
    fn actor_opens_real_ssh_admits_input_polls_surface_and_reaps_cancelled_driver() {
        use cm_core::application::{AppCommand, ChallengeResponse};
        use cm_core::session_ports::TerminalOptions;
        use cm_core::{Secret, SshSettings};
        use std::path::PathBuf;
        use std::process::Command;

        fn host_key() -> (PathBuf, russh::keys::PrivateKey) {
            let dir =
                std::env::temp_dir().join(format!("conman-actor-hostkey-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("hostkey");
            let status = Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", "", "-q", "-f"])
                .arg(&path)
                .status()
                .expect("ssh-keygen available for loopback test");
            assert!(status.success());
            let key = russh::keys::load_secret_key(&path, None).expect("load host key");
            (dir, key)
        }

        let (dir, host_key) = host_key();
        let mut config = SshServerConfig::new(host_key);
        config.accept_password = Some("actor-test-password".to_owned());
        let server = LoopbackSshServer::spawn(config);
        let settings = SshSettings {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            username: "actor-test".to_owned(),
            auth_method: cm_core::SshAuthMethod::Password,
        };
        let session_key = key(21, 1);
        let mut actor = actor();
        let reservation = actor.reserve(session_key).unwrap();
        let router = actor.challenge_router(reservation).unwrap();
        let session = SshTerminalSession::connect(
            &settings,
            cm_core::SessionNetworkTarget::NativeResolution,
            SshAuthInput::Password(Secret::from_string("actor-test-password".to_owned())),
            router.host_key_verifier(),
            KnownHosts::with_paths(dir.join("known-hosts"), None),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            cm_core::StreamStagingBudget::with_limit(64 * 1024 * 1024),
        )
        .expect("real SSH provider starts");
        actor.commit(reservation, Box::new(session)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut accepted = false;
        while Instant::now() < deadline && !accepted {
            if let Some(SessionActorEvent::Challenge { challenge, .. }) = actor.try_poll_event() {
                actor
                    .respond_challenge(AppCommand::RespondChallenge {
                        session_id: session_key.id,
                        session_generation: session_key.generation,
                        challenge_id: challenge.challenge_id,
                        response: ChallengeResponse::AcceptSshHostKey,
                    })
                    .unwrap();
                accepted = true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            accepted,
            "actor must surface the real SSH host-key challenge"
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut connected = false;
        while Instant::now() < deadline && !connected {
            if let Some(SessionActorEvent::Status {
                status: SessionStatus::Connected,
                ..
            }) = actor.try_poll_event()
            {
                connected = true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            connected,
            "real SSH authentication and shell should connect"
        );
        assert!(matches!(
            actor.try_admit(
                session_key,
                SessionCommand::Input(SessionInput::Paste(b"actor-round-trip".to_vec()))
            ),
            AdmissionResult::Accepted { .. }
        ));

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_surface = false;
        while Instant::now() < deadline && !saw_surface {
            if let Some(SessionActorEvent::Surface {
                surface: SessionActorSurface::Terminal(grid),
                ..
            }) = actor.try_poll_event()
            {
                let rendered = grid
                    .cells
                    .iter()
                    .map(|cell| cell.grapheme.as_str())
                    .collect::<String>();
                saw_surface = rendered.contains("actor-round-trip");
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            saw_surface,
            "actor should deliver the real SSH echo surface"
        );
        actor.cancel(session_key).unwrap();
        wait_reaped(&mut actor, session_key);

        // A second live SSH driver's synchronous host-key callback is held
        // at the challenge. Actor cancellation must close the bridge first;
        // the stop handle alone cannot wake this callback. The slot remains
        // counted until SshTerminalSession::shutdown has joined the driver.
        let held_key = key(22, 1);
        let reservation = actor.reserve(held_key).unwrap();
        let router = actor.challenge_router(reservation).unwrap();
        let session = SshTerminalSession::connect(
            &settings,
            cm_core::SessionNetworkTarget::NativeResolution,
            SshAuthInput::Password(Secret::from_string("actor-test-password".to_owned())),
            router.host_key_verifier(),
            KnownHosts::with_paths(dir.join("held-known-hosts"), None),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            cm_core::StreamStagingBudget::with_limit(64 * 1024 * 1024),
        )
        .expect("second real SSH provider starts");
        actor.commit(reservation, Box::new(session)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut held_challenge = false;
        while Instant::now() < deadline && !held_challenge {
            held_challenge = matches!(
                actor.try_poll_event(),
                Some(SessionActorEvent::Challenge { .. })
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            held_challenge,
            "second real SSH driver should be blocked on its challenge"
        );
        actor.cancel(held_key).unwrap();
        assert_eq!(
            actor.occupied_slots(),
            1,
            "retiring SSH session retains its slot until driver join"
        );
        wait_reaped(&mut actor, held_key);
        assert_eq!(actor.occupied_slots(), 0);
        drop(server);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn wait_reaped(actor: &mut SessionActor, key: SessionKey) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if actor.try_recv_retired_session() == Some(key) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "session did not complete retirement"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}
