//! Native-only runtime for the neutral, bounded `cm_core::application` port.
//!
//! This crate owns no HTTP, Slint, wire, or database implementation. Its
//! event-loop-local facade pumps owned commands across bounded standard
//! channels to one serialized native worker.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cm_core::application::SessionId;
use cm_core::application::{
    AppCommand, AppError, AppEvent, AppNotification, AppResult, Application,
    ApplicationDeliveryEvent, ApplicationDeliverySource, ApplicationFailureKind,
    ApplicationMailbox, CriticalOverflow, CriticalOverflowSignals, NotificationBudget,
    NotificationDelivery, NotificationError, OpenSessionAdmissionError, OpenSessionCancelReason,
    OpenSessionCancelStatus, OpenSessionCompletionDisposition, OpenSessionDispatchAuthority,
    OpenSessionDispatchTicket, OpenSessionReservation, OpenSessionReservationToken,
    QuickConnectSettings, RequestId, ResultClass, SessionCancelError, SessionResyncError,
    SessionRetirement, SubmitError,
};
use cm_core::{FrameUpdate, GridSnapshot, StagedArc, StreamStagingBudget};
use cm_platform::WorkspaceGuard;

mod workspace_backend;

pub use workspace_backend::{
    CredentialAccessInitError, PreparedCredentialAccess, SecretMutationCapability,
    WorkspaceBackendDependencies, prepare_credential_access_guard, prepare_workspace_backend,
};

const CHANNEL_CAPACITY: usize = 64;
const PUMP_BUDGET: usize = 64;
static NEXT_OPEN_SESSION_RESERVATION_TOKEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// Backend implemented by a native command executor.
///
/// The runtime selects the C1 result class before dispatch. Implementations
/// must return bounded results matching the C1 command/result table.
pub trait NativeCommandBackend: Send + 'static {
    /// Execute one accepted command on the serialized native worker.
    ///
    /// `request_id` is local C1 correlation and is available for the
    /// service-epoch outcome map. It is never a wire UUID.
    /// For `OpenSession`, `session` is the owner-issued identity and is
    /// present only for that command. Returning `Err` certifies that the
    /// matching actor reservation, provider handles, and provider workers
    /// have all been rolled back or retired. If a live provider handle exists,
    /// the backend must commit and return `SessionOpened`; later failures are
    /// reported through session events and its explicit retirement signal.
    fn execute(
        &mut self,
        request_id: RequestId,
        session: Option<NativeSessionAllocation>,
        command: AppCommand,
        context: OpenSessionExecutionContext,
    ) -> Result<AppResult, AppError>;

    /// Start a command that may have an owner-produced completion. Existing
    /// backends remain synchronous; the workspace backend overrides this for
    /// terminal searches so the serialized service worker never waits on an
    /// engine-owner reply.
    fn execute_with_completion(
        &mut self,
        request_id: RequestId,
        session: Option<NativeSessionAllocation>,
        command: AppCommand,
        context: OpenSessionExecutionContext,
    ) -> BackendCommandExecution {
        BackendCommandExecution::Immediate(self.execute(request_id, session, command, context))
    }

    /// Drain one bounded asynchronous command completion, if any.
    fn try_recv_command_completion(&mut self) -> Option<BackendCommandCompletion> {
        None
    }

    /// Return one allocation whose provider/actor teardown has actually
    /// completed. A logical close result is not a retirement signal.
    fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation>;

    /// Poll one owned session/challenge notification without blocking.
    fn try_recv_event(&mut self) -> Option<NativeBackendEvent>;

    /// Apply the frozen overflow action to the exact owner generation. This
    /// callback must be nonblocking and idempotent.
    fn handle_notification_overflow(
        &mut self,
        overflow: cm_core::application::CriticalOverflow,
    ) -> Option<cm_core::application::CriticalOverflow>;

    /// Fail closed if exact overflow events could not be retained. Backends
    /// must cancel or fail every active session/challenge owner.
    fn fail_closed_notification_overflow(&mut self);
}

#[derive(Debug)]
// Keep the synchronous hot path inline; boxing `AppResult` would add a heap
// allocation to every ordinary command just to represent the rare pending
// terminal-search case.
#[allow(
    clippy::large_enum_variant,
    reason = "preserve allocation-free immediate command completions"
)]
pub enum BackendCommandExecution {
    Immediate(Result<AppResult, AppError>),
    Pending,
}

#[derive(Debug)]
pub struct BackendCommandCompletion {
    pub request_id: RequestId,
    pub result: Result<AppResult, AppError>,
}

/// Opaque service-owned execution authority for one admitted Quick Connect.
/// Ordinary native commands receive an empty context.
#[derive(Debug, Default)]
pub struct OpenSessionExecutionContext {
    dispatch_authority: Option<Arc<OpenSessionDispatchAuthority>>,
}

impl OpenSessionExecutionContext {
    fn new(authority: Option<Arc<OpenSessionDispatchAuthority>>) -> Self {
        Self {
            dispatch_authority: authority,
        }
    }

    /// Borrow the one-shot gate immediately around the provider call.
    #[must_use]
    pub(crate) fn dispatch_authority(&self) -> Option<&OpenSessionDispatchAuthority> {
        self.dispatch_authority.as_deref()
    }

    /// Invoke a provider callback only after the dispatch gate admits it.
    pub(crate) fn with_authorized_provider_handoff(
        &self,
        callback: &mut dyn FnMut(),
    ) -> Result<(), cm_core::application::OpenSessionHandoffDenied> {
        let authority = self
            .dispatch_authority()
            .ok_or(cm_core::application::OpenSessionHandoffDenied::Cancelled)?;
        authority.with_authorized_provider_handoff(callback)
    }

    fn completion_copy(&self) -> Self {
        Self {
            dispatch_authority: self.dispatch_authority.as_ref().map(Arc::clone),
        }
    }
}

/// One event polled from the serialized native backend owner. Terminal
/// snapshots retain the provider's source allocation credit through the C1
/// notification lane; other notifications use Core's ordinary accounting.
pub enum NativeBackendEvent {
    Notification(AppNotification),
    TerminalSurface {
        session_id: SessionId,
        session_generation: u64,
        surface: StagedArc<GridSnapshot>,
    },
    RdpFrame {
        session_id: SessionId,
        session_generation: u64,
        frame: StagedArc<FrameUpdate>,
    },
    RemoteClipboardText {
        session_id: SessionId,
        session_generation: u64,
        revision: u64,
        text: StagedArc<String>,
    },
}

impl fmt::Debug for NativeBackendEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Notification(notification) => formatter
                .debug_tuple("Notification")
                .field(notification)
                .finish(),
            Self::TerminalSurface {
                session_id,
                session_generation,
                ..
            } => formatter
                .debug_struct("TerminalSurface")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("surface", &"[REDACTED]")
                .finish(),
            Self::RdpFrame {
                session_id,
                session_generation,
                ..
            } => formatter
                .debug_struct("RdpFrame")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("frame", &"[REDACTED]")
                .finish(),
            Self::RemoteClipboardText {
                session_id,
                session_generation,
                revision,
                ..
            } => formatter
                .debug_struct("RemoteClipboardText")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("revision", revision)
                .field("text", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Owner-issued identity for a session open accepted by this service epoch.
/// Backends must use this exact key and return it in `SessionOpened`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeSessionAllocation {
    pub session_id: SessionId,
    pub generation: u64,
}

/// Maximum concurrent native C1 session allocations. The same bound sizes
/// the worker retirement channel and the published retirement queue.
pub const MAX_SERVICE_SESSIONS: usize = 8;

/// Error reported while constructing a backend with workspace ownership held.
#[derive(Debug)]
pub struct BackendInitError {
    message: String,
}

impl BackendInitError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for BackendInitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BackendInitError {}

/// Failure to construct the native service.
#[derive(Debug)]
pub enum ServiceStartError {
    Backend(BackendInitError),
    Worker(io::Error),
}

impl fmt::Display for ServiceStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(error) => {
                write!(formatter, "native backend initialization failed: {error}")
            }
            Self::Worker(error) => write!(formatter, "native worker start failed: {error}"),
        }
    }
}

impl std::error::Error for ServiceStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Backend(error) => Some(error),
            Self::Worker(error) => Some(error),
        }
    }
}

/// State returned by a nonblocking shutdown poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownProgress {
    Running,
    WorkerFinished,
    Finished,
}

/// Failure while finalizing a native service shutdown.
#[derive(Debug)]
pub enum ShutdownError {
    NotStarted,
    WorkerNotFinished,
    WorkerPanicked,
}

impl fmt::Display for ShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStarted => formatter.write_str("shutdown has not started"),
            Self::WorkerNotFinished => formatter.write_str("native worker is still running"),
            Self::WorkerPanicked => formatter.write_str("native worker panicked"),
        }
    }
}

impl std::error::Error for ShutdownError {}

/// Cloneable event-loop-local handle implementing the frozen core port.
#[derive(Clone, Debug)]
pub struct NativeApplication {
    shared: Rc<RefCell<Shared>>,
}

/// Cloneable event-loop-local gateway lane. Unlike the native UI port, each
/// received value carries its shared notification-budget credit.
#[derive(Clone, Debug)]
pub struct NativeApplicationDeliverySource {
    shared: Rc<RefCell<Shared>>,
    overflow_signals: Arc<CriticalOverflowSignals>,
}

impl ApplicationDeliverySource for NativeApplicationDeliverySource {
    fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            return Err(SubmitError::Closed);
        }
        let request_id = shared.mailbox.accept(command)?;
        let previous = shared.requests.insert(request_id, DispatchState::Queued);
        debug_assert!(previous.is_none());
        Ok(request_id)
    }

    fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent> {
        self.shared.borrow_mut().mailbox.try_recv_delivery()
    }

    fn reserve_open_session(
        &self,
        target: QuickConnectSettings,
        lifetime: Duration,
    ) -> Result<OpenSessionReservation, OpenSessionAdmissionError> {
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            return Err(OpenSessionAdmissionError::ServiceStopping);
        }
        if shared.sessions.iter().all(Option::is_some) {
            return Err(OpenSessionAdmissionError::ResourceLimit);
        }
        let raw_token = NEXT_OPEN_SESSION_RESERVATION_TOKEN
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| OpenSessionAdmissionError::ResourceLimit)?;
        let token_value =
            NonZeroU64::new(raw_token).ok_or(OpenSessionAdmissionError::ResourceLimit)?;
        let token = OpenSessionReservationToken::new(token_value);
        let allocation = reserve_session_slot(&mut shared, SessionSlotState::Reserved { token })
            .map_err(|_| OpenSessionAdmissionError::ResourceLimit)?;
        let expires_at = Instant::now()
            .checked_add(lifetime.min(Duration::from_secs(30)))
            .unwrap_or_else(Instant::now);
        shared.reservations.insert(
            token,
            OpenReservationRecord {
                allocation,
                target: target.clone(),
                expires_at,
            },
        );
        Ok(OpenSessionReservation::from_service_token(token, target))
    }

    fn submit_reserved_open_session(
        &self,
        reservation: OpenSessionReservation,
        command: AppCommand,
        authority: OpenSessionDispatchAuthority,
    ) -> Result<(RequestId, OpenSessionDispatchTicket), OpenSessionAdmissionError> {
        let (token, target) = reservation.into_service_parts();
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            release_reserved_slot(&mut shared, token);
            return Err(OpenSessionAdmissionError::ServiceStopping);
        }
        let Some(record) = shared.reservations.get(&token) else {
            return Err(OpenSessionAdmissionError::StaleReservation);
        };
        if record.expires_at <= Instant::now() {
            release_reserved_slot(&mut shared, token);
            return Err(OpenSessionAdmissionError::Expired);
        }
        let allocation = record.allocation;
        if record.target != target {
            release_reserved_slot(&mut shared, token);
            return Err(OpenSessionAdmissionError::WrongTarget);
        }
        let command_matches = matches!(
            &command,
            AppCommand::OpenSession {
                target: cm_core::application::SessionTarget::QuickConnect { target: command_target, auth },
                ..
            } if command_target == &target && target.matches_auth(auth)
        );
        if !command_matches {
            release_reserved_slot(&mut shared, token);
            return Err(OpenSessionAdmissionError::WrongTarget);
        }
        let ticket = match authority.take_ticket() {
            Ok(ticket) => ticket,
            Err(error) => {
                release_reserved_slot(&mut shared, token);
                return Err(error);
            }
        };
        let authority = Arc::new(authority);
        let request_id = match shared.mailbox.accept(command) {
            Ok(request_id) => request_id,
            Err(SubmitError::Closed) => {
                release_reserved_slot(&mut shared, token);
                return Err(OpenSessionAdmissionError::ServiceStopping);
            }
            Err(
                SubmitError::QueueFull
                | SubmitError::ResourceLimit
                | SubmitError::RequestIdsExhausted,
            ) => {
                release_reserved_slot(&mut shared, token);
                return Err(OpenSessionAdmissionError::ResourceLimit);
            }
        };
        let slot = shared
            .sessions
            .iter_mut()
            .flatten()
            .find(|slot| {
                slot.allocation == allocation && slot.state == SessionSlotState::Reserved { token }
            })
            .expect("reserved session slot was validated under the same borrow");
        slot.state = SessionSlotState::Opening { request_id };
        shared.reservations.remove(&token);
        shared
            .reserved_dispatch
            .insert(request_id, (allocation, Arc::clone(&authority)));
        shared.dispatches.insert(allocation, authority);
        let previous = shared.requests.insert(request_id, DispatchState::Queued);
        debug_assert!(previous.is_none());
        Ok((request_id, ticket))
    }

    fn cancel_reserved_open_session(
        &self,
        reservation: OpenSessionReservation,
    ) -> Result<(), OpenSessionAdmissionError> {
        let (token, _) = reservation.into_service_parts();
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            release_reserved_slot(&mut shared, token);
            return Err(OpenSessionAdmissionError::ServiceStopping);
        }
        if !release_reserved_slot(&mut shared, token) {
            return Err(OpenSessionAdmissionError::StaleReservation);
        }
        Ok(())
    }

    fn cancel_queued_open_session(
        &self,
        ticket: &OpenSessionDispatchTicket,
        reason: OpenSessionCancelReason,
    ) -> Result<OpenSessionCancelStatus, OpenSessionAdmissionError> {
        Ok(ticket.request_cancel(reason))
    }

    fn try_recv_retired_session(&self) -> Option<SessionRetirement> {
        self.shared.borrow_mut().retirements.pop()
    }

    fn cancel_session(
        &self,
        session_id: SessionId,
        session_generation: u64,
    ) -> Result<(), SessionCancelError> {
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            return Err(SessionCancelError::ServiceStopping);
        }
        let Some(slot) = shared.sessions.iter_mut().flatten().find(|slot| {
            slot.allocation.session_id == session_id
                && slot.allocation.generation == session_generation
        }) else {
            return Err(SessionCancelError::NotFound);
        };
        match slot.state {
            SessionSlotState::Reserved { .. } => return Err(SessionCancelError::NotFound),
            SessionSlotState::Opening { .. } => return Err(SessionCancelError::NotFound),
            SessionSlotState::Active => slot.state = SessionSlotState::Retiring,
            SessionSlotState::Retiring => return Ok(()),
        }
        drop(shared);
        let cancellation = CriticalOverflow {
            session_id,
            generation: session_generation,
            action: cm_core::application::OverflowAction::CancelSession,
        };
        self.overflow_signals.signal_worker(cancellation);
        Ok(())
    }

    fn request_surface_resync(
        &self,
        session_id: SessionId,
        session_generation: u64,
    ) -> Result<(), SessionResyncError> {
        let shared = self.shared.borrow();
        if shared.closed {
            return Err(SessionResyncError::ServiceStopping);
        }
        let active = shared.sessions.iter().flatten().any(|slot| {
            slot.allocation.session_id == session_id
                && slot.allocation.generation == session_generation
                && slot.state == SessionSlotState::Active
        });
        if !active {
            return Err(SessionResyncError::NotFound);
        }
        drop(shared);
        self.overflow_signals.signal_worker(CriticalOverflow {
            session_id,
            generation: session_generation,
            action: cm_core::application::OverflowAction::ResyncSurface,
        });
        Ok(())
    }
}

impl Application for NativeApplication {
    fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
        let mut shared = self.shared.borrow_mut();
        if shared.closed {
            return Err(SubmitError::Closed);
        }
        let request_id = shared.mailbox.accept(command)?;
        let previous = shared.requests.insert(request_id, DispatchState::Queued);
        debug_assert!(previous.is_none());
        Ok(request_id)
    }

    fn try_recv(&self) -> Option<AppEvent> {
        let mut shared = self.shared.borrow_mut();
        let event = shared.mailbox.try_recv()?;
        if let AppEvent::Completed { request_id, .. } = &event {
            shared.requests.remove(request_id);
        }
        Some(event)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchState {
    Queued,
    Dispatched,
    Completed,
}

#[derive(Debug)]
struct Shared {
    mailbox: ApplicationMailbox,
    requests: HashMap<RequestId, DispatchState>,
    closed: bool,
    sessions: [Option<SessionSlot>; MAX_SERVICE_SESSIONS],
    retirements: RetirementQueue,
    next_session_id: u64,
    reservations: HashMap<OpenSessionReservationToken, OpenReservationRecord>,
    reserved_dispatch:
        HashMap<RequestId, (NativeSessionAllocation, Arc<OpenSessionDispatchAuthority>)>,
    dispatches: HashMap<NativeSessionAllocation, Arc<OpenSessionDispatchAuthority>>,
}

#[derive(Debug)]
struct OpenReservationRecord {
    allocation: NativeSessionAllocation,
    target: QuickConnectSettings,
    expires_at: Instant,
}

#[derive(Debug)]
struct RetirementQueue {
    entries: [Option<SessionRetirement>; MAX_SERVICE_SESSIONS],
    head: usize,
    len: usize,
}

impl RetirementQueue {
    fn new() -> Self {
        Self {
            entries: [None; MAX_SERVICE_SESSIONS],
            head: 0,
            len: 0,
        }
    }

    fn push(&mut self, retirement: SessionRetirement) -> Result<(), SessionRetirement> {
        if self.len == MAX_SERVICE_SESSIONS {
            return Err(retirement);
        }
        let tail = (self.head + self.len) % MAX_SERVICE_SESSIONS;
        debug_assert!(self.entries[tail].is_none());
        self.entries[tail] = Some(retirement);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<SessionRetirement> {
        if self.len == 0 {
            return None;
        }
        let retirement = self.entries[self.head].take();
        self.head = (self.head + 1) % MAX_SERVICE_SESSIONS;
        self.len -= 1;
        retirement
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionSlotState {
    Reserved { token: OpenSessionReservationToken },
    Opening { request_id: RequestId },
    Active,
    Retiring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionSlot {
    allocation: NativeSessionAllocation,
    state: SessionSlotState,
}

impl Shared {
    fn with_notification_budget(notification_budget: NotificationBudget) -> Self {
        Self {
            mailbox: ApplicationMailbox::with_notification_budget(notification_budget),
            requests: HashMap::with_capacity(CHANNEL_CAPACITY),
            closed: false,
            sessions: [None; MAX_SERVICE_SESSIONS],
            retirements: RetirementQueue::new(),
            next_session_id: 1,
            reservations: HashMap::with_capacity(MAX_SERVICE_SESSIONS),
            reserved_dispatch: HashMap::with_capacity(MAX_SERVICE_SESSIONS),
            dispatches: HashMap::with_capacity(MAX_SERVICE_SESSIONS),
        }
    }
}

fn release_reserved_slot(shared: &mut Shared, token: OpenSessionReservationToken) -> bool {
    let Some(record) = shared.reservations.remove(&token) else {
        return false;
    };
    let Some(index) = shared.sessions.iter().position(|slot| {
        slot.is_some_and(|slot| {
            slot.allocation == record.allocation
                && slot.state == SessionSlotState::Reserved { token }
        })
    }) else {
        return false;
    };
    shared.sessions[index] = None;
    shared
        .mailbox
        .unregister_session_marker(record.allocation.session_id);
    true
}

fn reserve_session_slot(
    shared: &mut Shared,
    state: SessionSlotState,
) -> Result<NativeSessionAllocation, ()> {
    let Some(slot_index) = shared.sessions.iter().position(Option::is_none) else {
        return Err(());
    };
    let raw_id = shared.next_session_id;
    let Some(next_id) = raw_id.checked_add(1) else {
        return Err(());
    };
    let allocation = NativeSessionAllocation {
        session_id: SessionId(raw_id),
        generation: 1,
    };
    // Burn the identifier even if marker registration fails.
    shared.next_session_id = next_id;
    shared
        .mailbox
        .register_session_marker(allocation.session_id)
        .map_err(|_| ())?;
    shared.sessions[slot_index] = Some(SessionSlot { allocation, state });
    Ok(allocation)
}

fn release_unsubmitted_reservations(shared: &mut Shared) {
    let tokens: Vec<_> = shared.reservations.keys().copied().collect();
    for token in tokens {
        release_reserved_slot(shared, token);
    }
}

fn clear_unsubmitted_dispatches(shared: &mut Shared) {
    let queued = std::mem::take(&mut shared.reserved_dispatch);
    for (_, (allocation, authority)) in queued {
        match authority.complete() {
            OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff { .. } => {
                let _ = authority.acknowledge_cancelled_before_provider_handoff();
            }
            OpenSessionCompletionDisposition::CancelledAfterProviderHandoff { .. } => {
                authority.mark_cancelled_after_handoff();
            }
            OpenSessionCompletionDisposition::Completed { .. } => {}
        }
        shared.dispatches.remove(&allocation);
        if let Some(index) = shared
            .sessions
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.allocation == allocation))
        {
            shared.sessions[index] = None;
            shared
                .mailbox
                .unregister_session_marker(allocation.session_id);
        }
    }
}

#[derive(Debug)]
struct WorkItem {
    request_id: RequestId,
    result_class: ResultClass,
    session: Option<NativeSessionAllocation>,
    closing_session: Option<NativeSessionAllocation>,
    execution_context: OpenSessionExecutionContext,
    command: AppCommand,
}

#[derive(Debug)]
struct Completion {
    request_id: RequestId,
    session: Option<NativeSessionAllocation>,
    closing_session: Option<NativeSessionAllocation>,
    execution_context: OpenSessionExecutionContext,
    result: Result<AppResult, AppError>,
}

/// Owner-thread service facade. Call `pump` from the owning event loop.
#[derive(Debug)]
pub struct NativeApplicationService {
    shared: Rc<RefCell<Shared>>,
    dispatch_tx: Option<SyncSender<WorkItem>>,
    completion_rx: Receiver<Completion>,
    notification_rx: Receiver<NotificationDelivery>,
    retirement_rx: Receiver<NativeSessionAllocation>,
    overflow_signals: Arc<CriticalOverflowSignals>,
    retirement_failure: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    stopping: bool,
    failure_handled: bool,
    finalized: bool,
}

impl NativeApplicationService {
    /// Start from workspace ownership acquired by the host before it opens any
    /// mutable workspace resource. The factory may consume prepared resources
    /// captured by the host while that guard remains held. The caller supplies
    /// the shared process/path staging budget so the worker and later stream
    /// owners charge the same immutable allocations.
    pub fn start<B, F>(
        workspace_guard: WorkspaceGuard,
        stream_staging_budget: StreamStagingBudget,
        backend_factory: F,
    ) -> Result<Self, ServiceStartError>
    where
        B: NativeCommandBackend,
        F: FnOnce() -> Result<B, BackendInitError>,
    {
        let backend = backend_factory().map_err(ServiceStartError::Backend)?;
        let resources = WorkerResources {
            backend: Some(backend),
            workspace_guard: Some(workspace_guard),
        };

        let notification_budget =
            NotificationBudget::with_stream_staging_budget(stream_staging_budget);
        let shared = Rc::new(RefCell::new(Shared::with_notification_budget(
            notification_budget.clone(),
        )));
        let (dispatch_tx, dispatch_rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let (completion_tx, completion_rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let (notification_tx, notification_rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let (retirement_tx, retirement_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let overflow_signals = Arc::new(CriticalOverflowSignals::new());
        let retirement_failure = Arc::new(AtomicBool::new(false));
        let worker_budget = notification_budget.clone();
        let worker_overflow_signals = Arc::clone(&overflow_signals);
        let worker_retirement_failure = Arc::clone(&retirement_failure);
        let worker = thread::Builder::new()
            .name("conman-app-service".to_owned())
            .spawn(move || {
                worker_main(
                    resources,
                    WorkerRuntime {
                        dispatch_rx,
                        completion_tx,
                        notification_tx,
                        retirement_tx,
                        notification_budget: worker_budget,
                        overflow_signals: worker_overflow_signals,
                        retirement_failure: worker_retirement_failure,
                    },
                )
            })
            .map_err(ServiceStartError::Worker)?;

        Ok(Self {
            shared,
            dispatch_tx: Some(dispatch_tx),
            completion_rx,
            notification_rx,
            retirement_rx,
            overflow_signals,
            retirement_failure,
            worker: Some(worker),
            stopping: false,
            failure_handled: false,
            finalized: false,
        })
    }

    /// Return a cloneable, local handle for the C1 application port.
    #[must_use]
    pub fn application(&self) -> NativeApplication {
        NativeApplication {
            shared: Rc::clone(&self.shared),
        }
    }

    /// Return the gateway-only credited notification lane.
    #[must_use]
    pub fn delivery_source(&self) -> NativeApplicationDeliverySource {
        NativeApplicationDeliverySource {
            shared: Rc::clone(&self.shared),
            overflow_signals: Arc::clone(&self.overflow_signals),
        }
    }

    /// Pump at most 64 commands, completions, and notification transfers in
    /// one owner turn, reserving service for each class before draining more.
    pub fn pump(&mut self) -> PumpReport {
        if self.finalized {
            return PumpReport::default();
        }

        self.sweep_expired_reservations();
        let mut report = PumpReport::default();
        let mut budget = PUMP_BUDGET;
        if self.retirement_failure.load(Ordering::Acquire) {
            self.fail_service();
            report.closed = true;
            return report;
        }
        let mut notifications = self.drain_notifications(&mut budget, PUMP_BUDGET / 4);
        notifications += self.drain_overflow_notices(&mut budget, PUMP_BUDGET / 4 - notifications);
        let completion_budget = budget.min(PUMP_BUDGET / 4);
        let mut completion_remaining = completion_budget;
        let disconnected = self.drain_worker_completions(&mut completion_remaining, &mut report);
        budget -= completion_budget - completion_remaining;
        if disconnected {
            report.closed = true;
            if self.stopping {
                self.settle_shutdown_requests();
            } else {
                self.fail_service();
            }
            return report;
        }

        let retirement_quota = budget.min(MAX_SERVICE_SESSIONS);
        let mut retirement_remaining = retirement_quota;
        self.drain_retirements(&mut retirement_remaining);
        budget -= retirement_quota - retirement_remaining;

        if self.dispatch_tx.is_some() {
            let mut command_quota = budget.min(PUMP_BUDGET / 2);
            while command_quota > 0 {
                let next = self.shared.borrow_mut().mailbox.take_command();
                let Some((request_id, command)) = next else {
                    break;
                };
                budget -= 1;
                command_quota -= 1;
                let result_class = command.result_class();
                let reservation = self
                    .shared
                    .borrow_mut()
                    .mailbox
                    .reserve_result(request_id, result_class);
                if reservation.is_err() {
                    let failed_reserved = {
                        self.shared
                            .borrow_mut()
                            .reserved_dispatch
                            .remove(&request_id)
                    };
                    if let Some((allocation, authority)) = failed_reserved {
                        self.release_never_dispatched(allocation, Some(&authority));
                    }
                    self.enqueue_completion(request_id, Err(AppError::ResourceLimit));
                    report.completed += 1;
                    continue;
                }

                let (session, execution_context) =
                    if matches!(&command, AppCommand::OpenSession { .. }) {
                        if let Some((allocation, authority)) = self
                            .shared
                            .borrow_mut()
                            .reserved_dispatch
                            .remove(&request_id)
                        {
                            (
                                Some(allocation),
                                OpenSessionExecutionContext::new(Some(authority)),
                            )
                        } else {
                            match self.allocate_session(request_id) {
                                Ok(allocation) => {
                                    (Some(allocation), OpenSessionExecutionContext::default())
                                }
                                Err(error) => {
                                    self.enqueue_completion(request_id, Err(error));
                                    report.completed += 1;
                                    continue;
                                }
                            }
                        }
                    } else {
                        (None, OpenSessionExecutionContext::default())
                    };
                let closing_session = match &command {
                    AppCommand::CloseSession {
                        session_id,
                        session_generation,
                    } => self.find_session(*session_id, *session_generation),
                    _ => None,
                };

                let work = WorkItem {
                    request_id,
                    result_class,
                    session,
                    closing_session,
                    execution_context,
                    command,
                };
                match self
                    .dispatch_tx
                    .as_ref()
                    .expect("checked above")
                    .try_send(work)
                {
                    Ok(()) => {
                        self.set_dispatch_state(request_id, DispatchState::Dispatched);
                        report.dispatched += 1;
                    }
                    Err(TrySendError::Full(work)) => {
                        // With one bounded slot per C1 accepted-request credit,
                        // Full is unreachable unless the accounting invariant
                        // has been broken. The taken request is still tracked.
                        self.set_dispatch_state(request_id, DispatchState::Queued);
                        if let Some(allocation) = work.session {
                            self.release_never_dispatched(
                                allocation,
                                work.execution_context.dispatch_authority(),
                            );
                        }
                        drop(work);
                        let disconnected = self.drain_worker_completions(&mut budget, &mut report);
                        report.closed |= disconnected;
                        self.fail_service();
                        report.closed = true;
                        break;
                    }
                    Err(TrySendError::Disconnected(work)) => {
                        self.set_dispatch_state(request_id, DispatchState::Queued);
                        if let Some(allocation) = work.session {
                            self.release_never_dispatched(
                                allocation,
                                work.execution_context.dispatch_authority(),
                            );
                        }
                        drop(work);
                        let disconnected = self.drain_worker_completions(&mut budget, &mut report);
                        report.closed |= disconnected;
                        self.fail_service();
                        report.closed = true;
                        break;
                    }
                }
            }
        }

        if self.stopping && self.dispatch_tx.is_some() {
            // Stop after this pump's bounded dispatch quota. If commands
            // remain queued, shutdown settlement completes them locally once
            // the worker confirms that no late completion can arrive.
            self.dispatch_tx.take();
        }

        let disconnected = self.drain_worker_completions(&mut budget, &mut report);
        let retirement_quota = budget.min(MAX_SERVICE_SESSIONS);
        let mut retirement_remaining = retirement_quota;
        self.drain_retirements(&mut retirement_remaining);
        budget -= retirement_quota - retirement_remaining;
        let remaining = PUMP_BUDGET / 4 - notifications;
        let used = self.drain_notifications(&mut budget, remaining);
        let _ = self.drain_overflow_notices(&mut budget, remaining - used);
        if disconnected {
            if self.stopping {
                self.settle_shutdown_requests();
            } else {
                self.fail_service();
            }
            report.closed = true;
        }
        report
    }

    fn drain_notifications(&mut self, budget: &mut usize, quota: usize) -> usize {
        let mut used = 0;
        while *budget > 0 && used < quota {
            match self.notification_rx.try_recv() {
                Ok(delivery) => {
                    *budget -= 1;
                    used += 1;
                    if let Err(NotificationError::CriticalOverflow(overflow)) =
                        self.shared.borrow_mut().mailbox.enqueue_delivery(delivery)
                    {
                        self.overflow_signals.signal_worker(overflow);
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        used
    }

    fn drain_overflow_notices(&mut self, budget: &mut usize, quota: usize) -> usize {
        let mut used = 0;
        while *budget > 0 && used < quota {
            let Some(batch) = self.overflow_signals.take_owner() else {
                break;
            };
            if batch.fail_closed {
                let mut shared = self.shared.borrow_mut();
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::NotificationOverflow,
                    });
                *budget -= 1;
                used += 1;
            }
            let mut over_budget = false;
            for overflow in batch.events.into_iter().flatten() {
                if *budget == 0 || used >= quota {
                    over_budget = true;
                    break;
                }
                {
                    *budget -= 1;
                    used += 1;
                    let mut shared = self.shared.borrow_mut();
                    if shared.mailbox.latch_overflow(overflow).is_err() {
                        let _ = shared.mailbox.enqueue_notification(
                            AppNotification::ApplicationFailure {
                                reason: ApplicationFailureKind::NotificationOverflow,
                            },
                        );
                    }
                }
            }
            if over_budget {
                let _ = self.shared.borrow_mut().mailbox.enqueue_notification(
                    AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::NotificationOverflow,
                    },
                );
                break;
            }
            if batch.events.iter().all(Option::is_none) {
                break;
            }
        }
        used
    }

    /// Close new submissions. Continue calling `pump` until shutdown finishes.
    pub fn begin_shutdown(&mut self) {
        if self.finalized || self.stopping {
            return;
        }
        self.stopping = true;
        let mut shared = self.shared.borrow_mut();
        shared.closed = true;
        release_unsubmitted_reservations(&mut shared);
    }

    /// Pump pending work and report whether the worker exited. Never blocks.
    pub fn poll_shutdown(&mut self) -> ShutdownProgress {
        if self.finalized {
            return ShutdownProgress::Finished;
        }
        if !self.stopping {
            return ShutdownProgress::Running;
        }
        let _ = self.pump();
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            ShutdownProgress::WorkerFinished
        } else {
            ShutdownProgress::Running
        }
    }

    /// Join and finalize after `poll_shutdown` reports `WorkerFinished`.
    /// Returns immediately with `WorkerNotFinished` if the join would block.
    pub fn finish_shutdown(&mut self) -> Result<(), ShutdownError> {
        if self.finalized {
            return Ok(());
        }
        if !self.stopping {
            return Err(ShutdownError::NotStarted);
        }
        if !self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            return Err(ShutdownError::WorkerNotFinished);
        }

        // Drain worker completions before joining, preserving their successful
        // results rather than replacing them with shutdown uncertainty.
        let _ = self.pump();
        let worker = self.worker.take().expect("worker exists until finalized");
        let join = worker.join();
        self.dispatch_tx.take();
        match join {
            Ok(()) => {
                self.finalized = true;
                Ok(())
            }
            Err(_) => {
                self.fail_service();
                self.finalized = true;
                Err(ShutdownError::WorkerPanicked)
            }
        }
    }

    fn enqueue_completion(&mut self, request_id: RequestId, result: Result<AppResult, AppError>) {
        let mut shared = self.shared.borrow_mut();
        let enqueue = shared.mailbox.enqueue_completion(request_id, result);
        debug_assert!(enqueue.is_ok(), "C1 reserved completion must enqueue");
        if enqueue.is_ok() {
            shared.requests.insert(request_id, DispatchState::Completed);
        }
    }

    fn sweep_expired_reservations(&mut self) {
        let now = Instant::now();
        let mut shared = self.shared.borrow_mut();
        let expired: Vec<_> = shared
            .reservations
            .iter()
            .filter_map(|(token, record)| (record.expires_at <= now).then_some(*token))
            .collect();
        for token in expired {
            release_reserved_slot(&mut shared, token);
        }
    }

    fn allocate_session(
        &mut self,
        request_id: RequestId,
    ) -> Result<NativeSessionAllocation, AppError> {
        reserve_session_slot(
            &mut self.shared.borrow_mut(),
            SessionSlotState::Opening { request_id },
        )
        .map_err(|_| AppError::ResourceLimit)
    }

    fn release_never_dispatched(
        &mut self,
        allocation: NativeSessionAllocation,
        authority: Option<&OpenSessionDispatchAuthority>,
    ) {
        if let Some(authority) = authority {
            match authority.complete() {
                OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff { .. } => {
                    let _ = authority.acknowledge_cancelled_before_provider_handoff();
                }
                OpenSessionCompletionDisposition::CancelledAfterProviderHandoff { .. } => {
                    authority.mark_cancelled_after_handoff();
                }
                OpenSessionCompletionDisposition::Completed { .. } => {}
            }
        }
        let mut shared = self.shared.borrow_mut();
        if let Some(index) = shared
            .sessions
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.allocation == allocation))
        {
            shared.sessions[index] = None;
            shared
                .mailbox
                .unregister_session_marker(allocation.session_id);
        }
        shared.dispatches.remove(&allocation);
    }

    fn find_session(
        &self,
        session_id: SessionId,
        generation: u64,
    ) -> Option<NativeSessionAllocation> {
        self.shared
            .borrow()
            .sessions
            .iter()
            .flatten()
            .find(|slot| {
                slot.allocation.session_id == session_id && slot.allocation.generation == generation
            })
            .map(|slot| slot.allocation)
    }

    fn drain_retirements(&mut self, remaining: &mut usize) {
        while *remaining > 0 {
            match self.retirement_rx.try_recv() {
                Ok(allocation) => {
                    *remaining -= 1;
                    if !self.publish_retirement(allocation) {
                        self.retirement_failure.store(true, Ordering::Release);
                        self.fail_service();
                        break;
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    fn publish_retirement(&mut self, allocation: NativeSessionAllocation) -> bool {
        let mut shared = self.shared.borrow_mut();
        let Some(index) = shared
            .sessions
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.allocation == allocation))
        else {
            return false;
        };
        if shared
            .retirements
            .push(SessionRetirement {
                session_id: allocation.session_id,
                session_generation: allocation.generation,
            })
            .is_err()
        {
            return false;
        }
        shared.sessions[index] = None;
        if let Some(authority) = shared.dispatches.remove(&allocation) {
            authority.mark_cancelled_after_handoff();
        }
        shared
            .mailbox
            .unregister_session_marker(allocation.session_id);
        true
    }

    /// Drain at most the remaining per-pump budget. `true` means the worker
    /// sender has disconnected and its buffered completions have been drained.
    fn drain_worker_completions(&mut self, budget: &mut usize, report: &mut PumpReport) -> bool {
        while *budget > 0 {
            match self.completion_rx.try_recv() {
                Ok(completion) => {
                    *budget -= 1;
                    report.completed += 1;
                    // After emergency settlement, a still-running worker may
                    // produce a late result for an ID already completed as
                    // uncertain/stopping. Drop it to preserve exactly-once C1
                    // completion semantics.
                    if !self.failure_handled {
                        let result = self.validate_session_completion(
                            completion.request_id,
                            completion.session,
                            &completion.execution_context,
                            completion.result,
                        );
                        if !self.failure_handled
                            && matches!(result, Ok(AppResult::SessionClosed))
                            && let Some(allocation) = completion.closing_session
                        {
                            let mut shared = self.shared.borrow_mut();
                            if let Some(slot) = shared
                                .sessions
                                .iter_mut()
                                .flatten()
                                .find(|slot| slot.allocation == allocation)
                            {
                                slot.state = SessionSlotState::Retiring;
                            }
                        }
                        if !self.failure_handled {
                            self.enqueue_completion(completion.request_id, result);
                        }
                    }
                }
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => return true,
            }
        }
        false
    }

    fn validate_session_completion(
        &mut self,
        request_id: RequestId,
        allocation: Option<NativeSessionAllocation>,
        context: &OpenSessionExecutionContext,
        result: Result<AppResult, AppError>,
    ) -> Result<AppResult, AppError> {
        let Some(allocation) = allocation else {
            return result;
        };
        let mut shared = self.shared.borrow_mut();
        let Some(index) = shared.sessions.iter().position(|entry| {
            entry.is_some_and(|slot| {
                slot.allocation == allocation
                    && slot.state == SessionSlotState::Opening { request_id }
            })
        }) else {
            drop(shared);
            self.retirement_failure.store(true, Ordering::Release);
            self.fail_service();
            return Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            });
        };
        let authority = context.dispatch_authority();
        let disposition = authority.map(OpenSessionDispatchAuthority::complete);
        match result {
            Err(error) => {
                // The backend contract makes Err a proof that all partial
                // provider/actor state is gone before freeing C1's marker.
                let session_id = allocation.session_id;
                shared.sessions.iter_mut().for_each(|entry| {
                    if entry.is_some_and(|candidate| candidate.allocation == allocation) {
                        *entry = None;
                    }
                });
                shared.mailbox.unregister_session_marker(session_id);
                if let Some(authority) = authority {
                    match disposition.expect("authority disposition exists") {
                        OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff {
                            ..
                        } => {
                            let _ = authority.acknowledge_cancelled_before_provider_handoff();
                        }
                        OpenSessionCompletionDisposition::CancelledAfterProviderHandoff {
                            ..
                        } => {
                            authority.mark_cancelled_after_handoff();
                        }
                        OpenSessionCompletionDisposition::Completed { .. } => {}
                    }
                    shared.dispatches.remove(&allocation);
                }
                Err(error)
            }
            Ok(AppResult::SessionOpened(dto))
                if dto.id == allocation.session_id && dto.generation == allocation.generation =>
            {
                if let Some(authority) = authority {
                    match disposition.expect("authority disposition exists") {
                        OpenSessionCompletionDisposition::CancelledAfterProviderHandoff {
                            ..
                        } => {
                            authority.mark_opening_cancellation_latched();
                            authority.mark_retiring();
                            shared.sessions[index].as_mut().expect("matched slot").state =
                                SessionSlotState::Retiring;
                            drop(shared);
                            self.overflow_signals.signal_worker(CriticalOverflow {
                                session_id: allocation.session_id,
                                generation: allocation.generation,
                                action: cm_core::application::OverflowAction::CancelSession,
                            });
                            return Err(AppError::SessionFailed {
                                reason: cm_core::application::SessionFailureKind::Cancelled,
                            });
                        }
                        OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff {
                            ..
                        } => {
                            shared.sessions[index].as_mut().expect("matched slot").state =
                                SessionSlotState::Retiring;
                            drop(shared);
                            self.retirement_failure.store(true, Ordering::Release);
                            self.fail_service();
                            return Err(AppError::SessionFailed {
                                reason: cm_core::application::SessionFailureKind::Setup,
                            });
                        }
                        OpenSessionCompletionDisposition::Completed {
                            provider_handoff_started: true,
                        } => {
                            shared.dispatches.remove(&allocation);
                        }
                        OpenSessionCompletionDisposition::Completed {
                            provider_handoff_started: false,
                        } => {
                            shared.sessions[index].as_mut().expect("matched slot").state =
                                SessionSlotState::Retiring;
                            drop(shared);
                            self.retirement_failure.store(true, Ordering::Release);
                            self.fail_service();
                            return Err(AppError::SessionFailed {
                                reason: cm_core::application::SessionFailureKind::Setup,
                            });
                        }
                    }
                }
                shared.sessions[index].as_mut().expect("matched slot").state =
                    SessionSlotState::Active;
                Ok(AppResult::SessionOpened(dto))
            }
            Ok(_) => {
                // The backend violated its commit contract. Keep the slot and
                // marker reserved until explicit teardown can be observed.
                shared.sessions[index].as_mut().expect("matched slot").state =
                    SessionSlotState::Retiring;
                drop(shared);
                self.retirement_failure.store(true, Ordering::Release);
                self.fail_service();
                Err(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Setup,
                })
            }
        }
    }

    fn set_dispatch_state(&mut self, request_id: RequestId, state: DispatchState) {
        if let Some(current) = self.shared.borrow_mut().requests.get_mut(&request_id) {
            *current = state;
        }
    }

    fn fail_service(&mut self) {
        if self.finalized || self.failure_handled {
            return;
        }
        self.failure_handled = true;
        self.stopping = true;
        let mut shared = self.shared.borrow_mut();
        shared.closed = true;
        clear_unsubmitted_dispatches(&mut shared);
        release_unsubmitted_reservations(&mut shared);

        // Discard commands still owned by the event-loop mailbox. The bounded
        // state map retains their IDs and C1 has already reserved each error.
        while shared.mailbox.take_command().is_some() {}

        let unsettled = shared
            .requests
            .iter()
            .map(|(id, state)| (*id, *state))
            .collect::<Vec<_>>();
        for (request_id, state) in unsettled {
            let error = match state {
                DispatchState::Queued => AppError::ServiceStopping,
                DispatchState::Dispatched => AppError::TransportUncertain { request_id },
                DispatchState::Completed => continue,
            };
            let enqueue = shared.mailbox.enqueue_completion(request_id, Err(error));
            debug_assert!(enqueue.is_ok(), "C1 reserved completion must enqueue");
            if enqueue.is_ok() {
                shared.requests.insert(request_id, DispatchState::Completed);
            }
        }

        let _ = shared
            .mailbox
            .enqueue_notification(AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::ServiceStopping,
            });
        self.dispatch_tx.take();
    }

    fn settle_shutdown_requests(&mut self) {
        let mut shared = self.shared.borrow_mut();
        shared.closed = true;
        clear_unsubmitted_dispatches(&mut shared);
        release_unsubmitted_reservations(&mut shared);
        while shared.mailbox.take_command().is_some() {}

        let unsettled = shared
            .requests
            .iter()
            .map(|(id, state)| (*id, *state))
            .collect::<Vec<_>>();
        for (request_id, state) in unsettled {
            let error = match state {
                DispatchState::Queued => AppError::ServiceStopping,
                DispatchState::Dispatched => AppError::TransportUncertain { request_id },
                DispatchState::Completed => continue,
            };
            let enqueue = shared.mailbox.enqueue_completion(request_id, Err(error));
            debug_assert!(enqueue.is_ok(), "C1 reserved completion must enqueue");
            if enqueue.is_ok() {
                shared.requests.insert(request_id, DispatchState::Completed);
            }
        }
    }
}

impl Drop for NativeApplicationService {
    fn drop(&mut self) {
        if !self.finalized {
            // Emergency shutdown never blocks the owner thread. The worker
            // closure retains WorkspaceGuard through backend teardown.
            let mut budget = PUMP_BUDGET;
            let mut report = PumpReport::default();
            let _ = self.drain_worker_completions(&mut budget, &mut report);
            self.fail_service();
        }
    }
}

/// Per-pump work performed by the owner event loop.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PumpReport {
    pub dispatched: usize,
    pub completed: usize,
    pub closed: bool,
}

struct WorkerResources<B> {
    backend: Option<B>,
    workspace_guard: Option<WorkspaceGuard>,
}

impl<B> Drop for WorkerResources<B> {
    fn drop(&mut self) {
        // Explicit order makes the lock outlive backend teardown on return or
        // unwind. If backend Drop panics, remaining fields still drop with the
        // resource object.
        drop(self.backend.take());
        drop(self.workspace_guard.take());
    }
}

struct WorkerRuntime {
    dispatch_rx: Receiver<WorkItem>,
    completion_tx: SyncSender<Completion>,
    notification_tx: SyncSender<NotificationDelivery>,
    retirement_tx: SyncSender<NativeSessionAllocation>,
    notification_budget: NotificationBudget,
    overflow_signals: Arc<CriticalOverflowSignals>,
    retirement_failure: Arc<AtomicBool>,
}

fn worker_main<B: NativeCommandBackend>(mut resources: WorkerResources<B>, runtime: WorkerRuntime) {
    let WorkerRuntime {
        dispatch_rx,
        completion_tx,
        notification_tx,
        retirement_tx,
        notification_budget,
        overflow_signals,
        retirement_failure,
    } = runtime;
    let mut pending_retirement = None;
    loop {
        match dispatch_rx.recv_timeout(std::time::Duration::from_millis(16)) {
            Ok(work) => {
                debug_assert_eq!(work.result_class, work.command.result_class());
                let completion_context = work.execution_context.completion_copy();
                let execution = resources
                    .backend
                    .as_mut()
                    .expect("backend lives through worker loop")
                    .execute_with_completion(
                        work.request_id,
                        work.session,
                        work.command,
                        work.execution_context,
                    );
                if let BackendCommandExecution::Immediate(result) = execution
                    && completion_tx
                        .send(Completion {
                            request_id: work.request_id,
                            session: work.session,
                            closing_session: work.closing_session,
                            execution_context: completion_context,
                            result,
                        })
                        .is_err()
                {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let backend = resources
            .backend
            .as_mut()
            .expect("backend lives through worker loop");
        if let Some(command_completion) = backend.try_recv_command_completion()
            && completion_tx
                .send(Completion {
                    request_id: command_completion.request_id,
                    session: None,
                    closing_session: None,
                    execution_context: OpenSessionExecutionContext::default(),
                    result: command_completion.result,
                })
                .is_err()
        {
            break;
        }
        if let Some(retirement) = pending_retirement
            .take()
            .or_else(|| backend.try_recv_retired_session())
        {
            match retirement_tx.try_send(retirement) {
                Ok(()) => {}
                Err(TrySendError::Full(retirement)) => pending_retirement = Some(retirement),
                Err(TrySendError::Disconnected(_)) => {
                    retirement_failure.store(true, Ordering::Release);
                    break;
                }
            }
        }
        if let Some(batch) = overflow_signals.take_worker() {
            if batch.fail_closed {
                backend.fail_closed_notification_overflow();
            }
            for overflow in batch.events.into_iter().flatten() {
                if let Some(escalation) = backend.handle_notification_overflow(overflow) {
                    backend.handle_notification_overflow(escalation);
                    overflow_signals.signal_owner(escalation);
                }
            }
        }
        if let Some(event) = backend.try_recv_event() {
            let prepared = match event {
                NativeBackendEvent::Notification(notification) => {
                    notification_budget.prepare(notification)
                }
                NativeBackendEvent::TerminalSurface {
                    session_id,
                    session_generation,
                    surface,
                } => notification_budget.prepare_staged_surface(
                    session_id,
                    session_generation,
                    surface,
                ),
                NativeBackendEvent::RdpFrame {
                    session_id,
                    session_generation,
                    frame,
                } => {
                    notification_budget.prepare_staged_frame(session_id, session_generation, frame)
                }
                NativeBackendEvent::RemoteClipboardText {
                    session_id,
                    session_generation,
                    revision,
                    text,
                } => notification_budget.prepare_staged_clipboard_text(
                    session_id,
                    session_generation,
                    revision,
                    text,
                ),
            };
            match prepared {
                Ok(delivery) => match notification_tx.try_send(delivery) {
                    Ok(()) => {}
                    Err(TrySendError::Full(delivery) | TrySendError::Disconnected(delivery)) => {
                        if let Some(overflow) = delivery.critical_overflow() {
                            if let Some(escalation) = backend.handle_notification_overflow(overflow)
                            {
                                backend.handle_notification_overflow(escalation);
                                overflow_signals.signal_owner(escalation);
                            }
                            overflow_signals.signal_owner(overflow);
                        }
                    }
                },
                Err(cm_core::application::NotificationError::CriticalOverflow(overflow)) => {
                    if let Some(escalation) = backend.handle_notification_overflow(overflow) {
                        backend.handle_notification_overflow(escalation);
                        overflow_signals.signal_owner(escalation);
                    }
                    overflow_signals.signal_owner(overflow);
                }
                Err(cm_core::application::NotificationError::ResourceLimit) => {}
            }
        }
    }
    drop(resources);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::application::{
        Capability, CriticalOverflow, ImportFormat, QuickConnectAuth, SessionId,
    };
    use cm_platform::WorkspaceLockError;
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier, mpsc};
    use std::time::{Duration, Instant};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    type CompletionEvents = Vec<(RequestId, Result<AppResult, AppError>)>;

    fn test_stream_staging_budget() -> StreamStagingBudget {
        StreamStagingBudget::with_limit(32 * 1024 * 1024)
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("cm-app-service-test-{}-{id}", std::process::id()));
            std::fs::create_dir(&path).expect("unique temporary directory");
            Self(path)
        }

        fn canonical(&self) -> PathBuf {
            std::fs::canonicalize(&self.0).unwrap()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct FailureBackend;

    impl NativeCommandBackend for FailureBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            Err(AppError::CapabilityUnavailable {
                capability: Capability::ControlTransfer,
            })
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }
        fn handle_notification_overflow(
            &mut self,
            _overflow: cm_core::application::CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    struct PendingCommandBackend {
        pending: SyncSender<RequestId>,
    }

    impl NativeCommandBackend for PendingCommandBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            unreachable!("pending command uses execute_with_completion")
        }

        fn execute_with_completion(
            &mut self,
            request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> BackendCommandExecution {
            self.pending
                .send(request_id)
                .expect("test observes pending dispatch");
            BackendCommandExecution::Pending
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    struct NotificationBackend {
        pending: bool,
    }

    struct SurfaceNotificationBackend {
        notifications: VecDeque<NativeBackendEvent>,
        overflow_calls: Option<SyncSender<CriticalOverflow>>,
    }

    impl NativeCommandBackend for SurfaceNotificationBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            Err(AppError::NotFound)
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            self.notifications.pop_front()
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            if let Some(calls) = &self.overflow_calls {
                let _ = calls.try_send(overflow);
            }
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    #[derive(Debug, Clone, Copy)]
    enum OpenReply {
        Fail,
        Commit,
        WrongSession,
    }

    struct SessionLifecycleBackend {
        started: SyncSender<NativeSessionAllocation>,
        replies: Receiver<OpenReply>,
        retired: Receiver<NativeSessionAllocation>,
        cancellations: SyncSender<CriticalOverflow>,
        rollback_complete: Arc<AtomicBool>,
    }

    struct QuickConnectGateBackend {
        worker_entered: SyncSender<NativeSessionAllocation>,
        provider_entered: SyncSender<()>,
        release: Receiver<()>,
        block_before_handoff: bool,
        retired: Receiver<NativeSessionAllocation>,
        cancellations: SyncSender<CriticalOverflow>,
    }

    impl NativeCommandBackend for QuickConnectGateBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            allocation: Option<NativeSessionAllocation>,
            command: AppCommand,
            context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            let allocation = allocation.expect("reserved Quick Connect has a service allocation");
            assert!(matches!(command, AppCommand::OpenSession { .. }));
            self.worker_entered.send(allocation).unwrap();
            if self.block_before_handoff {
                self.release.recv().unwrap();
            }
            let mut opened = false;
            let mut provider = || {
                opened = true;
                self.provider_entered.send(()).unwrap();
                if !self.block_before_handoff {
                    self.release.recv().unwrap();
                }
            };
            if context
                .with_authorized_provider_handoff(&mut provider)
                .is_err()
            {
                return Err(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Cancelled,
                });
            }
            assert!(
                opened,
                "provider callback ran only after the gate admitted it"
            );
            Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: allocation.session_id,
                generation: allocation.generation,
                saved_connection_id: None,
                kind: cm_core::ConnectionKind::Ssh,
                status: cm_core::ApplicationSessionStatus::Connecting,
                rdp_resize_ready: false,
            }))
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            self.retired.try_recv().ok()
        }

        fn handle_notification_overflow(
            &mut self,
            overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            let _ = self.cancellations.try_send(overflow);
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    impl NativeCommandBackend for SessionLifecycleBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            allocation: Option<NativeSessionAllocation>,
            command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            if matches!(&command, AppCommand::CloseSession { .. }) {
                return Ok(AppResult::SessionClosed);
            }
            if !matches!(&command, AppCommand::OpenSession { .. }) {
                return Err(AppError::NotFound);
            }
            let allocation = allocation.expect("service assigns every open");
            self.started.send(allocation).unwrap();
            match self.replies.recv().unwrap() {
                OpenReply::Fail => {
                    self.rollback_complete.store(true, Ordering::Release);
                    Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    })
                }
                OpenReply::Commit => {
                    Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                        id: allocation.session_id,
                        generation: allocation.generation,
                        saved_connection_id: None,
                        kind: cm_core::ConnectionKind::Ssh,
                        status: cm_core::ApplicationSessionStatus::Connecting,
                        rdp_resize_ready: false,
                    }))
                }
                OpenReply::WrongSession => {
                    Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                        id: SessionId(allocation.session_id.0.saturating_sub(1)),
                        generation: allocation.generation,
                        saved_connection_id: None,
                        kind: cm_core::ConnectionKind::Ssh,
                        status: cm_core::ApplicationSessionStatus::Connecting,
                        rdp_resize_ready: false,
                    }))
                }
            }
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            self.retired.try_recv().ok()
        }

        fn handle_notification_overflow(
            &mut self,
            overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            let _ = self.cancellations.try_send(overflow);
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    fn open_session_command() -> AppCommand {
        AppCommand::OpenSession {
            target: cm_core::application::SessionTarget::GatewayTerminal,
            size: cm_core::TerminalSize { cols: 80, rows: 24 },
        }
    }

    type LifecycleServiceParts = (
        TempDir,
        NativeApplicationService,
        Receiver<NativeSessionAllocation>,
        SyncSender<OpenReply>,
        SyncSender<NativeSessionAllocation>,
        Arc<AtomicBool>,
        Receiver<CriticalOverflow>,
    );

    fn lifecycle_service() -> LifecycleServiceParts {
        let workspace = TempDir::new();
        let path = workspace.canonical();
        let (started_tx, started_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let (reply_tx, reply_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let (retired_tx, retired_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let (cancellation_tx, cancellation_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let rollback_complete = Arc::new(AtomicBool::new(false));
        let backend_rollback_complete = Arc::clone(&rollback_complete);
        let service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&path).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(SessionLifecycleBackend {
                    started: started_tx,
                    replies: reply_rx,
                    retired: retired_rx,
                    cancellations: cancellation_tx,
                    rollback_complete: backend_rollback_complete,
                })
            },
        )
        .unwrap();
        (
            workspace,
            service,
            started_rx,
            reply_tx,
            retired_tx,
            rollback_complete,
            cancellation_rx,
        )
    }

    type QuickConnectGateServiceParts = (
        TempDir,
        NativeApplicationService,
        Receiver<NativeSessionAllocation>,
        Receiver<()>,
        SyncSender<()>,
        SyncSender<NativeSessionAllocation>,
        Receiver<CriticalOverflow>,
    );

    fn quick_connect_gate_service(block_before_handoff: bool) -> QuickConnectGateServiceParts {
        let workspace = TempDir::new();
        let path = workspace.canonical();
        let (worker_entered_tx, worker_entered_rx) = mpsc::sync_channel(1);
        let (provider_entered_tx, provider_entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (retired_tx, retired_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let (cancellation_tx, cancellation_rx) = mpsc::sync_channel(MAX_SERVICE_SESSIONS);
        let service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&path).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(QuickConnectGateBackend {
                    worker_entered: worker_entered_tx,
                    provider_entered: provider_entered_tx,
                    release: release_rx,
                    block_before_handoff,
                    retired: retired_rx,
                    cancellations: cancellation_tx,
                })
            },
        )
        .unwrap();
        (
            workspace,
            service,
            worker_entered_rx,
            provider_entered_rx,
            release_tx,
            retired_tx,
            cancellation_rx,
        )
    }

    fn quick_connect_target(host: &str) -> QuickConnectSettings {
        QuickConnectSettings::Ssh {
            host: host.to_owned(),
            port: 22,
            username: "browser-user".to_owned(),
        }
    }

    fn quick_connect_command(target: QuickConnectSettings) -> AppCommand {
        AppCommand::OpenSession {
            target: cm_core::application::SessionTarget::QuickConnect {
                target,
                auth: QuickConnectAuth::SshPassword(cm_core::Secret::from_string(
                    "never-log-this".to_owned(),
                )),
            },
            size: cm_core::TerminalSize { cols: 80, rows: 24 },
        }
    }

    #[test]
    fn quick_connect_reservations_hold_the_real_eight_session_slots() {
        let (_workspace, mut service, _started, _replies, _retired, _rollback, _cancellations) =
            lifecycle_service();
        let source = service.delivery_source();
        let mut reservations = Vec::new();
        for index in 0..MAX_SERVICE_SESSIONS {
            reservations.push(
                source
                    .reserve_open_session(
                        quick_connect_target(&format!("host-{index}.invalid")),
                        Duration::from_secs(30),
                    )
                    .unwrap(),
            );
        }
        assert_eq!(
            service.pump().dispatched,
            0,
            "reservation queues no fake command"
        );
        assert!(source.try_recv_delivery().is_none());
        assert_eq!(service.shared.borrow().sessions.iter().flatten().count(), 8);
        assert!(matches!(
            source.reserve_open_session(
                quick_connect_target("overflow.invalid"),
                Duration::from_secs(30)
            ),
            Err(OpenSessionAdmissionError::ResourceLimit)
        ));
        for reservation in reservations {
            source.cancel_reserved_open_session(reservation).unwrap();
        }
        assert!(service.shared.borrow().sessions.iter().all(Option::is_none));
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn quick_connect_expiry_and_target_mismatch_release_the_reserved_slot() {
        let (_workspace, mut service, _started, _replies, _retired, _rollback, _cancellations) =
            lifecycle_service();
        let source = service.delivery_source();
        let expired_target = quick_connect_target("expired.invalid");
        let expired = source
            .reserve_open_session(expired_target.clone(), Duration::ZERO)
            .unwrap();
        assert!(matches!(
            source.submit_reserved_open_session(
                expired,
                quick_connect_command(expired_target),
                OpenSessionDispatchAuthority::new(),
            ),
            Err(OpenSessionAdmissionError::Expired)
        ));

        let reserved_target = quick_connect_target("reserved.invalid");
        let reservation = source
            .reserve_open_session(reserved_target, Duration::from_secs(30))
            .unwrap();
        assert!(matches!(
            source.submit_reserved_open_session(
                reservation,
                quick_connect_command(quick_connect_target("foreign.invalid")),
                OpenSessionDispatchAuthority::new(),
            ),
            Err(OpenSessionAdmissionError::WrongTarget)
        ));
        assert!(service.shared.borrow().sessions.iter().all(Option::is_none));
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn quick_connect_reservation_tokens_are_bound_to_the_issuing_service() {
        let (_workspace_a, mut service_a, ..) = lifecycle_service();
        let (_workspace_b, mut service_b, ..) = lifecycle_service();
        let source_a = service_a.delivery_source();
        let source_b = service_b.delivery_source();
        let target = quick_connect_target("foreign-token.invalid");
        let reservation = source_a
            .reserve_open_session(target.clone(), Duration::ZERO)
            .unwrap();
        assert!(matches!(
            source_b.submit_reserved_open_session(
                reservation,
                quick_connect_command(target),
                OpenSessionDispatchAuthority::new(),
            ),
            Err(OpenSessionAdmissionError::StaleReservation)
        ));
        service_a.pump();
        assert!(
            service_a
                .shared
                .borrow()
                .sessions
                .iter()
                .all(Option::is_none)
        );
        service_a.begin_shutdown();
        service_b.begin_shutdown();
        wait_for_shutdown(&mut service_a);
        wait_for_shutdown(&mut service_b);
        service_a.finish_shutdown().unwrap();
        service_b.finish_shutdown().unwrap();
    }

    #[test]
    fn quick_connect_cancellation_is_acknowledged_before_handoff_or_retired_after_it() {
        let (
            _workspace,
            mut service,
            worker_entered,
            _provider_entered,
            release,
            _retired,
            _cancellations,
        ) = quick_connect_gate_service(true);
        let source = service.delivery_source();
        let target = quick_connect_target("before-gate.invalid");
        let reservation = source
            .reserve_open_session(target.clone(), Duration::from_secs(30))
            .unwrap();
        let (request_id, ticket) = source
            .submit_reserved_open_session(
                reservation,
                quick_connect_command(target),
                OpenSessionDispatchAuthority::new(),
            )
            .unwrap();
        service.pump();
        let allocation = worker_entered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            source
                .cancel_queued_open_session(&ticket, OpenSessionCancelReason::RequestCancelled,)
                .unwrap(),
            OpenSessionCancelStatus::PendingBeforeProviderHandoff
        );
        assert!(
            service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .any(|slot| slot.allocation == allocation)
        );
        release.send(()).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, request_id),
            Err(AppError::SessionFailed { .. })
        ));
        assert_eq!(
            ticket.state(),
            cm_core::application::OpenSessionDispatchState::CancelledBeforeProviderHandoff
        );
        assert!(service.shared.borrow().sessions.iter().all(Option::is_none));
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();

        let (
            _workspace,
            mut service,
            worker_entered,
            provider_entered,
            release,
            retired_tx,
            cancellations,
        ) = quick_connect_gate_service(false);
        let source = service.delivery_source();
        let target = quick_connect_target("inside-gate.invalid");
        let reservation = source
            .reserve_open_session(target.clone(), Duration::from_secs(30))
            .unwrap();
        let (request_id, ticket) = source
            .submit_reserved_open_session(
                reservation,
                quick_connect_command(target),
                OpenSessionDispatchAuthority::new(),
            )
            .unwrap();
        service.pump();
        let allocation = worker_entered.recv_timeout(Duration::from_secs(2)).unwrap();
        provider_entered
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            source
                .cancel_queued_open_session(&ticket, OpenSessionCancelReason::LeaseAdvanced,)
                .unwrap(),
            OpenSessionCancelStatus::PendingProviderHandoff
        );
        release.send(()).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, request_id),
            Err(AppError::SessionFailed { .. })
        ));
        assert_eq!(
            ticket.state(),
            cm_core::application::OpenSessionDispatchState::Retiring
        );
        let cancellation = cancellations.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(cancellation.session_id, allocation.session_id);
        assert_eq!(cancellation.generation, allocation.generation);
        retired_tx.send(allocation).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let retirement = loop {
            service.pump();
            if let Some(retirement) = source.try_recv_retired_session() {
                break retirement;
            }
            assert!(
                Instant::now() < deadline,
                "exact cancelled allocation retires"
            );
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(retirement.session_id, allocation.session_id);
        assert_eq!(retirement.session_generation, allocation.generation);
        assert_eq!(
            ticket.state(),
            cm_core::application::OpenSessionDispatchState::CancelledAfterHandoff
        );
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    fn wait_for_completion(
        service: &mut NativeApplicationService,
        request_id: RequestId,
    ) -> Result<AppResult, AppError> {
        let application = service.application();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            service.pump();
            while let Some(event) = application.try_recv() {
                if let AppEvent::Completed {
                    request_id: completed,
                    result,
                } = event
                    && completed == request_id
                {
                    return result;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        panic!("service did not complete request {request_id:?}")
    }

    #[test]
    fn open_allocates_marker_before_dispatch_and_failed_open_releases_slot() {
        let (_workspace, mut service, started, replies, _retired, rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let request_id = application.submit(open_session_command()).unwrap();
        service.pump();
        let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(allocation.session_id, SessionId(1));
        assert_eq!(allocation.generation, 1);

        service
            .shared
            .borrow_mut()
            .mailbox
            .latch_overflow(CriticalOverflow {
                session_id: allocation.session_id,
                generation: allocation.generation,
                action: cm_core::application::OverflowAction::ResyncSurface,
            })
            .expect("the marker is reserved before worker dispatch");

        replies.send(OpenReply::Fail).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, request_id),
            Err(AppError::SessionFailed { .. })
        ));
        assert!(rollback.load(Ordering::Acquire));
        assert!(service.shared.borrow().sessions.iter().all(Option::is_none));

        // Logical opening failure burned ID 1 but released the bounded slot.
        let next = application.submit(open_session_command()).unwrap();
        service.pump();
        assert_eq!(
            started
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .session_id,
            SessionId(2)
        );
        replies.send(OpenReply::Fail).unwrap();
        let _ = wait_for_completion(&mut service, next);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn worker_frame_handoff_preserves_the_source_arc_and_credit() {
        let workspace = TempDir::new();
        let path = StreamStagingBudget::with_limit(4096);
        let frame = FrameUpdate {
            width: 1,
            height: 1,
            rgba: vec![0; 4],
        };
        let backing = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + frame.rgba.capacity();
        let staged = StagedArc::new(frame, path.try_reserve(backing).unwrap().commit());
        let (expected, expected_credit) = staged.clone().into_parts();
        let notifications = vec![NativeBackendEvent::RdpFrame {
            session_id: SessionId(12),
            session_generation: 4,
            frame: staged,
        }]
        .into();
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            path.clone(),
            move || {
                Ok(SurfaceNotificationBackend {
                    notifications,
                    overflow_calls: None,
                })
            },
        )
        .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(12))
            .unwrap();
        let source = service.delivery_source();
        let deadline = Instant::now() + Duration::from_secs(2);
        let receipt = loop {
            service.pump();
            if let Some(ApplicationDeliveryEvent::Notification(delivery)) =
                source.try_recv_delivery()
            {
                break delivery;
            }
            assert!(
                Instant::now() < deadline,
                "RDP source reaches the C1 mailbox"
            );
            thread::sleep(Duration::from_millis(1));
        };
        assert!(
            matches!(receipt.notification(), AppNotification::RdpFrame { session_id: SessionId(12), session_generation: 4, frame } if Arc::ptr_eq(frame, &expected))
        );
        assert_eq!(receipt.staging_credit().unwrap().bytes(), backing);
        assert!(receipt.staging_credit().unwrap().belongs_to(&path));
        assert_eq!(
            path.used_bytes(),
            backing + std::mem::size_of::<AppNotification>()
        );
        drop(receipt);
        assert_eq!(path.used_bytes(), backing);
        drop(expected);
        drop(expected_credit);
        assert_eq!(path.used_bytes(), 0);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn worker_mailbox_and_detached_receipts_share_one_path_charge_per_surface() {
        let workspace = TempDir::new();
        let path_budget = StreamStagingBudget::with_limit(1024 * 1024);
        let surface = cm_core::GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                NonZeroU64::new(1).unwrap(),
            ),
            size: cm_core::TerminalSize { rows: 1, cols: 1 },
            cells: vec![cm_core::Cell::default()],
            cursor: cm_core::CursorState {
                row: 0,
                col: 0,
                visible: false,
                shape: cm_core::CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        };
        let expected_body_bytes = std::mem::size_of::<cm_core::GridSnapshot>()
            + 2 * std::mem::size_of::<usize>()
            + surface.cells.capacity() * std::mem::size_of::<cm_core::Cell>()
            + surface
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>();
        let surface = StagedArc::new(
            surface,
            path_budget
                .try_reserve(expected_body_bytes)
                .unwrap()
                .commit(),
        );
        let notifications = (0..2)
            .map(|index| NativeBackendEvent::TerminalSurface {
                session_id: SessionId(12 + index),
                session_generation: 4,
                surface: surface.clone(),
            })
            .collect();
        drop(surface);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            path_budget.clone(),
            move || {
                Ok(SurfaceNotificationBackend {
                    notifications,
                    overflow_calls: None,
                })
            },
        )
        .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(12))
            .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(13))
            .unwrap();
        let source = service.delivery_source();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut receipts = Vec::new();
        while receipts.len() < 2 && Instant::now() < deadline {
            service.pump();
            while let Some(event) = source.try_recv_delivery() {
                if let ApplicationDeliveryEvent::Notification(delivery) = event {
                    receipts.push(delivery);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(receipts.len(), 2, "worker notifications reach C1 mailbox");
        assert_eq!(
            receipts[0].staging_credit().unwrap().bytes(),
            expected_body_bytes
        );
        assert!(
            receipts
                .iter()
                .all(|receipt| receipt.staging_credit().unwrap().belongs_to(&path_budget))
        );
        let retained_surface = match receipts[0].notification() {
            AppNotification::TerminalSurface { surface, .. } => Arc::clone(surface),
            _ => unreachable!("terminal event produced terminal notification"),
        };
        let surface_weak = Arc::downgrade(&retained_surface);
        let second_surface = match receipts[1].notification() {
            AppNotification::TerminalSurface { surface, .. } => surface,
            _ => unreachable!("terminal event produced terminal notification"),
        };
        assert!(Arc::ptr_eq(&retained_surface, second_surface));
        assert_eq!(
            path_budget.used_bytes(),
            2 * std::mem::size_of::<AppNotification>() + expected_body_bytes,
            "the shared backing is charged once while each receipt's inline record is charged"
        );

        let retained_path_credit = receipts[0].staging_credit().unwrap();
        drop(receipts);
        assert_eq!(path_budget.used_bytes(), expected_body_bytes);
        assert!(surface_weak.upgrade().is_some());
        drop(retained_surface);
        drop(retained_path_credit);
        assert_eq!(path_budget.used_bytes(), 0);
        assert!(surface_weak.upgrade().is_none());
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn wrong_ledger_staged_surface_triggers_exact_resync_and_releases_credit() {
        let workspace = TempDir::new();
        let path_budget = StreamStagingBudget::with_limit(1024 * 1024);
        let foreign_budget = StreamStagingBudget::with_limit(1024 * 1024);
        let surface = cm_core::GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                NonZeroU64::new(1).unwrap(),
            ),
            size: cm_core::TerminalSize { rows: 1, cols: 1 },
            cells: vec![cm_core::Cell::default()],
            cursor: cm_core::CursorState {
                row: 0,
                col: 0,
                visible: false,
                shape: cm_core::CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        };
        let backing_bytes = std::mem::size_of::<cm_core::GridSnapshot>()
            + 2 * std::mem::size_of::<usize>()
            + surface.cells.capacity() * std::mem::size_of::<cm_core::Cell>()
            + surface
                .cells
                .iter()
                .map(|cell| cell.grapheme.capacity())
                .sum::<usize>();
        let surface = StagedArc::new(
            surface,
            foreign_budget.try_reserve(backing_bytes).unwrap().commit(),
        );
        let (overflow_tx, overflow_rx) = mpsc::sync_channel(1);
        let event = NativeBackendEvent::TerminalSurface {
            session_id: SessionId(71),
            session_generation: 9,
            surface,
        };
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            path_budget.clone(),
            move || {
                Ok(SurfaceNotificationBackend {
                    notifications: VecDeque::from([event]),
                    overflow_calls: Some(overflow_tx),
                })
            },
        )
        .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(71))
            .unwrap();
        let source = service.delivery_source();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut resync = None;
        while resync.is_none() && Instant::now() < deadline {
            service.pump();
            while let Some(event) = source.try_recv_delivery() {
                if let ApplicationDeliveryEvent::Notification(delivery) = event
                    && matches!(
                        delivery.notification(),
                        AppNotification::SurfaceResyncRequired {
                            session_id: SessionId(71),
                            session_generation: 9,
                        }
                    )
                {
                    resync = Some(delivery);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            resync.is_some(),
            "wrong-ledger surface requires exact resync"
        );
        assert_eq!(
            overflow_rx.try_recv().unwrap(),
            CriticalOverflow {
                session_id: SessionId(71),
                generation: 9,
                action: cm_core::application::OverflowAction::ResyncSurface,
            },
            "backend receives the typed owner action"
        );
        assert_eq!(
            foreign_budget.used_bytes(),
            0,
            "rejected credit is released"
        );
        assert_eq!(
            path_budget.used_bytes(),
            0,
            "mismatched credit is not adopted"
        );
        drop(resync);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn worker_clipboard_handoff_preserves_source_arc_credit_and_redacts_debug() {
        let workspace = TempDir::new();
        let path_budget = StreamStagingBudget::with_limit(1024 * 1024);
        let marker = "remote-clipboard-secret";
        let text = marker.to_owned();
        let backing_bytes =
            std::mem::size_of::<String>() + 2 * std::mem::size_of::<usize>() + text.capacity();
        let staged = StagedArc::new(
            text,
            path_budget.try_reserve(backing_bytes).unwrap().commit(),
        );
        let (source_text, source_credit) = staged.clone().into_parts();
        let event = NativeBackendEvent::RemoteClipboardText {
            session_id: SessionId(45),
            session_generation: 7,
            revision: 3,
            text: staged,
        };
        assert!(!format!("{event:?}").contains(marker));
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            path_budget.clone(),
            move || {
                Ok(SurfaceNotificationBackend {
                    notifications: VecDeque::from([event]),
                    overflow_calls: None,
                })
            },
        )
        .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(45))
            .unwrap();
        let source = service.delivery_source();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut receipt = None;
        while receipt.is_none() && Instant::now() < deadline {
            service.pump();
            while let Some(event) = source.try_recv_delivery() {
                if let ApplicationDeliveryEvent::Notification(delivery) = event {
                    receipt = Some(delivery);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        let receipt = receipt.expect("worker forwards the staged clipboard offer");
        let AppNotification::RemoteClipboardOfferedText {
            session_id,
            session_generation,
            revision,
            text,
        } = receipt.notification()
        else {
            panic!("expected remote clipboard notification")
        };
        assert_eq!(
            (*session_id, *session_generation, *revision),
            (SessionId(45), 7, 3)
        );
        assert!(
            Arc::ptr_eq(text, &source_text),
            "the exact source Arc is adopted"
        );
        assert_eq!(text.as_str(), marker);
        assert!(!format!("{:?}", receipt.notification()).contains(marker));
        assert_eq!(
            receipt.staging_credit().unwrap().bytes(),
            backing_bytes,
            "the receipt carries the original staged allocation credit"
        );
        assert_eq!(
            path_budget.used_bytes(),
            backing_bytes + std::mem::size_of::<AppNotification>()
        );

        drop(source_text);
        drop(source_credit);
        drop(receipt);
        assert_eq!(path_budget.used_bytes(), 0);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn path_exhaustion_publishes_reserved_resync_marker_and_keeps_completion() {
        let workspace = TempDir::new();
        let path_budget = StreamStagingBudget::with_limit(1);
        let notification = AppNotification::TerminalSurface {
            session_id: SessionId(27),
            session_generation: 5,
            surface: Arc::new(cm_core::GridSnapshot {
                owner_content_revision: cm_core::TerminalContentRevision::new(
                    NonZeroU64::new(1).unwrap(),
                ),
                size: cm_core::TerminalSize { rows: 1, cols: 1 },
                cells: vec![cm_core::Cell::default()],
                cursor: cm_core::CursorState {
                    row: 0,
                    col: 0,
                    visible: false,
                    shape: cm_core::CursorShape::Block,
                },
                scrollback_len: 0,
                scroll_offset: 0,
                mouse_tracking: false,
            }),
        };
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            path_budget.clone(),
            move || {
                Ok(SurfaceNotificationBackend {
                    notifications: VecDeque::from([NativeBackendEvent::Notification(notification)]),
                    overflow_calls: None,
                })
            },
        )
        .unwrap();
        service
            .shared
            .borrow_mut()
            .mailbox
            .register_session_marker(SessionId(27))
            .unwrap();
        let source = service.delivery_source();
        let request = source.submit(request_control()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut completed = false;
        let mut resync = false;
        while !(completed && resync) && Instant::now() < deadline {
            service.pump();
            while let Some(event) = source.try_recv_delivery() {
                match event {
                    ApplicationDeliveryEvent::Completed { request_id, result } => {
                        assert_eq!(request_id, request);
                        assert_eq!(result, Err(AppError::NotFound));
                        completed = true;
                    }
                    ApplicationDeliveryEvent::Notification(delivery) => {
                        if matches!(
                            delivery.notification(),
                            AppNotification::SurfaceResyncRequired {
                                session_id: SessionId(27),
                                session_generation: 5,
                            }
                        ) {
                            resync = true;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            completed,
            "path exhaustion must not suppress completion delivery"
        );
        assert!(
            resync,
            "path exhaustion must retain the fixed resync marker"
        );
        assert_eq!(
            path_budget.used_bytes(),
            0,
            "rejected backing is not published"
        );
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn eighth_open_is_last_and_only_backend_retirement_releases_committed_slot() {
        let (_workspace, mut service, started, replies, retired, _rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let delivery = service.delivery_source();
        let mut allocations = Vec::new();
        for expected in 1..=MAX_SERVICE_SESSIONS as u64 {
            let request = application.submit(open_session_command()).unwrap();
            service.pump();
            let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(allocation.session_id, SessionId(expected));
            assert_eq!(allocation.generation, 1);
            allocations.push(allocation);
            replies.send(OpenReply::Commit).unwrap();
            assert!(matches!(
                wait_for_completion(&mut service, request),
                Ok(AppResult::SessionOpened(_))
            ));
        }

        let ninth = application.submit(open_session_command()).unwrap();
        service.pump();
        assert_eq!(
            wait_for_completion(&mut service, ninth),
            Err(AppError::ResourceLimit)
        );
        assert!(matches!(started.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(service.shared.borrow().sessions.iter().flatten().count(), 8);

        let closing = allocations[3];
        let close_request = application
            .submit(AppCommand::CloseSession {
                session_id: closing.session_id,
                session_generation: closing.generation,
            })
            .unwrap();
        service.pump();
        assert_eq!(
            wait_for_completion(&mut service, close_request),
            Ok(AppResult::SessionClosed)
        );
        assert!(
            service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .any(|slot| {
                    slot.allocation == closing && slot.state == SessionSlotState::Retiring
                })
        );
        assert_eq!(service.shared.borrow().sessions.iter().flatten().count(), 8);

        retired.send(closing).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while service.shared.borrow().sessions.iter().flatten().count() == 8
            && Instant::now() < deadline
        {
            service.pump();
            thread::sleep(Duration::from_millis(1));
        }
        let sessions = service.shared.borrow().sessions;
        assert_eq!(sessions.iter().flatten().count(), 7);
        assert!(
            !sessions
                .iter()
                .flatten()
                .any(|slot| slot.allocation == allocations[3])
        );
        assert!(
            allocations
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != 3)
                .all(|(_, allocation)| sessions
                    .iter()
                    .flatten()
                    .any(|slot| slot.allocation == *allocation))
        );
        assert_eq!(
            delivery.try_recv_retired_session(),
            Some(SessionRetirement {
                session_id: closing.session_id,
                session_generation: closing.generation,
            })
        );
        assert!(delivery.try_recv_retired_session().is_none());
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn delivery_cancellation_is_exact_nonblocking_and_retires_only_after_worker_signal() {
        let (_workspace, mut service, started, replies, retired, _rollback, cancellations) =
            lifecycle_service();
        let application = service.application();
        let delivery = service.delivery_source();
        let request = application.submit(open_session_command()).unwrap();
        service.pump();
        let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::Commit).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, request),
            Ok(AppResult::SessionOpened(_))
        ));

        assert_eq!(
            delivery.cancel_session(allocation.session_id, allocation.generation + 1),
            Err(SessionCancelError::NotFound)
        );
        assert_eq!(
            delivery.request_surface_resync(allocation.session_id, allocation.generation + 1),
            Err(SessionResyncError::NotFound)
        );
        assert_eq!(
            delivery.request_surface_resync(allocation.session_id, allocation.generation),
            Ok(())
        );
        service.pump();
        assert_eq!(
            cancellations.recv_timeout(Duration::from_secs(2)).unwrap(),
            CriticalOverflow {
                session_id: allocation.session_id,
                generation: allocation.generation,
                action: cm_core::application::OverflowAction::ResyncSurface,
            }
        );
        // Saturate normal C1 admission. Lifecycle cancellation uses its fixed
        // worker signal and remains available without a command slot.
        for _ in 0..CHANNEL_CAPACITY {
            application.submit(request_control()).unwrap();
        }
        assert_eq!(
            delivery.cancel_session(allocation.session_id, allocation.generation),
            Ok(())
        );
        assert_eq!(
            delivery.cancel_session(allocation.session_id, allocation.generation),
            Ok(())
        );
        assert!(
            service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .any(|slot| slot.allocation == allocation
                    && slot.state == SessionSlotState::Retiring)
        );
        assert!(delivery.try_recv_retired_session().is_none());

        service.pump();
        let worker_cancellation = cancellations
            .recv_timeout(Duration::from_secs(2))
            .expect("worker receives durable cancel request");
        assert_eq!(
            worker_cancellation,
            CriticalOverflow {
                session_id: allocation.session_id,
                generation: allocation.generation,
                action: cm_core::application::OverflowAction::CancelSession,
            }
        );
        while let Some(event) = delivery.try_recv_delivery() {
            assert!(!matches!(
                event,
                ApplicationDeliveryEvent::Notification(delivery)
                    if matches!(
                        delivery.notification(),
                        AppNotification::SessionFailed {
                            session_id,
                            session_generation,
                            reason: cm_core::application::SessionFailureKind::ResourceLimit,
                        } if *session_id == allocation.session_id
                            && *session_generation == allocation.generation
                    )
            ));
        }

        retired.send(allocation).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut retirement = None;
        while retirement.is_none() && Instant::now() < deadline {
            service.pump();
            retirement = delivery.try_recv_retired_session();
            if retirement.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(
            retirement,
            Some(SessionRetirement {
                session_id: allocation.session_id,
                session_generation: allocation.generation,
            })
        );
        assert!(service.shared.borrow().sessions.iter().all(Option::is_none));
        service.begin_shutdown();
        assert_eq!(
            delivery.cancel_session(allocation.session_id, allocation.generation),
            Err(SessionCancelError::ServiceStopping)
        );
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn undelivered_eighth_retirement_fills_fixed_queue_and_ninth_fails_closed() {
        let (_workspace, mut service, started, replies, retired, _rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let delivery = service.delivery_source();
        let mut last_allocation = None;

        for expected in 1..=MAX_SERVICE_SESSIONS as u64 {
            let request = application.submit(open_session_command()).unwrap();
            service.pump();
            let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(allocation.session_id, SessionId(expected));
            replies.send(OpenReply::Commit).unwrap();
            assert!(matches!(
                wait_for_completion(&mut service, request),
                Ok(AppResult::SessionOpened(_))
            ));
            retired.send(allocation).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .next()
                .is_some()
                && Instant::now() < deadline
            {
                service.pump();
                thread::sleep(Duration::from_millis(1));
            }
            assert!(service.shared.borrow().sessions.iter().all(Option::is_none));
            last_allocation = Some(allocation);
        }
        assert_eq!(
            service.shared.borrow().retirements.len,
            MAX_SERVICE_SESSIONS
        );
        assert_eq!(
            service.shared.borrow().retirements.entries.len(),
            MAX_SERVICE_SESSIONS
        );

        let ninth_request = application.submit(open_session_command()).unwrap();
        service.pump();
        let ninth = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::Commit).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, ninth_request),
            Ok(AppResult::SessionOpened(_))
        ));
        retired.send(ninth).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !service.failure_handled && Instant::now() < deadline {
            service.pump();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            service.failure_handled,
            "full delivery queue fails the service closed"
        );
        assert!(
            service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .any(|slot| slot.allocation == ninth)
        );
        let delivered = (0..MAX_SERVICE_SESSIONS)
            .map(|_| delivery.try_recv_retired_session().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            delivered,
            (1..=MAX_SERVICE_SESSIONS as u64)
                .map(|session_id| SessionRetirement {
                    session_id: SessionId(session_id),
                    session_generation: 1,
                })
                .collect::<Vec<_>>()
        );
        assert!(delivery.try_recv_retired_session().is_none());
        assert_ne!(last_allocation, Some(ninth));
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn stale_retirement_fails_closed_without_releasing_another_generation() {
        let (_workspace, mut service, started, replies, retired, _rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let request = application.submit(open_session_command()).unwrap();
        service.pump();
        let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::Commit).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, request),
            Ok(AppResult::SessionOpened(_))
        ));
        retired
            .send(NativeSessionAllocation {
                session_id: allocation.session_id,
                generation: allocation.generation + 1,
            })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !service.failure_handled && Instant::now() < deadline {
            service.pump();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(service.failure_handled);
        assert!(
            service
                .shared
                .borrow()
                .sessions
                .iter()
                .flatten()
                .any(|slot| { slot.allocation == allocation })
        );
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn failed_open_releases_marker_capacity_for_all_eight_new_sessions() {
        let (_workspace, mut service, started, replies, _retired, _rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let failed = application.submit(open_session_command()).unwrap();
        service.pump();
        let first = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::Fail).unwrap();
        assert!(wait_for_completion(&mut service, failed).is_err());
        assert_eq!(first.session_id, SessionId(1));

        for expected in 2..=(MAX_SERVICE_SESSIONS as u64 + 1) {
            let request = application.submit(open_session_command()).unwrap();
            service.pump();
            let allocation = started.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(allocation.session_id, SessionId(expected));
            replies.send(OpenReply::Commit).unwrap();
            assert!(matches!(
                wait_for_completion(&mut service, request),
                Ok(AppResult::SessionOpened(_))
            ));
        }
        let ninth = application.submit(open_session_command()).unwrap();
        service.pump();
        assert_eq!(
            wait_for_completion(&mut service, ninth),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(service.shared.borrow().sessions.iter().flatten().count(), 8);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn mismatched_open_completion_fails_closed_without_freeing_another_session() {
        let (_workspace, mut service, started, replies, _retired, _rollback, _cancellations) =
            lifecycle_service();
        let application = service.application();
        let first_request = application.submit(open_session_command()).unwrap();
        service.pump();
        let first = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::Commit).unwrap();
        assert!(matches!(
            wait_for_completion(&mut service, first_request),
            Ok(AppResult::SessionOpened(_))
        ));

        let second_request = application.submit(open_session_command()).unwrap();
        service.pump();
        let second = started.recv_timeout(Duration::from_secs(2)).unwrap();
        replies.send(OpenReply::WrongSession).unwrap();
        let _ = wait_for_completion(&mut service, second_request);
        assert!(service.failure_handled);
        assert_eq!(first.session_id, SessionId(1));
        let slots = service.shared.borrow().sessions;
        assert!(slots.iter().flatten().any(|slot| slot.allocation == first));
        assert!(
            slots.iter().flatten().any(|slot| {
                slot.allocation == second && slot.state == SessionSlotState::Retiring
            })
        );
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[derive(Debug, PartialEq, Eq)]
    enum OverflowCall {
        Exact(CriticalOverflow),
        FailClosed,
    }

    struct BlockedOverflowBackend {
        started: SyncSender<()>,
        release: Receiver<()>,
        calls: SyncSender<OverflowCall>,
    }

    impl NativeCommandBackend for BlockedOverflowBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            self.started.send(()).unwrap();
            self.release.recv().unwrap();
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            let _ = self.calls.try_send(OverflowCall::Exact(overflow));
            None
        }

        fn fail_closed_notification_overflow(&mut self) {
            let _ = self.calls.try_send(OverflowCall::FailClosed);
        }
    }

    impl NativeCommandBackend for NotificationBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            if std::mem::take(&mut self.pending) {
                Some(NativeBackendEvent::Notification(
                    AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::NotificationOverflow,
                    },
                ))
            } else {
                None
            }
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    #[test]
    fn credited_delivery_source_drains_completion_and_notification_from_one_c1_queue() {
        let workspace = TempDir::new();
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            || Ok(NotificationBackend { pending: true }),
        )
        .unwrap();
        let source = service.delivery_source();
        let request = source.submit(request_control()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut completed = false;
        let mut notified = false;
        while !(completed && notified) && Instant::now() < deadline {
            service.pump();
            while let Some(event) = source.try_recv_delivery() {
                match event {
                    ApplicationDeliveryEvent::Completed { request_id, result } => {
                        assert_eq!(request_id, request);
                        assert_eq!(result, Ok(AppResult::SessionClosed));
                        completed = true;
                    }
                    ApplicationDeliveryEvent::Notification(delivery) => {
                        assert!(matches!(
                            delivery.notification(),
                            AppNotification::ApplicationFailure {
                                reason: ApplicationFailureKind::NotificationOverflow,
                            }
                        ));
                        notified = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(completed && notified);
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn worker_latch_retains_overflow_while_backend_is_busy_and_fails_closed_at_capacity() {
        let workspace = TempDir::new();
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (calls_tx, calls_rx) = mpsc::sync_channel(16);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(BlockedOverflowBackend {
                    started: started_tx,
                    release: release_rx,
                    calls: calls_tx,
                })
            },
        )
        .unwrap();
        service.application().submit(request_control()).unwrap();
        service.pump();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        for id in 0..=cm_core::application::CRITICAL_OVERFLOW_SLOTS {
            service.overflow_signals.signal_worker(CriticalOverflow {
                session_id: SessionId(id as u64),
                generation: 1,
                action: cm_core::application::OverflowAction::CancelSession,
            });
        }
        release_tx.send(()).unwrap();

        let mut exact = Vec::new();
        let mut fail_closed = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while exact.len() < cm_core::application::CRITICAL_OVERFLOW_SLOTS || !fail_closed {
            assert!(
                Instant::now() < deadline,
                "worker did not drain overflow latch"
            );
            match calls_rx.recv_timeout(Duration::from_millis(50)).unwrap() {
                OverflowCall::Exact(overflow) => exact.push(overflow),
                OverflowCall::FailClosed => fail_closed = true,
            }
        }
        exact.sort_by_key(|overflow| overflow.session_id.0);
        assert_eq!(exact.len(), cm_core::application::CRITICAL_OVERFLOW_SLOTS);
        assert_eq!(exact[0].session_id, SessionId(0));
        assert_eq!(exact[7].session_id, SessionId(7));
        assert!(fail_closed);
        service.begin_shutdown();
        let deadline = Instant::now() + Duration::from_secs(2);
        while service.poll_shutdown() == ShutdownProgress::Running {
            assert!(Instant::now() < deadline, "worker did not stop");
            thread::sleep(Duration::from_millis(1));
        }
        service.finish_shutdown().unwrap();
    }

    fn start_failure_service(workspace: &Path) -> NativeApplicationService {
        let guard = WorkspaceGuard::acquire(workspace).unwrap();
        NativeApplicationService::start(guard, test_stream_staging_budget(), || Ok(FailureBackend))
            .unwrap()
    }

    fn request_control() -> AppCommand {
        AppCommand::RequestControl
    }

    fn terminal_search_command() -> AppCommand {
        AppCommand::StartTerminalSearch {
            session_id: SessionId(1),
            session_generation: 1,
            search_id: cm_core::TerminalSearchId([77; 16]),
            query: "needle".to_owned(),
            direction: cm_core::TerminalSearchDirection::Forward,
            from: cm_core::TerminalSearchCursor {
                absolute_line: 0,
                column: 0,
                owner_content_revision: cm_core::TerminalContentRevision::new(
                    std::num::NonZeroU64::new(1).unwrap(),
                ),
            },
        }
    }

    #[test]
    fn shutdown_settles_pending_async_request_once_after_worker_exits() {
        let workspace = TempDir::new();
        let guard = WorkspaceGuard::acquire(&workspace.canonical()).unwrap();
        const ADMITTED: usize = 40;
        let (pending_tx, pending_rx) = mpsc::sync_channel(PUMP_BUDGET / 2);
        let mut service =
            NativeApplicationService::start(guard, test_stream_staging_budget(), move || {
                Ok(PendingCommandBackend {
                    pending: pending_tx,
                })
            })
            .unwrap();
        let application = service.application();
        let request_ids = (0..ADMITTED)
            .map(|_| application.submit(terminal_search_command()).unwrap())
            .collect::<Vec<_>>();

        // Shutdown pumps only half the accepted command bound before closing
        // dispatch. The worker must release dispatched requests as uncertain,
        // while the owner settles the remaining queued requests locally.
        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        let mut pending = (0..PUMP_BUDGET / 2)
            .map(|_| pending_rx.recv_timeout(Duration::from_secs(1)).unwrap())
            .collect::<Vec<_>>();
        pending.sort();
        service.finish_shutdown().unwrap();
        let mut completed = Vec::new();
        while let Some(event) = application.try_recv() {
            if let AppEvent::Completed {
                request_id: actual,
                result,
            } = event
            {
                completed.push((actual, result));
            }
        }
        assert_eq!(
            completed.len(),
            ADMITTED,
            "each accepted request settles exactly once"
        );
        for expected_request in request_ids {
            let (_, result) = completed
                .iter()
                .find(|(actual, _)| *actual == expected_request)
                .expect("every accepted request has one completion");
            let expected_error = if pending.contains(&expected_request) {
                "dispatched"
            } else {
                "queued"
            };
            assert!(
                matches!(
                    result,
                    Err(AppError::TransportUncertain { request_id: actual })
                        if expected_error == "dispatched" && *actual == expected_request
                ) || matches!(
                    result,
                    Err(AppError::ServiceStopping) if expected_error == "queued"
                )
            );
        }
        assert!(application.try_recv().is_none());
    }

    fn collect_completions(
        app: &NativeApplication,
        expected: usize,
        timeout: Duration,
    ) -> (CompletionEvents, bool) {
        let deadline = Instant::now() + timeout;
        let mut completions = Vec::with_capacity(expected);
        let mut service_stopping = false;
        while completions.len() < expected && Instant::now() < deadline {
            match app.try_recv() {
                Some(AppEvent::Completed { request_id, result }) => {
                    completions.push((request_id, result));
                }
                Some(AppEvent::Notification(AppNotification::ApplicationFailure {
                    reason: ApplicationFailureKind::ServiceStopping,
                })) => service_stopping = true,
                Some(AppEvent::Notification(_)) | None => {}
            }
            if completions.len() < expected {
                thread::sleep(Duration::from_millis(1));
            }
        }
        if !service_stopping {
            for _ in 0..cm_core::application::EVENT_CAPACITY {
                match app.try_recv() {
                    Some(AppEvent::Notification(AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::ServiceStopping,
                    })) => service_stopping = true,
                    Some(_) => {}
                    None => break,
                }
            }
        }
        (completions, service_stopping)
    }

    fn pump_until_completed(
        service: &mut NativeApplicationService,
        expected: usize,
        timeout: Duration,
    ) {
        let deadline = Instant::now() + timeout;
        while service.shared.borrow().mailbox.queued_event_count() < expected
            && Instant::now() < deadline
        {
            service.pump();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(service.shared.borrow().mailbox.queued_event_count() >= expected);
    }

    #[test]
    fn backend_factory_runs_while_host_acquired_guard_is_held() {
        let workspace = TempDir::new();
        let canonical = workspace.canonical();
        let mut invoked = false;
        let guard = WorkspaceGuard::acquire(&canonical).unwrap();
        let service = NativeApplicationService::start(guard, test_stream_staging_budget(), || {
            assert!(matches!(
                WorkspaceGuard::acquire(&canonical),
                Err(WorkspaceLockError::AlreadyOwned)
            ));
            invoked = true;
            Ok(FailureBackend)
        })
        .unwrap();
        assert!(invoked);
        assert!(matches!(
            WorkspaceGuard::acquire(&canonical),
            Err(WorkspaceLockError::AlreadyOwned)
        ));
        drop(service);
    }

    struct PreparedResourceDropProbe {
        workspace: PathBuf,
        guard_was_held: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for PreparedResourceDropProbe {
        fn drop(&mut self) {
            self.guard_was_held.store(
                matches!(
                    WorkspaceGuard::acquire(&self.workspace),
                    Err(WorkspaceLockError::AlreadyOwned)
                ),
                Ordering::SeqCst,
            );
        }
    }

    #[test]
    fn backend_factory_error_drops_prepared_resources_before_workspace_guard() {
        let workspace = TempDir::new();
        let canonical = workspace.canonical();
        let guard_was_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let prepared = PreparedResourceDropProbe {
            workspace: canonical.clone(),
            guard_was_held: Arc::clone(&guard_was_held),
        };

        let result: Result<NativeApplicationService, _> = NativeApplicationService::start(
            WorkspaceGuard::acquire(&canonical).unwrap(),
            test_stream_staging_budget(),
            move || {
                std::hint::black_box(&prepared);
                Err::<FailureBackend, _>(BackendInitError::new("prepared backend rejected"))
            },
        );

        assert!(matches!(result, Err(ServiceStartError::Backend(_))));
        assert!(guard_was_held.load(Ordering::SeqCst));
        drop(WorkspaceGuard::acquire(&canonical).expect("guard released after failed start"));
    }

    struct DropOrderBackend {
        workspace: PathBuf,
        dropped_while_guard_held: mpsc::SyncSender<bool>,
    }

    impl NativeCommandBackend for DropOrderBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }
        fn handle_notification_overflow(
            &mut self,
            _overflow: cm_core::application::CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    impl Drop for DropOrderBackend {
        fn drop(&mut self) {
            let _ = self.dropped_while_guard_held.send(matches!(
                WorkspaceGuard::acquire(&self.workspace),
                Err(WorkspaceLockError::AlreadyOwned)
            ));
        }
    }

    #[test]
    fn backend_teardown_precedes_guard_release_on_normal_and_emergency_shutdown() {
        for normal_shutdown in [false, true] {
            let workspace = TempDir::new();
            let canonical = workspace.canonical();
            let (dropped_tx, dropped_rx) = mpsc::sync_channel(1);
            let backend_workspace = canonical.clone();
            let mut service = NativeApplicationService::start(
                WorkspaceGuard::acquire(&canonical).unwrap(),
                test_stream_staging_budget(),
                move || {
                    Ok(DropOrderBackend {
                        workspace: backend_workspace,
                        dropped_while_guard_held: dropped_tx,
                    })
                },
            )
            .unwrap();

            if normal_shutdown {
                service.begin_shutdown();
                wait_for_shutdown(&mut service);
                service.finish_shutdown().unwrap();
            } else {
                drop(service);
            }

            assert!(dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap());
            drop(WorkspaceGuard::acquire(&canonical).expect("guard released after backend drop"));
        }
    }

    #[test]
    fn result_class_mapping_matches_frozen_c1_table() {
        assert_eq!(AppCommand::Bootstrap.result_class(), ResultClass::Workspace);
        assert_eq!(
            AppCommand::ListWorkspace.result_class(),
            ResultClass::Workspace
        );
        assert_eq!(
            AppCommand::ExportSecretFree.result_class(),
            ResultClass::Workspace
        );
        assert_eq!(
            AppCommand::ImportPreview {
                format: ImportFormat::ConManJson,
                filename: String::new(),
                bytes: cm_core::Secret::new(Vec::new()),
            }
            .result_class(),
            ResultClass::ImportPreview
        );
        assert_eq!(
            AppCommand::StartTerminalSearch {
                session_id: SessionId(1),
                session_generation: 1,
                search_id: cm_core::TerminalSearchId([1; 16]),
                query: String::new(),
                direction: cm_core::TerminalSearchDirection::Forward,
                from: cm_core::TerminalSearchCursor {
                    absolute_line: 0,
                    column: 0,
                    owner_content_revision: cm_core::TerminalContentRevision::new(
                        std::num::NonZeroU64::new(1).unwrap(),
                    ),
                },
            }
            .result_class(),
            ResultClass::Search
        );
        assert_eq!(
            AppCommand::ContinueTerminalSearch {
                session_id: SessionId(1),
                session_generation: 1,
                search_id: cm_core::TerminalSearchId([1; 16]),
                from: cm_core::TerminalSearchCursor {
                    absolute_line: 0,
                    column: 0,
                    owner_content_revision: cm_core::TerminalContentRevision::new(
                        std::num::NonZeroU64::new(1).unwrap(),
                    ),
                },
            }
            .result_class(),
            ResultClass::Search
        );
        assert_eq!(
            AppCommand::CancelTerminalSearch {
                session_id: SessionId(1),
                session_generation: 1,
                search_id: cm_core::TerminalSearchId([1; 16]),
            }
            .result_class(),
            ResultClass::Search
        );
        assert_eq!(
            AppCommand::RequestControl.result_class(),
            ResultClass::Standard
        );
    }

    #[test]
    fn result_reservations_happen_before_worker_dispatch() {
        let workspace = TempDir::new();
        let mut service = start_failure_service(&workspace.canonical());
        let app = service.application();
        let _first = app.submit(AppCommand::Bootstrap).unwrap();
        let second = app.submit(AppCommand::Bootstrap).unwrap();

        let report = service.pump();
        assert_eq!(report.dispatched, 1);
        assert!(report.completed >= 1);
        pump_until_completed(&mut service, 2, Duration::from_secs(2));
        let (completions, _) = collect_completions(&app, 2, Duration::from_secs(2));
        assert_eq!(completions.len(), 2);
        assert!(
            completions
                .iter()
                .any(|(id, result)| *id == second && *result == Err(AppError::ResourceLimit))
        );

        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn sixty_four_requests_complete_and_release_c1_credit() {
        let workspace = TempDir::new();
        let mut service = start_failure_service(&workspace.canonical());
        let app = service.application();
        let mut ids = Vec::with_capacity(CHANNEL_CAPACITY);
        for _ in 0..CHANNEL_CAPACITY {
            ids.push(app.submit(request_control()).unwrap());
        }
        assert_eq!(app.submit(request_control()), Err(SubmitError::QueueFull));

        service.pump();
        pump_until_completed(&mut service, CHANNEL_CAPACITY, Duration::from_secs(3));
        let (completions, _) = collect_completions(&app, CHANNEL_CAPACITY, Duration::from_secs(1));
        assert_eq!(completions.len(), CHANNEL_CAPACITY);
        let mut got = completions
            .iter()
            .map(|(request_id, _)| *request_id)
            .collect::<Vec<_>>();
        got.sort_unstable();
        ids.sort_unstable();
        assert_eq!(got, ids);
        assert_eq!(service.shared.borrow().mailbox.accepted_count(), 0);

        service.begin_shutdown();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn emergency_drop_settles_queued_work_for_retained_handle() {
        let workspace = TempDir::new();
        let service = start_failure_service(&workspace.canonical());
        let app = service.application();
        for _ in 0..CHANNEL_CAPACITY {
            app.submit(request_control()).unwrap();
        }

        drop(service);
        let (completions, service_stopping) =
            collect_completions(&app, CHANNEL_CAPACITY, Duration::from_secs(1));
        assert_eq!(completions.len(), CHANNEL_CAPACITY);
        assert!(
            completions
                .iter()
                .all(|(_, result)| *result == Err(AppError::ServiceStopping))
        );
        assert!(service_stopping);
        assert_eq!(app.submit(request_control()), Err(SubmitError::Closed));
        assert_eq!(app.shared.borrow().mailbox.accepted_count(), 0);
    }

    #[test]
    fn emergency_drop_preserves_completion_already_queued_for_ui() {
        let workspace = TempDir::new();
        let mut service = start_failure_service(&workspace.canonical());
        let app = service.application();
        let request_id = app.submit(request_control()).unwrap();
        service.pump();
        pump_until_completed(&mut service, 1, Duration::from_secs(2));

        drop(service);
        let (completions, service_stopping) = collect_completions(&app, 1, Duration::from_secs(1));
        assert_eq!(
            completions,
            vec![(
                request_id,
                Err(AppError::CapabilityUnavailable {
                    capability: Capability::ControlTransfer,
                })
            )]
        );
        assert!(service_stopping);
    }

    #[derive(Debug)]
    struct PanicBackend;

    impl NativeCommandBackend for PanicBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            panic!("intentional worker failure test");
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }
        fn handle_notification_overflow(
            &mut self,
            _overflow: cm_core::application::CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    #[test]
    fn worker_panic_settles_dispatched_work_as_uncertain() {
        let workspace = TempDir::new();
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            || Ok(PanicBackend),
        )
        .unwrap();
        let app = service.application();
        for _ in 0..CHANNEL_CAPACITY {
            app.submit(request_control()).unwrap();
        }
        service.pump();

        let deadline = Instant::now() + Duration::from_secs(3);
        while !service.worker.as_ref().unwrap().is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(service.worker.as_ref().unwrap().is_finished());
        service.pump();

        let (completions, service_stopping) =
            collect_completions(&app, CHANNEL_CAPACITY, Duration::from_secs(1));
        assert_eq!(completions.len(), CHANNEL_CAPACITY);
        assert!(completions.iter().all(|(id, result)| {
            matches!(
                result,
                Err(AppError::TransportUncertain { request_id }) if request_id == id
            ) || *result == Err(AppError::ServiceStopping)
        }));
        assert!(
            completions
                .iter()
                .any(|(_, result)| matches!(result, Err(AppError::TransportUncertain { .. })))
        );
        assert!(service_stopping);
        assert_eq!(service.shared.borrow().mailbox.accepted_count(), 0);
        assert_eq!(service.poll_shutdown(), ShutdownProgress::WorkerFinished);
        assert!(matches!(
            service.finish_shutdown(),
            Err(ShutdownError::WorkerPanicked)
        ));
    }

    #[derive(Debug)]
    struct SuccessThenPanicBackend {
        calls: usize,
        entered_tx: mpsc::SyncSender<()>,
        release: Arc<Barrier>,
    }

    impl NativeCommandBackend for SuccessThenPanicBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            self.calls += 1;
            if self.calls == 1 {
                let _ = self.entered_tx.send(());
                self.release.wait();
                Ok(AppResult::SessionClosed)
            } else {
                panic!("intentional panic after successful completion");
            }
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }
        fn handle_notification_overflow(
            &mut self,
            _overflow: cm_core::application::CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    #[test]
    fn worker_failure_preserves_queued_success_before_settling_other_requests() {
        let workspace = TempDir::new();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let release = Arc::new(Barrier::new(2));
        let worker_release = Arc::clone(&release);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            || {
                Ok(SuccessThenPanicBackend {
                    calls: 0,
                    entered_tx,
                    release: worker_release,
                })
            },
        )
        .unwrap();
        let app = service.application();
        let succeeded_id = app.submit(request_control()).unwrap();
        let uncertain_id = app.submit(request_control()).unwrap();
        service.pump();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        release.wait();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !service.worker.as_ref().unwrap().is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(service.worker.as_ref().unwrap().is_finished());
        let never_dispatched_id = app.submit(request_control()).unwrap();

        let report = service.pump();
        assert!(report.closed);
        assert!(report.dispatched + report.completed <= PUMP_BUDGET);
        let (completions, service_stopping) = collect_completions(&app, 3, Duration::from_secs(1));
        assert_eq!(completions.len(), 3);
        assert_eq!(
            completions
                .iter()
                .find(|(id, _)| *id == succeeded_id)
                .map(|(_, result)| result),
            Some(&Ok(AppResult::SessionClosed))
        );
        assert_eq!(
            completions
                .iter()
                .find(|(id, _)| *id == uncertain_id)
                .map(|(_, result)| result),
            Some(&Err(AppError::TransportUncertain {
                request_id: uncertain_id,
            }))
        );
        assert_eq!(
            completions
                .iter()
                .find(|(id, _)| *id == never_dispatched_id)
                .map(|(_, result)| result),
            Some(&Err(AppError::ServiceStopping))
        );
        assert!(service_stopping);
        assert_eq!(app.shared.borrow().mailbox.accepted_count(), 0);
        assert!(!matches!(app.try_recv(), Some(AppEvent::Completed { .. })));
        assert_eq!(report.completed, 1);
    }

    #[derive(Debug)]
    struct BlockingBackend {
        entered_tx: mpsc::SyncSender<()>,
        release: Arc<Barrier>,
        dropped_tx: mpsc::SyncSender<()>,
    }

    impl NativeCommandBackend for BlockingBackend {
        fn execute(
            &mut self,
            _request_id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            let _ = self.entered_tx.send(());
            self.release.wait();
            Err(AppError::PersistenceFailed)
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }
        fn handle_notification_overflow(
            &mut self,
            _overflow: cm_core::application::CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }
        fn fail_closed_notification_overflow(&mut self) {}
    }

    impl Drop for BlockingBackend {
        fn drop(&mut self) {
            let _ = self.dropped_tx.send(());
        }
    }

    #[test]
    fn worker_retains_workspace_lock_until_backend_teardown_after_facade_drop() {
        let workspace = TempDir::new();
        let canonical = workspace.canonical();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (dropped_tx, dropped_rx) = mpsc::sync_channel(1);
        let release = Arc::new(Barrier::new(2));
        let worker_release = Arc::clone(&release);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&canonical).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(BlockingBackend {
                    entered_tx,
                    release: worker_release,
                    dropped_tx,
                })
            },
        )
        .unwrap();
        let app = service.application();
        for _ in 0..CHANNEL_CAPACITY {
            app.submit(request_control()).unwrap();
        }
        service.pump();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // The owner pump reserves part of its 64-operation turn for
        // notifications and completions, so dispatch the remaining accepted
        // requests on a second turn while the first worker command is held.
        service.pump();

        drop(service);
        let (completions, service_stopping) =
            collect_completions(&app, CHANNEL_CAPACITY, Duration::from_secs(1));
        assert_eq!(completions.len(), CHANNEL_CAPACITY);
        assert!(completions.iter().all(|(id, result)| {
            *result == Err(AppError::TransportUncertain { request_id: *id })
        }));
        assert!(service_stopping);

        assert!(matches!(
            WorkspaceGuard::acquire(&canonical),
            Err(WorkspaceLockError::AlreadyOwned)
        ));

        release.wait();
        dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match WorkspaceGuard::acquire(&canonical) {
                Ok(guard) => {
                    drop(guard);
                    break;
                }
                Err(WorkspaceLockError::AlreadyOwned) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("workspace guard release failed: {error}"),
            }
        }
    }

    #[test]
    fn late_worker_result_after_emergency_settlement_is_discarded() {
        let workspace = TempDir::new();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (dropped_tx, dropped_rx) = mpsc::sync_channel(1);
        let release = Arc::new(Barrier::new(2));
        let worker_release = Arc::clone(&release);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(BlockingBackend {
                    entered_tx,
                    release: worker_release,
                    dropped_tx,
                })
            },
        )
        .unwrap();
        let app = service.application();
        let request_id = app.submit(request_control()).unwrap();
        service.pump();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Simulate a fail-closed invariant error while native work is already
        // executing. Its eventual result must not follow the uncertainty event.
        service.fail_service();
        let (completions, service_stopping) = collect_completions(&app, 1, Duration::from_secs(1));
        assert_eq!(
            completions,
            vec![(request_id, Err(AppError::TransportUncertain { request_id }))]
        );
        assert!(service_stopping);

        release.wait();
        dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let report = service.pump();
        assert_eq!(report.completed, 1);
        assert!(!matches!(app.try_recv(), Some(AppEvent::Completed { .. })));
        assert_eq!(app.shared.borrow().mailbox.accepted_count(), 0);
        wait_for_shutdown(&mut service);
        assert_eq!(service.poll_shutdown(), ShutdownProgress::WorkerFinished);
        service.finish_shutdown().unwrap();
    }

    #[test]
    fn normal_shutdown_poll_and_finish_do_not_block_on_running_backend() {
        let workspace = TempDir::new();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (dropped_tx, dropped_rx) = mpsc::sync_channel(1);
        let release = Arc::new(Barrier::new(2));
        let worker_release = Arc::clone(&release);
        let mut service = NativeApplicationService::start(
            WorkspaceGuard::acquire(&workspace.canonical()).unwrap(),
            test_stream_staging_budget(),
            move || {
                Ok(BlockingBackend {
                    entered_tx,
                    release: worker_release,
                    dropped_tx,
                })
            },
        )
        .unwrap();
        let app = service.application();
        let request_id = app.submit(request_control()).unwrap();
        service.pump();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        service.begin_shutdown();
        assert_eq!(service.poll_shutdown(), ShutdownProgress::Running);
        assert!(matches!(
            service.finish_shutdown(),
            Err(ShutdownError::WorkerNotFinished)
        ));

        release.wait();
        dropped_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        wait_for_shutdown(&mut service);
        service.finish_shutdown().unwrap();
        let (completions, _) = collect_completions(&app, 1, Duration::from_secs(1));
        assert_eq!(
            completions,
            vec![(request_id, Err(AppError::PersistenceFailed))]
        );
    }

    fn wait_for_shutdown(service: &mut NativeApplicationService) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match service.poll_shutdown() {
                ShutdownProgress::WorkerFinished | ShutdownProgress::Finished => return,
                ShutdownProgress::Running if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1));
                }
                ShutdownProgress::Running => panic!("worker did not stop before deadline"),
            }
        }
    }
}
