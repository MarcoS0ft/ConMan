//! Neutral, event-loop-local application port and its bounded mailbox types.
//!
//! This module contains no runtime, wire protocol, storage, or platform code.
mod snapshot;
pub use snapshot::{
    MAX_WORKSPACE_RECORDS, MAX_WORKSPACE_RECOVERY_REFS, MAX_WORKSPACE_ROW_DECODE_BYTES,
    RowDecodePermit, WorkspaceRecordCounts, WorkspaceResultOverhead, WorkspaceSnapshotBuilder,
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    marker::PhantomData,
    num::NonZeroU64,
    rc::Rc,
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::terminal::{
    TerminalSearchCursor, TerminalSearchDirection, TerminalSearchId, TerminalSearchOutcome,
    TerminalSearchReply,
};
use crate::{
    AccentColor, Connection, ConnectionId, ConnectionKind, ConnectionSettings, Credential,
    CredentialFolder, CredentialFolderId, CredentialId, CredentialPurpose, CredentialSource,
    Density, ExitStatus, FrameUpdate, GridSnapshot, Group, GroupId, Secret, SessionInput,
    StagedArc, StagingCredit, StreamStagingBudget, TerminalSize, TerminalTheme, ThemeMode,
};

pub const MAX_ACCEPTED_REQUESTS: usize = 64;
pub const MAX_CHALLENGE_TTL_MS: u32 = 120_000;
pub const EVENT_CAPACITY: usize = 256;
pub const COMPLETION_RESERVATIONS: usize = 64;
pub const INGRESS_BYTES: usize = 32 * 1024 * 1024;
pub const NOTIFICATION_BYTES: usize = 128 * 1024 * 1024;
pub const NOTIFICATION_DELIVERY_RECORDS: usize = 64;
const ERROR_RESERVATION: usize = 4 * 1024;
const EVENT_RING_BYTES: usize = EVENT_CAPACITY * size_of::<QueuedEvent>();
const COMMAND_RING_BYTES: usize = MAX_ACCEPTED_REQUESTS * size_of::<(RequestId, AppCommand)>();
const REQUEST_TABLE_BYTES: usize =
    2 * MAX_ACCEPTED_REQUESTS * size_of::<(RequestId, RequestState)>();
const INGRESS_BASE_BYTES: usize =
    EVENT_RING_BYTES + COMMAND_RING_BYTES + REQUEST_TABLE_BYTES + size_of::<ApplicationMailbox>();
const NOTIFICATION_FIXED_BYTES: usize =
    16 * size_of::<(SessionId, MarkerSlot)>() + 512 * size_of::<(usize, NotificationAllocation)>();

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(NonZeroU64);
impl RequestId {
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceRevision(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChallengeId(pub u64);

/// Closed settings accepted by the browser password-authenticated Quick Connect path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickConnectSettings {
    Ssh {
        host: String,
        port: u16,
        username: String,
    },
    Rdp {
        host: String,
        port: u16,
        username: String,
        domain: Option<String>,
        width: u16,
        height: u16,
        color_depth: u32,
    },
}

impl QuickConnectSettings {
    #[must_use]
    pub const fn is_rdp(&self) -> bool {
        matches!(self, Self::Rdp { .. })
    }

    #[must_use]
    pub const fn matches_auth(&self, auth: &QuickConnectAuth) -> bool {
        matches!(
            (self, auth),
            (Self::Ssh { .. }, QuickConnectAuth::SshPassword(_))
                | (Self::Rdp { .. }, QuickConnectAuth::RdpPassword(_))
        )
    }
}

/// A password is transient and never formats its contents.
pub enum QuickConnectAuth {
    SshPassword(crate::Secret),
    RdpPassword(crate::Secret),
}

impl fmt::Debug for QuickConnectAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SshPassword(_) => "SshPassword([REDACTED])",
            Self::RdpPassword(_) => "RdpPassword([REDACTED])",
        })
    }
}

/// Bounded admission failures for the real application-service session table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenSessionAdmissionError {
    #[error("session capacity is exhausted")]
    ResourceLimit,
    #[error("application service is stopping")]
    ServiceStopping,
    #[error("session reservation expired")]
    Expired,
    #[error("session reservation is stale")]
    StaleReservation,
    #[error("session target does not match its reservation")]
    WrongTarget,
    #[error("dispatch ticket is already in use")]
    DispatchTicketUsed,
}

/// Opaque service-owned reservation token. The ID/generation allocation remains
/// private to the application service; this handle is local to its owner thread.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenSessionReservationToken(NonZeroU64);

impl OpenSessionReservationToken {
    #[must_use]
    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }
}

impl fmt::Debug for OpenSessionReservationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSessionReservationToken([OPAQUE])")
    }
}

pub struct OpenSessionReservation {
    token: OpenSessionReservationToken,
    target: QuickConnectSettings,
    _owner_thread: PhantomData<Rc<()>>,
}

impl OpenSessionReservation {
    /// Creates the opaque handle at the service boundary from its private token.
    #[must_use]
    pub fn from_service_token(
        token: OpenSessionReservationToken,
        target: QuickConnectSettings,
    ) -> Self {
        Self {
            token,
            target,
            _owner_thread: PhantomData,
        }
    }

    /// Consumes the handle into the service's private lookup key and target.
    #[must_use]
    pub fn into_service_parts(self) -> (OpenSessionReservationToken, QuickConnectSettings) {
        (self.token, self.target)
    }
}

impl fmt::Debug for OpenSessionReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSessionReservation([OPAQUE])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSessionCancelReason {
    RequestCancelled,
    ControlTransferred,
    LeaseAdvanced,
    SocketClosed,
    EpochChanged,
    TimedOut,
    AuthorityLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSessionDispatchState {
    Queued,
    CancellationPendingBeforeProviderHandoff,
    ProviderHandoffInProgress,
    ProviderHandoffCancellationPending,
    ProviderHandoffFinished,
    ProviderHandoffFinishedCancellationPending,
    CancelledBeforeProviderHandoff,
    OpeningCancellationLatched,
    Retiring,
    CancelledAfterHandoff,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSessionCancelStatus {
    PendingBeforeProviderHandoff,
    PendingProviderHandoff,
    PendingOpenResult,
    Retiring,
    CancelledBeforeProviderHandoff,
    OpeningCancellationLatched,
    CancelledAfterHandoff,
    Completed,
}

struct OpenSessionDispatchInner {
    state: OpenSessionDispatchState,
    cancel_reason: Option<OpenSessionCancelReason>,
    ticket_taken: bool,
}

struct OpenSessionDispatchShared {
    inner: Mutex<OpenSessionDispatchInner>,
}

/// Atomic result of settling a dispatched open against cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSessionCompletionDisposition {
    Completed { provider_handoff_started: bool },
    CancelledBeforeProviderHandoff { reason: OpenSessionCancelReason },
    CancelledAfterProviderHandoff { reason: OpenSessionCancelReason },
}

/// Opaque cross-thread cancellation handle for one Quick Connect dispatch.
/// It carries no target or authentication data.
#[derive(Clone)]
pub struct OpenSessionRevocationHandle {
    shared: Arc<OpenSessionDispatchShared>,
}

impl fmt::Debug for OpenSessionRevocationHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSessionRevocationHandle([OPAQUE])")
    }
}

impl OpenSessionRevocationHandle {
    /// Synchronously latches cancellation on the same gate used by provider admission.
    pub fn request_cancel(&self, reason: OpenSessionCancelReason) -> OpenSessionCancelStatus {
        request_open_session_cancel(&self.shared, reason)
    }
}

/// Opaque one-shot authority carried by the queued work item to its provider call.
pub struct OpenSessionDispatchAuthority {
    shared: Arc<OpenSessionDispatchShared>,
}

impl fmt::Debug for OpenSessionDispatchAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSessionDispatchAuthority([OPAQUE])")
    }
}

impl OpenSessionDispatchAuthority {
    #[must_use]
    pub fn new() -> Self {
        Self {
            shared: Arc::new(OpenSessionDispatchShared {
                inner: Mutex::new(OpenSessionDispatchInner {
                    state: OpenSessionDispatchState::Queued,
                    cancel_reason: None,
                    ticket_taken: false,
                }),
            }),
        }
    }

    /// Create an opaque sendable handle for synchronous auth-session revocation.
    #[must_use]
    pub fn revocation_handle(&self) -> OpenSessionRevocationHandle {
        OpenSessionRevocationHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Returns the unique gateway-side ticket for this authority.
    pub fn take_ticket(&self) -> Result<OpenSessionDispatchTicket, OpenSessionAdmissionError> {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.ticket_taken {
            return Err(OpenSessionAdmissionError::DispatchTicketUsed);
        }
        inner.ticket_taken = true;
        Ok(OpenSessionDispatchTicket {
            shared: Arc::clone(&self.shared),
            _owner_thread: PhantomData,
        })
    }

    /// Revalidates the one-shot cancellation gate immediately around provider handoff.
    /// The callback is skipped if cancellation won the queued state transition.
    pub fn with_authorized_provider_handoff(
        &self,
        callback: &mut dyn FnMut(),
    ) -> Result<(), OpenSessionHandoffDenied> {
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.state == OpenSessionDispatchState::CancellationPendingBeforeProviderHandoff
                || inner.cancel_reason.is_some()
            {
                inner.state = OpenSessionDispatchState::CancelledBeforeProviderHandoff;
                return Err(OpenSessionHandoffDenied::Cancelled);
            }
            if inner.state != OpenSessionDispatchState::Queued {
                return Err(OpenSessionHandoffDenied::Cancelled);
            }
            inner.state = OpenSessionDispatchState::ProviderHandoffInProgress;
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback));
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.state = if inner.cancel_reason.is_some() {
            OpenSessionDispatchState::ProviderHandoffFinishedCancellationPending
        } else {
            OpenSessionDispatchState::ProviderHandoffFinished
        };
        if let Err(payload) = outcome {
            std::panic::resume_unwind(payload);
        }
        Ok(())
    }

    #[must_use]
    pub fn cancellation_reason(&self) -> Option<OpenSessionCancelReason> {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cancel_reason
    }

    /// Worker acknowledgement for a queued item discarded before provider
    /// setup. Once true, the shared gate permanently denies provider handoff.
    pub fn acknowledge_cancelled_before_provider_handoff(&self) -> bool {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.cancel_reason.is_none()
            || !matches!(
                inner.state,
                OpenSessionDispatchState::CancellationPendingBeforeProviderHandoff
                    | OpenSessionDispatchState::Queued
            )
        {
            return false;
        }
        inner.state = OpenSessionDispatchState::CancelledBeforeProviderHandoff;
        true
    }

    pub fn mark_retiring(&self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.state = OpenSessionDispatchState::Retiring;
    }

    /// Called only after the completion pump validates the exact returned
    /// session ID/generation and observes a latched cancellation.
    pub fn mark_opening_cancellation_latched(&self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.cancel_reason.is_some() {
            inner.state = OpenSessionDispatchState::OpeningCancellationLatched;
        }
    }

    pub fn mark_cancelled_after_handoff(&self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.state = OpenSessionDispatchState::CancelledAfterHandoff;
    }

    /// Atomically settles completion against any concurrent cancellation request.
    pub fn complete(&self) -> OpenSessionCompletionDisposition {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handoff_started = matches!(
            inner.state,
            OpenSessionDispatchState::ProviderHandoffInProgress
                | OpenSessionDispatchState::ProviderHandoffCancellationPending
                | OpenSessionDispatchState::ProviderHandoffFinished
                | OpenSessionDispatchState::ProviderHandoffFinishedCancellationPending
                | OpenSessionDispatchState::OpeningCancellationLatched
                | OpenSessionDispatchState::Retiring
                | OpenSessionDispatchState::CancelledAfterHandoff
        );
        let Some(reason) = inner.cancel_reason else {
            inner.state = OpenSessionDispatchState::Completed;
            return OpenSessionCompletionDisposition::Completed {
                provider_handoff_started: handoff_started,
            };
        };
        if handoff_started {
            OpenSessionCompletionDisposition::CancelledAfterProviderHandoff { reason }
        } else {
            inner.state = OpenSessionDispatchState::CancelledBeforeProviderHandoff;
            OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff { reason }
        }
    }
}

impl Default for OpenSessionDispatchAuthority {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenSessionHandoffDenied {
    #[error("provider handoff was cancelled")]
    Cancelled,
}

/// Gateway-owned ticket that linearizes cancellation with provider dispatch.
pub struct OpenSessionDispatchTicket {
    shared: Arc<OpenSessionDispatchShared>,
    _owner_thread: PhantomData<Rc<()>>,
}

impl OpenSessionDispatchTicket {
    /// Cancels before handoff or latches cancellation for exact post-handoff retirement.
    pub fn request_cancel(&self, reason: OpenSessionCancelReason) -> OpenSessionCancelStatus {
        request_open_session_cancel(&self.shared, reason)
    }

    #[must_use]
    pub fn state(&self) -> OpenSessionDispatchState {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
    }
}

fn request_open_session_cancel(
    shared: &Arc<OpenSessionDispatchShared>,
    reason: OpenSessionCancelReason,
) -> OpenSessionCancelStatus {
    let mut inner = shared
        .inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.state == OpenSessionDispatchState::Completed
        || inner.state == OpenSessionDispatchState::CancelledAfterHandoff
    {
        return match inner.state {
            OpenSessionDispatchState::CancelledAfterHandoff => {
                OpenSessionCancelStatus::CancelledAfterHandoff
            }
            _ => OpenSessionCancelStatus::Completed,
        };
    }
    inner.cancel_reason.get_or_insert(reason);
    match inner.state {
        OpenSessionDispatchState::Queued => {
            inner.state = OpenSessionDispatchState::CancellationPendingBeforeProviderHandoff;
            OpenSessionCancelStatus::PendingBeforeProviderHandoff
        }
        OpenSessionDispatchState::ProviderHandoffInProgress => {
            inner.state = OpenSessionDispatchState::ProviderHandoffCancellationPending;
            OpenSessionCancelStatus::PendingProviderHandoff
        }
        OpenSessionDispatchState::ProviderHandoffFinished => {
            inner.state = OpenSessionDispatchState::ProviderHandoffFinishedCancellationPending;
            OpenSessionCancelStatus::PendingOpenResult
        }
        OpenSessionDispatchState::ProviderHandoffFinishedCancellationPending => {
            OpenSessionCancelStatus::PendingOpenResult
        }
        OpenSessionDispatchState::ProviderHandoffCancellationPending => {
            OpenSessionCancelStatus::PendingProviderHandoff
        }
        OpenSessionDispatchState::CancellationPendingBeforeProviderHandoff => {
            OpenSessionCancelStatus::PendingBeforeProviderHandoff
        }
        OpenSessionDispatchState::OpeningCancellationLatched => {
            OpenSessionCancelStatus::OpeningCancellationLatched
        }
        OpenSessionDispatchState::Retiring => OpenSessionCancelStatus::Retiring,
        OpenSessionDispatchState::CancelledBeforeProviderHandoff => {
            OpenSessionCancelStatus::CancelledBeforeProviderHandoff
        }
        OpenSessionDispatchState::CancelledAfterHandoff => {
            OpenSessionCancelStatus::CancelledAfterHandoff
        }
        OpenSessionDispatchState::Completed => OpenSessionCancelStatus::Completed,
    }
}

impl fmt::Debug for OpenSessionDispatchTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenSessionDispatchTicket([OPAQUE])")
    }
}

/// A session generation whose provider and actor teardown have completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionRetirement {
    pub session_id: SessionId,
    pub session_generation: u64,
}

/// Failure from a nonblocking session cancellation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionCancelError {
    #[error("session was not found")]
    NotFound,
    #[error("application service is stopping")]
    ServiceStopping,
}

/// Failure from a nonblocking request to refresh one session surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionResyncError {
    #[error("session was not found")]
    NotFound,
    #[error("application service is stopping")]
    ServiceStopping,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreviewId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationMeta {
    pub expected_revision: WorkspaceRevision,
}

pub trait Application {
    fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError>;
    fn try_recv(&self) -> Option<AppEvent>;
}

pub enum AppCommand {
    Bootstrap,
    ListWorkspace,
    QueryOutcome {
        original_request_id: RequestId,
    },
    RequestControl,
    Mutate {
        meta: MutationMeta,
        operation: WorkspaceMutation,
    },
    ImportPreview {
        format: ImportFormat,
        filename: String,
        bytes: Secret,
    },
    ExportSecretFree,
    OpenSession {
        target: SessionTarget,
        size: TerminalSize,
    },
    CloseSession {
        session_id: SessionId,
        session_generation: u64,
    },
    DetachSession {
        session_id: SessionId,
        session_generation: u64,
    },
    AttachSession {
        session_id: SessionId,
        session_generation: u64,
    },
    SessionInput {
        session_id: SessionId,
        session_generation: u64,
        input: SessionInput,
    },
    ResizeSession {
        session_id: SessionId,
        session_generation: u64,
        cols: u16,
        rows: u16,
    },
    ResizeRdpSession {
        session_id: SessionId,
        session_generation: u64,
        width: u32,
        height: u32,
    },
    SetViewport {
        session_id: SessionId,
        session_generation: u64,
        offset: u32,
    },
    StartTerminalSearch {
        session_id: SessionId,
        session_generation: u64,
        search_id: TerminalSearchId,
        query: String,
        direction: TerminalSearchDirection,
        from: TerminalSearchCursor,
    },
    ContinueTerminalSearch {
        session_id: SessionId,
        session_generation: u64,
        search_id: TerminalSearchId,
        from: TerminalSearchCursor,
    },
    CancelTerminalSearch {
        session_id: SessionId,
        session_generation: u64,
        search_id: TerminalSearchId,
    },
    ClipboardPasteText {
        session_id: SessionId,
        session_generation: u64,
        text: String,
    },
    RespondChallenge {
        session_id: SessionId,
        session_generation: u64,
        challenge_id: ChallengeId,
        response: ChallengeResponse,
    },
}
impl fmt::Debug for AppCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClipboardPasteText {
                session_id,
                session_generation,
                ..
            } => f
                .debug_struct("ClipboardPasteText")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("text", &"[REDACTED]")
                .finish(),
            _ => f
                .debug_tuple("AppCommand")
                .field(&"payload omitted")
                .finish(),
        }
    }
}
impl AppCommand {
    /// Measure this command's owned capacity using the mailbox's checked policy.
    ///
    /// Transport bridges use this before admission; overflow is a resource limit.
    pub fn capacity_bytes(&self) -> Result<usize, SubmitError> {
        command_capacity(self)
    }

    /// Return the shared reservation class for this command.
    ///
    /// Native runtimes and transport bridges must derive this from the owned
    /// command before reserving output; callers cannot override the policy.
    #[must_use]
    pub const fn result_class(&self) -> ResultClass {
        match self {
            AppCommand::Bootstrap | AppCommand::ListWorkspace | AppCommand::ExportSecretFree => {
                ResultClass::Workspace
            }
            AppCommand::ImportPreview { .. } => ResultClass::ImportPreview,
            AppCommand::StartTerminalSearch { .. }
            | AppCommand::ContinueTerminalSearch { .. }
            | AppCommand::CancelTerminalSearch { .. } => ResultClass::Search,
            AppCommand::QueryOutcome { .. }
            | AppCommand::RequestControl
            | AppCommand::Mutate { .. }
            | AppCommand::OpenSession { .. }
            | AppCommand::CloseSession { .. }
            | AppCommand::DetachSession { .. }
            | AppCommand::AttachSession { .. }
            | AppCommand::SessionInput { .. }
            | AppCommand::ResizeSession { .. }
            | AppCommand::ResizeRdpSession { .. }
            | AppCommand::SetViewport { .. }
            | AppCommand::ClipboardPasteText { .. }
            | AppCommand::RespondChallenge { .. } => ResultClass::Standard,
        }
    }
}

#[derive(Debug)]
pub enum WorkspaceMutation {
    UpsertConnection {
        value: Connection,
        secret_intent: InlineSecretIntent,
        local_settings_intent: LocalSettingsIntent,
    },
    DeleteConnection {
        id: ConnectionId,
    },
    MoveConnection {
        id: ConnectionId,
        group_id: Option<GroupId>,
        sort: i64,
    },
    UpsertGroup {
        value: Group,
    },
    DeleteGroup {
        id: GroupId,
    },
    MoveGroup {
        id: GroupId,
        parent_id: Option<GroupId>,
        sort: i64,
    },
    UpsertCredential {
        value: Credential,
        secret_intent: CredentialSecretIntent,
    },
    DeleteCredential {
        id: CredentialId,
    },
    UpsertCredentialFolder {
        value: CredentialFolder,
    },
    DeleteCredentialFolder {
        id: CredentialFolderId,
    },
    MoveCredentialFolder {
        id: CredentialFolderId,
        parent_id: Option<CredentialFolderId>,
        sort: i64,
    },
    SetPreferences {
        value: GatewayPreferences,
    },
    ImportCommit {
        preview_id: PreviewId,
        preview_revision: u64,
    },
}
#[derive(Debug)]
pub enum SessionTarget {
    Saved(ConnectionId),
    QuickConnect {
        target: QuickConnectSettings,
        auth: QuickConnectAuth,
    },
    GatewayTerminal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    ConManJson,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportWarningCode {
    UnsupportedCredential,
    InvalidEntry,
    DuplicateEntry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundledFont {
    JetBrainsMonoNerdFontMono,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportCounts {
    pub connections: u32,
    pub groups: u32,
    pub credentials: u32,
    pub credential_folders: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportWarningDto {
    pub code: ImportWarningCode,
    pub count: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPreviewDto {
    pub preview_id: PreviewId,
    pub revision: u64,
    pub format: ImportFormat,
    pub profile_counts: ImportCounts,
    pub warnings: Vec<ImportWarningDto>,
    pub contains_secrets: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportStatsDto {
    pub counts: ImportCounts,
    pub secrets_imported: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDto {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayPreferences {
    pub theme: ThemeMode,
    pub accent_color: AccentColor,
    pub density: Density,
    pub terminal_theme: TerminalTheme,
    pub bundled_font: BundledFont,
    pub font_size: u8,
    pub scrollback_limit: u32,
    pub always_show_scrollbar: bool,
    pub plain_copy_paste_shortcuts: bool,
    pub copy_on_select: bool,
    pub confirm_close_active_tab: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    pub max_sessions: u8,
    pub max_rdp_sessions: u8,
    pub max_rdp_width: u16,
    pub max_rdp_height: u16,
    pub max_rdp_aggregate_pixels: u64,
    pub max_terminal_cols: u16,
    pub max_terminal_rows: u16,
    pub max_terminal_history_bytes: u64,
    pub max_import_bytes: u64,
    pub max_clipboard_bytes: u32,
    pub max_secret_bytes: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDto {
    pub id: SessionId,
    pub generation: u64,
    pub kind: ConnectionKind,
    pub status: ApplicationSessionStatus,
    /// Saved workspace connection which created this live session, when any.
    pub saved_connection_id: Option<ConnectionId>,
    /// Current per-generation readiness for browser-driven RDP pixel resize.
    pub rdp_resize_ready: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDto {
    pub revision: WorkspaceRevision,
    pub recovery_required: Box<[SecretRefId]>,
    pub connections: Vec<Connection>,
    pub groups: Vec<Group>,
    pub credentials: Vec<Credential>,
    pub credential_folders: Vec<CredentialFolder>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapDto {
    pub workspace_revision: WorkspaceRevision,
    pub control: ApplicationControl,
    pub capabilities: Vec<Capability>,
    pub workspace: WorkspaceDto,
    pub preferences: GatewayPreferences,
    pub sessions: Vec<SessionDto>,
    pub limits: EffectiveLimits,
}

#[derive(Debug)]
pub enum InlineSecretIntent {
    Keep,
    Replace(Secret),
    Clear,
}
/// How a connection mutation handles native Local terminal settings.
///
/// This intent is Core-only: wire callers cannot select `Replace` or supply
/// native program, argument, working-directory, or environment values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSettingsIntent {
    Preserve,
    Replace,
}
#[derive(Debug)]
pub enum SecretChange {
    Keep,
    Replace(Secret),
    Clear,
}
#[derive(Debug)]
pub struct CredentialSecretIntent {
    pub password: SecretChange,
    pub ssh_key: SecretChange,
    pub ssh_passphrase: SecretChange,
}
#[derive(Debug)]
pub enum ChallengeResponse {
    AcceptSshHostKey,
    RejectSshHostKey,
    AcceptRdpCertificate,
    RejectRdpCertificate,
    Password(Secret),
    PrivateKey {
        key: Secret,
        passphrase: Option<Secret>,
    },
    KeyboardInteractive(Vec<Secret>),
    Cancel,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFailureKind {
    Setup,
    Authentication,
    TrustRejected,
    DestinationDenied,
    Timeout,
    Disconnected,
    ResourceLimit,
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationSessionStatus {
    Connecting,
    Connected,
    Disconnected,
    Exited(ExitStatus),
    Failed(SessionFailureKind),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Ssh,
    Telnet,
    Rdp,
    GatewayTerminal,
    SavedCredentials,
    Import,
    Export,
    TextClipboard,
    Search,
    ControlTransfer,
    SecretStore,
    RdpResize,
    QuickConnectPassword,
}
/// Whether this application instance currently has workspace write authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationControl {
    Available,
    ControlledByThisApplication,
    ReadOnlyOtherApplication,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppField {
    Name,
    Host,
    Port,
    Username,
    Domain,
    Group,
    Credential,
    Settings,
    Preference,
    Import,
    Input,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownOutcomeReason {
    CacheExpired,
    GatewayEpochChanged,
    NotRetained,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationResult {
    ConnectionId(ConnectionId),
    GroupId(GroupId),
    CredentialId(CredentialId),
    CredentialFolderId(CredentialFolderId),
    Deleted,
    Preferences(GatewayPreferences),
    ImportCommitted(ImportStatsDto),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationOutcome {
    Committed {
        revision: WorkspaceRevision,
        result: MutationResult,
    },
    Failed {
        current_revision: WorkspaceRevision,
        error: AppError,
    },
    InProgress,
    Unknown {
        current_revision: WorkspaceRevision,
        reason: UnknownOutcomeReason,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppResult {
    Bootstrap(BootstrapDto),
    Workspace(WorkspaceDto),
    ImportPreview(ImportPreviewDto),
    Export(ExportDto),
    SessionOpened(SessionDto),
    SessionClosed,
    SessionDetached,
    SessionAttached(SessionDto),
    SessionInputAccepted {
        sequence: u64,
    },
    SessionResized {
        cols: u16,
        rows: u16,
    },
    RdpResizeAccepted {
        width: u32,
        height: u32,
    },
    ViewportSet,
    TerminalSearch(TerminalSearchReply),
    ClipboardAccepted {
        sequence: u64,
    },
    ChallengeResponded,
    ControlTransferRequested,
    MutationCommitted {
        revision: WorkspaceRevision,
        result: MutationResult,
    },
    MutationOutcome(MutationOutcome),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    ResourceLimit,
    RevisionConflict {
        current_revision: WorkspaceRevision,
    },
    NotFound,
    Validation {
        field: AppField,
    },
    CapabilityUnavailable {
        capability: Capability,
    },
    NotController,
    StaleEpoch,
    StaleSession,
    PreviewExpired,
    PersistenceFailed,
    SecretStoreUnavailable,
    SecretMutationFailed,
    PartialRequiresReconcile {
        metadata_committed: bool,
        current_revision: WorkspaceRevision,
        affected: Box<[SecretRefId]>,
        affected_total: u32,
        affected_truncated: bool,
    },
    SessionFailed {
        reason: SessionFailureKind,
    },
    /// Accepted work that the service can prove was never dispatched.
    ServiceStopping,
    TransportUncertain {
        request_id: RequestId,
    },
    RevisionExhausted,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError {
    QueueFull,
    Closed,
    RequestIdsExhausted,
    ResourceLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationError {
    ResourceLimit,
    CriticalOverflow(CriticalOverflow),
}

/// Shared actual-capacity budget for notifications retained outside the
/// native producer. Clones name the same budget; credits remain charged while
/// a delivery is queued or held by a downstream consumer.
#[derive(Debug, Clone)]
pub struct NotificationBudget {
    state: Arc<Mutex<NotificationBudgetState>>,
    stream_staging_budget: Option<StreamStagingBudget>,
}

#[derive(Debug)]
struct NotificationBudgetState {
    bytes: usize,
    records: usize,
    record_limit: usize,
    allocations: HashMap<usize, NotificationAllocation>,
    reserved_session_deliveries: [Option<SessionId>; 8],
    reserved_global_delivery: bool,
}

#[derive(Debug)]
struct NotificationAllocation {
    references: usize,
    bytes: usize,
    stream_credit: Option<StagingCredit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ReservedDeliveryKey {
    Session(SessionId),
    Global,
}

impl Default for NotificationBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationBudget {
    #[must_use]
    pub fn new() -> Self {
        Self::with_record_limit(NOTIFICATION_DELIVERY_RECORDS)
    }

    fn for_mailbox() -> Self {
        Self::with_record_limit(EVENT_CAPACITY)
    }

    fn with_record_limit(record_limit: usize) -> Self {
        Self::with_record_limit_and_stream_budget(record_limit, None)
    }

    /// Creates a source budget whose retained notifications also charge the
    /// caller-owned terminal path budget. Shared Arc backing is charged once;
    /// each delivery's inline bytes are charged for that delivery's lifetime.
    pub fn with_stream_staging_budget(stream_budget: StreamStagingBudget) -> Self {
        Self::with_record_limit_and_stream_budget(
            NOTIFICATION_DELIVERY_RECORDS,
            Some(stream_budget),
        )
    }

    fn with_record_limit_and_stream_budget(
        record_limit: usize,
        stream_staging_budget: Option<StreamStagingBudget>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(NotificationBudgetState {
                bytes: NOTIFICATION_FIXED_BYTES,
                records: 0,
                record_limit,
                allocations: HashMap::with_capacity(512),
                reserved_session_deliveries: [None; 8],
                reserved_global_delivery: false,
            })),
            stream_staging_budget,
        }
    }

    /// Reserve one bounded delivery record and the actual capacities owned by
    /// its payload. Shared Arc payloads are charged once by pointer identity.
    pub fn prepare(
        &self,
        notification: AppNotification,
    ) -> Result<NotificationDelivery, NotificationError> {
        self.prepare_with_source_credit(notification, None)
    }

    /// Adopts the provider's credit for this exact immutable terminal surface.
    /// The source allocation is already charged to the same path budget, so
    /// Core charges only this receipt's inline bytes and delivery record.
    pub fn prepare_staged_surface(
        &self,
        session_id: SessionId,
        session_generation: u64,
        surface: StagedArc<GridSnapshot>,
    ) -> Result<NotificationDelivery, NotificationError> {
        let (surface, credit) = surface.into_parts();
        self.prepare_with_source_credit(
            AppNotification::TerminalSurface {
                session_id,
                session_generation,
                surface,
            },
            Some(credit),
        )
    }

    /// Adopts the provider's shared credit for this exact immutable RDP frame.
    /// The source allocation stays charged until the final frame owner drops.
    pub fn prepare_staged_frame(
        &self,
        session_id: SessionId,
        session_generation: u64,
        frame: StagedArc<FrameUpdate>,
    ) -> Result<NotificationDelivery, NotificationError> {
        let (frame, credit) = frame.into_parts();
        self.prepare_with_source_credit(
            AppNotification::RdpFrame {
                session_id,
                session_generation,
                frame,
            },
            Some(credit),
        )
    }

    /// Adopts remote clipboard text and its exact source allocation credit.
    /// The immutable `Arc<String>` remains charged until every receipt owner drops.
    pub fn prepare_staged_clipboard_text(
        &self,
        session_id: SessionId,
        session_generation: u64,
        revision: u64,
        text: StagedArc<String>,
    ) -> Result<NotificationDelivery, NotificationError> {
        let (text, credit) = text.into_parts();
        self.prepare_with_source_credit(
            AppNotification::RemoteClipboardOfferedText {
                session_id,
                session_generation,
                revision,
                text,
            },
            Some(credit),
        )
    }

    fn prepare_with_source_credit(
        &self,
        notification: AppNotification,
        source_credit: Option<StagingCredit>,
    ) -> Result<NotificationDelivery, NotificationError> {
        let (owned, allocation) = notification_cost(&notification).map_err(|_| {
            critical_overflow_for(&notification).map_or(
                NotificationError::ResourceLimit,
                NotificationError::CriticalOverflow,
            )
        })?;
        if let Some(credit) = &source_credit {
            let Some(budget) = &self.stream_staging_budget else {
                return Err(critical_overflow_for(&notification).map_or(
                    NotificationError::ResourceLimit,
                    NotificationError::CriticalOverflow,
                ));
            };
            let Some((_, allocation_bytes)) = allocation else {
                return Err(critical_overflow_for(&notification).map_or(
                    NotificationError::ResourceLimit,
                    NotificationError::CriticalOverflow,
                ));
            };
            if !credit.belongs_to(budget) || credit.bytes() < allocation_bytes {
                return Err(critical_overflow_for(&notification).map_or(
                    NotificationError::ResourceLimit,
                    NotificationError::CriticalOverflow,
                ));
            }
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| NotificationError::ResourceLimit)?;
        if state.records >= state.record_limit {
            return Err(critical_overflow_for(&notification).map_or(
                NotificationError::ResourceLimit,
                NotificationError::CriticalOverflow,
            ));
        }
        let allocation_is_new =
            allocation.is_some_and(|(ptr, _)| !state.allocations.contains_key(&ptr));
        let charge = owned
            .checked_add(if allocation_is_new {
                allocation.map_or(0, |(_, bytes)| bytes)
            } else {
                0
            })
            .ok_or(NotificationError::ResourceLimit)?;
        let Some(bytes) = state
            .bytes
            .checked_add(charge)
            .filter(|n| *n <= NOTIFICATION_BYTES)
        else {
            return Err(critical_overflow_for(&notification).map_or(
                NotificationError::ResourceLimit,
                NotificationError::CriticalOverflow,
            ));
        };
        let overflow_error = || {
            critical_overflow_for(&notification).map_or(
                NotificationError::ResourceLimit,
                NotificationError::CriticalOverflow,
            )
        };
        let stream_owned_credit = if let Some(budget) = &self.stream_staging_budget {
            Some(
                budget
                    .try_reserve(owned)
                    .map_err(|_| overflow_error())?
                    .commit(),
            )
        } else {
            None
        };
        let stream_allocation_credit = if allocation_is_new {
            match (
                source_credit,
                self.stream_staging_budget.as_ref(),
                allocation,
            ) {
                (Some(credit), Some(_), Some(_)) => Some(credit),
                (None, Some(budget), Some((_, allocation_bytes))) => Some(
                    budget
                        .try_reserve(allocation_bytes)
                        .map_err(|_| overflow_error())?
                        .commit(),
                ),
                (None, None, _) | (Some(_), None, _) | (_, _, None) => None,
            }
        } else {
            None
        };
        state.bytes = bytes;
        state.records += 1;
        if let Some((ptr, bytes)) = allocation {
            state
                .allocations
                .entry(ptr)
                .and_modify(|entry| entry.references += 1)
                .or_insert(NotificationAllocation {
                    references: 1,
                    bytes,
                    stream_credit: stream_allocation_credit,
                });
        }
        drop(state);
        Ok(NotificationDelivery {
            critical_overflow: critical_overflow_for(&notification),
            notification,
            _credit: NotificationCredit {
                state: Arc::clone(&self.state),
                owned,
                _stream_owned_credit: stream_owned_credit,
                allocation,
                record_charged: true,
                reserved_key: None,
            },
        })
    }

    fn reserved_delivery(
        &self,
        key: ReservedDeliveryKey,
        notification: AppNotification,
    ) -> Result<NotificationDelivery, NotificationError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NotificationError::ResourceLimit)?;
        match key {
            ReservedDeliveryKey::Session(id) => {
                if state.reserved_session_deliveries.contains(&Some(id)) {
                    return Err(NotificationError::ResourceLimit);
                }
                let Some(slot) = state
                    .reserved_session_deliveries
                    .iter_mut()
                    .find(|slot| slot.is_none())
                else {
                    return Err(NotificationError::ResourceLimit);
                };
                *slot = Some(id);
            }
            ReservedDeliveryKey::Global => {
                if state.reserved_global_delivery {
                    return Err(NotificationError::ResourceLimit);
                }
                state.reserved_global_delivery = true;
            }
        }
        drop(state);
        Ok(NotificationDelivery {
            critical_overflow: critical_overflow_for(&notification),
            notification,
            _credit: NotificationCredit {
                state: Arc::clone(&self.state),
                owned: 0,
                _stream_owned_credit: None,
                allocation: None,
                record_charged: false,
                reserved_key: Some(key),
            },
        })
    }

    #[must_use]
    pub fn retained_records(&self) -> usize {
        self.state
            .lock()
            .map_or(NOTIFICATION_DELIVERY_RECORDS, |state| state.records)
    }

    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.state
            .lock()
            .map_or(NOTIFICATION_BYTES, |state| state.bytes)
    }

    fn can_reserve_marker(&self, id: SessionId) -> bool {
        self.state.lock().is_ok_and(|state| {
            !state.reserved_session_deliveries.contains(&Some(id))
                && state.reserved_session_deliveries.contains(&None)
        })
    }

    fn can_reserve_global_marker(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| !state.reserved_global_delivery)
    }
}

#[derive(Debug)]
struct NotificationCredit {
    state: Arc<Mutex<NotificationBudgetState>>,
    owned: usize,
    _stream_owned_credit: Option<StagingCredit>,
    allocation: Option<(usize, usize)>,
    record_charged: bool,
    reserved_key: Option<ReservedDeliveryKey>,
}

impl Drop for NotificationCredit {
    fn drop(&mut self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.bytes = state.bytes.saturating_sub(self.owned);
        if self.record_charged {
            state.records = state.records.saturating_sub(1);
        }
        if let Some(key) = self.reserved_key {
            match key {
                ReservedDeliveryKey::Session(id) => {
                    if let Some(slot) = state
                        .reserved_session_deliveries
                        .iter_mut()
                        .find(|slot| **slot == Some(id))
                    {
                        *slot = None;
                    }
                }
                ReservedDeliveryKey::Global => state.reserved_global_delivery = false,
            }
        }
        if let Some((ptr, _)) = self.allocation {
            let released = if let Some(allocation) = state.allocations.get_mut(&ptr) {
                allocation.references = allocation.references.saturating_sub(1);
                (allocation.references == 0).then_some(allocation.bytes)
            } else {
                None
            };
            if let Some(bytes) = released {
                state.bytes = state.bytes.saturating_sub(bytes);
                state.allocations.remove(&ptr);
            }
        }
    }
}

/// Opaque, non-cloneable notification plus the shared budget credit that
/// follows it across queues and detached consumers.
#[derive(Debug)]
pub struct NotificationDelivery {
    critical_overflow: Option<CriticalOverflow>,
    notification: AppNotification,
    _credit: NotificationCredit,
}

/// One event from the credited gateway application lane.
#[derive(Debug)]
pub enum ApplicationDeliveryEvent {
    Completed {
        request_id: RequestId,
        result: Result<AppResult, AppError>,
    },
    Notification(NotificationDelivery),
}

impl NotificationDelivery {
    #[must_use]
    pub fn notification(&self) -> &AppNotification {
        &self.notification
    }

    #[must_use]
    pub const fn critical_overflow(&self) -> Option<CriticalOverflow> {
        self.critical_overflow
    }

    /// Clones the shared path credit for immutable Arc backing, when this
    /// delivery contains such backing and a path budget was supplied.
    ///
    /// The receipt itself retains its per-delivery inline-byte credit until
    /// drop. Consumers retaining the shared Arc after dropping the receipt
    /// must retain this returned credit for the same lifetime.
    #[must_use]
    pub fn staging_credit(&self) -> Option<StagingCredit> {
        let (ptr, _) = self._credit.allocation?;
        let state = self
            ._credit
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.allocations.get(&ptr)?.stream_credit.clone()
    }
}

/// Credited gateway-facing notification lane. Implementations must return a
/// delivery whose shared budget credit remains held until the caller drops it.
pub trait ApplicationDeliverySource {
    fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError>;
    fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent>;

    /// Reserve one real slot in the application service's shared session table.
    fn reserve_open_session(
        &self,
        target: QuickConnectSettings,
        lifetime: Duration,
    ) -> Result<OpenSessionReservation, OpenSessionAdmissionError>;

    /// Queue the exact typed open command against its prior slot reservation.
    fn submit_reserved_open_session(
        &self,
        reservation: OpenSessionReservation,
        command: AppCommand,
        authority: OpenSessionDispatchAuthority,
    ) -> Result<(RequestId, OpenSessionDispatchTicket), OpenSessionAdmissionError>;

    /// Release a reservation which has not been submitted.
    fn cancel_reserved_open_session(
        &self,
        reservation: OpenSessionReservation,
    ) -> Result<(), OpenSessionAdmissionError>;

    /// Request revocation without blocking the owner thread. Poll the ticket
    /// until the worker confirms a skipped handoff or exact retirement completes.
    fn cancel_queued_open_session(
        &self,
        ticket: &OpenSessionDispatchTicket,
        reason: OpenSessionCancelReason,
    ) -> Result<OpenSessionCancelStatus, OpenSessionAdmissionError>;

    /// Return one generation whose worker/provider teardown completed.
    /// Implementations must not synthesize retirement from a close result or
    /// status notification.
    fn try_recv_retired_session(&self) -> Option<SessionRetirement>;

    /// Request nonblocking cancellation of one exact admitted generation.
    /// This does not wait for teardown; observe that later through
    /// [`Self::try_recv_retired_session`].
    fn cancel_session(
        &self,
        session_id: SessionId,
        session_generation: u64,
    ) -> Result<(), SessionCancelError>;

    /// Request a fresh full surface for one exact active generation. This is
    /// nonblocking and uses the existing bounded owner signal lane.
    fn request_surface_resync(
        &self,
        session_id: SessionId,
        session_generation: u64,
    ) -> Result<(), SessionResyncError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultClass {
    Standard,
    Workspace,
    ImportPreview,
    Search,
}

impl ResultClass {
    /// Maximum owned C1 completion capacity, including its inline baseline.
    ///
    /// This is not a serialized JSON or wire-message byte limit.
    #[must_use]
    pub const fn limit(self) -> usize {
        match self {
            Self::Standard => ERROR_RESERVATION,
            Self::Workspace => 16 * 1024 * 1024,
            Self::ImportPreview => 768 * 1024,
            Self::Search => 256 * 1024,
        }
    }
}
#[derive(Clone)]
pub enum AppNotification {
    SessionChanged {
        session_id: SessionId,
        session_generation: u64,
        status: ApplicationSessionStatus,
    },
    TerminalSurface {
        session_id: SessionId,
        session_generation: u64,
        surface: Arc<GridSnapshot>,
    },
    RdpFrame {
        session_id: SessionId,
        session_generation: u64,
        frame: Arc<FrameUpdate>,
    },
    SurfaceResyncRequired {
        session_id: SessionId,
        session_generation: u64,
    },
    ChallengeIssued {
        challenge: ChallengeDto,
    },
    ChallengeCancelled {
        session_id: SessionId,
        session_generation: u64,
        challenge_id: ChallengeId,
    },
    SessionFailed {
        session_id: SessionId,
        session_generation: u64,
        reason: SessionFailureKind,
    },
    ApplicationFailure {
        reason: ApplicationFailureKind,
    },
    ControlChanged {
        control: ApplicationControl,
    },
    RemoteClipboardOfferedText {
        session_id: SessionId,
        session_generation: u64,
        revision: u64,
        text: Arc<String>,
    },
    /// The session's DisplayControl channel became ready for pixel resize.
    RdpResizeReady {
        session_id: SessionId,
        session_generation: u64,
    },
}
impl fmt::Debug for AppNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteClipboardOfferedText {
                session_id,
                session_generation,
                revision,
                ..
            } => f
                .debug_struct("RemoteClipboardOfferedText")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("revision", revision)
                .field("text", &"[REDACTED]")
                .finish(),
            Self::TerminalSurface {
                session_id,
                session_generation,
                ..
            } => f
                .debug_struct("TerminalSurface")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("surface", &"[REDACTED]")
                .finish(),
            Self::RdpFrame {
                session_id,
                session_generation,
                ..
            } => f
                .debug_struct("RdpFrame")
                .field("session_id", session_id)
                .field("session_generation", session_generation)
                .field("frame", &"[REDACTED]")
                .finish(),
            _ => f
                .debug_tuple("AppNotification")
                .field(&"payload omitted")
                .finish(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeDto {
    pub challenge_id: ChallengeId,
    pub session_id: SessionId,
    pub session_generation: u64,
    /// Remaining time at publication, relative to the receiver's local clock.
    /// The session owner retains the authoritative monotonic deadline.
    pub remaining_ms: u32,
    pub kind: ChallengeKind,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeKind {
    SshHost {
        host: String,
        fingerprint: String,
        changed: bool,
    },
    RdpCertificate {
        host: String,
        fingerprint: String,
        changed: bool,
    },
    Password,
    PrivateKey,
    KeyboardInteractive(Vec<String>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationFailureKind {
    NotificationOverflow,
    ServiceStopping,
}
#[derive(Debug, Clone)]
pub enum AppEvent {
    Completed {
        request_id: RequestId,
        result: Result<AppResult, AppError>,
    },
    Notification(AppNotification),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OverflowAction {
    CancelChallenge,
    CancelSession,
    ResyncSurface,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriticalOverflow {
    pub session_id: SessionId,
    pub generation: u64,
    pub action: OverflowAction,
}

pub const CRITICAL_OVERFLOW_SLOTS: usize = 8;

/// Durable bounded signals between the worker and owner threads.
///
/// Each direction has eight exact session slots. Contention, poisoning, or a
/// ninth distinct event sets a sticky fail-closed bit rather than dropping the
/// fact that notification delivery failed.
#[derive(Debug, Default)]
pub struct CriticalOverflowSignals {
    worker: OverflowSignalLane,
    owner: OverflowSignalLane,
}

impl CriticalOverflowSignals {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record work for the worker's provider-cancellation callback.
    pub fn signal_worker(&self, overflow: CriticalOverflow) {
        self.worker.record(overflow);
    }

    /// Record a worker-side failure for the owner to expose as a C1 marker.
    pub fn signal_owner(&self, overflow: CriticalOverflow) {
        self.owner.record(overflow);
    }

    /// Take a bounded batch for worker cancellation. A fail-closed result
    /// means the backend must cancel/fail every active provider.
    pub fn take_worker(&self) -> Option<OverflowSignalBatch> {
        self.worker.take()
    }

    /// Take a bounded batch for C1 marker delivery. A fail-closed result
    /// means the owner must latch the global NotificationOverflow marker.
    pub fn take_owner(&self) -> Option<OverflowSignalBatch> {
        self.owner.take()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverflowSignalBatch {
    pub events: [Option<CriticalOverflow>; CRITICAL_OVERFLOW_SLOTS],
    pub fail_closed: bool,
}

#[derive(Debug)]
struct OverflowSignalLane {
    events: Mutex<[Option<CriticalOverflow>; CRITICAL_OVERFLOW_SLOTS]>,
    fail_closed: AtomicBool,
}

impl Default for OverflowSignalLane {
    fn default() -> Self {
        Self {
            events: Mutex::new([None; CRITICAL_OVERFLOW_SLOTS]),
            fail_closed: AtomicBool::new(false),
        }
    }
}

impl OverflowSignalLane {
    fn record(&self, overflow: CriticalOverflow) {
        let mut events = match self.events.try_lock() {
            Ok(events) => events,
            Err(TryLockError::WouldBlock | TryLockError::Poisoned(_)) => {
                self.fail_closed.store(true, Ordering::Release);
                return;
            }
        };
        if let Some(current) = events
            .iter_mut()
            .flatten()
            .find(|current| current.session_id == overflow.session_id)
        {
            if overflow.generation > current.generation {
                *current = overflow;
            } else if overflow.generation == current.generation
                && overflow_severity(overflow.action) > overflow_severity(current.action)
            {
                current.action = overflow.action;
            }
            return;
        }
        if let Some(slot) = events.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(overflow);
        } else {
            self.fail_closed.store(true, Ordering::Release);
        }
    }

    fn take(&self) -> Option<OverflowSignalBatch> {
        let mut events = match self.events.try_lock() {
            Ok(events) => events,
            Err(TryLockError::WouldBlock | TryLockError::Poisoned(_)) => {
                return self.fail_closed.swap(false, Ordering::AcqRel).then_some(
                    OverflowSignalBatch {
                        events: [None; CRITICAL_OVERFLOW_SLOTS],
                        fail_closed: true,
                    },
                );
            }
        };
        let pending = events.iter().any(Option::is_some);
        let fail_closed = self.fail_closed.swap(false, Ordering::AcqRel);
        if !pending && !fail_closed {
            return None;
        }
        Some(OverflowSignalBatch {
            events: std::mem::replace(&mut *events, [None; CRITICAL_OVERFLOW_SLOTS]),
            fail_closed,
        })
    }
}

/// Non-secret identity used by bounded reconciliation reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretRefId {
    Connection {
        id: ConnectionId,
        purpose: CredentialPurpose,
    },
    Credential {
        id: CredentialId,
        purpose: CredentialPurpose,
    },
}

/// Event returned from the application port.
#[derive(Debug)]
pub struct ApplicationMailbox {
    next_request: Option<NonZeroU64>,
    accepted: HashMap<RequestId, RequestState>,
    commands: VecDeque<(RequestId, AppCommand)>,
    events: VecDeque<QueuedEvent>,
    notification_bytes: usize,
    shared_allocations: HashMap<usize, (usize, usize)>,
    markers: HashMap<SessionId, MarkerSlot>,
    global_failure: Option<ApplicationFailureKind>,
    notification_budget: NotificationBudget,
    _main_thread: PhantomData<Rc<()>>,
}
#[derive(Debug, Clone, Copy)]
struct RequestState {
    command_bytes: usize,
    result_reservation: usize,
    completion_bytes: Option<usize>,
    import_pending: bool,
}
#[derive(Debug)]
struct QueuedEvent {
    event: AppEvent,
    unique_bytes: usize,
    arc: Option<(usize, usize)>,
    _credit: Option<NotificationCredit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Marker {
    generation: u64,
    action: OverflowAction,
}
#[derive(Debug, Clone, Copy)]
struct MarkerSlot {
    marker: Option<Marker>,
    retiring: bool,
}
impl Default for ApplicationMailbox {
    fn default() -> Self {
        Self {
            next_request: NonZeroU64::new(1),
            accepted: HashMap::with_capacity(MAX_ACCEPTED_REQUESTS),
            commands: VecDeque::with_capacity(MAX_ACCEPTED_REQUESTS),
            events: VecDeque::with_capacity(EVENT_CAPACITY),
            notification_bytes: NOTIFICATION_FIXED_BYTES,
            shared_allocations: HashMap::with_capacity(EVENT_CAPACITY),
            markers: HashMap::with_capacity(8),
            global_failure: None,
            notification_budget: NotificationBudget::for_mailbox(),
            _main_thread: PhantomData,
        }
    }
}
impl ApplicationMailbox {
    /// Create a C1 mailbox sharing notification credits with producer and
    /// detached delivery stages.
    #[must_use]
    pub fn with_notification_budget(notification_budget: NotificationBudget) -> Self {
        Self {
            notification_budget,
            ..Self::default()
        }
    }

    /// Atomically account and accept an owned command before assigning its ID.
    pub fn accept(&mut self, command: AppCommand) -> Result<RequestId, SubmitError> {
        if self.accepted.len() >= MAX_ACCEPTED_REQUESTS {
            return Err(SubmitError::QueueFull);
        }
        let is_import = matches!(&command, AppCommand::ImportPreview { .. });
        if is_import && self.accepted.values().any(|state| state.import_pending) {
            return Err(SubmitError::ResourceLimit);
        }
        let command_bytes = command.capacity_bytes()?;
        let used = self.ingress_bytes()?;
        if used
            .checked_add(command_bytes)
            .and_then(|n| n.checked_add(ERROR_RESERVATION))
            .filter(|n| *n <= INGRESS_BYTES)
            .is_none()
        {
            return Err(SubmitError::ResourceLimit);
        }
        let n = self.next_request.ok_or(SubmitError::RequestIdsExhausted)?;
        self.next_request = n.get().checked_add(1).and_then(NonZeroU64::new);
        let id = RequestId(n);
        self.accepted.insert(
            id,
            RequestState {
                command_bytes,
                result_reservation: 0,
                completion_bytes: None,
                import_pending: is_import,
            },
        );
        self.commands.push_back((id, command));
        Ok(id)
    }
    fn ingress_bytes(&self) -> Result<usize, SubmitError> {
        self.accepted
            .values()
            .try_fold(INGRESS_BASE_BYTES, |sum, state| {
                sum.checked_add(state.command_bytes)?
                    .checked_add(if state.completion_bytes.is_none() {
                        ERROR_RESERVATION
                    } else {
                        0
                    })?
                    .checked_add(state.result_reservation)?
                    .checked_add(state.completion_bytes.unwrap_or(0))
            })
            .ok_or(SubmitError::ResourceLimit)
    }
    /// Transfer an accepted command to its worker. Its bytes remain charged
    /// until the worker completes it.
    pub fn take_command(&mut self) -> Option<(RequestId, AppCommand)> {
        self.commands.pop_front()
    }
    /// Reserve the result class bound before constructing the success result.
    pub fn reserve_result(&mut self, id: RequestId, class: ResultClass) -> Result<(), SubmitError> {
        let state = self.accepted.get(&id).ok_or(SubmitError::Closed)?;
        if state.completion_bytes.is_some() || state.result_reservation != 0 {
            return Err(SubmitError::Closed);
        }
        if self
            .ingress_bytes()?
            .checked_add(class.limit())
            .filter(|n| *n <= INGRESS_BYTES)
            .is_none()
        {
            return Err(SubmitError::ResourceLimit);
        }
        self.accepted
            .get_mut(&id)
            .expect("checked above")
            .result_reservation = class.limit();
        Ok(())
    }
    pub fn enqueue_completion(
        &mut self,
        id: RequestId,
        result: Result<AppResult, AppError>,
    ) -> Result<(), SubmitError> {
        let Some(mut state) = self.accepted.get(&id).copied() else {
            return Err(SubmitError::Closed);
        };
        if state.completion_bytes.is_some() {
            return Err(SubmitError::Closed);
        }
        if self.events.len() >= EVENT_CAPACITY {
            return Err(SubmitError::QueueFull);
        }
        let (result, bytes) = match result {
            Err(error) => match error_capacity(&error) {
                Ok(bytes) if bytes <= ERROR_RESERVATION => (Err(error), bytes),
                _ => (Err(AppError::ResourceLimit), ERROR_RESERVATION),
            },
            Ok(value) => match result_capacity(&value) {
                Ok(bytes) if state.result_reservation != 0 && bytes <= state.result_reservation => {
                    (Ok(value), bytes)
                }
                _ => (Err(AppError::ResourceLimit), ERROR_RESERVATION),
            },
        };
        if let Some(index) = self
            .commands
            .iter()
            .position(|(request_id, _)| *request_id == id)
        {
            self.commands.remove(index);
        }
        state.command_bytes = 0;
        state.result_reservation = 0;
        state.completion_bytes = Some(bytes);
        state.import_pending = false;
        self.accepted.insert(id, state);
        self.events.push_back(QueuedEvent {
            event: AppEvent::Completed {
                request_id: id,
                result,
            },
            unique_bytes: 0,
            arc: None,
            _credit: None,
        });
        Ok(())
    }
    pub fn enqueue_notification(
        &mut self,
        event: AppNotification,
    ) -> Result<(), NotificationError> {
        let critical = critical_overflow_for(&event);
        let global_reason = match &event {
            AppNotification::ApplicationFailure { reason } => Some(*reason),
            AppNotification::ControlChanged { .. } => {
                Some(ApplicationFailureKind::NotificationOverflow)
            }
            _ => None,
        };
        match self.notification_budget.prepare(event) {
            Ok(delivery) => self.enqueue_delivery(delivery),
            Err(_) => Err(self.reject_notification_overflow(critical, global_reason)),
        }
    }

    /// Enqueue a notification that already owns a shared-budget receipt.
    pub fn enqueue_delivery(
        &mut self,
        delivery: NotificationDelivery,
    ) -> Result<(), NotificationError> {
        let NotificationDelivery {
            notification: event,
            _credit: credit,
            ..
        } = delivery;
        let key = notification_key(&event);
        let replace = key.and_then(|key| {
            self.events.iter().position(|queued| match &queued.event {
                AppEvent::Notification(existing) => notification_key(existing) == Some(key),
                AppEvent::Completed { .. } => false,
            })
        });
        let critical = critical_overflow_for(&event);
        let global_reason = match &event {
            AppNotification::ApplicationFailure { reason } => Some(*reason),
            AppNotification::ControlChanged { .. } => {
                Some(ApplicationFailureKind::NotificationOverflow)
            }
            _ => None,
        };
        let critical_count = self.events.iter().filter(|queued| matches!(&queued.event, AppEvent::Notification(v) if critical_overflow_for(v).is_some())).count();
        if replace.is_none() && self.events.len() >= EVENT_CAPACITY - COMPLETION_RESERVATIONS {
            return Err(self.reject_notification_overflow(critical, global_reason));
        }
        if replace.is_none() && critical.is_some() && critical_count >= 64 {
            return Err(self.reject_notification_overflow(critical, global_reason));
        }
        let previous =
            replace.and_then(|index| self.events.remove(index).map(|queued| (index, queued)));
        if let Some((_, queued)) = &previous {
            self.release_queued(queued);
        }
        let prepared = self.account_notification(event, credit);
        match prepared {
            Ok(queued) => {
                if let Some((index, _)) = previous {
                    self.events.insert(index, queued);
                } else {
                    self.events.push_back(queued);
                }
                Ok(())
            }
            Err(_error) => {
                if let Some((index, queued)) = previous {
                    self.restore_queued(&queued);
                    self.events.insert(index, queued);
                }
                if critical.is_some() || global_reason.is_some() {
                    Err(self.reject_notification_overflow(critical, global_reason))
                } else {
                    Err(NotificationError::ResourceLimit)
                }
            }
        }
    }
    fn reject_notification_overflow(
        &mut self,
        critical: Option<CriticalOverflow>,
        global_reason: Option<ApplicationFailureKind>,
    ) -> NotificationError {
        if let Some(overflow) = critical {
            if self.latch_overflow(overflow).is_err() {
                self.global_failure = Some(ApplicationFailureKind::NotificationOverflow);
            }
            NotificationError::CriticalOverflow(overflow)
        } else {
            if let Some(reason) = global_reason {
                self.global_failure = Some(reason);
            }
            NotificationError::ResourceLimit
        }
    }
    fn account_notification(
        &mut self,
        event: AppNotification,
        credit: NotificationCredit,
    ) -> Result<QueuedEvent, SubmitError> {
        let (owned, arc) = notification_cost(&event)?;
        let arc_bytes = arc.map_or(0, |(_, bytes)| bytes);
        let new_arc = arc.is_some_and(|(ptr, _)| !self.shared_allocations.contains_key(&ptr));
        let added = owned
            .checked_add(if new_arc { arc_bytes } else { 0 })
            .ok_or(SubmitError::ResourceLimit)?;
        if self
            .notification_bytes
            .checked_add(added)
            .filter(|n| *n <= NOTIFICATION_BYTES)
            .is_none()
        {
            return Err(SubmitError::ResourceLimit);
        }
        self.notification_bytes += added;
        if let Some((ptr, bytes)) = arc {
            self.shared_allocations
                .entry(ptr)
                .and_modify(|entry| entry.0 += 1)
                .or_insert((1, bytes));
        }
        Ok(QueuedEvent {
            event: AppEvent::Notification(event),
            unique_bytes: owned,
            arc,
            _credit: Some(credit),
        })
    }
    fn release_queued(&mut self, queued: &QueuedEvent) {
        self.notification_bytes = self.notification_bytes.saturating_sub(queued.unique_bytes);
        if let Some((ptr, _)) = queued.arc
            && let Some((refs, bytes)) = self.shared_allocations.get_mut(&ptr)
        {
            *refs -= 1;
            if *refs == 0 {
                self.notification_bytes = self.notification_bytes.saturating_sub(*bytes);
                self.shared_allocations.remove(&ptr);
            }
        }
    }
    fn restore_queued(&mut self, queued: &QueuedEvent) {
        self.notification_bytes += queued.unique_bytes;
        if let Some((ptr, bytes)) = queued.arc {
            self.shared_allocations
                .entry(ptr)
                .and_modify(|entry| entry.0 += 1)
                .or_insert((1, bytes));
            if self
                .shared_allocations
                .get(&ptr)
                .is_some_and(|entry| entry.0 == 1)
            {
                self.notification_bytes += bytes;
            }
        }
    }
    pub fn try_recv(&mut self) -> Option<AppEvent> {
        let marker_id = self
            .markers
            .iter()
            .filter(|(_, slot)| slot.marker.is_some())
            .map(|(id, _)| *id)
            .min_by_key(|id| id.0);
        if let Some(id) = marker_id {
            let slot = self.markers.get_mut(&id)?;
            let marker = slot.marker.take()?;
            if slot.retiring {
                self.markers.remove(&id);
            }
            return Some(AppEvent::Notification(match marker.action {
                OverflowAction::CancelChallenge => AppNotification::SessionFailed {
                    session_id: id,
                    session_generation: marker.generation,
                    reason: SessionFailureKind::Cancelled,
                },
                OverflowAction::CancelSession => AppNotification::SessionFailed {
                    session_id: id,
                    session_generation: marker.generation,
                    reason: SessionFailureKind::ResourceLimit,
                },
                OverflowAction::ResyncSurface => AppNotification::SurfaceResyncRequired {
                    session_id: id,
                    session_generation: marker.generation,
                },
            }));
        }
        if let Some(reason) = self.global_failure.take() {
            return Some(AppEvent::Notification(
                AppNotification::ApplicationFailure { reason },
            ));
        }
        let queued = self.events.pop_front()?;
        if matches!(&queued.event, AppEvent::Notification(_)) {
            self.release_queued(&queued);
        }
        if let AppEvent::Completed { request_id, .. } = &queued.event {
            self.accepted.remove(request_id);
        }
        Some(queued.event)
    }

    /// Drain the same C1 queue while preserving notification credit for a
    /// gateway consumer. The consumer must hold the returned receipt until it
    /// releases its retained reference.
    pub fn try_recv_delivery(&mut self) -> Option<ApplicationDeliveryEvent> {
        let marker_id = self
            .markers
            .iter()
            .filter(|(id, slot)| {
                slot.marker.is_some() && self.notification_budget.can_reserve_marker(**id)
            })
            .map(|(id, _)| *id)
            .min_by_key(|id| id.0);
        if let Some(id) = marker_id {
            let slot = self.markers.get(&id)?;
            let marker = slot.marker?;
            let notification = match marker.action {
                OverflowAction::CancelChallenge => AppNotification::SessionFailed {
                    session_id: id,
                    session_generation: marker.generation,
                    reason: SessionFailureKind::Cancelled,
                },
                OverflowAction::CancelSession => AppNotification::SessionFailed {
                    session_id: id,
                    session_generation: marker.generation,
                    reason: SessionFailureKind::ResourceLimit,
                },
                OverflowAction::ResyncSurface => AppNotification::SurfaceResyncRequired {
                    session_id: id,
                    session_generation: marker.generation,
                },
            };
            let delivery = self
                .notification_budget
                .reserved_delivery(ReservedDeliveryKey::Session(id), notification)
                .ok()?;
            if let Some(slot) = self.markers.get_mut(&id) {
                slot.marker = None;
                if slot.retiring {
                    self.markers.remove(&id);
                }
            }
            return Some(ApplicationDeliveryEvent::Notification(delivery));
        }
        if let Some(reason) = self
            .global_failure
            .filter(|_| self.notification_budget.can_reserve_global_marker())
        {
            let delivery = self
                .notification_budget
                .reserved_delivery(
                    ReservedDeliveryKey::Global,
                    AppNotification::ApplicationFailure { reason },
                )
                .ok()?;
            self.global_failure = None;
            return Some(ApplicationDeliveryEvent::Notification(delivery));
        }
        let queued = self.events.pop_front()?;
        if matches!(queued.event, AppEvent::Notification(_)) {
            self.release_queued(&queued);
        }
        let QueuedEvent {
            event,
            _credit: mut credit,
            ..
        } = queued;
        match event {
            AppEvent::Completed { request_id, result } => {
                self.accepted.remove(&request_id);
                Some(ApplicationDeliveryEvent::Completed { request_id, result })
            }
            AppEvent::Notification(notification) => {
                let credit = credit.take()?;
                Some(ApplicationDeliveryEvent::Notification(
                    NotificationDelivery {
                        critical_overflow: critical_overflow_for(&notification),
                        notification,
                        _credit: credit,
                    },
                ))
            }
        }
    }
    pub fn latch_overflow(&mut self, overflow: CriticalOverflow) -> Result<(), CriticalOverflow> {
        let Some(slot) = self.markers.get_mut(&overflow.session_id) else {
            return Err(overflow);
        };
        let incoming = Marker {
            generation: overflow.generation,
            action: overflow.action,
        };
        if slot.retiring {
            return Err(overflow);
        }
        match &slot.marker {
            Some(current) if incoming.generation > current.generation => {
                slot.marker = Some(incoming)
            }
            Some(current)
                if incoming.generation == current.generation
                    && overflow_severity(incoming.action) > overflow_severity(current.action) =>
            {
                slot.marker = Some(incoming)
            }
            Some(_) => {}
            None => slot.marker = Some(incoming),
        }
        Ok(())
    }
    /// Reserve one of the eight fixed overflow-delivery slots before opening a session.
    pub fn register_session_marker(&mut self, id: SessionId) -> Result<(), SubmitError> {
        if let Some(slot) = self.markers.get(&id) {
            return if slot.retiring {
                Err(SubmitError::ResourceLimit)
            } else {
                Ok(())
            };
        }
        if self.markers.len() >= 8 {
            return Err(SubmitError::ResourceLimit);
        }
        self.markers.insert(
            id,
            MarkerSlot {
                marker: None,
                retiring: false,
            },
        );
        Ok(())
    }
    pub fn unregister_session_marker(&mut self, id: SessionId) {
        if let Some(slot) = self.markers.get_mut(&id) {
            if slot.marker.is_some() {
                slot.retiring = true;
            } else {
                self.markers.remove(&id);
            }
        }
    }
    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }
    pub fn queued_event_count(&self) -> usize {
        self.events.len()
    }
    pub fn notification_bytes(&self) -> usize {
        self.notification_bytes
    }
}

pub(super) fn add_cap(total: &mut usize, bytes: usize) -> Result<(), SubmitError> {
    *total = total.checked_add(bytes).ok_or(SubmitError::ResourceLimit)?;
    Ok(())
}
pub(super) fn add_vec<T>(total: &mut usize, value: &Vec<T>) -> Result<(), SubmitError> {
    add_cap(
        total,
        value
            .capacity()
            .checked_mul(size_of::<T>())
            .ok_or(SubmitError::ResourceLimit)?,
    )
}
pub(super) fn add_string(total: &mut usize, value: &String) -> Result<(), SubmitError> {
    add_cap(total, value.capacity())
}
fn add_path(total: &mut usize, value: &std::path::PathBuf) -> Result<(), SubmitError> {
    add_cap(total, value.capacity())
}
fn add_secret(total: &mut usize, value: &Secret) -> Result<(), SubmitError> {
    if value.expose().len() > 64 * 1024 {
        return Err(SubmitError::ResourceLimit);
    }
    add_cap(total, value.allocated_bytes())
}
fn add_credential_secret_intent(
    total: &mut usize,
    value: &CredentialSecretIntent,
) -> Result<(), SubmitError> {
    let changes = [&value.password, &value.ssh_key, &value.ssh_passphrase];
    if changes
        .iter()
        .filter(|change| matches!(change, SecretChange::Replace(_)))
        .count()
        > 2
    {
        return Err(SubmitError::ResourceLimit);
    }
    for change in changes {
        match change {
            SecretChange::Replace(secret) => add_secret(total, secret)?,
            SecretChange::Keep | SecretChange::Clear => {}
        }
    }
    Ok(())
}

fn add_connection_settings(
    total: &mut usize,
    settings: &ConnectionSettings,
) -> Result<(), SubmitError> {
    match settings {
        ConnectionSettings::Rdp(v) => {
            add_string(total, &v.host)?;
            if let Some(x) = &v.domain {
                add_string(total, x)?
            }
            if let Some(x) = &v.username {
                add_string(total, x)?
            }
        }
        ConnectionSettings::Ssh(v) => {
            let crate::SshSettings {
                host,
                port: _,
                username,
                auth_method,
                keepalive_secs: _,
                startup_command,
            } = v;
            add_string(total, host)?;
            add_string(total, username)?;
            match auth_method {
                crate::SshAuthMethod::PublicKey { key_ref } => {
                    add_cap(total, key_ref.allocated_bytes())?
                }
                crate::SshAuthMethod::Password
                | crate::SshAuthMethod::Agent
                | crate::SshAuthMethod::KeyboardInteractive => {}
            }
            if let Some(cmd) = startup_command {
                add_string(total, cmd)?;
            }
        }
        ConnectionSettings::Telnet(v) => add_string(total, &v.host)?,
        ConnectionSettings::Local(v) => {
            if let Some(x) = &v.program {
                add_string(total, x)?
            }
            if let Some(x) = &v.working_dir {
                add_string(total, x)?
            }
            add_vec(total, &v.args)?;
            for x in &v.args {
                add_string(total, x)?
            }
            add_vec(total, &v.env)?;
            for (k, v) in &v.env {
                add_string(total, k)?;
                add_string(total, v)?
            }
        }
    }
    Ok(())
}
pub(super) fn add_connection(total: &mut usize, value: &Connection) -> Result<(), SubmitError> {
    let Connection {
        id: _,
        group_id: _,
        name,
        kind: _,
        settings,
        credential_source,
        color: _,
        sort: _,
        created_at: _,
        updated_at: _,
    } = value;
    add_string(total, name)?;
    add_connection_settings(total, settings)?;
    match credential_source {
        Some(CredentialSource::Inline {
            username, domain, ..
        }) => {
            add_string(total, username)?;
            if let Some(x) = domain {
                add_string(total, x)?;
            }
        }
        None | Some(CredentialSource::Object(_)) | Some(CredentialSource::Prompt) => {}
    }
    Ok(())
}
pub(super) fn add_group(total: &mut usize, value: &Group) -> Result<(), SubmitError> {
    let Group {
        id: _,
        parent_id: _,
        name,
        sort: _,
        default_credential: _,
        color: _,
    } = value;
    add_string(total, name)
}
pub(super) fn add_credential(total: &mut usize, value: &Credential) -> Result<(), SubmitError> {
    add_string(total, &value.name)?;
    if let Some(x) = &value.username {
        add_string(total, x)?
    }
    Ok(())
}
pub(super) fn add_folder(total: &mut usize, value: &CredentialFolder) -> Result<(), SubmitError> {
    add_string(total, &value.name)
}
fn add_mutation_result(_total: &mut usize, value: &MutationResult) -> Result<(), SubmitError> {
    match value {
        MutationResult::ConnectionId(_)
        | MutationResult::GroupId(_)
        | MutationResult::CredentialId(_)
        | MutationResult::CredentialFolderId(_)
        | MutationResult::Deleted => {}
        MutationResult::Preferences(_) => {}
        MutationResult::ImportCommitted(_) => {}
    }
    Ok(())
}
fn add_app_error(total: &mut usize, value: &AppError) -> Result<(), SubmitError> {
    match value {
        AppError::PartialRequiresReconcile { affected, .. } => add_cap(
            total,
            affected
                .len()
                .checked_mul(size_of::<SecretRefId>())
                .ok_or(SubmitError::ResourceLimit)?,
        )?,
        AppError::ResourceLimit
        | AppError::RevisionConflict { .. }
        | AppError::NotFound
        | AppError::Validation { .. }
        | AppError::CapabilityUnavailable { .. }
        | AppError::NotController
        | AppError::StaleEpoch
        | AppError::StaleSession
        | AppError::PreviewExpired
        | AppError::PersistenceFailed
        | AppError::SecretStoreUnavailable
        | AppError::SecretMutationFailed
        | AppError::SessionFailed { .. }
        | AppError::ServiceStopping
        | AppError::TransportUncertain { .. }
        | AppError::RevisionExhausted => {}
    }
    Ok(())
}
fn add_mutation_outcome(total: &mut usize, value: &MutationOutcome) -> Result<(), SubmitError> {
    match value {
        MutationOutcome::Committed { result, .. } => add_mutation_result(total, result)?,
        MutationOutcome::Failed { error, .. } => add_app_error(total, error)?,
        MutationOutcome::InProgress | MutationOutcome::Unknown { .. } => {}
    }
    Ok(())
}
fn add_workspace(total: &mut usize, value: &WorkspaceDto) -> Result<(), SubmitError> {
    if value.recovery_required.len() > MAX_WORKSPACE_RECOVERY_REFS
        || value
            .recovery_required
            .iter()
            .any(|reference| match reference {
                SecretRefId::Connection { id, .. } => id.get() <= 0,
                SecretRefId::Credential { id, .. } => id.get() <= 0,
            })
    {
        return Err(SubmitError::ResourceLimit);
    }
    add_cap(
        total,
        value
            .recovery_required
            .len()
            .checked_mul(size_of::<SecretRefId>())
            .ok_or(SubmitError::ResourceLimit)?,
    )?;
    add_vec(total, &value.connections)?;
    for v in &value.connections {
        add_connection(total, v)?
    }
    add_vec(total, &value.groups)?;
    for v in &value.groups {
        add_group(total, v)?
    }
    add_vec(total, &value.credentials)?;
    for v in &value.credentials {
        add_credential(total, v)?
    }
    add_vec(total, &value.credential_folders)?;
    for v in &value.credential_folders {
        add_folder(total, v)?
    }
    Ok(())
}
fn add_session_target(total: &mut usize, value: &SessionTarget) -> Result<(), SubmitError> {
    match value {
        SessionTarget::QuickConnect { target, auth } => {
            match target {
                QuickConnectSettings::Ssh { host, username, .. } => {
                    add_string(total, host)?;
                    add_string(total, username)?;
                }
                QuickConnectSettings::Rdp {
                    host,
                    username,
                    domain,
                    ..
                } => {
                    add_string(total, host)?;
                    add_string(total, username)?;
                    if let Some(domain) = domain {
                        add_string(total, domain)?;
                    }
                }
            }
            match auth {
                QuickConnectAuth::SshPassword(secret) | QuickConnectAuth::RdpPassword(secret) => {
                    add_secret(total, secret)?;
                }
            }
        }
        SessionTarget::Saved(_) | SessionTarget::GatewayTerminal => {}
    }
    Ok(())
}
fn add_session_input(total: &mut usize, value: &SessionInput) -> Result<(), SubmitError> {
    match value {
        SessionInput::Paste(v) => add_vec(total, v)?,
        SessionInput::Rdp(v) => add_vec(total, v)?,
        SessionInput::RdpClipboard(crate::RdpClipboardCommand::PublishLocal {
            snapshot, ..
        }) => match snapshot {
            crate::ClipboardSnapshot::Text(v) => add_string(total, v)?,
            crate::ClipboardSnapshot::Files(paths) => {
                add_vec(total, paths)?;
                for p in paths {
                    add_path(total, p)?
                }
            }
            crate::ClipboardSnapshot::Empty => {}
        },
        SessionInput::Key(_) | SessionInput::Mouse(_) | SessionInput::Scroll(_) => {}
        SessionInput::RdpClipboard(crate::RdpClipboardCommand::SetActive(_)) => {}
    }
    Ok(())
}
fn add_challenge_response(total: &mut usize, value: &ChallengeResponse) -> Result<(), SubmitError> {
    match value {
        ChallengeResponse::Password(v) => add_secret(total, v)?,
        ChallengeResponse::PrivateKey { key, passphrase } => {
            add_secret(total, key)?;
            if let Some(v) = passphrase {
                add_secret(total, v)?
            }
        }
        ChallengeResponse::KeyboardInteractive(v) => {
            add_vec(total, v)?;
            for s in v {
                add_secret(total, s)?
            }
        }
        ChallengeResponse::AcceptSshHostKey
        | ChallengeResponse::RejectSshHostKey
        | ChallengeResponse::AcceptRdpCertificate
        | ChallengeResponse::RejectRdpCertificate
        | ChallengeResponse::Cancel => {}
    }
    Ok(())
}
fn command_capacity(value: &AppCommand) -> Result<usize, SubmitError> {
    let mut n = size_of::<AppCommand>();
    match value {
        AppCommand::ImportPreview {
            filename, bytes, ..
        } => {
            if bytes.expose().len() > 16 * 1024 * 1024 {
                return Err(SubmitError::ResourceLimit);
            }
            add_string(&mut n, filename)?;
            add_cap(&mut n, bytes.allocated_bytes())?
        }
        AppCommand::Mutate { operation, .. } => match operation {
            WorkspaceMutation::UpsertConnection {
                value,
                secret_intent,
                local_settings_intent: _,
            } => {
                add_connection(&mut n, value)?;
                match secret_intent {
                    InlineSecretIntent::Replace(s) => add_secret(&mut n, s)?,
                    InlineSecretIntent::Keep | InlineSecretIntent::Clear => {}
                }
            }
            WorkspaceMutation::UpsertGroup { value } => add_group(&mut n, value)?,
            WorkspaceMutation::UpsertCredential {
                value,
                secret_intent,
            } => {
                add_credential(&mut n, value)?;
                add_credential_secret_intent(&mut n, secret_intent)?;
            }
            WorkspaceMutation::UpsertCredentialFolder { value } => add_folder(&mut n, value)?,
            WorkspaceMutation::DeleteConnection { .. }
            | WorkspaceMutation::MoveConnection { .. }
            | WorkspaceMutation::DeleteGroup { .. }
            | WorkspaceMutation::MoveGroup { .. }
            | WorkspaceMutation::DeleteCredential { .. }
            | WorkspaceMutation::DeleteCredentialFolder { .. }
            | WorkspaceMutation::MoveCredentialFolder { .. }
            | WorkspaceMutation::SetPreferences { .. }
            | WorkspaceMutation::ImportCommit { .. } => {}
        },
        AppCommand::OpenSession { target, .. } => add_session_target(&mut n, target)?,
        AppCommand::SessionInput { input, .. } => add_session_input(&mut n, input)?,
        AppCommand::StartTerminalSearch { query, .. } => {
            if query.len() > 4 * 1024 {
                return Err(SubmitError::ResourceLimit);
            }
            add_string(&mut n, query)?;
        }
        AppCommand::ContinueTerminalSearch { .. } | AppCommand::CancelTerminalSearch { .. } => {}
        AppCommand::ClipboardPasteText { text, .. } => {
            if text.len() > 1024 * 1024 || text.contains('\0') {
                return Err(SubmitError::ResourceLimit);
            }
            add_string(&mut n, text)?;
        }
        AppCommand::RespondChallenge { response, .. } => add_challenge_response(&mut n, response)?,
        AppCommand::Bootstrap
        | AppCommand::ListWorkspace
        | AppCommand::QueryOutcome { .. }
        | AppCommand::RequestControl
        | AppCommand::ExportSecretFree
        | AppCommand::CloseSession { .. }
        | AppCommand::DetachSession { .. }
        | AppCommand::AttachSession { .. }
        | AppCommand::ResizeSession { .. }
        | AppCommand::ResizeRdpSession { .. }
        | AppCommand::SetViewport { .. } => {}
    }
    Ok(n)
}
fn result_capacity(value: &AppResult) -> Result<usize, SubmitError> {
    let mut n = size_of::<AppEvent>();
    match value {
        AppResult::Bootstrap(v) => {
            add_vec(&mut n, &v.capabilities)?;
            add_workspace(&mut n, &v.workspace)?;
            add_vec(&mut n, &v.sessions)?
        }
        AppResult::Workspace(v) => add_workspace(&mut n, v)?,
        AppResult::ImportPreview(v) => add_vec(&mut n, &v.warnings)?,
        AppResult::Export(v) => {
            add_string(&mut n, &v.filename)?;
            add_string(&mut n, &v.content_type)?;
            add_vec(&mut n, &v.bytes)?
        }
        AppResult::SessionOpened(_)
        | AppResult::SessionAttached(_)
        | AppResult::SessionClosed
        | AppResult::SessionDetached
        | AppResult::SessionInputAccepted { .. }
        | AppResult::SessionResized { .. }
        | AppResult::RdpResizeAccepted { .. }
        | AppResult::ViewportSet
        | AppResult::ClipboardAccepted { .. }
        | AppResult::ChallengeResponded
        | AppResult::ControlTransferRequested => {}
        AppResult::TerminalSearch(TerminalSearchReply::Result {
            outcome: TerminalSearchOutcome::Page { matches, .. },
            ..
        }) => add_vec(&mut n, matches)?,
        AppResult::TerminalSearch(
            TerminalSearchReply::Result { .. }
            | TerminalSearchReply::Cancelled { .. }
            | TerminalSearchReply::Rejected { .. },
        ) => {}
        AppResult::MutationCommitted { result, .. } => add_mutation_result(&mut n, result)?,
        AppResult::MutationOutcome(v) => add_mutation_outcome(&mut n, v)?,
    }
    Ok(n)
}
fn error_capacity(value: &AppError) -> Result<usize, SubmitError> {
    let mut n = size_of::<AppEvent>();
    if let AppError::PartialRequiresReconcile {
        affected,
        affected_total,
        affected_truncated,
        ..
    } = value
        && (affected.len() > 32
            || (*affected_total as usize) < affected.len()
            || *affected_truncated != (*affected_total as usize > affected.len()))
    {
        return Err(SubmitError::ResourceLimit);
    }
    add_app_error(&mut n, value)?;
    Ok(n)
}

fn critical_overflow_for(event: &AppNotification) -> Option<CriticalOverflow> {
    let (session_id, generation, action) = match event {
        AppNotification::SessionChanged {
            session_id,
            session_generation,
            ..
        } => (
            *session_id,
            *session_generation,
            OverflowAction::CancelSession,
        ),
        AppNotification::ChallengeIssued { challenge } => (
            challenge.session_id,
            challenge.session_generation,
            OverflowAction::CancelChallenge,
        ),
        AppNotification::ChallengeCancelled {
            session_id,
            session_generation,
            ..
        } => (
            *session_id,
            *session_generation,
            OverflowAction::CancelChallenge,
        ),
        AppNotification::SessionFailed {
            session_id,
            session_generation,
            ..
        } => (
            *session_id,
            *session_generation,
            OverflowAction::CancelSession,
        ),
        AppNotification::RdpResizeReady {
            session_id,
            session_generation,
        } => (
            *session_id,
            *session_generation,
            OverflowAction::CancelSession,
        ),
        AppNotification::TerminalSurface {
            session_id,
            session_generation,
            ..
        }
        | AppNotification::RdpFrame {
            session_id,
            session_generation,
            ..
        } => (
            *session_id,
            *session_generation,
            OverflowAction::ResyncSurface,
        ),
        AppNotification::SurfaceResyncRequired {
            session_id,
            session_generation,
        } => (
            *session_id,
            *session_generation,
            OverflowAction::ResyncSurface,
        ),
        AppNotification::ApplicationFailure { .. }
        | AppNotification::ControlChanged { .. }
        | AppNotification::RemoteClipboardOfferedText { .. } => return None,
    };
    Some(CriticalOverflow {
        session_id,
        generation,
        action,
    })
}

const fn overflow_severity(action: OverflowAction) -> u8 {
    match action {
        OverflowAction::ResyncSurface => 1,
        OverflowAction::CancelChallenge => 2,
        OverflowAction::CancelSession => 3,
    }
}

fn notification_key(event: &AppNotification) -> Option<(SessionId, u64, u8)> {
    match event {
        AppNotification::TerminalSurface {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation, 0)),
        AppNotification::RdpFrame {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation, 1)),
        AppNotification::RemoteClipboardOfferedText {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation, 2)),
        AppNotification::RdpResizeReady {
            session_id,
            session_generation,
        } => Some((*session_id, *session_generation, 3)),
        AppNotification::SessionChanged { .. }
        | AppNotification::SurfaceResyncRequired { .. }
        | AppNotification::ChallengeIssued { .. }
        | AppNotification::ChallengeCancelled { .. }
        | AppNotification::SessionFailed { .. }
        | AppNotification::ApplicationFailure { .. }
        | AppNotification::ControlChanged { .. } => None,
    }
}

fn notification_cost(
    event: &AppNotification,
) -> Result<(usize, Option<(usize, usize)>), SubmitError> {
    let mut bytes = size_of::<AppNotification>();
    let mut arc = None;
    let mut add = |n: usize| -> Result<(), SubmitError> {
        bytes = bytes.checked_add(n).ok_or(SubmitError::ResourceLimit)?;
        Ok(())
    };
    match event {
        AppNotification::RemoteClipboardOfferedText { text, .. } => {
            if text.len() > 1024 * 1024 || text.contains('\0') {
                return Err(SubmitError::ResourceLimit);
            }
            let allocation_bytes = size_of::<String>()
                .checked_add(2 * size_of::<usize>())
                .and_then(|n| n.checked_add(text.capacity()))
                .ok_or(SubmitError::ResourceLimit)?;
            arc = Some((Arc::as_ptr(text) as usize, allocation_bytes));
        }
        AppNotification::ChallengeIssued { challenge } => match &challenge.kind {
            ChallengeKind::SshHost {
                host, fingerprint, ..
            }
            | ChallengeKind::RdpCertificate {
                host, fingerprint, ..
            } => {
                add(host.capacity())?;
                add(fingerprint.capacity())?;
            }
            ChallengeKind::KeyboardInteractive(prompts) => {
                add(prompts
                    .capacity()
                    .checked_mul(size_of::<String>())
                    .ok_or(SubmitError::ResourceLimit)?)?;
                for prompt in prompts {
                    add(prompt.capacity())?;
                }
            }
            ChallengeKind::Password | ChallengeKind::PrivateKey => {}
        },
        AppNotification::TerminalSurface { surface, .. } => {
            let ptr = Arc::as_ptr(surface) as usize;
            let mut n = size_of::<GridSnapshot>()
                .checked_add(2 * size_of::<usize>())
                .ok_or(SubmitError::ResourceLimit)?;
            n = n
                .checked_add(
                    surface
                        .cells
                        .capacity()
                        .checked_mul(size_of::<crate::Cell>())
                        .ok_or(SubmitError::ResourceLimit)?,
                )
                .ok_or(SubmitError::ResourceLimit)?;
            for cell in &surface.cells {
                n = n
                    .checked_add(cell.grapheme.capacity())
                    .ok_or(SubmitError::ResourceLimit)?;
            }
            arc = Some((ptr, n));
        }
        AppNotification::RdpFrame { frame, .. } => {
            let ptr = Arc::as_ptr(frame) as usize;
            let n = size_of::<FrameUpdate>()
                .checked_add(2 * size_of::<usize>())
                .and_then(|n| n.checked_add(frame.rgba.capacity()))
                .ok_or(SubmitError::ResourceLimit)?;
            arc = Some((ptr, n));
        }
        AppNotification::SessionChanged { .. }
        | AppNotification::SurfaceResyncRequired { .. }
        | AppNotification::ChallengeCancelled { .. }
        | AppNotification::SessionFailed { .. }
        | AppNotification::ApplicationFailure { .. }
        | AppNotification::ControlChanged { .. }
        | AppNotification::RdpResizeReady { .. } => {}
    }
    Ok((bytes, arc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cell, CellAttrs, Color, CredentialRef, CursorShape, CursorState, TerminalSize};

    #[test]
    fn staged_frame_adopts_exact_credit_and_retains_it_with_the_delivery_owner() {
        let frame = FrameUpdate {
            width: 1,
            height: 1,
            rgba: vec![0; 4],
        };
        let backing = size_of::<FrameUpdate>() + 2 * size_of::<usize>() + frame.rgba.capacity();
        let path = StreamStagingBudget::with_limit(backing + 4096);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let staged = StagedArc::new(frame, path.try_reserve(backing).unwrap().commit());
        let delivery = budget
            .prepare_staged_frame(SessionId(8), 3, staged)
            .unwrap();
        let (inline, _) = notification_cost(delivery.notification()).unwrap();
        assert_eq!(path.used_bytes(), backing + inline);
        let owner = delivery.staging_credit().unwrap().clone();
        assert_eq!(owner.bytes(), backing);
        drop(delivery);
        assert_eq!(path.used_bytes(), backing);
        drop(owner);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn staged_frame_rejects_underfunded_or_foreign_source_credit() {
        for foreign in [false, true] {
            let frame = FrameUpdate {
                width: 1,
                height: 1,
                rgba: vec![0; 4],
            };
            let backing = size_of::<FrameUpdate>() + 2 * size_of::<usize>() + frame.rgba.capacity();
            let path = StreamStagingBudget::with_limit(backing + 4096);
            let source = if foreign {
                StreamStagingBudget::with_limit(backing + 4096)
            } else {
                path.clone()
            };
            let budget = NotificationBudget::with_stream_staging_budget(path.clone());
            let bytes = if foreign { backing } else { backing - 1 };
            let staged = StagedArc::new(frame, source.try_reserve(bytes).unwrap().commit());
            assert_eq!(
                budget
                    .prepare_staged_frame(SessionId(8), 3, staged)
                    .unwrap_err(),
                NotificationError::CriticalOverflow(CriticalOverflow {
                    session_id: SessionId(8),
                    generation: 3,
                    action: OverflowAction::ResyncSurface
                })
            );
            assert_eq!(source.used_bytes(), 0);
            assert_eq!(path.used_bytes(), 0);
            assert_eq!(budget.retained_records(), 0);
        }
    }

    #[test]
    fn staged_surface_adopts_source_credit_without_charging_backing_twice() {
        let path = StreamStagingBudget::with_limit(4096);
        let other_path = StreamStagingBudget::with_limit(4096);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let wrong_budget = NotificationBudget::with_stream_staging_budget(other_path.clone());
        let snapshot_credit = path.try_reserve(2048).unwrap().commit();
        let surface = StagedArc::new(empty_grid(), snapshot_credit);
        let backing_bytes = empty_grid_allocation_bytes();
        assert!(
            2048 > backing_bytes,
            "fixture must exercise over-reservation"
        );

        assert_eq!(path.used_bytes(), 2048);
        assert_eq!(
            wrong_budget
                .prepare_staged_surface(SessionId(8), 3, surface.clone())
                .unwrap_err(),
            NotificationError::CriticalOverflow(CriticalOverflow {
                session_id: SessionId(8),
                generation: 3,
                action: OverflowAction::ResyncSurface,
            }),
            "a different path ledger must not accept this source credit",
        );
        // The rejected receipt consumed and dropped its clone, while this
        // envelope still owns the source credit.
        assert_eq!(path.used_bytes(), 2048);

        let delivery = budget
            .prepare_staged_surface(SessionId(8), 3, surface)
            .unwrap();
        let (inline, _) = notification_cost(delivery.notification()).unwrap();
        assert_eq!(path.used_bytes(), 2048 + inline);
        assert_eq!(delivery.staging_credit().unwrap().bytes(), 2048);
        assert!(!delivery.staging_credit().unwrap().belongs_to(&other_path));
        drop(delivery);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn staged_surface_accepts_exact_backing_capacity_credit() {
        let backing_bytes = empty_grid_allocation_bytes();
        let path = StreamStagingBudget::with_limit(backing_bytes + 4096);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let credit = path.try_reserve(backing_bytes).unwrap().commit();
        let delivery = budget
            .prepare_staged_surface(SessionId(9), 4, StagedArc::new(empty_grid(), credit))
            .unwrap();

        assert_eq!(delivery.staging_credit().unwrap().bytes(), backing_bytes);
        drop(delivery);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn staged_surface_rejects_credit_smaller_than_nested_backing_capacity() {
        let backing_bytes = empty_grid_allocation_bytes();
        assert!(backing_bytes > 1);
        let path = StreamStagingBudget::with_limit(backing_bytes + 4096);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let baseline = budget.retained_bytes();
        let credit = path.try_reserve(backing_bytes - 1).unwrap().commit();

        assert_eq!(
            budget
                .prepare_staged_surface(SessionId(10), 5, StagedArc::new(empty_grid(), credit))
                .unwrap_err(),
            NotificationError::CriticalOverflow(CriticalOverflow {
                session_id: SessionId(10),
                generation: 5,
                action: OverflowAction::ResyncSurface,
            }),
        );
        assert_eq!(budget.retained_records(), 0);
        assert_eq!(budget.retained_bytes(), baseline);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn staged_surface_path_exhaustion_returns_generation_scoped_resync() {
        let backing_bytes = empty_grid_allocation_bytes();
        let path = StreamStagingBudget::with_limit(backing_bytes);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let credit = path.try_reserve(backing_bytes).unwrap().commit();

        assert_eq!(
            budget
                .prepare_staged_surface(SessionId(11), 6, StagedArc::new(empty_grid(), credit))
                .unwrap_err(),
            NotificationError::CriticalOverflow(CriticalOverflow {
                session_id: SessionId(11),
                generation: 6,
                action: OverflowAction::ResyncSurface,
            }),
        );
        assert_eq!(budget.retained_records(), 0);
        assert_eq!(path.used_bytes(), 0);
    }

    fn empty_grid_allocation_bytes() -> usize {
        let notification = AppNotification::TerminalSurface {
            session_id: SessionId(1),
            session_generation: 1,
            surface: Arc::new(empty_grid()),
        };
        notification_cost(&notification)
            .unwrap()
            .1
            .expect("terminal surface has shared backing")
            .1
    }

    #[test]
    fn notification_budget_counts_detached_receipts_across_clones_and_releases_on_drop() {
        let budget = NotificationBudget::new();
        let alias = budget.clone();
        let baseline = budget.retained_bytes();
        let delivery = budget
            .prepare(AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::ServiceStopping,
            })
            .unwrap();
        assert_eq!(budget.retained_records(), 1);
        assert_eq!(alias.retained_records(), 1);
        assert!(budget.retained_bytes() > baseline);
        drop(delivery);
        assert_eq!(alias.retained_records(), 0);
        assert_eq!(budget.retained_bytes(), baseline);
    }

    #[test]
    fn notification_budget_rejects_the_sixty_fifth_retained_receipt() {
        let budget = NotificationBudget::new();
        let deliveries = (0..NOTIFICATION_DELIVERY_RECORDS)
            .map(|_| {
                budget
                    .prepare(AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::ServiceStopping,
                    })
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(budget.retained_records(), NOTIFICATION_DELIVERY_RECORDS);
        assert_eq!(
            budget
                .prepare(AppNotification::ApplicationFailure {
                    reason: ApplicationFailureKind::ServiceStopping,
                })
                .unwrap_err(),
            NotificationError::ResourceLimit,
        );
        assert_eq!(
            budget
                .prepare(AppNotification::TerminalSurface {
                    session_id: SessionId(9),
                    session_generation: 3,
                    surface: Arc::new(empty_grid()),
                })
                .unwrap_err(),
            NotificationError::CriticalOverflow(CriticalOverflow {
                session_id: SessionId(9),
                generation: 3,
                action: OverflowAction::ResyncSurface,
            }),
        );
        drop(deliveries);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn notification_credit_stays_charged_through_mailbox_and_detached_receipt() {
        let budget = NotificationBudget::new();
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        let delivery = budget
            .prepare(AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::ServiceStopping,
            })
            .unwrap();
        mailbox.enqueue_delivery(delivery).unwrap();
        assert_eq!(budget.retained_records(), 1);
        let detached = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(
            detached,
            ApplicationDeliveryEvent::Notification(_)
        ));
        assert_eq!(budget.retained_records(), 1);
        drop(detached);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn path_credit_deduplicates_shared_surface_and_lives_through_detached_receipts() {
        let path = StreamStagingBudget::with_limit(1024 * 1024);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        let surface = Arc::new(empty_grid());
        let notification = |session_id| AppNotification::TerminalSurface {
            session_id,
            session_generation: 4,
            surface: Arc::clone(&surface),
        };
        let (owned, allocation) = notification_cost(&notification(SessionId(12))).unwrap();
        let allocation_bytes = allocation.unwrap().1;

        let first = budget.prepare(notification(SessionId(12))).unwrap();
        let second = budget.prepare(notification(SessionId(13))).unwrap();
        assert_eq!(path.used_bytes(), 2 * owned + allocation_bytes);
        let first_credit = first.staging_credit().unwrap();
        let second_credit = second.staging_credit().unwrap();
        assert!(first_credit.belongs_to(&path));
        assert!(second_credit.belongs_to(&path));
        assert_eq!(first_credit.bytes(), allocation_bytes);
        assert_eq!(second_credit.bytes(), allocation_bytes);

        mailbox.enqueue_delivery(first).unwrap();
        mailbox.enqueue_delivery(second).unwrap();
        let first = mailbox.try_recv_delivery().unwrap();
        let second = mailbox.try_recv_delivery().unwrap();
        assert_eq!(path.used_bytes(), 2 * owned + allocation_bytes);
        drop(first);
        assert_eq!(path.used_bytes(), owned + allocation_bytes);
        drop(second);
        assert_eq!(path.used_bytes(), allocation_bytes);
        drop(first_credit);
        assert_eq!(path.used_bytes(), allocation_bytes);
        drop(second_credit);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn path_exhaustion_rejects_surface_without_leaking_partial_credit() {
        let surface = Arc::new(empty_grid());
        let notification = AppNotification::TerminalSurface {
            session_id: SessionId(18),
            session_generation: 2,
            surface,
        };
        let (owned, allocation) = notification_cost(&notification).unwrap();
        let allocation_bytes = allocation.unwrap().1;
        let path = StreamStagingBudget::with_limit(owned + allocation_bytes - 1);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());

        assert_eq!(
            budget.prepare(notification).unwrap_err(),
            NotificationError::CriticalOverflow(CriticalOverflow {
                session_id: SessionId(18),
                generation: 2,
                action: OverflowAction::ResyncSurface,
            })
        );
        assert_eq!(path.used_bytes(), 0);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn path_budget_charges_each_inline_notification_capacity() {
        let path = StreamStagingBudget::with_limit(4096);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let notification = |revision| AppNotification::RemoteClipboardOfferedText {
            session_id: SessionId(31),
            session_generation: 7,
            revision,
            text: Arc::new(String::with_capacity(128)),
        };
        let (owned, allocation) = notification_cost(&notification(1)).unwrap();
        let allocation = allocation
            .expect("clipboard text has a shared Arc allocation")
            .1;
        let first = budget.prepare(notification(1)).unwrap();
        let second = budget.prepare(notification(2)).unwrap();
        assert_eq!(path.used_bytes(), 2 * owned + 2 * allocation);
        drop(first);
        assert_eq!(path.used_bytes(), owned + allocation);
        drop(second);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn staged_clipboard_text_is_adopted_without_copy_and_its_credit_follows_receipt() {
        let value = String::from("remote clipboard 😀");
        let text_ptr = value.as_ptr();
        let backing = size_of::<String>() + 2 * size_of::<usize>() + value.capacity();
        let inline = size_of::<AppNotification>();
        let path = StreamStagingBudget::with_limit(backing + inline);
        let budget = NotificationBudget::with_stream_staging_budget(path.clone());
        let staged = StagedArc::new(value, path.try_reserve(backing).unwrap().commit());

        let delivery = budget
            .prepare_staged_clipboard_text(SessionId(44), 9, 2, staged)
            .unwrap();
        let AppNotification::RemoteClipboardOfferedText { text, .. } = delivery.notification()
        else {
            panic!("clipboard receipt carries clipboard text");
        };
        assert_eq!(text.as_ptr(), text_ptr);
        assert_eq!(path.used_bytes(), backing + inline);
        drop(delivery);
        assert_eq!(path.used_bytes(), 0);
    }

    #[test]
    fn clipboard_payloads_reject_nul_and_debug_redacts_all_text_carriers() {
        let command = AppCommand::ClipboardPasteText {
            session_id: SessionId(4),
            session_generation: 2,
            text: "private clipboard text".to_owned(),
        };
        assert!(!format!("{command:?}").contains("private clipboard text"));
        assert_eq!(
            AppCommand::ClipboardPasteText {
                session_id: SessionId(4),
                session_generation: 2,
                text: "bad\0text".to_owned(),
            }
            .capacity_bytes(),
            Err(SubmitError::ResourceLimit)
        );
        let notification = AppNotification::RemoteClipboardOfferedText {
            session_id: SessionId(4),
            session_generation: 2,
            revision: 1,
            text: Arc::new("private remote clipboard".to_owned()),
        };
        assert!(!format!("{notification:?}").contains("private remote clipboard"));
        let session_input = SessionInput::Paste(b"private paste bytes".to_vec());
        assert!(!format!("{session_input:?}").contains("private paste bytes"));
        let rdp_input = SessionInput::RdpClipboard(crate::RdpClipboardCommand::PublishLocal {
            revision: crate::LocalClipboardRevision(1),
            snapshot: crate::ClipboardSnapshot::Text("private RDP clipboard".to_owned()),
        });
        assert!(!format!("{rdp_input:?}").contains("private RDP clipboard"));
        assert!(matches!(
            NotificationBudget::new().prepare(AppNotification::RemoteClipboardOfferedText {
                session_id: SessionId(4),
                session_generation: 2,
                revision: 1,
                text: Arc::new("bad\0text".to_owned()),
            }),
            Err(NotificationError::ResourceLimit)
        ));
    }

    #[test]
    fn reserved_overflow_marker_remains_deliverable_at_the_receipt_cap() {
        let budget = NotificationBudget::new();
        let _receipts = (0..NOTIFICATION_DELIVERY_RECORDS)
            .map(|_| {
                budget
                    .prepare(AppNotification::ApplicationFailure {
                        reason: ApplicationFailureKind::ServiceStopping,
                    })
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        mailbox.register_session_marker(SessionId(4)).unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                session_id: SessionId(4),
                generation: 7,
                action: OverflowAction::ResyncSurface,
            })
            .unwrap();
        assert!(matches!(
            mailbox.try_recv_delivery(),
            Some(ApplicationDeliveryEvent::Notification(_))
        ));
        assert_eq!(budget.retained_records(), NOTIFICATION_DELIVERY_RECORDS);
    }

    #[test]
    fn session_marker_receipt_keeps_its_fixed_slot_until_final_drop() {
        let budget = NotificationBudget::new();
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        let id = SessionId(12);
        mailbox.register_session_marker(id).unwrap();
        let overflow = CriticalOverflow {
            session_id: id,
            generation: 4,
            action: OverflowAction::CancelSession,
        };
        mailbox.latch_overflow(overflow).unwrap();
        let receipt = mailbox.try_recv_delivery().unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                generation: 5,
                action: OverflowAction::CancelSession,
                ..overflow
            })
            .unwrap();
        assert!(mailbox.try_recv_delivery().is_none());
        assert_eq!(
            budget
                .state
                .lock()
                .unwrap()
                .reserved_session_deliveries
                .iter()
                .flatten()
                .count(),
            1
        );
        drop(receipt);
        let next = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(next, ApplicationDeliveryEvent::Notification(_)));
        drop(next);
        assert!(
            budget
                .state
                .lock()
                .unwrap()
                .reserved_session_deliveries
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn held_marker_does_not_block_its_relatched_marker_or_ready_completion() {
        let mut mailbox = ApplicationMailbox::default();
        let id = SessionId(12);
        mailbox.register_session_marker(id).unwrap();
        let marker = CriticalOverflow {
            session_id: id,
            generation: 4,
            action: OverflowAction::CancelSession,
        };
        mailbox.latch_overflow(marker).unwrap();
        let receipt = mailbox.try_recv_delivery().unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                generation: 5,
                ..marker
            })
            .unwrap();

        let request = mailbox.accept(AppCommand::Bootstrap).unwrap();
        mailbox
            .reserve_result(request, ResultClass::Workspace)
            .unwrap();
        mailbox
            .enqueue_completion(request, Err(AppError::ResourceLimit))
            .unwrap();

        let event = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(
            event,
            ApplicationDeliveryEvent::Completed { request_id, .. } if request_id == request
        ));
        assert_eq!(
            mailbox.markers.get(&id).unwrap().marker.unwrap().generation,
            5
        );
        drop(receipt);
        let marker = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(marker, ApplicationDeliveryEvent::Notification(_)));
    }

    #[test]
    fn detached_session_marker_receipts_remain_globally_bounded_across_id_churn() {
        let budget = NotificationBudget::new();
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        let mut receipts = Vec::new();
        for id in 0..8 {
            let id = SessionId(id);
            mailbox.register_session_marker(id).unwrap();
            mailbox
                .latch_overflow(CriticalOverflow {
                    session_id: id,
                    generation: 1,
                    action: OverflowAction::CancelSession,
                })
                .unwrap();
            receipts.push(mailbox.try_recv_delivery().unwrap());
            mailbox.unregister_session_marker(id);
        }
        let extra = SessionId(99);
        mailbox.register_session_marker(extra).unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                session_id: extra,
                generation: 1,
                action: OverflowAction::CancelSession,
            })
            .unwrap();
        assert!(mailbox.try_recv_delivery().is_none());

        mailbox
            .reject_notification_overflow(None, Some(ApplicationFailureKind::NotificationOverflow));
        let global = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(global, ApplicationDeliveryEvent::Notification(_)));
        assert_eq!(
            budget
                .state
                .lock()
                .unwrap()
                .reserved_session_deliveries
                .iter()
                .flatten()
                .count(),
            8
        );
        assert!(budget.state.lock().unwrap().reserved_global_delivery);
        drop(global);
        drop(receipts);
        assert!(mailbox.try_recv_delivery().is_some());
    }

    #[test]
    fn global_failure_receipt_keeps_its_fixed_slot_until_final_drop() {
        let budget = NotificationBudget::new();
        let mut mailbox = ApplicationMailbox::with_notification_budget(budget.clone());
        mailbox
            .reject_notification_overflow(None, Some(ApplicationFailureKind::NotificationOverflow));
        let receipt = mailbox.try_recv_delivery().unwrap();
        mailbox.reject_notification_overflow(None, Some(ApplicationFailureKind::ServiceStopping));
        assert!(mailbox.try_recv_delivery().is_none());
        assert!(budget.state.lock().unwrap().reserved_global_delivery);
        drop(receipt);
        let next = mailbox.try_recv_delivery().unwrap();
        assert!(matches!(next, ApplicationDeliveryEvent::Notification(_)));
        drop(next);
        assert!(!budget.state.lock().unwrap().reserved_global_delivery);
    }

    #[test]
    fn overflow_signals_coalesce_by_session_generation_and_escalate_action() {
        let signals = CriticalOverflowSignals::new();
        let session = SessionId(7);
        signals.signal_worker(CriticalOverflow {
            session_id: session,
            generation: 3,
            action: OverflowAction::ResyncSurface,
        });
        signals.signal_worker(CriticalOverflow {
            session_id: session,
            generation: 3,
            action: OverflowAction::CancelSession,
        });
        signals.signal_worker(CriticalOverflow {
            session_id: session,
            generation: 2,
            action: OverflowAction::CancelChallenge,
        });
        signals.signal_worker(CriticalOverflow {
            session_id: session,
            generation: 4,
            action: OverflowAction::CancelChallenge,
        });

        let batch = signals.take_worker().unwrap();
        assert!(!batch.fail_closed);
        assert_eq!(
            batch.events.into_iter().flatten().collect::<Vec<_>>(),
            [CriticalOverflow {
                session_id: session,
                generation: 4,
                action: OverflowAction::CancelChallenge,
            }]
        );
        assert!(signals.take_worker().is_none());
    }

    #[test]
    fn rdp_resize_ready_is_fixed_cost_and_critical_for_its_exact_generation() {
        let notification = AppNotification::RdpResizeReady {
            session_id: SessionId(12),
            session_generation: 7,
        };
        assert_eq!(
            notification_cost(&notification).unwrap(),
            (size_of::<AppNotification>(), None)
        );
        assert_eq!(notification_key(&notification), Some((SessionId(12), 7, 3)));
        assert_eq!(
            critical_overflow_for(&notification),
            Some(CriticalOverflow {
                session_id: SessionId(12),
                generation: 7,
                action: OverflowAction::CancelSession,
            })
        );
    }

    #[test]
    fn overflow_signal_severity_is_independent_of_arrival_order() {
        for (first, second) in [
            (OverflowAction::CancelSession, OverflowAction::ResyncSurface),
            (OverflowAction::ResyncSurface, OverflowAction::CancelSession),
        ] {
            let signals = CriticalOverflowSignals::new();
            let id = SessionId(8);
            for action in [first, second] {
                signals.signal_worker(CriticalOverflow {
                    session_id: id,
                    generation: 2,
                    action,
                });
            }
            let batch = signals.take_worker().unwrap();
            assert_eq!(
                batch.events.into_iter().flatten().next().unwrap().action,
                OverflowAction::CancelSession
            );
        }
    }

    #[test]
    fn overflow_signals_fail_closed_when_the_fixed_lane_is_full() {
        let signals = CriticalOverflowSignals::new();
        for id in 0..=CRITICAL_OVERFLOW_SLOTS {
            signals.signal_owner(CriticalOverflow {
                session_id: SessionId(id as u64),
                generation: 1,
                action: OverflowAction::CancelSession,
            });
        }

        let batch = signals.take_owner().unwrap();
        assert!(batch.fail_closed);
        assert_eq!(
            batch.events.iter().flatten().count(),
            CRITICAL_OVERFLOW_SLOTS
        );
        assert!(signals.take_owner().is_none());
    }

    #[test]
    fn overflow_signal_contention_sets_sticky_fail_closed_state() {
        let signals = CriticalOverflowSignals::new();
        let _lock = signals.worker.events.lock().unwrap();
        signals.signal_worker(CriticalOverflow {
            session_id: SessionId(4),
            generation: 1,
            action: OverflowAction::CancelChallenge,
        });
        let batch = signals.take_worker().unwrap();
        assert!(batch.fail_closed);
        assert!(batch.events.iter().all(Option::is_none));
    }

    fn empty_grid() -> GridSnapshot {
        GridSnapshot {
            owner_content_revision: crate::TerminalContentRevision::new(
                NonZeroU64::new(1).unwrap(),
            ),
            size: TerminalSize { rows: 1, cols: 1 },
            cells: vec![Cell {
                grapheme: String::with_capacity(40),
                fg: Color::Default,
                bg: Color::Default,
                attrs: CellAttrs::empty(),
                width: 1,
            }],
            cursor: CursorState {
                row: 0,
                col: 0,
                visible: false,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        }
    }

    fn accepted(mailbox: &mut ApplicationMailbox) -> RequestId {
        let id = mailbox.accept(AppCommand::Bootstrap).unwrap();
        let (taken, _command) = mailbox
            .take_command()
            .expect("accepted commands are queued");
        assert_eq!(id, taken);
        id
    }

    fn credential_upsert(secret_intent: CredentialSecretIntent) -> AppCommand {
        AppCommand::Mutate {
            meta: MutationMeta {
                expected_revision: WorkspaceRevision(0),
            },
            operation: WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id: CredentialId::UNSAVED,
                    name: "Password credential".to_owned(),
                    kind: crate::CredentialKind::Password,
                    folder_id: None,
                    username: Some("operator".to_owned()),
                },
                secret_intent,
            },
        }
    }

    #[test]
    fn completion_credit_is_held_until_completion_is_consumed() {
        let mut mailbox = ApplicationMailbox::default();
        let ids: Vec<_> = (0..64).map(|_| accepted(&mut mailbox)).collect();
        assert_eq!(
            mailbox.accept(AppCommand::Bootstrap),
            Err(SubmitError::QueueFull)
        );
        mailbox
            .enqueue_completion(ids[0], Err(AppError::ResourceLimit))
            .unwrap();
        assert_eq!(
            mailbox.accept(AppCommand::Bootstrap),
            Err(SubmitError::QueueFull)
        );
        assert!(
            matches!(mailbox.try_recv(), Some(AppEvent::Completed { request_id, .. }) if request_id == ids[0])
        );
        assert_eq!(mailbox.accept(AppCommand::Bootstrap).unwrap().get(), 65);
    }

    #[test]
    fn service_stopping_completes_accepted_undispatched_work_from_reserved_credit() {
        let mut mailbox = ApplicationMailbox::default();
        let ids: Vec<_> = (0..MAX_ACCEPTED_REQUESTS)
            .map(|_| mailbox.accept(AppCommand::Bootstrap).unwrap())
            .collect();
        assert_eq!(mailbox.commands.len(), MAX_ACCEPTED_REQUESTS);

        for id in &ids {
            mailbox
                .enqueue_completion(*id, Err(AppError::ServiceStopping))
                .expect("every accepted request reserved its error completion");
        }
        assert!(mailbox.commands.is_empty());
        assert_eq!(mailbox.events.len(), MAX_ACCEPTED_REQUESTS);
        for id in ids {
            assert!(matches!(
                mailbox.try_recv(),
                Some(AppEvent::Completed {
                    request_id,
                    result: Err(AppError::ServiceStopping),
                }) if request_id == id
            ));
        }
        assert_eq!(mailbox.accept(AppCommand::Bootstrap).unwrap().get(), 65);
    }

    #[test]
    fn oversized_completion_falls_back_to_its_pre_reserved_resource_limit() {
        let mut mailbox = ApplicationMailbox::default();
        let id = accepted(&mut mailbox);
        mailbox.reserve_result(id, ResultClass::Standard).unwrap();
        let oversized = AppResult::Export(ExportDto {
            filename: String::new(),
            content_type: String::new(),
            bytes: Vec::with_capacity(ERROR_RESERVATION + 32),
        });
        mailbox.enqueue_completion(id, Ok(oversized)).unwrap();
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::ResourceLimit),
                ..
            })
        ));
    }

    #[test]
    fn credential_command_capacity_counts_only_replace_payloads() {
        let mut mailbox = ApplicationMailbox::default();
        let canonical = credential_upsert(CredentialSecretIntent {
            password: SecretChange::Replace(Secret::new(vec![b'p'; 32])),
            ssh_key: SecretChange::Clear,
            ssh_passphrase: SecretChange::Clear,
        });
        let canonical_bytes = canonical.capacity_bytes().unwrap();
        let accepted_id = mailbox.accept(canonical).expect("canonical password shape");
        assert_eq!(accepted_id.get(), 1);
        assert_eq!(
            mailbox.accepted[&accepted_id].command_bytes,
            canonical_bytes
        );
        assert!(canonical_bytes <= INGRESS_BYTES);

        let metadata = credential_upsert(CredentialSecretIntent {
            password: SecretChange::Keep,
            ssh_key: SecretChange::Clear,
            ssh_passphrase: SecretChange::Clear,
        });
        let metadata_bytes = metadata.capacity_bytes().unwrap();
        let metadata_id = mailbox
            .accept(metadata)
            .expect("metadata-only update has no secret capacity");
        assert_eq!(metadata_id.get(), 2);
        assert_eq!(mailbox.accepted[&metadata_id].command_bytes, metadata_bytes);
        assert!(metadata_bytes <= canonical_bytes);

        let excessive = credential_upsert(CredentialSecretIntent {
            password: SecretChange::Replace(Secret::new(vec![b'p'; 16])),
            ssh_key: SecretChange::Replace(Secret::new(vec![b'k'; 16])),
            ssh_passphrase: SecretChange::Replace(Secret::new(vec![b'x'; 16])),
        });
        assert_eq!(mailbox.accept(excessive), Err(SubmitError::ResourceLimit));
        assert_eq!(mailbox.accept(AppCommand::Bootstrap).unwrap().get(), 3);
    }

    #[test]
    fn request_ids_never_wrap_and_failed_acceptance_does_not_consume_one() {
        let mut mailbox = ApplicationMailbox::default();
        let too_large = AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename: String::new(),
            bytes: Secret::new(vec![0; INGRESS_BYTES]),
        };
        assert_eq!(mailbox.accept(too_large), Err(SubmitError::ResourceLimit));
        assert_eq!(mailbox.accept(AppCommand::Bootstrap).unwrap().get(), 1);
        let mut exhausted = ApplicationMailbox {
            next_request: NonZeroU64::new(u64::MAX),
            ..ApplicationMailbox::default()
        };
        assert_eq!(
            exhausted.accept(AppCommand::Bootstrap).unwrap().get(),
            u64::MAX
        );
        assert_eq!(
            exhausted.accept(AppCommand::Bootstrap),
            Err(SubmitError::RequestIdsExhausted)
        );
    }

    #[test]
    fn oversized_partial_reconciliation_report_falls_back_to_bounded_error() {
        let mut mailbox = ApplicationMailbox::default();
        let id = accepted(&mut mailbox);
        let affected: Box<[SecretRefId]> = vec![
            SecretRefId::Credential {
                id: CredentialId::new(1),
                purpose: CredentialPurpose::Password
            };
            33
        ]
        .into_boxed_slice();
        let error = AppError::PartialRequiresReconcile {
            metadata_committed: false,
            current_revision: WorkspaceRevision(1),
            affected,
            affected_total: 33,
            affected_truncated: true,
        };
        mailbox.enqueue_completion(id, Err(error)).unwrap();
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::ResourceLimit),
                ..
            })
        ));
    }

    #[test]
    fn failure_completion_is_always_reserved_and_notifications_respect_completion_slots() {
        let mut mailbox = ApplicationMailbox::default();
        let id = accepted(&mut mailbox);
        mailbox
            .enqueue_completion(id, Err(AppError::ResourceLimit))
            .unwrap();
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::ResourceLimit),
                ..
            })
        ));
        for _ in 0..(EVENT_CAPACITY - COMPLETION_RESERVATIONS) {
            mailbox
                .enqueue_notification(AppNotification::ControlChanged {
                    control: ApplicationControl::Available,
                })
                .unwrap();
        }
        assert_eq!(
            mailbox.enqueue_notification(AppNotification::ControlChanged {
                control: ApplicationControl::Available,
            }),
            Err(NotificationError::ResourceLimit)
        );
    }

    #[test]
    fn authority_errors_fit_the_fixed_completion_reservation() {
        for error in [
            AppError::NotController,
            AppError::StaleEpoch,
            AppError::StaleSession,
            AppError::PreviewExpired,
        ] {
            assert!(error_capacity(&error).unwrap() <= ERROR_RESERVATION);
        }
    }

    #[test]
    fn critical_overflow_uses_out_of_band_marker_before_normal_events() {
        let mut mailbox = ApplicationMailbox::default();
        mailbox
            .enqueue_notification(AppNotification::ControlChanged {
                control: ApplicationControl::Available,
            })
            .unwrap();
        mailbox.register_session_marker(SessionId(9)).unwrap();
        let marker = CriticalOverflow {
            session_id: SessionId(9),
            generation: 4,
            action: OverflowAction::ResyncSurface,
        };
        mailbox.latch_overflow(marker).unwrap();
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Notification(
                AppNotification::SurfaceResyncRequired {
                    session_id: SessionId(9),
                    session_generation: 4
                }
            ))
        ));
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Notification(AppNotification::ControlChanged {
                control: ApplicationControl::Available,
            }))
        ));
    }

    #[test]
    fn marker_registry_is_bounded_and_critical_overflow_is_typed_and_visible() {
        let mut mailbox = ApplicationMailbox::default();
        for raw in 0..8 {
            mailbox.register_session_marker(SessionId(raw)).unwrap();
        }
        assert_eq!(
            mailbox.register_session_marker(SessionId(8)),
            Err(SubmitError::ResourceLimit)
        );
        for _ in 0..64 {
            mailbox
                .enqueue_notification(AppNotification::SessionChanged {
                    session_id: SessionId(0),
                    session_generation: 3,
                    status: ApplicationSessionStatus::Connected,
                })
                .unwrap();
        }
        assert!(matches!(
            mailbox.enqueue_notification(AppNotification::SessionChanged {
                session_id: SessionId(0),
                session_generation: 3,
                status: ApplicationSessionStatus::Disconnected
            }),
            Err(NotificationError::CriticalOverflow(CriticalOverflow {
                action: OverflowAction::CancelSession,
                ..
            }))
        ));
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Notification(AppNotification::SessionFailed {
                reason: SessionFailureKind::ResourceLimit,
                ..
            }))
        ));
    }

    #[test]
    fn newer_generation_replaces_stale_overflow_marker() {
        let mut mailbox = ApplicationMailbox::default();
        mailbox.register_session_marker(SessionId(3)).unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                session_id: SessionId(3),
                generation: 1,
                action: OverflowAction::CancelSession,
            })
            .unwrap();
        mailbox
            .latch_overflow(CriticalOverflow {
                session_id: SessionId(3),
                generation: 2,
                action: OverflowAction::ResyncSurface,
            })
            .unwrap();
        assert!(matches!(
            mailbox.try_recv(),
            Some(AppEvent::Notification(
                AppNotification::SurfaceResyncRequired {
                    session_id: SessionId(3),
                    session_generation: 2,
                }
            ))
        ));
    }

    #[test]
    fn unregister_retires_pending_markers_until_visible_failure_is_consumed() {
        let mut mailbox = ApplicationMailbox::default();
        for raw in 0..8 {
            let session_id = SessionId(raw);
            mailbox.register_session_marker(session_id).unwrap();
            mailbox
                .latch_overflow(CriticalOverflow {
                    session_id,
                    generation: raw + 10,
                    action: OverflowAction::CancelChallenge,
                })
                .unwrap();
            mailbox.unregister_session_marker(session_id);
            assert_eq!(
                mailbox.register_session_marker(session_id),
                Err(SubmitError::ResourceLimit)
            );
        }
        for raw in 0..8 {
            assert!(matches!(
                mailbox.try_recv(),
                Some(AppEvent::Notification(AppNotification::SessionFailed {
                    session_id: SessionId(id),
                    session_generation,
                    reason: SessionFailureKind::Cancelled,
                })) if id == raw && session_generation == raw + 10
            ));
        }
        assert!(mailbox.try_recv().is_none());
        for raw in 0..8 {
            mailbox.register_session_marker(SessionId(raw)).unwrap();
        }
    }

    #[test]
    fn nested_grid_capacities_are_available_for_recursive_accounting() {
        let grid = Arc::new(empty_grid());
        assert!(grid.cells.capacity() >= 1);
        assert!(grid.cells[0].grapheme.capacity() >= 40);
        assert!(Arc::ptr_eq(&grid, &grid.clone()));
    }

    #[test]
    fn aliased_surface_allocations_are_counted_once_until_last_mailbox_reference() {
        let mut mailbox = ApplicationMailbox::default();
        let grid = Arc::new(empty_grid());
        let surface = |surface| AppNotification::TerminalSurface {
            session_id: SessionId(1),
            session_generation: 2,
            surface,
        };
        mailbox.enqueue_notification(surface(grid.clone())).unwrap();
        let once = mailbox.notification_bytes();
        mailbox
            .enqueue_notification(AppNotification::TerminalSurface {
                session_id: SessionId(2),
                session_generation: 2,
                surface: grid,
            })
            .unwrap();
        assert_eq!(
            mailbox.notification_bytes(),
            once + size_of::<AppNotification>()
        );
        let _ = mailbox.try_recv();
        assert!(mailbox.notification_bytes() > 0);
        let _ = mailbox.try_recv();
        assert_eq!(mailbox.notification_bytes(), NOTIFICATION_FIXED_BYTES);
    }

    #[test]
    fn surface_updates_replace_the_undelivered_value_for_the_same_generation() {
        let mut mailbox = ApplicationMailbox::default();
        let first = Arc::new(empty_grid());
        let second = Arc::new(empty_grid());
        mailbox
            .enqueue_notification(AppNotification::TerminalSurface {
                session_id: SessionId(4),
                session_generation: 8,
                surface: first,
            })
            .unwrap();
        mailbox
            .enqueue_notification(AppNotification::TerminalSurface {
                session_id: SessionId(4),
                session_generation: 8,
                surface: second.clone(),
            })
            .unwrap();
        assert_eq!(mailbox.queued_event_count(), 1);
        assert!(
            matches!(mailbox.try_recv(), Some(AppEvent::Notification(AppNotification::TerminalSurface { surface, .. })) if Arc::ptr_eq(&surface, &second))
        );
    }

    #[test]
    fn command_capacity_recurses_through_settings_auth_and_secret_spare_capacity() {
        let host = String::with_capacity(72);
        let host_bytes = host.capacity();
        let username = String::with_capacity(33);
        let username_bytes = username.capacity();
        let mut startup_command = String::with_capacity(128);
        startup_command.push_str("tmux attach");
        let startup_bytes = startup_command.capacity();
        let name = String::with_capacity(41);
        let name_bytes = name.capacity();
        let key_ref = CredentialRef::new(CredentialId::new(5), CredentialPurpose::SshKey);
        let ref_bytes = key_ref.allocated_bytes();
        let value = Connection::new(
            ConnectionId::UNSAVED,
            None,
            name,
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(
                crate::SshSettings::new(
                    host,
                    22,
                    username,
                    crate::SshAuthMethod::PublicKey { key_ref },
                )
                .with_keepalive_secs(Some(60))
                .with_startup_command(Some(startup_command)),
            ),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let secret = Secret::new(Vec::with_capacity(91));
        let secret_bytes = secret.allocated_bytes();
        let command = AppCommand::Mutate {
            meta: MutationMeta {
                expected_revision: WorkspaceRevision(0),
            },
            operation: WorkspaceMutation::UpsertConnection {
                value,
                secret_intent: InlineSecretIntent::Replace(secret),
                local_settings_intent: LocalSettingsIntent::Replace,
            },
        };
        let expected = size_of::<AppCommand>()
            + name_bytes
            + host_bytes
            + username_bytes
            + startup_bytes
            + ref_bytes
            + secret_bytes;
        assert_eq!(command_capacity(&command).unwrap(), expected);
    }

    #[test]
    fn rdp_settings_capacity_counts_host_domain_and_username_once_each() {
        let host = String::with_capacity(71);
        let host_bytes = host.capacity();
        let domain = String::with_capacity(29);
        let domain_bytes = domain.capacity();
        let username = String::with_capacity(37);
        let username_bytes = username.capacity();
        let name = String::with_capacity(43);
        let name_bytes = name.capacity();
        let connection = Connection::new(
            ConnectionId::UNSAVED,
            None,
            name,
            ConnectionKind::Rdp,
            ConnectionSettings::Rdp(crate::RdpSettings {
                host,
                port: 3389,
                domain: Some(domain),
                username: Some(username),
                width: 1280,
                height: 720,
                color_depth: 32,
            }),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let command = AppCommand::Mutate {
            meta: MutationMeta {
                expected_revision: WorkspaceRevision(0),
            },
            operation: WorkspaceMutation::UpsertConnection {
                value: connection,
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Replace,
            },
        };
        assert_eq!(
            command_capacity(&command).unwrap(),
            size_of::<AppCommand>() + name_bytes + host_bytes + domain_bytes + username_bytes
        );
    }

    #[test]
    fn session_clipboard_paths_and_interactive_secret_vectors_are_recursive() {
        let mut path = std::path::PathBuf::with_capacity(128);
        path.push("x");
        let path_bytes = path.capacity();
        let mut paths = Vec::with_capacity(4);
        paths.push(path);
        let path_vec_bytes = paths.capacity() * size_of::<std::path::PathBuf>();
        let command = AppCommand::SessionInput {
            session_id: SessionId(1),
            session_generation: 2,
            input: SessionInput::RdpClipboard(crate::RdpClipboardCommand::PublishLocal {
                revision: crate::LocalClipboardRevision(1),
                snapshot: crate::ClipboardSnapshot::Files(paths),
            }),
        };
        assert_eq!(
            command_capacity(&command).unwrap(),
            size_of::<AppCommand>() + path_bytes + path_vec_bytes
        );

        let mut secret_bytes = vec![0; 8];
        secret_bytes.reserve(96);
        let secret_capacity = secret_bytes.capacity();
        let mut secrets = Vec::with_capacity(3);
        secrets.push(Secret::new(secret_bytes));
        let vector_capacity = secrets.capacity() * size_of::<Secret>();
        let challenge = AppCommand::RespondChallenge {
            session_id: SessionId(1),
            session_generation: 2,
            challenge_id: ChallengeId(7),
            response: ChallengeResponse::KeyboardInteractive(secrets),
        };
        assert_eq!(
            command_capacity(&challenge).unwrap(),
            size_of::<AppCommand>() + vector_capacity + secret_capacity
        );
    }

    #[test]
    fn failed_large_result_reservation_still_has_resource_limit_completion() {
        let mut mailbox = ApplicationMailbox::default();
        let first = accepted(&mut mailbox);
        let second = accepted(&mut mailbox);
        mailbox
            .reserve_result(first, ResultClass::Workspace)
            .unwrap();
        assert_eq!(
            mailbox.reserve_result(second, ResultClass::Workspace),
            Err(SubmitError::ResourceLimit)
        );
        mailbox
            .enqueue_completion(second, Err(AppError::ResourceLimit))
            .unwrap();
        assert!(
            matches!(mailbox.try_recv(), Some(AppEvent::Completed { request_id, result: Err(AppError::ResourceLimit) }) if request_id == second)
        );
    }

    #[test]
    fn only_one_import_preview_can_be_accepted_at_once() {
        let mut mailbox = ApplicationMailbox::default();
        let import = || AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename: String::new(),
            bytes: Secret::new(Vec::new()),
        };
        let first = mailbox.accept(import()).unwrap();
        assert_eq!(mailbox.accept(import()), Err(SubmitError::ResourceLimit));
        let _ = mailbox.take_command().unwrap();
        mailbox
            .reserve_result(first, ResultClass::ImportPreview)
            .unwrap();
        mailbox
            .enqueue_completion(
                first,
                Ok(AppResult::ImportPreview(ImportPreviewDto {
                    preview_id: PreviewId(1),
                    revision: 0,
                    format: ImportFormat::ConManJson,
                    profile_counts: ImportCounts {
                        connections: 0,
                        groups: 0,
                        credentials: 0,
                        credential_folders: 0,
                    },
                    warnings: Vec::new(),
                    contains_secrets: false,
                })),
            )
            .unwrap();
        let _ = mailbox.try_recv();
        assert_eq!(mailbox.accept(import()).unwrap().get(), 2);
    }

    #[test]
    fn import_preview_capacity_counts_zeroizing_secret_allocation() {
        let mut filename = String::with_capacity(80);
        filename.push_str("workspace.json");
        let mut payload = Vec::with_capacity(4096);
        payload.extend_from_slice(b"import-secret-marker");
        let payload_capacity = payload.capacity();
        let filename_capacity = filename.capacity();
        let command = AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename,
            bytes: Secret::new(payload),
        };
        assert_eq!(
            command.capacity_bytes().unwrap(),
            size_of::<AppCommand>() + filename_capacity + payload_capacity
        );
        let debug = format!("{command:?}");
        assert!(!debug.contains("import-secret-marker"));
        assert!(debug.contains("payload omitted"));
    }

    #[test]
    fn import_preview_rejects_payload_over_limit_before_acceptance() {
        let command = AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename: String::new(),
            bytes: Secret::new(vec![0; 16 * 1024 * 1024 + 1]),
        };
        assert_eq!(command.capacity_bytes(), Err(SubmitError::ResourceLimit));
        let mut mailbox = ApplicationMailbox::default();
        assert_eq!(mailbox.accept(command), Err(SubmitError::ResourceLimit));
        assert_eq!(mailbox.accept(AppCommand::Bootstrap).unwrap().get(), 1);
    }

    #[test]
    fn result_capacity_uses_vector_capacity_and_nested_payload_capacity() {
        let mut bytes = vec![0; 4096];
        bytes.reserve(4096);
        let bytes_cap = bytes.capacity();
        let name = String::with_capacity(80);
        let name_cap = name.capacity();
        let content_type = String::with_capacity(48);
        let content_type_cap = content_type.capacity();
        let result = AppResult::Export(ExportDto {
            filename: name,
            content_type,
            bytes,
        });
        assert_eq!(
            result_capacity(&result).unwrap(),
            size_of::<AppEvent>() + bytes_cap + name_cap + content_type_cap
        );
    }

    #[test]
    fn result_capacity_accounts_the_boxed_recovery_reference_allocation() {
        let result = AppResult::Workspace(WorkspaceDto {
            revision: WorkspaceRevision(2),
            recovery_required: vec![SecretRefId::Credential {
                id: CredentialId::new(7),
                purpose: CredentialPurpose::Password,
            }]
            .into_boxed_slice(),
            connections: Vec::new(),
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
        });
        assert_eq!(
            result_capacity(&result).unwrap(),
            size_of::<AppEvent>() + size_of::<SecretRefId>()
        );
    }

    #[test]
    fn secret_accessor_reports_capacity_not_length() {
        let secret = Secret::new(Vec::with_capacity(64));
        assert!(secret.allocated_bytes() >= 64);
    }

    #[test]
    fn quick_connect_auth_redacts_password_and_target_pairing_is_closed() {
        let auth = QuickConnectAuth::SshPassword(Secret::from_string("never-log-this".into()));
        let debug = format!("{auth:?}");
        assert!(!debug.contains("never-log-this"));
        assert!(debug.contains("REDACTED"));
        let ssh = QuickConnectSettings::Ssh {
            host: "host.invalid".into(),
            port: 22,
            username: "user".into(),
        };
        assert!(ssh.matches_auth(&auth));
        assert!(
            !QuickConnectSettings::Rdp {
                host: "host.invalid".into(),
                port: 3389,
                username: "user".into(),
                domain: None,
                width: 1280,
                height: 720,
                color_depth: 32,
            }
            .matches_auth(&auth)
        );
    }

    #[test]
    fn dispatch_cancellation_before_gate_skips_provider_callback() {
        let authority = OpenSessionDispatchAuthority::new();
        let ticket = authority.take_ticket().unwrap();
        assert_eq!(
            ticket.request_cancel(OpenSessionCancelReason::LeaseAdvanced),
            OpenSessionCancelStatus::PendingBeforeProviderHandoff
        );
        assert_eq!(
            ticket.state(),
            OpenSessionDispatchState::CancellationPendingBeforeProviderHandoff
        );
        let mut called = false;
        assert_eq!(
            authority.with_authorized_provider_handoff(&mut || called = true),
            Err(OpenSessionHandoffDenied::Cancelled)
        );
        assert!(!called);
        assert_eq!(
            ticket.request_cancel(OpenSessionCancelReason::LeaseAdvanced),
            OpenSessionCancelStatus::CancelledBeforeProviderHandoff
        );
    }

    #[test]
    fn dispatch_cancellation_after_gate_is_nonblocking_and_latches_opening() {
        let authority = OpenSessionDispatchAuthority::new();
        let ticket = authority.take_ticket().unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut provider = || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            };
            let result = authority.with_authorized_provider_handoff(&mut provider);
            (result, authority)
        });
        entered_rx.recv().unwrap();
        assert_eq!(
            ticket.request_cancel(OpenSessionCancelReason::ControlTransferred),
            OpenSessionCancelStatus::PendingProviderHandoff
        );
        assert_eq!(
            ticket.state(),
            OpenSessionDispatchState::ProviderHandoffCancellationPending
        );
        release_tx.send(()).unwrap();
        let (result, authority) = worker.join().unwrap();
        assert!(result.is_ok());
        assert_eq!(
            ticket.request_cancel(OpenSessionCancelReason::ControlTransferred),
            OpenSessionCancelStatus::PendingOpenResult
        );
        authority.mark_opening_cancellation_latched();
        assert_eq!(
            ticket.state(),
            OpenSessionDispatchState::OpeningCancellationLatched
        );
        authority.mark_retiring();
        assert_eq!(
            ticket.request_cancel(OpenSessionCancelReason::ControlTransferred),
            OpenSessionCancelStatus::Retiring
        );
    }

    #[test]
    fn auth_revocation_handle_is_send_sync_and_uses_the_provider_gate() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OpenSessionRevocationHandle>();

        let authority = OpenSessionDispatchAuthority::new();
        let revocation = authority.revocation_handle();
        let ticket = authority.take_ticket().unwrap();
        let mut status = None;
        let mut provider = || {
            // This would deadlock if the gate mutex were held across the callback.
            status = Some(revocation.request_cancel(OpenSessionCancelReason::AuthorityLost));
        };
        assert!(
            authority
                .with_authorized_provider_handoff(&mut provider)
                .is_ok()
        );
        assert_eq!(
            status,
            Some(OpenSessionCancelStatus::PendingProviderHandoff)
        );
        assert_eq!(
            authority.complete(),
            OpenSessionCompletionDisposition::CancelledAfterProviderHandoff {
                reason: OpenSessionCancelReason::AuthorityLost,
            }
        );
        authority.mark_opening_cancellation_latched();
        authority.mark_retiring();
        assert_eq!(ticket.state(), OpenSessionDispatchState::Retiring);
        assert_eq!(
            format!("{revocation:?}"),
            "OpenSessionRevocationHandle([OPAQUE])"
        );
    }

    #[test]
    fn auth_revocation_racing_provider_handoff_has_one_gate_winner() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        for _ in 0..32 {
            let authority = Arc::new(OpenSessionDispatchAuthority::new());
            let revocation = authority.revocation_handle();
            let barrier = Arc::new(Barrier::new(2));
            let callback_count = Arc::new(AtomicUsize::new(0));

            let cancel_barrier = Arc::clone(&barrier);
            let cancel_thread = std::thread::spawn(move || {
                cancel_barrier.wait();
                revocation.request_cancel(OpenSessionCancelReason::AuthorityLost)
            });

            let dispatch_barrier = Arc::clone(&barrier);
            let dispatch_count = Arc::clone(&callback_count);
            let dispatch_authority = Arc::clone(&authority);
            let dispatch_thread = std::thread::spawn(move || {
                dispatch_barrier.wait();
                let mut callback = || {
                    dispatch_count.fetch_add(1, Ordering::Relaxed);
                };
                let handoff = dispatch_authority
                    .with_authorized_provider_handoff(&mut callback)
                    .is_ok();
                let disposition = dispatch_authority.complete();
                (handoff, disposition)
            });

            let cancel_status = cancel_thread.join().unwrap();
            let (handoff, disposition) = dispatch_thread.join().unwrap();
            assert_eq!(
                callback_count.load(Ordering::Relaxed),
                if handoff { 1 } else { 0 }
            );
            match (handoff, disposition, cancel_status) {
                (
                    false,
                    OpenSessionCompletionDisposition::CancelledBeforeProviderHandoff {
                        reason: OpenSessionCancelReason::AuthorityLost,
                    },
                    OpenSessionCancelStatus::PendingBeforeProviderHandoff
                    | OpenSessionCancelStatus::CancelledBeforeProviderHandoff,
                ) => {}
                (
                    true,
                    OpenSessionCompletionDisposition::CancelledAfterProviderHandoff {
                        reason: OpenSessionCancelReason::AuthorityLost,
                    },
                    OpenSessionCancelStatus::PendingProviderHandoff
                    | OpenSessionCancelStatus::PendingOpenResult,
                ) => {}
                (
                    true,
                    OpenSessionCompletionDisposition::Completed {
                        provider_handoff_started: true,
                    },
                    OpenSessionCancelStatus::Completed,
                ) => {}
                outcome => panic!("invalid auth-revocation/handoff race outcome: {outcome:?}"),
            }
        }
    }

    #[test]
    fn auth_revocation_racing_completion_is_atomic() {
        use std::sync::{Arc, Barrier};

        for _ in 0..32 {
            let authority = Arc::new(OpenSessionDispatchAuthority::new());
            let revocation = authority.revocation_handle();
            let mut callback = || {};
            assert!(
                authority
                    .with_authorized_provider_handoff(&mut callback)
                    .is_ok()
            );
            let barrier = Arc::new(Barrier::new(2));

            let cancel_barrier = Arc::clone(&barrier);
            let cancel_thread = std::thread::spawn(move || {
                cancel_barrier.wait();
                revocation.request_cancel(OpenSessionCancelReason::AuthorityLost)
            });
            let complete_barrier = Arc::clone(&barrier);
            let complete_authority = Arc::clone(&authority);
            let complete_thread = std::thread::spawn(move || {
                complete_barrier.wait();
                complete_authority.complete()
            });

            match (
                cancel_thread.join().unwrap(),
                complete_thread.join().unwrap(),
            ) {
                (
                    OpenSessionCancelStatus::PendingOpenResult,
                    OpenSessionCompletionDisposition::CancelledAfterProviderHandoff {
                        reason: OpenSessionCancelReason::AuthorityLost,
                    },
                ) => {}
                (
                    OpenSessionCancelStatus::Completed,
                    OpenSessionCompletionDisposition::Completed {
                        provider_handoff_started: true,
                    },
                ) => {}
                outcome => panic!("invalid auth-revocation/completion race outcome: {outcome:?}"),
            }
        }
    }
}
