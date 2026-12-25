//! `cm-core` — the hexagonal core of ConMan.
//!
//! Holds the domain entities (connections, groups, credentials, credential
//! folders, connection kinds, settings, credential references), their value
//! objects (`CredentialRef`, `Secret`), the typed error enums, and the **port
//! traits** that adapters implement. Pure logic only: no I/O, no protocol or
//! storage libraries. Every other crate depends inward on this one.
//!
//! A saved connection profile *is* a [`Connection`]; there is no separate
//! `Profile` type. IDs are `i64` newtypes matching the SQLite rowid model; a
//! not-yet-persisted record is modelled with the sentinel value
//! [`ConnectionId::UNSAVED`] / [`GroupId::UNSAVED`] / [`CredentialId::UNSAVED`]
//! / [`CredentialFolderId::UNSAVED`] (`== 0`).

mod app_settings;
pub mod application;
mod connection;
mod credential;
mod error;
mod ids;
mod keymap;
mod kind;
pub mod latest;
pub mod pane;
mod ports;
pub mod rdp;
pub mod session;
pub mod session_ports;
mod settings;
pub mod ssh;
pub mod stream_budget;
pub mod terminal;

pub use app_settings::{
    ALL_SETTING_KEYS, AccentColor, AppSettings, AppState, AppStateService, AutomationSettings,
    DEFAULT_SCROLLBACK_LIMIT, DEFAULT_TERMINAL_FONT_FAMILY, Density, LoadedAppSettings,
    MAX_FONT_SIZE, MAX_LAYOUT_DEPTH, MAX_LAYOUT_PANES, MAX_LAYOUT_SPLIT_RATIO, MAX_NAMED_LAYOUTS,
    MAX_SCROLLBACK_LIMIT, MAX_SESSION_TABS, MIN_FONT_SIZE, MIN_LAYOUT_SPLIT_RATIO,
    NAMED_LAYOUT_NAME_MAX_CHARS, NAMED_LAYOUT_NAME_MIN_CHARS, NamedLayout, PaneTreeSnapshot,
    RendererBackend, STATE_ACTIVE_PANEL, STATE_FIRST_RUN_SEEDED, STATE_NAMED_LAYOUTS,
    STATE_RENDERER_PROBE_CACHE, STATE_SESSION_TABS, STATE_SESSION_TABS_V2, STATE_SIDE_PANEL_WIDTH,
    STATE_SIDEBAR_COLLAPSED, ScopeSet, SessionTabEntry, SessionTabSnapshot, SessionTabSnapshotV2,
    SettingKey, SettingWarning, SettingsService, SplitDir, StartupBehavior, TabLayoutSnapshot,
    TerminalTheme, ThemeMode, UpdateChannel, validate_layout_name,
};
pub use connection::{
    ColorLabel, Connection, CredentialSource, Group, ResolvedAuth, effective_color,
    effective_group_color, resolve_connection_auth, resolve_effective_credential,
};
pub use credential::{
    Credential, CredentialFolder, CredentialKind, CredentialPurpose, CredentialRef, Secret,
};
pub use error::{AppConfigError, CredentialError, DomainError, LayoutError, RepositoryError};
pub use ids::{ConnectionId, CredentialFolderId, CredentialId, GroupId};
pub use keymap::{
    KeyChord, KeyToken, Keymap, KeymapConflict, KeymapWarning, ModifierFlags, ShortcutId,
    ShortcutScope, ShortcutValidationError, TokenParseError, UNBOUND_VALUE, format_config_conflict,
    validate_safe_chord,
};
pub use kind::ConnectionKind;
pub use pane::{
    FocusDir, MAX_PANES, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, PaneDivider, PaneGroup, PaneGroupShape,
    PaneLayout, PaneRect, PaneShapeNode, Side,
};
pub use ports::{AppConfigStore, AppStateRepository, ConnectionRepository, CredentialStore};
pub use session::{
    AdmissionResult, ClipboardPublishResult, ClipboardSnapshot, ExitStatus, FailedSession,
    FrameUpdate, LocalClipboardRevision, RdpClipboardCommand, RdpClipboardEvent, RdpCursor,
    RdpInputEvent, RdpMouseButton, RemoteClipboardContent, RemoteClipboardRevision, Session,
    SessionCancelHandle, SessionCommand, SessionCommandKind, SessionEndpointId, SessionInput,
    SessionKind, SessionStatus, Surface,
};
pub use session_ports::{
    AuthorizedDestination, DestinationError, MAX_APPROVED_DESTINATION_ADDRESSES,
    SessionDestinationAuthorizer, SessionNetworkTarget, SessionProvider, SessionSetupError,
    TerminalOptions,
};
pub use settings::{
    ConnectionSettings, LocalSettings, RdpSettings, SshAuthMethod, SshSettings, TelnetSettings,
};
pub use stream_budget::{
    BROWSER_STREAM_PATH_BUDGET_BYTES, NATIVE_GATEWAY_STREAM_PATH_BUDGET_BYTES, StagedArc,
    StagingCredit, StagingReservation, StreamStagingBudget, StreamStagingBudgetError,
};
pub use terminal::{
    BufferCellRef, BufferRowAccessError, BufferRowVisit, BufferVisitStop, Cell, CellAttrs, Color,
    CursorShape, CursorState, GridSnapshot, Key, KeyEvent, KeyModifiers, MouseAction, MouseButton,
    MouseEvent, RetainedBufferInfo, RetainedBufferInfoError, RevisionExhausted,
    TerminalBufferExportReply, TerminalCellWidth, TerminalContentRevision, TerminalEngine,
    TerminalFeedOutcome, TerminalResizeOutcome, TerminalSearchCursor, TerminalSearchDirection,
    TerminalSearchId, TerminalSearchMatch, TerminalSearchOperation, TerminalSearchOutcome,
    TerminalSearchReply, TerminalSize, UnsupportedCellReason,
};

pub use application::{
    AppCommand, AppError, AppEvent, AppNotification, AppResult, Application, ApplicationMailbox,
    ApplicationSessionStatus, BootstrapDto, CRITICAL_OVERFLOW_SLOTS, Capability, ChallengeId,
    ChallengeKind, ChallengeResponse, CredentialSecretIntent, CriticalOverflow,
    CriticalOverflowSignals, EffectiveLimits, GatewayPreferences, ImportCounts, ImportFormat,
    ImportPreviewDto, ImportStatsDto, ImportWarningCode, ImportWarningDto, InlineSecretIntent,
    MAX_CHALLENGE_TTL_MS, MAX_WORKSPACE_RECORDS, MAX_WORKSPACE_RECOVERY_REFS,
    MAX_WORKSPACE_ROW_DECODE_BYTES, MutationMeta, MutationOutcome, MutationResult,
    NotificationError, OverflowAction, OverflowSignalBatch, PreviewId, RequestId, ResultClass,
    RowDecodePermit, SecretChange, SecretRefId, SessionDto, SessionFailureKind, SessionId,
    SessionTarget, SubmitError, UnknownOutcomeReason, WorkspaceDto, WorkspaceMutation,
    WorkspaceRecordCounts, WorkspaceResultOverhead, WorkspaceRevision, WorkspaceSnapshotBuilder,
};
