//! Session lifecycle port types.
//!
//! Moved here from `cm-session/src/session.rs` so the [`SessionProvider`]
//! port (`cm_core::session_ports`) can return a value `cm-ui` uses
//! polymorphically without depending on the concrete `cm-session` adapter
//! crate.
//!
//! `cm-session`'s `RdpSession`/`LocalTerminalSession`/`SshTerminalSession`
//! all implement [`Session`]; `cm-session::session` re-exports everything in
//! this module so existing `use crate::session::{...}` imports there keep
//! resolving unchanged. The `TerminalSession` trait (the older, terminal-only
//! trait predating the unified `Session`) is *not* moved — it is
//! `cm-session`-internal only (never named by `cm-ui`).
//!
//! [`SessionProvider`]: crate::session_ports::SessionProvider

use std::fmt;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use std::path::PathBuf;

use crate::StagedArc;
use crate::latest::LatestReceiver;
use crate::terminal::{
    GridSnapshot, KeyEvent, MouseEvent, TerminalBufferExportReply, TerminalSearchOperation,
    TerminalSearchReply,
};

// Shared types

/// The exit status of a session's process (local shell child / remote shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    pub success: bool,
    pub code: u32,
}

/// Lifecycle state of a session.
///
/// Local sessions start `Connected` (the shell is spawned synchronously); SSH
/// and RDP sessions start `Connecting` and transition to `Connected` or
/// `Failed(reason)` as the async handshake/auth completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStatus {
    /// Establishing the transport (connect/handshake/auth in progress).
    Connecting,
    /// The session is live.
    Connected,
    /// The transport closed without a reported process exit.
    Disconnected,
    /// The remote/local shell process exited.
    Exited(ExitStatus),
    /// A bounded terminal resource was exhausted, so complete surfaces can
    /// no longer be produced.
    ResourceLimit,
    /// Setup failed; the string is a user-facing reason (never contains secrets).
    Failed(String),
}

struct SessionCancelState {
    cancelled: std::sync::atomic::AtomicBool,
    signal: Box<dyn Fn() + Send + Sync + 'static>,
}

/// Immutable signal-only cancellation handle owned by a concrete session
/// provider. Calling it is idempotent and nonblocking. Provider-specific
/// synchronous callback rendezvous may need to be closed by the owning actor
/// before this signal can wake the driver. The handle does not join worker
/// threads; [`Session::shutdown`] performs explicit teardown after the actor
/// has closed any such rendezvous and signalled cancellation.
#[derive(Clone)]
pub struct SessionCancelHandle(Arc<SessionCancelState>);

impl SessionCancelHandle {
    /// Build a handle around a provider's existing nonblocking stop signals.
    #[must_use]
    pub fn new(signal: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(SessionCancelState {
            cancelled: std::sync::atomic::AtomicBool::new(false),
            signal: Box::new(signal),
        }))
    }

    /// Request cancellation once without waiting for provider threads to exit.
    pub fn cancel(&self) {
        if !self
            .0
            .cancelled
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            (self.0.signal)();
        }
    }

    /// Whether cancellation has already been signalled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl std::fmt::Debug for SessionCancelHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionCancelHandle")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod cancel_handle_tests {
    use super::SessionCancelHandle;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn cloned_stop_signal_is_idempotent_and_does_not_expose_callback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signal_calls = Arc::clone(&calls);
        let handle = SessionCancelHandle::new(move || {
            signal_calls.fetch_add(1, Ordering::SeqCst);
        });
        let clone = handle.clone();
        assert!(!handle.is_cancelled());
        handle.cancel();
        clone.cancel();
        assert!(handle.is_cancelled());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!format!("{handle:?}").contains("callback"));
    }
}

// Neutral RDP input types live here so SessionInput can
// reference them without a circular dep rdp→session→rdp; — moved again,
// cm-session → cm-core, so the SessionProvider port can return a Session
// trait object without cm-core depending on cm-session).

/// Mouse button identifier for [`RdpInputEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpMouseButton {
    Left,
    Middle,
    Right,
    /// Typically Browser Back.
    X1,
    /// Typically Browser Forward.
    X2,
}

/// Transport-neutral RDP input event.
///
/// Used by [`SessionInput::Rdp`] to send keyboard, mouse, and scroll events to
/// an RDP session via [`Session::send_input`]. The driver converts these to
/// `FastPathInputEvent`s inside `cm-session::rdp` using `ironrdp-input`.
#[derive(Debug, Clone)]
pub enum RdpInputEvent {
    /// Keyboard scancode key-press.
    KeyDown {
        /// PS/2 scancode (0x00–0xFF).
        scancode: u8,
        /// True for extended keys (e.g. right-Ctrl, cursor keys, numpad-/).
        extended: bool,
    },
    /// Keyboard scancode key-release.
    KeyUp { scancode: u8, extended: bool },
    /// Mouse cursor moved to absolute position.
    MouseMove { x: u16, y: u16 },
    /// Mouse button pressed.
    MouseDown {
        button: RdpMouseButton,
        x: u16,
        y: u16,
    },
    /// Mouse button released.
    MouseUp {
        button: RdpMouseButton,
        x: u16,
        y: u16,
    },
    /// Mouse wheel rotation.
    Scroll {
        /// Positive = scroll up / away from user; negative = scroll down.
        delta: i16,
        /// True for vertical scroll (the common case), false for horizontal.
        vertical: bool,
        x: u16,
        y: u16,
    },
}

// Transport-neutral session input

/// Transport-neutral input event sent to any session via [`Session::send_input`].
///
/// Session implementations validate input variants against the resolved
/// session kind. Unsupported variants are rejected by [`Session::try_admit`]
/// instead of being silently ignored.
#[derive(Clone)]
pub enum SessionInput {
    /// Terminal key event.
    Key(KeyEvent),
    /// Terminal mouse event.
    Mouse(MouseEvent),
    /// Paste raw bytes into the terminal (e.g. clipboard paste via bracketed-paste).
    Paste(Vec<u8>),
    /// set the terminal viewport's scroll offset (lines above the live
    /// tail; `0` = tail/follow). Terminal sessions only — RDP ignores it.
    Scroll(u32),
    /// RDP input events (keyboard / mouse / scroll).
    Rdp(Vec<RdpInputEvent>),
    /// Drive the RDP clipboard channel independently from keyboard input.
    RdpClipboard(RdpClipboardCommand),
}
impl fmt::Debug for SessionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Paste(_) => f.debug_tuple("Paste").field(&"[REDACTED]").finish(),
            Self::RdpClipboard(command) => f.debug_tuple("RdpClipboard").field(command).finish(),
            Self::Key(value) => f.debug_tuple("Key").field(value).finish(),
            Self::Mouse(value) => f.debug_tuple("Mouse").field(value).finish(),
            Self::Scroll(value) => f.debug_tuple("Scroll").field(value).finish(),
            Self::Rdp(value) => f.debug_tuple("Rdp").field(value).finish(),
        }
    }
}

/// One ordered operation admitted to a live session.
#[derive(Debug, Clone)]
pub enum SessionCommand {
    Input(SessionInput),
    ResizeCells {
        cols: u16,
        rows: u16,
    },
    ResizePixels {
        width: u32,
        height: u32,
    },
    /// Ask a terminal session to publish a fresh complete surface snapshot.
    RefreshSurface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCommandKind {
    Input,
    ResizeCells,
    ResizePixels,
    RefreshSurface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Terminal,
    Rdp,
    Failed,
}

impl SessionInput {
    /// Actual owned payload capacity, excluding the enum envelope.
    #[must_use]
    pub fn payload_capacity(&self) -> Option<usize> {
        let mut total = 0usize;
        let add = |total: &mut usize, bytes: usize| -> Option<()> {
            *total = total.checked_add(bytes)?;
            Some(())
        };
        match self {
            Self::Paste(bytes) => add(&mut total, bytes.capacity())?,
            Self::Rdp(events) => add(
                &mut total,
                events
                    .capacity()
                    .checked_mul(std::mem::size_of::<RdpInputEvent>())?,
            )?,
            Self::RdpClipboard(RdpClipboardCommand::PublishLocal { snapshot, .. }) => {
                match snapshot {
                    ClipboardSnapshot::Empty => {}
                    ClipboardSnapshot::Text(text) => add(&mut total, text.capacity())?,
                    ClipboardSnapshot::Files(paths) => {
                        add(
                            &mut total,
                            paths
                                .capacity()
                                .checked_mul(std::mem::size_of::<PathBuf>())?,
                        )?;
                        for path in paths {
                            add(&mut total, path.capacity())?;
                        }
                    }
                }
            }
            Self::Key(_)
            | Self::Mouse(_)
            | Self::Scroll(_)
            | Self::RdpClipboard(RdpClipboardCommand::SetActive(_)) => {}
        }
        Some(total)
    }
}

/// Synchronous outcome of bounded session command admission.
///
/// Implementations may briefly acquire an internal bookkeeping lock, but do
/// not wait for queue capacity, network progress, or external I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionResult {
    Accepted {
        sequence: u64,
    },
    Full,
    ResourceLimit {
        limit_bytes: usize,
    },
    Unsupported {
        command: SessionCommandKind,
        session: SessionKind,
    },
    Unavailable {
        command: SessionCommandKind,
        session: SessionKind,
    },
    Closed,
    SequenceExhausted,
}

impl SessionCommand {
    /// Actual recursively owned payload capacity, excluding fixed envelopes.
    #[must_use]
    pub fn payload_capacity(&self) -> Option<usize> {
        match self {
            Self::Input(input) => input.payload_capacity(),
            Self::ResizeCells { .. } | Self::ResizePixels { .. } | Self::RefreshSurface => Some(0),
        }
    }
}

/// Process-local identity assigned by the UI before a session is constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionEndpointId(pub u64);

/// Monotonic revision of clipboard content observed on the ConMan host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalClipboardRevision(pub u64);

/// Monotonic revision of clipboard content announced by one live RDP backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteClipboardRevision(pub u64);

/// Clipboard content supported by the RDP bridge.
#[derive(Clone, PartialEq, Eq)]
pub enum ClipboardSnapshot {
    Empty,
    Text(String),
    Files(Vec<PathBuf>),
}
impl fmt::Debug for ClipboardSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Text(_) => f.debug_tuple("Text").field(&"[REDACTED]").finish(),
            Self::Files(paths) => f.debug_tuple("Files").field(paths).finish(),
        }
    }
}

/// Commands sent to an RDP session's CLIPRDR driver.
#[derive(Clone, PartialEq, Eq)]
pub enum RdpClipboardCommand {
    SetActive(bool),
    PublishLocal {
        revision: LocalClipboardRevision,
        snapshot: ClipboardSnapshot,
    },
}
impl fmt::Debug for RdpClipboardCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SetActive(active) => f.debug_tuple("SetActive").field(active).finish(),
            Self::PublishLocal { revision, snapshot } => f
                .debug_struct("PublishLocal")
                .field("revision", revision)
                .field("snapshot", snapshot)
                .finish(),
        }
    }
}

/// Result of advertising one local clipboard revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPublishResult {
    Advertised,
    Rejected,
}

/// Remote clipboard content materialized by an RDP backend.
#[derive(Clone, PartialEq, Eq)]
pub enum RemoteClipboardContent {
    Text(StagedArc<String>),
    Files {
        staging_root: PathBuf,
        paths: Vec<PathBuf>,
    },
}
impl fmt::Debug for RemoteClipboardContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.debug_tuple("Text").field(&"[REDACTED]").finish(),
            Self::Files {
                staging_root,
                paths,
            } => f
                .debug_struct("Files")
                .field("staging_root", staging_root)
                .field("paths", paths)
                .finish(),
        }
    }
}

/// Events drained by the UI from an RDP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpClipboardEvent {
    LocalAdvertiseResult {
        revision: LocalClipboardRevision,
        result: ClipboardPublishResult,
    },
    RemoteContent {
        revision: RemoteClipboardRevision,
        content: RemoteClipboardContent,
    },
}

// Unified Session trait (+)

/// A decoded RGBA framebuffer frame published by `cm_session::RdpSession`.
///
/// Contains the full RGBA buffer at the negotiated resolution; the UI blits
/// the entire buffer into a `slint::Image` (full-frame replacement is fast —
/// Dirty-rect coalescing happens inside the session driver;
/// a single [`FrameUpdate`] per timer tick is the norm.
#[derive(Debug, Clone)]
pub struct FrameUpdate {
    /// Desktop width in pixels.
    pub width: u16,
    /// Desktop height in pixels.
    pub height: u16,
    /// RGBA bytes, row-major, `width × height × 4` bytes total.
    pub rgba: Vec<u8>,
}

/// Remote cursor shape, independent of desktop framebuffer updates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RdpCursor {
    #[default]
    Default,
    Hidden,
    Bitmap {
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        /// Straight-alpha RGBA pixels, shared across cursor snapshots.
        rgba: std::sync::Arc<[u8]>,
    },
}

/// The rendering surface exposed by a [`Session`].
///
/// - `TerminalGrid` — latest credited terminal cell snapshot (terminal sessions).
/// - `Framebuffer` — latest credited decoded RGBA frame (RDP sessions).
///
/// The UI inspects this once on session construction and holds the appropriate
/// receiver for the tab's lifetime.
#[allow(clippy::large_enum_variant)]
pub enum Surface {
    /// Terminal sessions: receive credited [`GridSnapshot`]s for glyph-atlas rendering.
    TerminalGrid(LatestReceiver<StagedArc<GridSnapshot>>),
    /// RDP sessions: receive credited [`FrameUpdate`]s for `slint::Image` blit.
    Framebuffer(LatestReceiver<StagedArc<FrameUpdate>>),
}

impl Surface {
    /// Return the terminal grid receiver if this is `TerminalGrid`.
    pub fn as_terminal_grid(&self) -> Option<&LatestReceiver<StagedArc<GridSnapshot>>> {
        match self {
            Self::TerminalGrid(rx) => Some(rx),
            Self::Framebuffer(_) => None,
        }
    }

    /// Return the framebuffer receiver if this is `Framebuffer`.
    pub fn as_framebuffer(&self) -> Option<&LatestReceiver<StagedArc<FrameUpdate>>> {
        match self {
            Self::Framebuffer(rx) => Some(rx),
            Self::TerminalGrid(_) => None,
        }
    }
}

impl std::fmt::Debug for Surface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TerminalGrid(_) => write!(f, "Surface::TerminalGrid(..)"),
            Self::Framebuffer(_) => write!(f, "Surface::Framebuffer(..)"),
        }
    }
}

/// Unified live-session handle (+; port-ified in).
///
/// `cm_session::{RdpSession, LocalTerminalSession, SshTerminalSession}` all
/// implement this trait. The `cm-ui` controller holds `Box<dyn Session>` per
/// tab, obtained from a [`crate::session_ports::SessionProvider`] rather than
/// naming the concrete adapters directly. Object-safe.
pub trait Session: Send {
    /// The surface channel for this session — inspect once, keep the receiver.
    fn surface(&self) -> &Surface;
    /// Current remote cursor, retained even after its update is consumed.
    /// Non-RDP sessions have no remote cursor.
    fn rdp_cursor(&self) -> Option<RdpCursor> {
        None
    }
    /// Whether DisplayControl currently accepts RDP pixel resize commands.
    /// Non-RDP sessions report false.
    fn rdp_resize_ready(&self) -> bool;
    /// Consume the one-shot edge for a transition to resize-ready.
    /// Non-RDP sessions have no such event.
    fn take_rdp_resize_ready_event(&self) -> bool;
    /// Consume the latest cursor change without waiting for a desktop redraw.
    fn take_rdp_cursor_update(&self) -> Option<RdpCursor> {
        None
    }
    /// Current lifecycle state.
    fn status(&self) -> SessionStatus;
    /// Signal graceful shutdown and release resources.
    fn shutdown(&self);
    /// Provider-owned, signal-only cancellation for nonblocking owner paths.
    /// The returned handle is immutable and may be cloned by the actor.
    fn cancel_handle(&self) -> &SessionCancelHandle;
    /// Admit one ordered command within the session's bounded capacity.
    ///
    /// This does not wait for queue capacity, network progress, or external
    /// I/O. Implementations may briefly wait to acquire an internal
    /// bookkeeping lock, which must not be held across external work.
    /// Rejections consume and synchronously drop the command and its payload.
    fn try_admit(&self, command: SessionCommand) -> AdmissionResult;

    // ── addition ────────────────────────────────────────────────────────

    /// Submit one bounded native-owner terminal-search operation. Terminal
    /// implementations forward it to their engine owner; nonterminal sessions
    /// answer explicitly with `TerminalSearchError::NotTerminal`.
    fn search_terminal(
        &self,
        operation: TerminalSearchOperation,
        reply: Sender<TerminalSearchReply>,
    );

    /// Export the current retained terminal text as one bounded, revision-bound
    /// result. Nonterminal sessions answer explicitly with `NotTerminal`.
    fn request_terminal_buffer_export(&self, reply: Sender<TerminalBufferExportReply>);

    /// Drain clipboard events. Non-RDP sessions have no clipboard channel.
    fn drain_rdp_clipboard_events(&self) -> Vec<RdpClipboardEvent> {
        Vec::new()
    }
}

// FailedSession

/// A sentinel [`Session`] that immediately reports `Failed`.
///
/// Used when a synchronous connection error prevents spawning a real session
/// thread — the UI receives a proper tab with an error overlay rather than
/// a silent `eprintln!` .
///
/// The surface channel is a permanently-closed latest-value receiver:
/// the tick loop will drain nothing and the tab is auto-closed after the
/// user dismisses the error overlay.
#[derive(Debug)]
pub struct FailedSession {
    reason: String,
    surface: Surface,
    cancellation: SessionCancelHandle,
}

impl FailedSession {
    /// Create a session that always reports `Failed(reason)`.
    pub fn new(reason: impl Into<String>) -> Self {
        let (tx, rx) = crate::latest::latest_channel::<StagedArc<GridSnapshot>>();
        drop(tx);
        Self {
            reason: reason.into(),
            surface: Surface::TerminalGrid(rx),
            cancellation: SessionCancelHandle::new(|| {}),
        }
    }
}

impl Session for FailedSession {
    fn surface(&self) -> &Surface {
        &self.surface
    }

    fn status(&self) -> SessionStatus {
        SessionStatus::Failed(self.reason.clone())
    }

    fn rdp_resize_ready(&self) -> bool {
        false
    }

    fn take_rdp_resize_ready_event(&self) -> bool {
        false
    }

    fn shutdown(&self) {
        self.cancellation.cancel();
    }
    fn cancel_handle(&self) -> &SessionCancelHandle {
        &self.cancellation
    }
    fn try_admit(&self, command: SessionCommand) -> AdmissionResult {
        let kind = match command {
            SessionCommand::Input(_) => SessionCommandKind::Input,
            SessionCommand::ResizeCells { .. } => SessionCommandKind::ResizeCells,
            SessionCommand::ResizePixels { .. } => SessionCommandKind::ResizePixels,
            SessionCommand::RefreshSurface => SessionCommandKind::RefreshSurface,
        };
        AdmissionResult::Unsupported {
            command: kind,
            session: SessionKind::Failed,
        }
    }

    fn search_terminal(
        &self,
        operation: TerminalSearchOperation,
        reply: Sender<TerminalSearchReply>,
    ) {
        let response = match operation {
            TerminalSearchOperation::Start {
                search_id, from, ..
            }
            | TerminalSearchOperation::Continue { search_id, from } => {
                TerminalSearchReply::Result {
                    search_id,
                    owner_content_revision: from.owner_content_revision,
                    outcome: crate::terminal::TerminalSearchOutcome::NotTerminal,
                }
            }
            TerminalSearchOperation::Cancel { search_id } => TerminalSearchReply::Rejected {
                search_id,
                outcome: crate::terminal::TerminalSearchOutcome::NotTerminal,
            },
        };
        let _ = reply.send(response);
    }

    fn request_terminal_buffer_export(&self, reply: Sender<TerminalBufferExportReply>) {
        let _ = reply.send(TerminalBufferExportReply::NotTerminal);
    }
}
