//! UI-thread controller: owns per-tab sessions (local or SSH) + renderers + the
//! redraw timer, wires Slint callbacks, and drives the snapshot->render->Image pipeline.
//!
//! The controller accepts [`AppConfig`] carrying the repository and credential
//! store. It wires the Connections panel and Keys
//! panel to real persisted data and handles all CRUD operations.
//!
//! Threading:
//! - Sessions run their byte-pump on dedicated threads.
//! - The controller lives entirely on the UI thread.
//! - A `slint::Timer` coalesces snapshots, renders the active tab.
//! - Repository calls are synchronous (SQLite; fast enough for UI responses).
//!
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::{Rc, Weak};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cm_core::terminal::{GridSnapshot, TerminalSize};
use cm_core::{
    AdmissionResult, AppStateService, FrameUpdate, LocalSettings, RdpSettings, SessionCommand,
    SessionInput, SessionProvider, SettingsService, SshSettings, StagedArc, TelnetSettings,
};
use cm_session::{
    CertDecision, CertInfo, HostKeyDecision, HostKeyInfo, PaneGroup, RdpAuthInput, Session,
    SessionStatus, SshAuthInput,
};
use cm_update::{UpdateHandle, UpdateSnapshot};
use slint::{ComponentHandle, Image, ModelRc, SharedString, Timer, TimerMode, VecModel};

use crate::clipboard::PlatformClipboardHandle;
use crate::keys::KeysPanel;
use crate::selection::PaneSelectionState;
use crate::terminal_renderer::{TerminalFontSystem, TerminalRenderer, TerminalTheme};
use crate::tree::ConnectionTree;
use crate::{AppConfig, AppWindow, ConnRow, CredRow, PaletteAction, TabItem, ToastEntry};

#[derive(Clone)]
struct PresentedRdpFrame {
    /// Lazily materialized Slint image; populated only when this pane is
    /// actually visible (`ensure_image`), avoiding RGBA allocation/copy/alpha
    /// sweeps for background or hidden panes.
    image: Option<Image>,
    // Retain the decoded allocation's staging credit for every cached/UI
    // alias of this presentation. Dropping a replaced lazy frame immediately
    // releases its staging credit.
    source: StagedArc<FrameUpdate>,
}

impl PresentedRdpFrame {
    fn new_lazy(source: StagedArc<FrameUpdate>) -> Self {
        Self {
            image: None,
            source,
        }
    }

    fn ensure_image(&mut self) -> Image {
        if let Some(image) = self.image.as_ref() {
            return image.clone();
        }
        let image = sessions::frame_to_image(&self.source);
        self.image = Some(image.clone());
        image
    }
}

pub(super) fn session_status_dot(status: &SessionStatus) -> &'static str {
    match status {
        SessionStatus::Connecting => "connecting",
        SessionStatus::Connected => "connected",
        SessionStatus::Failed(_) | SessionStatus::ResourceLimit => "error",
        SessionStatus::Disconnected | SessionStatus::Exited(_) => "disconnected",
    }
}

mod util;

mod close;
mod import_export;
mod keys_ctl;
mod launchpad;
mod layouts;
mod overlays;
mod palette;
mod panes;
mod search;
mod sessions;
mod settings_ctl;
mod startup;
mod tabs;
mod tree_ctl;
mod updates;

/// Default logical font size used in unit tests (matches `AppSettings::default.font_size`).
#[cfg(test)]
const FONT_SIZE_PX: f32 = 15.0;
/// Redraw cadence (~60 Hz) for coalescing snapshots.
const REDRAW_INTERVAL: Duration = Duration::from_millis(16);
/// Low-frequency idle poll cadence (~8 Hz) once live sessions stay quiet for
/// `IDLE_COOLDOWN_TICKS` consecutive ticks.
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(120);
/// Consecutive quiet `16 ms` ticks (~512 ms) before stepping down from
/// `Active` (`16 ms`) to `IdleWatch` (`120 ms`).
const IDLE_COOLDOWN_TICKS: u32 = 32;
/// Bounded wake window after submitting an update command (`StartAutomatic`,
/// `PreferencesChanged`, manual check, etc.) so quiet commands that emit zero
/// events still let `RedrawScheduler` hibernate once the window elapses.
pub(super) const UPDATE_POLL_WINDOW: Duration = Duration::from_millis(500);
/// Bounded wake window after submitting `UpdateCommand::BeginCompletion` so
/// `RedrawScheduler` stays awake across the `cm-update` worker round-trip once
/// all sessions have finished draining.
pub(super) const UPDATE_COMPLETION_POLL_WINDOW: Duration = Duration::from_secs(2);
/// Debounce window for committing a resize to the PTY/engine.
const RESIZE_DEBOUNCE: Duration = Duration::from_millis(90);
/// Initial grid size before the surface reports its real dimensions.
const INITIAL_SIZE: TerminalSize = TerminalSize { rows: 24, cols: 80 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RedrawMode {
    Hibernated,
    Active,
    IdleWatch,
}

struct RedrawSchedulerInner {
    mode: RedrawMode,
    idle_ticks: u32,
    woken_in_tick: bool,
    tick_fn: Option<Rc<dyn Fn()>>,
}

/// Adaptive UI redraw scheduler that stops the Slint timer completely
/// (`Hibernated`, 0 wakeups/sec) when no live sessions or background polls
/// exist, runs at 60 Hz (`Active`, `16 ms`) during activity/input/connecting,
/// and steps down to `IdleWatch` (`120 ms`) after `IDLE_COOLDOWN_TICKS` quiet
/// ticks with live connected sessions.
pub(crate) struct RedrawScheduler {
    timer: Timer,
    inner: RefCell<RedrawSchedulerInner>,
}

impl Drop for RedrawScheduler {
    fn drop(&mut self) {
        self.timer.stop();
    }
}

impl RedrawScheduler {
    pub(super) fn new() -> Rc<Self> {
        Rc::new(Self {
            timer: Timer::default(),
            inner: RefCell::new(RedrawSchedulerInner {
                mode: RedrawMode::Hibernated,
                idle_ticks: 0,
                woken_in_tick: false,
                tick_fn: None,
            }),
        })
    }

    pub(super) fn bind(&self, tick_fn: Rc<dyn Fn()>, start_active: bool) {
        self.inner.borrow_mut().tick_fn = Some(tick_fn);
        if start_active {
            self.wake();
        }
    }

    /// Snap immediately to `Active` (`16 ms`) if `Hibernated` or `IdleWatch`,
    /// or reset the idle cooldown counter if already `Active`.
    pub(super) fn wake(&self) {
        let restart_fn = {
            let mut inner = self.inner.borrow_mut();
            inner.idle_ticks = 0;
            inner.woken_in_tick = true;
            if inner.mode == RedrawMode::Active && self.timer.running() {
                return;
            }
            inner.mode = RedrawMode::Active;
            inner.tick_fn.clone()
        };
        if let Some(tick_fn) = restart_fn {
            self.timer
                .start(TimerMode::Repeated, REDRAW_INTERVAL, move || {
                    tick_fn();
                });
        }
    }

    pub(super) fn begin_tick(&self) {
        self.inner.borrow_mut().woken_in_tick = false;
    }

    pub(super) fn finish_tick(
        &self,
        had_activity: bool,
        has_connecting: bool,
        can_hibernate: bool,
    ) {
        let transition = {
            let mut inner = self.inner.borrow_mut();
            let woken = std::mem::replace(&mut inner.woken_in_tick, false);
            if can_hibernate && !had_activity && !woken {
                if inner.mode != RedrawMode::Hibernated || self.timer.running() {
                    inner.mode = RedrawMode::Hibernated;
                    inner.idle_ticks = 0;
                    Some(None)
                } else {
                    None
                }
            } else if had_activity || has_connecting || woken {
                inner.idle_ticks = 0;
                if inner.mode != RedrawMode::Active || !self.timer.running() {
                    inner.mode = RedrawMode::Active;
                    Some(Some((REDRAW_INTERVAL, inner.tick_fn.clone())))
                } else {
                    None
                }
            } else {
                match inner.mode {
                    RedrawMode::Active => {
                        inner.idle_ticks = inner.idle_ticks.saturating_add(1);
                        if inner.idle_ticks >= IDLE_COOLDOWN_TICKS {
                            inner.mode = RedrawMode::IdleWatch;
                            Some(Some((IDLE_POLL_INTERVAL, inner.tick_fn.clone())))
                        } else {
                            None
                        }
                    }
                    RedrawMode::IdleWatch => None,
                    RedrawMode::Hibernated => {
                        inner.mode = RedrawMode::Active;
                        inner.idle_ticks = 0;
                        Some(Some((REDRAW_INTERVAL, inner.tick_fn.clone())))
                    }
                }
            }
        };
        match transition {
            Some(None) => self.timer.stop(),
            Some(Some((interval, Some(tick_fn)))) => {
                self.timer.start(TimerMode::Repeated, interval, move || {
                    tick_fn();
                });
            }
            _ => {}
        }
    }

    #[cfg(any(test, feature = "ui-introspection"))]
    pub(crate) fn running(&self) -> bool {
        self.timer.running()
    }

    #[cfg(any(test, feature = "ui-introspection"))]
    pub(crate) fn current_interval_ms(&self) -> Option<u64> {
        if !self.timer.running() {
            return None;
        }
        match self.inner.borrow().mode {
            RedrawMode::Hibernated => None,
            RedrawMode::Active => Some(REDRAW_INTERVAL.as_millis() as u64),
            RedrawMode::IdleWatch => Some(IDLE_POLL_INTERVAL.as_millis() as u64),
        }
    }
}

/// Submit one ordered operation to a live session and make bounded-admission
/// failures observable in logs instead of silently dropping input or resize.
pub(super) fn admit_session_command(
    session: &dyn Session,
    command: SessionCommand,
) -> AdmissionResult {
    let result = session.try_admit(command);
    match result {
        AdmissionResult::Accepted { .. } => {}
        AdmissionResult::Full => tracing::warn!("session command dropped: bounded queue is full"),
        AdmissionResult::ResourceLimit { limit_bytes } => {
            tracing::warn!(
                limit_bytes,
                "session command dropped: payload limit exceeded"
            );
        }
        AdmissionResult::Unsupported { command, session } => {
            tracing::warn!(?command, ?session, "session command is unsupported");
        }
        AdmissionResult::Unavailable { command, session } => {
            tracing::warn!(
                ?command,
                ?session,
                "session command is temporarily unavailable"
            );
        }
        AdmissionResult::Closed => tracing::warn!("session command dropped: session is closed"),
        AdmissionResult::SequenceExhausted => {
            tracing::error!("session command dropped: sequence space exhausted");
        }
    }
    result
}

pub(super) fn admit_session_input(session: &dyn Session, input: SessionInput) -> AdmissionResult {
    admit_session_command(session, SessionCommand::Input(input))
}

pub(super) fn admit_session_resize_cells(
    session: &dyn Session,
    cols: u16,
    rows: u16,
) -> AdmissionResult {
    admit_session_command(session, SessionCommand::ResizeCells { cols, rows })
}

pub(super) fn admit_session_resize_pixels(
    session: &dyn Session,
    width: u32,
    height: u32,
) -> AdmissionResult {
    admit_session_command(session, SessionCommand::ResizePixels { width, height })
}

/// Where an SSH tab's auth material comes from, for reconnect.
///
/// `Direct` (quick-connect / debug autoinit hooks) caches the typed
/// [`SshAuthInput`] verbatim, unchanged — there is no credential
/// record to re-resolve against. `Credential` (tree-launched, stored-credential
/// connections) caches only the [`cm_core::ConnectionId`]: a reconnect re-runs
/// [`sessions::resolve_ssh_auth`] against the live credential store, so the
/// fetched secret never lingers in `Tab` state longer than one connect attempt
/// (spec: "a reconnect re-fetches rather than caching plaintext").
enum SshAuthSource {
    Direct(SshAuthInput),
    Credential(cm_core::ConnectionId),
}

/// How the caller obtained the `SshAuthInput` passed to [`sessions::open_ssh_tab`]
/// / [`sessions::reconnect_ssh_tab`] — mirrors [`SshAuthSource`] but without an
/// already-resolved `SshAuthInput` payload (the caller still owns that, since it
/// is about to move it into `SshTerminalSession::connect`).
#[derive(Clone, Copy)]
enum AuthProvenance {
    Direct,
    Credential(cm_core::ConnectionId),
}

struct SshConnectInfo {
    settings: SshSettings,
    auth_source: SshAuthSource,
}

/// Mirrors [`SshAuthSource`] for RDP tabs: `Direct`
/// (quick-connect / debug autoinit) caches the typed [`RdpAuthInput`]
/// verbatim; `Credential` (tree-launched) caches only the
/// [`cm_core::ConnectionId`], so a reconnect re-resolves the password fresh
/// via [`sessions::resolve_rdp_auth`] rather than caching plaintext in `Tab`
/// state - the same rule established for SSH.
enum RdpAuthSource {
    Direct(RdpAuthInput),
    Credential(cm_core::ConnectionId),
}

struct RdpConnectInfo {
    settings: RdpSettings,
    auth_source: RdpAuthSource,
}

/// What a remote tab was launched with, for the error/disconnect overlay's
/// Reconnect button. A tab is SSH, RDP, or Telnet (or neither, for local shells)
/// - never both - so this is a plain sum type rather than two `Option`
///   fields on [`Tab`]. [`sessions::wire_reconnect`] matches on this to pick
///   the SSH or RDP reconnect path.
enum ConnectInfo {
    Ssh(SshConnectInfo),
    Rdp(RdpConnectInfo),
    Telnet(TelnetSettings),
}

/// Exact inputs that determine a terminal pane's rasterized `Image`.
///
/// Any change to snapshot identity/content/scrollback/grid size, target pixel
/// dimensions, live selection, applicable search highlights, focus state
/// (solid vs hollow block cursor), or renderer style (theme/font/scale)
/// produces a different key and forces a fresh raster pass; clean sibling panes
/// reuse their cached `Image` without calling `render_to_full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalFrameKey {
    snapshot_gen: u64,
    owner_revision: cm_core::TerminalContentRevision,
    scroll_offset: u32,
    scrollback_len: u32,
    grid_size: TerminalSize,
    target_px: (u32, u32),
    selection: Option<crate::terminal_renderer::Selection>,
    search_rev: Option<u64>,
    focused: bool,
    style_rev: u64,
}

/// Per-pane session, rendering, geometry, selection, and reconnect state.
///
/// Every pane in a tab — pane 0 and every split pane — shares this uniform
/// structure. `connect_info` moves and drops with its `PaneState`: closing or
/// detaching a pane drops any `Direct` authentication material with it.
struct PaneState {
    endpoint_id: cm_core::SessionEndpointId,
    session: Box<dyn Session>,
    renderer: TerminalRenderer,
    last: Option<StagedArc<GridSnapshot>>,
    /// Monotonic counter bumped whenever `last` is replaced or cleared.
    snapshot_gen: u64,
    /// Last rasterized terminal frame for this pane and the exact key it was
    /// rendered with, so clean panes skip `render_to_full` on sibling updates.
    cached_terminal_image: Option<Image>,
    cached_terminal_key: Option<TerminalFrameKey>,
    cols: u16,
    rows: u16,
    scale: f32,
    /// Logical width reported by the last `pane-resized` / split-settle event
    /// for this pane (or the full session area for an unsplit tab).
    surface_w: f32,
    /// Logical height reported by the last `pane-resized` / split-settle event
    /// for this pane (or the full session area for an unsplit tab).
    surface_h: f32,
    /// Mouse-drag text selection + multi-click state for this pane.
    sel: PaneSelectionState,
    /// RDP-capable pane shape. Populated when this pane's `session.surface()`
    /// is `Surface::Framebuffer`; `None`/`0` for terminal panes.
    last_frame: Option<PresentedRdpFrame>,
    rdp_w: u16,
    rdp_h: u16,
    /// Last physical pixel size submitted via `ResizePixels`, so immediate
    /// split/move settlement and Slint's follow-up debounced `pane-resized`
    /// never emit a duplicate geometry update for the same dimensions.
    last_rdp_resize_px: Option<(u32, u32)>,
    /// Reconnect metadata for this pane. Present for remote sessions (SSH,
    /// RDP, Telnet). Moves and drops with its `PaneState`; never cloned for
    /// `Direct` auth sources.
    connect_info: Option<ConnectInfo>,
    is_remote: bool,
    origin_connection_id: Option<cm_core::ConnectionId>,
    identity: String,
    title: String,
    insecure_transport: bool,
    kind: String,
    connect_started: std::time::Instant,
}

impl PaneState {
    fn set_last_snapshot(&mut self, snap: StagedArc<GridSnapshot>) {
        self.last = Some(snap);
        self.snapshot_gen = self.snapshot_gen.wrapping_add(1);
        self.cached_terminal_key = None;
    }

    fn clear_last_snapshot(&mut self) {
        self.last = None;
        self.snapshot_gen = self.snapshot_gen.wrapping_add(1);
        self.cached_terminal_image = None;
        self.cached_terminal_key = None;
    }

    fn target_px(&self) -> Option<(u32, u32)> {
        if self.surface_w > 0.0 && self.surface_h > 0.0 {
            Some((
                (self.surface_w * self.scale).round().max(1.0) as u32,
                (self.surface_h * self.scale).round().max(1.0) as u32,
            ))
        } else {
            None
        }
    }
}

/// A session that has been detached from its tab but is still running.
///
/// The tick loop drains the session's output channel to prevent it from
/// filling; `shutdown` is called when the session exits naturally.
struct DetachedEntry {
    endpoint_id: cm_core::SessionEndpointId,
    session: Box<dyn Session>,
    label: String,
    is_remote: bool,
    insecure_transport: bool,
    kind: String,
    origin_connection_id: Option<cm_core::ConnectionId>,
}

#[derive(Debug, Default)]
struct ClipboardEndpointSync {
    inflight: Option<cm_core::LocalClipboardRevision>,
    latest_pending: Option<(cm_core::LocalClipboardRevision, cm_core::ClipboardSnapshot)>,
}

#[derive(Debug)]
struct PendingRemoteInstall {
    snapshot: cm_core::ClipboardSnapshot,
    staging_root: Option<std::path::PathBuf>,
}

#[derive(Debug)]
struct ClipboardSourceLease {
    snapshot: cm_core::ClipboardSnapshot,
    still_observed: bool,
    users: BTreeSet<(cm_core::SessionEndpointId, cm_core::LocalClipboardRevision)>,
}

/// Press-time owner of an in-flight pointer gesture. Slint keeps delivering
/// captured moves/releases after focus or tab selection changes; retaining the
/// stable endpoint here prevents the tail of a gesture from leaking into the
/// newly focused session (and, for mouse-reporting TUIs, prevents a stuck
/// remote button).
#[derive(Debug, Clone, Copy)]
struct PointerGestureCapture {
    endpoint: cm_core::SessionEndpointId,
    surface: PointerGestureSurface,
}

#[derive(Debug, Clone, Copy)]
enum PointerGestureSurface {
    Terminal {
        /// `None` means ConMan owns a local selection/paste gesture. `Some`
        /// is the normalized button forwarded to a mouse-reporting TUI.
        forwarded_button: Option<i32>,
        row: u16,
        col: u16,
        mods: i32,
    },
    Rdp {
        button: i32,
        surface_w: f32,
        surface_h: f32,
        rdp_w: u16,
        rdp_h: u16,
        last_point: Option<(u16, u16)>,
    },
}

impl ClipboardSourceLease {
    fn retain(
        &mut self,
        endpoint: cm_core::SessionEndpointId,
        revision: cm_core::LocalClipboardRevision,
    ) {
        self.users.insert((endpoint, revision));
    }

    fn release(
        &mut self,
        endpoint: cm_core::SessionEndpointId,
        revision: cm_core::LocalClipboardRevision,
    ) {
        self.users.remove(&(endpoint, revision));
    }

    fn cleanup_ready(&self) -> bool {
        !self.still_observed && self.users.is_empty()
    }
}

#[cfg(test)]
pub(super) use crate::MAX_CUSTOM_TAB_TITLE_LEN;
pub(super) use crate::normalize_custom_tab_title;

struct Tab {
    /// Per-pane state indexed by `PaneGroup` leaf id; never empty.
    panes: Vec<PaneState>,
    /// Pane layout and focus tracking.
    pane_group: PaneGroup,
    num: u32,
    /// `true` for the Launchpad-fronted "home" tab — never persisted into the
    /// restore-last-session snapshot (`startup::persist_session_tabs`).
    is_empty: bool,
    /// Session-local custom tab title set via Rename… or double-click.
    /// When `Some`, always takes precedence over automatic pane/profile titles
    /// via [`Tab::effective_title`]. Never persisted to disk.
    custom_title: Option<String>,
    /// Last focused pane id observed on the previous tick, used to clear stale
    /// terminal selections on focus changes.
    last_focused_pane: usize,
    /// Which of this tab's panes receive input while broadcast is active.
    broadcast_target: panes::BroadcastTarget,
    /// Session-only named custom broadcast selections.
    broadcast_saved_groups: Vec<(String, BTreeSet<usize>)>,
    /// Bounded owner-paged search state, targeting the pane that was focused
    /// when Find opened.
    search: search::SearchState,
    /// `true` when a window/font resize settled while this tab was in the
    /// background; reconciled on demand when the tab becomes active.
    needs_resize: bool,
    /// Presentation-only per-tab zoom flag (`Some(pane_id)` when the focused
    /// pane temporarily fills the session area without mutating `pane_group`).
    /// Always `None` when `pane_group.count() <= 1`.
    zoomed_pane: Option<usize>,
}

struct RemovedPane {
    pane: PaneState,
    search_closed: bool,
}

impl Tab {
    fn primary_pane(&self) -> &PaneState {
        &self.panes[0]
    }

    fn primary_pane_mut(&mut self) -> &mut PaneState {
        &mut self.panes[0]
    }

    fn pane(&self, id: usize) -> Option<&PaneState> {
        self.panes.get(id)
    }

    fn pane_mut(&mut self, id: usize) -> Option<&mut PaneState> {
        self.panes.get_mut(id)
    }

    fn focused_pane(&self) -> Option<&PaneState> {
        self.pane(self.pane_group.focused())
    }

    fn focused_pane_mut(&mut self) -> Option<&mut PaneState> {
        self.pane_mut(self.pane_group.focused())
    }

    fn panes_iter(&self) -> impl Iterator<Item = &PaneState> {
        self.panes.iter()
    }

    fn panes_iter_mut(&mut self) -> impl Iterator<Item = &mut PaneState> {
        self.panes.iter_mut()
    }

    fn into_panes(self) -> impl Iterator<Item = PaneState> {
        self.panes.into_iter()
    }

    /// Remove pane `id` while preserving the non-empty `Tab::panes` invariant,
    /// remapping broadcast targets/saved groups and search target state in
    /// lockstep with `PaneGroup`'s dense renumbering.
    /// Returns `None` if `id` is out of range or it is the tab's sole pane.
    fn remove_pane(&mut self, id: usize) -> Option<RemovedPane> {
        if self.panes.len() > 1 && id < self.panes.len() {
            let pane = self.panes.remove(id);
            if let panes::BroadcastTarget::Custom { panes, .. } = &mut self.broadcast_target {
                panes::remap_pane_set_after_removal(panes, id);
            }
            for (_, panes) in &mut self.broadcast_saved_groups {
                panes::remap_pane_set_after_removal(panes, id);
            }
            let search_closed = self.search.on_pane_removed(id, pane.session.as_ref());
            match self.zoomed_pane {
                Some(z) if z == id => self.zoomed_pane = None,
                Some(z) if z > id => self.zoomed_pane = Some(z - 1),
                _ => {}
            }
            if self.panes.len() <= 1 {
                self.zoomed_pane = None;
            }
            Some(RemovedPane {
                pane,
                search_closed,
            })
        } else {
            None
        }
    }

    fn pane_count(&self) -> usize {
        self.panes.len()
    }

    fn has_insecure_transport(&self) -> bool {
        self.panes.iter().any(|pane| pane.insecure_transport)
    }

    fn auto_title(&self) -> String {
        let primary = self.primary_pane();
        if !primary.title.is_empty() {
            primary.title.clone()
        } else if !primary.identity.is_empty() {
            primary.identity.clone()
        } else if self.is_empty {
            "Home".to_owned()
        } else {
            format!("shell {}", self.num)
        }
    }

    pub(super) fn effective_title(&self) -> String {
        if let Some(custom) = self.custom_title.as_deref() {
            custom.to_owned()
        } else {
            self.auto_title()
        }
    }

    fn search_and_pane_mut(&mut self, id: usize) -> Option<(&mut search::SearchState, &PaneState)> {
        let pane = self.panes.get(id)?;
        Some((&mut self.search, pane))
    }
}

#[derive(Clone, Copy)]
pub(super) struct ViewportGeometry {
    /// Single-pane terminal inner dimensions (reported by `TerminalSurface::resized`).
    pub(super) term_w: f32,
    pub(super) term_h: f32,
    /// Full unpadded session-area dimensions (reported by `RdpSurface::resized` / `pane-area`).
    pub(super) area_w: f32,
    pub(super) area_h: f32,
    pub(super) scale: f32,
    pub(super) font_size_px: f32,
}

struct State {
    tabs: Vec<Tab>,
    active: usize,
    fonts: Arc<TerminalFontSystem>,
    /// Canonical effective primary terminal family applied to every renderer.
    font_family: String,
    scale: f32,
    /// Single-pane terminal inner dimensions (inset by `2 * Theme.terminal-padding`).
    surface_w: f32,
    surface_h: f32,
    /// Full unpadded `session-area` dimensions (used for RDP surfaces and split-pane layout).
    session_area_w: f32,
    session_area_h: f32,
    /// Authoritative `Theme.terminal-padding` (logical px) read from Slint `Theme`.
    terminal_padding: f32,
    conn_tree: ConnectionTree,
    keys_panel: KeysPanel,
    /// Shared OS clipboard handle (factored out of the RDP-only
    /// field — used for both RDP CLIPRDR sync and terminal copy/paste). Fails
    /// soft internally if no clipboard is available (e.g. no display).
    sys_clipboard: PlatformClipboardHandle,
    // Detached sessions (still running; drained in tick).
    detached: Vec<DetachedEntry>,
    /// lifecycle: the active tab index observed on the last tick, so a
    /// tab switch can be detected reactively and clear the outgoing/incoming
    /// tab's stale terminal selection (see `Tab::last_focused_pane` for the
    /// pane-level counterpart).
    last_active_tab: usize,
    // Persisted terminal font size (logical px), updated live from Settings.
    font_size_px: f32,
    // Persisted default local-shell settings, updated live from Settings.
    local_settings: LocalSettings,
    /// Preferences consumed by terminal input/session creation paths.
    plain_copy_paste_shortcuts: bool,
    copy_on_select: bool,
    confirm_close_active_tab: bool,
    confirm_quit_active_connections: bool,
    auto_accept_ssh_host_keys: bool,
    auto_accept_rdp_certificates: bool,
    /// A destructive user action awaiting confirmation. Low-level close
    /// executors never consult this field, so spontaneous termination and
    /// explicit detach continue to bypass confirmation.
    pending_close: Option<close::CloseIntent>,
    /// Stable tab number (`Tab::num`) targeted by the open Rename tab modal.
    pending_rename_tab_num: Option<u32>,
    /// Active Save/Rename named-layout modal state.
    pending_layout_dialog: Option<layouts::PendingLayoutDialogMode>,
    /// Pending confirmation state when "Open all in split" targets > MAX_PANES connections.
    pending_group_grid_confirm: Option<layouts::PendingGroupGridConfirm>,
    /// Physical keys pressed while the modal owns the global Slint keyboard
    /// boundary. Key-up remains swallowed even when Escape or a mouse action
    /// closes the modal between the two.
    close_modal_global_keys: BTreeSet<String>,
    /// Same paired- for direct RDP callback entry points (including
    /// introspection/automation calls that bypass Slint's global capture).
    close_modal_rdp_keys: BTreeSet<(String, i32)>,
    /// Physical PS/2 scancodes `(scancode, extended)` for RDP key-downs
    /// consumed by the dynamic shortcut layer whose matching key-ups must
    /// also be suppressed before reaching the remote session. Keyed by
    /// scancode rather than `(text, special)` so releasing Shift before the
    /// main key (`'_'` → `'-'`, `'B'` → `'b'`, `'|'` → `'\\'`) still matches.
    suppressed_rdp_shortcut_keys: BTreeSet<(u8, bool)>,
    /// Live validated keyboard shortcut map loaded from `AppSettings::keymap`
    /// and updated in place on rebind, unbind, reset, or config reload.
    keymap: cm_core::Keymap,
    /// Chord-agnostic release-swallow latch for shortcuts consumed at the
    /// global / overlay / palette capture layer.
    global_shortcut_latch: crate::shortcuts::GlobalShortcutReleaseLatch,
    /// Active inline chord-recording target and validation/conflict error.
    shortcut_recorder: settings_ctl::ShortcutRecorderState,
    /// True after a modifier (or modified key) was forwarded to an RDP session
    /// and before `rdp-release-keys` cleared remote modifier state.
    rdp_modifiers_held: bool,
    /// Set immediately before a confirmed quit hides the native window. A
    /// second close request (some backends emit one while hiding) must not
    /// reopen the confirmation dialog.
    quit_confirmed: bool,
    /// Set after the explicit update-restart confirmation while active
    /// sessions are asked to disconnect. The close coordinator submits
    /// `BeginCompletion` only when all endpoints are inactive or the bounded
    /// five-second drain deadline expires.
    update_restart_deadline: Option<std::time::Instant>,
    terminal_theme: cm_core::TerminalTheme,
    scrollback_limit: usize,
    pointer_gesture: Option<PointerGestureCapture>,
    /// Revision counter for the overlay scrollbar's `rev`/`scroll-rev`
    /// properties. Bumped on tab/pane switches (see `tabs::select_tab`,
    /// `panes::wire_pane_focused`) so a switch into a scrolled-back viewport
    /// flashes the bar even when no scroll value changed. Never bumped per
    /// tick — live offset changes already reveal the bar via `changed`.
    scroll_rev: u64,
    /// Machine-local state remains reachable from state-only tab lifecycle
    /// helpers without mixing it into the connection repository.
    app_state: Arc<dyn cm_core::AppStateRepository>,
    // Current filter text for the connection tree and keys tree.
    conn_filter: String,
    cred_filter: String,
    // repo/secrets + the Slint list-model handles the Import/Export
    // palette actions need. Carried on `State` (not threaded through
    // `dispatch_palette_action`'s parameters) so the QA harness's narrower
    // handle set and the keyboard-dispatch path in `sessions.rs` — both
    // outside this lane this wave — don't need to change. See
    // `import_export.rs`.
    io: import_export::ImportExportHandles,
    /// Establishes live sessions for Local, SSH, RDP, and Telnet tabs.
    /// Lives on `State` (like `io` above) so every tab-open/reconnect
    /// function — all of which already take `state: &Rc<RefCell<State>>`,
    /// not the wider `Ctx` — can reach it without widening their signatures.
    session_provider: Arc<dyn SessionProvider>,
    /// Next process-local session endpoint identity. Zero is never issued.
    next_endpoint_id: u64,
    clipboard_owner: Option<cm_core::SessionEndpointId>,
    clipboard_demand_generation: u64,
    clipboard_bridge_disabled: bool,
    next_local_clipboard_revision: u64,
    /// Local advertisements are serialized per RDP endpoint because the
    /// CLIPRDR acknowledgement has no request identifier.
    clipboard_endpoint_sync: HashMap<cm_core::SessionEndpointId, ClipboardEndpointSync>,
    /// Content waiting for an asynchronous OS clipboard install result.
    clipboard_pending_remote: HashMap<
        (cm_core::SessionEndpointId, cm_core::RemoteClipboardRevision),
        PendingRemoteInstall,
    >,
    /// Exact remote content most recently installed in the host clipboard.
    /// A matching worker observation must not echo to its source endpoint.
    clipboard_remote_origin: Option<(
        cm_core::SessionEndpointId,
        cm_core::RemoteClipboardRevision,
        cm_core::ClipboardSnapshot,
    )>,
    clipboard_staged_lease: Option<(cm_core::ClipboardSnapshot, std::path::PathBuf)>,
    clipboard_source_leases: HashMap<std::path::PathBuf, ClipboardSourceLease>,
    clipboard_observed_source: Option<std::path::PathBuf>,
    /// One exact-pane, bounded scrollback export awaiting its owner reply.
    pending_terminal_buffer_copy: Option<sessions::PendingTerminalBufferCopy>,
    #[cfg(any(test, feature = "ui-introspection"))]
    ui_text_copy_submission_count: usize,
    secure_clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    /// the Slint list-model backing `launchpad-recents`. Lives on
    /// `State` (like `io` above) so both the tab-lifecycle code that shows
    /// the Launchpad (`tabs::open_local_tab_inner`) and the Launchpad's own
    /// callbacks (`launchpad.rs`) can refresh it without widening every
    /// intermediate function signature.
    launchpad_recents_model: Rc<VecModel<crate::RecentItem>>,
    /// Saved named layouts shown on the Home / Launchpad surface when `layouts-available`.
    launchpad_saved_layouts_model: Rc<VecModel<crate::SavedLayoutItem>>,
    /// Top-5 recent saved connections backing the "+" button's right-click menu.
    new_tab_recents_model: Rc<VecModel<crate::RecentItem>>,
    /// Slint list-model backing `tabs`, mirrored here so live in-place updates
    /// (e.g. connection colour refreshes after profile/group edits or pane focus
    /// changes) never require widening every callback signature.
    tab_model: Rc<VecModel<TabItem>>,
    /// the Slint list-model backing `pane-cells` (the N-way pane
    /// repeater in `app.slint`). Lives on `State` (like `io`/
    /// `launchpad_recents_model` above) rather than being threaded through
    /// `render_active`/`tick_tab`'s many call sites. Only rebuilt when the
    /// active tab's pane count is `> 1` — single-pane tabs (the common case)
    /// never touch this model, keeping the feature zero-cost when unsplit.
    pane_model: Rc<VecModel<crate::PaneCell>>,
    /// Slint overlays for the draggable boundaries in `pane_model`.
    pane_divider_model: Rc<VecModel<crate::PaneDivider>>,
    /// Broadcast-targeting-menu UI state (see `panes::wire_broadcast_target`).
    /// `bc_check_model`/`bc_group_model` back the popup's per-pane checkbox
    /// list and saved-group list; `bc_draft` is the in-progress custom
    /// selection while the popup is open (applied into the active tab's
    /// `Tab::broadcast_target` on "Apply"/"Save as group").
    bc_check_model: Rc<VecModel<bool>>,
    bc_group_model: Rc<VecModel<SharedString>>,
    bc_draft: BTreeSet<usize>,
    /// Mirror of `AppWindow.broadcast-active` so pane-cell builders and in-place
    /// refreshers resolve `PaneCell.receives_broadcast` from the exact same
    /// window-level flag without requiring an `AppWindow` handle.
    broadcast_active: bool,
    /// Shared dialog reply queues and command-palette handles so `panes::do_split`
    /// and `palette::dispatch_palette_action` can open saved connections or
    /// reopen the command palette in split-picker mode without widening every
    /// shortcut/callback signature.
    hk_pending: HkQueue,
    cert_pending: CertQueue,
    kbd_pending: KbdQueue,
    palette_model: Rc<VecModel<PaletteAction>>,
    palette_payloads: Rc<RefCell<Vec<palette::PalettePayload>>>,
    palette_mode: palette::PaletteMode,
    /// `Some(_)` only when the composition root actually started the
    /// agent-mode proxy this session - see [`crate::AgentModeConfig`]'s doc
    /// comment. Lives on `State` (like `session_provider` above) so every
    /// launch function (`sessions::open_ssh_tab`/`open_rdp_tab`, quick-connect,
    /// broadcast) - all of which already take `state: &Rc<RefCell<State>>`,
    /// not the wider `Ctx` - can reach it for the execute-scope gate without
    /// widening their signatures. Unconditional field for the same reason
    /// `AppConfig`'s is; only the code that *reads* it for a real decision
    /// (`settings_ctl`'s agent-mode wiring, `sessions::agent_mode_execute_blocked`)
    /// is `#[cfg(feature = "agent-mode")]`-gated - a non-agent-mode build
    /// never meaningfully reads it (it's always `None` there).
    #[allow(dead_code)]
    agent_mode: Option<crate::AgentModeConfig>,
    update: Option<UpdateHandle>,
    update_snapshot: Option<UpdateSnapshot>,
    update_auto_started: bool,
    update_poll_until: Option<std::time::Instant>,
    update_started_at: std::time::Instant,
    /// Weak handle to the adaptive redraw scheduler owned by `run` /
    /// `TestHarness` (weak so dropping the harness breaks ownership cleanly
    /// without reference cycles).
    redraw: Weak<RedrawScheduler>,
    /// Cached scalar state of the P14.14a drop-zone overlay so drag motion
    /// only writes changed properties to `AppWindow` and never rebuilds models.
    drop_overlay: panes::DropOverlayCache,
    /// Weak handle to the shared resize-debounce timer owned by `Ctx`, allowing
    /// keyboard pane-resize repeats to coalesce remote resizes without creating
    /// a `State -> Timer -> State` reference cycle.
    resize_debounce: Weak<Timer>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.sys_clipboard.shutdown();
        let clipboard_results = self.sys_clipboard.drain_results();
        let Some(root) = self.secure_clipboard_root.as_ref() else {
            return;
        };
        let mut paths = BTreeSet::new();
        if let Some(path) = clipboard_results
            .observation
            .and_then(|observation| observation.source_staging_root)
        {
            paths.insert(path);
        }
        paths.extend(clipboard_results.retired_source_roots);
        if let Some((_, path)) = self.clipboard_staged_lease.take() {
            paths.insert(path);
        }
        paths.extend(self.clipboard_source_leases.drain().map(|(path, _)| path));
        for pending in self.clipboard_pending_remote.values() {
            if let Some(path) = pending.staging_root.as_ref() {
                paths.insert(path.clone());
            }
        }
        for path in paths {
            let _ = root.cleanup_staging_path(&path);
        }
    }
}

impl State {
    fn allocate_endpoint_id(&mut self) -> Option<cm_core::SessionEndpointId> {
        let value = self.next_endpoint_id;
        self.next_endpoint_id = self.next_endpoint_id.checked_add(1)?;
        Some(cm_core::SessionEndpointId(value))
    }

    fn current_grid(&self) -> TerminalSize {
        if self.surface_w <= 0.0 || self.surface_h <= 0.0 {
            return INITIAL_SIZE;
        }
        let probe = TerminalRenderer::with_font_system(
            self.fonts.clone(),
            &self.font_family,
            self.font_size_px,
            self.scale,
            TerminalTheme::dark(),
        );
        util::grid_for(&probe, self.surface_w, self.surface_h, self.scale)
    }

    fn target_px(&self) -> Option<(u32, u32)> {
        if self.surface_w > 0.0 && self.surface_h > 0.0 {
            Some((
                (self.surface_w * self.scale).round().max(1.0) as u32,
                (self.surface_h * self.scale).round().max(1.0) as u32,
            ))
        } else {
            None
        }
    }

    /// Full unpadded `session-area` logical dimensions, falling back to
    /// `(surface_w, surface_h)` when only `surface_w/h` were seeded directly.
    fn effective_session_area(&self) -> (f32, f32) {
        if self.session_area_w > 0.0 && self.session_area_h > 0.0 {
            (self.session_area_w, self.session_area_h)
        } else {
            (self.surface_w, self.surface_h)
        }
    }

    fn rdp_target_px(&self) -> Option<(u32, u32)> {
        let (w, h) = self.effective_session_area();
        if w > 0.0 && h > 0.0 {
            Some((
                (w * self.scale).round().max(1.0) as u32,
                (h * self.scale).round().max(1.0) as u32,
            ))
        } else {
            None
        }
    }

    fn single_pane_surface_dims(&self, is_rdp: bool) -> (f32, f32) {
        if is_rdp {
            self.effective_session_area()
        } else {
            (self.surface_w, self.surface_h)
        }
    }

    fn viewport_geometry(&self) -> ViewportGeometry {
        let (area_w, area_h) = self.effective_session_area();
        ViewportGeometry {
            term_w: self.surface_w,
            term_h: self.surface_h,
            area_w,
            area_h,
            scale: self.scale,
            font_size_px: self.font_size_px,
        }
    }

    pub(super) fn arm_update_poll(&mut self, duration: Duration) {
        let deadline = std::time::Instant::now() + duration;
        self.update_poll_until = Some(match self.update_poll_until {
            Some(existing) if existing > deadline => existing,
            _ => deadline,
        });
    }

    pub(super) fn wake_redraw(&self) {
        if let Some(scheduler) = self.redraw.upgrade() {
            scheduler.wake();
        }
    }

    /// Wake the redraw scheduler only when live sessions or pending polls
    /// exist, so benign actions on sessionless Home (like window resize) keep
    /// the timer hibernated.
    pub(super) fn wake_if_live(&self) {
        let (_, can_hibernate) = self.redraw_idle_eligibility();
        if !can_hibernate {
            self.wake_redraw();
        }
    }

    /// Returns `(has_connecting, can_hibernate)` for the adaptive redraw
    /// scheduler.
    pub(super) fn redraw_idle_eligibility(&self) -> (bool, bool) {
        let mut has_live_session = false;
        let mut has_connecting = false;
        let mut has_pending_search = false;
        for tab in &self.tabs {
            if tab.is_empty {
                continue;
            }
            if tab.search.has_pending() {
                has_pending_search = true;
            }
            for pane in tab.panes_iter() {
                match pane.session.status() {
                    SessionStatus::Connecting => {
                        has_live_session = true;
                        has_connecting = true;
                    }
                    SessionStatus::Connected => {
                        has_live_session = true;
                    }
                    SessionStatus::Disconnected
                    | SessionStatus::Exited(_)
                    | SessionStatus::Failed(_)
                    | SessionStatus::ResourceLimit => {}
                }
            }
        }
        let now = std::time::Instant::now();
        let update_in_flight = self.update.is_some()
            && (!self.update_auto_started
                || self.update_poll_until.is_some_and(|until| now < until)
                || self.update_snapshot.is_none()
                || self.update_snapshot.as_ref().is_some_and(|snap| {
                    matches!(
                        snap.state,
                        cm_update::UpdateState::Checking { .. }
                            | cm_update::UpdateState::Downloading { .. }
                            | cm_update::UpdateState::Preparing { .. }
                            | cm_update::UpdateState::Installing { .. }
                    )
                }));
        let can_hibernate = !has_live_session
            && self.detached.is_empty()
            && self.pending_terminal_buffer_copy.is_none()
            && self.update_restart_deadline.is_none()
            && self.clipboard_pending_remote.is_empty()
            && !self.sys_clipboard.has_pending_work()
            && !has_pending_search
            && !update_in_flight;
        (has_connecting, can_hibernate)
    }
}

/// Per-connection FIFO queue for the SSH host-key dialog.
///
/// Stores `(HostKeyInfo, Sender<HostKeyDecision>)` tuples so concurrent SSH
/// panes enqueue behind the currently displayed prompt without overwriting its
/// UI fields; answering pops the front and immediately presents the next queued
/// host key if one is waiting.
type HkQueue = Arc<Mutex<std::collections::VecDeque<(HostKeyInfo, Sender<HostKeyDecision>)>>>;

/// Per-connection FIFO queue for the RDP certificate dialog, mirroring
/// [`HkQueue`]: concurrent RDP panes never clobber an active certificate prompt
/// or drop an unanswered sender.
type CertQueue = Arc<Mutex<std::collections::VecDeque<(CertInfo, Sender<CertDecision>)>>>;

/// Send-safe display payload for one queued SSH keyboard-interactive round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KbdPromptPayload {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) instructions: String,
    pub(super) prompts: Vec<(String, bool)>,
}

/// Queue state for SSH keyboard-interactive prompts with a monotonic prompt ID
/// and `active_id` tracking so enqueuing a second round never resets or clobbers
/// the user's in-progress answers in the active prompt.
#[derive(Debug, Default)]
pub(super) struct KbdQueueState {
    pub(super) next_id: u64,
    pub(super) active_id: Option<u64>,
    pub(super) queue:
        std::collections::VecDeque<(KbdPromptPayload, Sender<Option<Vec<cm_core::Secret>>>)>,
}

/// Per-connection FIFO queue for the SSH keyboard-interactive dialog.
/// `None` means the user cancelled the prompt (aborts that auth attempt);
/// `Some(answers)` carries one [`cm_core::Secret`] per prompt, in order.
type KbdQueue = Arc<Mutex<KbdQueueState>>;

/// Bundles the handles every `wire_*` setup function needs: the live
/// `AppWindow`, shared `State`, the Slint list models, the storage/secrets
/// adapters, and the pending-decision queues for the host-key/cert dialogs.
///
/// Built once in [`run`] after all models + initial state are constructed,
/// then passed by reference to each feature module's `wire_*` function. Pure
/// parameter bundling with no behavior of its own.
// `pub(crate)`, not private: `lib.rs`'s `build_for_test` needs to name
// this type to box it up as the test harness's keepalive handle. Its fields
// stay private - only this crate's `controller` module (and submodules) can
// reach into it; `lib.rs` only ever holds an opaque `Ctx` value, never reads
// it.
pub(crate) struct Ctx {
    ui: AppWindow,
    state: Rc<RefCell<State>>,
    tab_model: Rc<VecModel<TabItem>>,
    conn_model: Rc<VecModel<ConnRow>>,
    cred_model: Rc<VecModel<CredRow>>,
    palette_model: Rc<VecModel<PaletteAction>>,
    palette_payloads: Rc<RefCell<Vec<palette::PalettePayload>>>,
    toast_model: Rc<VecModel<ToastEntry>>,
    toast_next_id: Rc<RefCell<i32>>,
    repo: Arc<dyn cm_core::ConnectionRepository>,
    config_store: Arc<dyn cm_core::AppConfigStore>,
    config_path: std::path::PathBuf,
    app_state: Arc<dyn cm_core::AppStateRepository>,
    secrets: Arc<dyn cm_core::CredentialStore>,
    hk_pending: HkQueue,
    cert_pending: CertQueue,
    kbd_pending: KbdQueue,
    resize_debounce: Rc<Timer>,
}

/// Surface an operation failure without exposing secret material. Credential
/// backends can legitimately require an unlocked desktop keyring or reject an
/// improperly signed build, so logging alone is not sufficient UX.
pub(super) fn push_error_toast(
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    message: impl Into<SharedString>,
) {
    let id = {
        let mut next = toast_next_id.borrow_mut();
        let id = *next;
        *next += 1;
        id
    };
    toast_model.push(ToastEntry {
        id,
        message: message.into(),
        kind: 3,
    });
}

/// Test-only observation seam for real pointer-boundary tests. The returned
/// closure reads the same active pane selection that rendering/copy consume;
/// callers still have to create it through the wired Slint surface.
#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn terminal_selection_probe(ctx: &Ctx) -> Box<dyn Fn() -> bool> {
    let state = ctx.state.clone();
    Box::new(move || {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(st.active) else {
            return false;
        };
        tab.focused_pane()
            .is_some_and(|pane| pane.sel.selection().is_some())
    })
}

#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn terminal_paste_request_probe(ctx: &Ctx) -> Box<dyn Fn() -> usize> {
    let state = ctx.state.clone();
    Box::new(move || {
        state
            .borrow()
            .sys_clipboard
            .pending_terminal_text_requests()
    })
}

#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn ui_text_copy_submission_count_probe(ctx: &Ctx) -> Box<dyn Fn() -> usize> {
    let state = ctx.state.clone();
    Box::new(move || state.borrow().ui_text_copy_submission_count)
}

#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn active_tab_pane_render_counts_probe(ctx: &Ctx) -> Box<dyn Fn() -> Vec<u64>> {
    let state = ctx.state.clone();
    Box::new(move || {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(st.active) else {
            return Vec::new();
        };
        tab.panes_iter()
            .map(|pane| pane.renderer.render_count())
            .collect()
    })
}

/// Test-only observation seam returning each live tab's `(is_home, focused_pane,
/// Vec<(PaneRect, Option<ConnectionId>, String /* status dot */)>)` so layout
/// persistence/restore and group-grid tests can assert exact pane geometry,
/// focus, per-pane origin, and failure presentation directly.
#[cfg(any(test, feature = "ui-introspection"))]
#[allow(clippy::type_complexity)]
pub(crate) fn tab_layouts_probe(
    ctx: &Ctx,
) -> Box<
    dyn Fn() -> Vec<(
        bool,
        usize,
        Vec<(cm_session::PaneRect, Option<cm_core::ConnectionId>, String)>,
    )>,
> {
    let state = ctx.state.clone();
    Box::new(move || {
        let st = state.borrow();
        st.tabs
            .iter()
            .map(|tab| {
                let rects = tab.pane_group.rects();
                let panes = rects
                    .into_iter()
                    .map(|rect| {
                        let pane = tab.pane(rect.pane);
                        let origin = pane.and_then(|p| p.origin_connection_id);
                        let status = pane
                            .map(|p| session_status_dot(&p.session.status()).to_owned())
                            .unwrap_or_default();
                        (rect, origin, status)
                    })
                    .collect();
                (tab.is_empty, tab.pane_group.focused(), panes)
            })
            .collect()
    })
}

#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn rdp_frame_to_image_count() -> usize {
    sessions::frame_to_image_call_count()
}

/// Shared assembly behind [`run`] (production) and [`build_for_test`] ('s
/// hermetic element-test harness): model setup + every `wire_*`
/// registration, through wiring the redraw timer and (if applicable)
/// restoring the last session's tabs. Stops **short** of: entering the event
/// loop, the env-var debug hooks (`util::wire_env_hooks`), the OS-accent
/// live-watch thread, and the single-instance
/// activation listener - [`run`] adds all of those; [`build_for_test`] adds
/// none of them (irrelevant, or actively non-deterministic, for hermetic
/// tests).
///
/// Returns the live `AppWindow` handle (a cheap strong-reference clone -
/// `ctx.ui` also refers to the same live window), the [`Ctx`] bundle, and the
/// redraw [`Timer`]. The caller MUST keep the latter two alive for as long as
/// the window should keep ticking: `Ctx` owns the resize-debounce timer and
/// every model handle the wired callbacks close over, and a dropped Slint
/// [`Timer`] stops firing.
fn resolve_startup_settings(
    preloaded: Option<cm_core::AppSettings>,
    store: &dyn cm_core::AppConfigStore,
) -> cm_core::AppSettings {
    if let Some(settings) = preloaded {
        return settings;
    }
    let svc = SettingsService::new(store);
    match svc.load_with_warnings() {
        Ok(loaded) => {
            for warning in loaded.warnings {
                tracing::warn!(
                    key = warning.key.as_str(),
                    value = %warning.value,
                    "invalid config value, using default: {}",
                    warning.message
                );
            }
            loaded.settings
        }
        Err(e) => {
            tracing::warn!("failed to load settings: {e}");
            cm_core::AppSettings::default()
        }
    }
}

fn assemble(
    config: AppConfig,
) -> Result<(AppWindow, Ctx, Rc<RedrawScheduler>, String), slint::PlatformError> {
    let repo = config.repo;
    let import_repo = config.import_repo;
    let config_store = config.config_store;
    let preloaded_settings = config.preloaded_settings;
    let config_path = config.config_path;
    let app_state = config.app_state;
    let secrets = config.secrets;
    let session_provider = config.session_provider;
    let secure_clipboard_root = config.secure_clipboard_root;
    let first_launch = config.first_launch;
    let agent_mode = config.agent_mode;
    let update = config.update;
    let build_identity = config.build_identity;

    let ui = AppWindow::new()?;
    // The native adapter owns the local workspace, so the common UI's
    // authority-gated controls are writable once the native window is built.
    ui.set_workspace_writable(true);
    ui.set_settings_build_version(build_identity.version.into());
    ui.set_settings_build_details(build_identity.details.into());
    util::apply_platform_shell_placeholders(&ui);
    let scale = ui.window().scale_factor();

    // push the real OS accent into `Theme.os-accent-color` before any
    // persisted settings are applied, so a persisted "OS accent" selection resolves to
    // a live color immediately rather than the compiled-in Slint default.
    util::push_os_accent(&ui, cm_platform::accent::os_accent());

    let tab_model: Rc<VecModel<TabItem>> = Rc::new(VecModel::default());
    ui.set_tabs(ModelRc::from(tab_model.clone()));

    let conn_model: Rc<VecModel<ConnRow>> = Rc::new(VecModel::default());
    ui.set_connections(ModelRc::from(conn_model.clone()));

    let cred_model: Rc<VecModel<CredRow>> = Rc::new(VecModel::default());
    ui.set_credentials(ModelRc::from(cred_model.clone()));

    let (initial_actions, initial_payloads) = palette::initial_palette_entries();
    let palette_model: Rc<VecModel<PaletteAction>> = Rc::new(VecModel::from(initial_actions));
    let palette_payloads: Rc<RefCell<Vec<palette::PalettePayload>>> =
        Rc::new(RefCell::new(initial_payloads));
    ui.set_palette_actions(ModelRc::from(palette_model.clone()));

    // the Launchpad's recents list + "+" context menu top-5 recents +
    // shared shortcut reference from `crate::shortcuts`.
    let launchpad_recents_model: Rc<VecModel<crate::RecentItem>> = Rc::new(VecModel::default());
    ui.set_launchpad_recents(ModelRc::from(launchpad_recents_model.clone()));
    let launchpad_saved_layouts_model: Rc<VecModel<crate::SavedLayoutItem>> =
        Rc::new(VecModel::default());
    ui.set_launchpad_saved_layouts(ModelRc::from(launchpad_saved_layouts_model.clone()));
    ui.set_launchpad_shortcuts(ModelRc::from(Rc::new(VecModel::from(
        crate::shortcuts::home_shortcut_items(),
    ))));
    ui.set_launchpad_greeting(SharedString::from(launchpad::current_greeting()));
    let new_tab_recents_model: Rc<VecModel<crate::RecentItem>> = Rc::new(VecModel::default());
    ui.set_new_tab_recents(ModelRc::from(new_tab_recents_model.clone()));

    // toast model.
    let toast_model: Rc<VecModel<ToastEntry>> = Rc::new(VecModel::default());
    ui.set_toasts(ModelRc::from(toast_model.clone()));
    // Toast counter - gives each toast a unique id so we can remove it by id.
    let toast_next_id: Rc<RefCell<i32>> = Rc::new(RefCell::new(0));

    // N-way pane repeater model + broadcast-targeting-menu models.
    let pane_model: Rc<VecModel<crate::PaneCell>> = Rc::new(VecModel::default());
    ui.set_pane_cells(ModelRc::from(pane_model.clone()));
    let pane_divider_model: Rc<VecModel<crate::PaneDivider>> = Rc::new(VecModel::default());
    ui.set_pane_dividers(ModelRc::from(pane_divider_model.clone()));
    let bc_check_model: Rc<VecModel<bool>> = Rc::new(VecModel::default());
    ui.set_broadcast_pane_checks(ModelRc::from(bc_check_model.clone()));
    let bc_group_model: Rc<VecModel<SharedString>> = Rc::new(VecModel::default());
    ui.set_broadcast_saved_groups(ModelRc::from(bc_group_model.clone()));

    // Load persisted settings (reuse preloaded snapshot when supplied) -----
    let stored_settings = resolve_startup_settings(preloaded_settings, config_store.as_ref());
    let configured_font_family = stored_settings.font_family.clone();
    let stored_app_state = match AppStateService::new(app_state.as_ref()).load() {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!("failed to load application state: {error}");
            cm_core::AppState::default()
        }
    };
    let migrated_legacy_settings_panel = stored_app_state.active_panel == 2;
    settings_ctl::apply_settings_to_ui(&stored_settings, &stored_app_state, &ui);
    if migrated_legacy_settings_panel
        && let Err(error) = AppStateService::new(app_state.as_ref()).save_active_panel(0)
    {
        tracing::warn!("migrate legacy active_panel=2: {error}");
    }
    #[cfg(feature = "agent-mode")]
    {
        ui.set_agent_mode_available(true);
        ui.set_agent_mode_enabled(stored_settings.automation.enabled);
        ui.set_agent_mode_scope_read(stored_settings.automation.scopes.read);
        ui.set_agent_mode_scope_write(stored_settings.automation.scopes.write);
        ui.set_agent_mode_scope_execute(stored_settings.automation.scopes.execute);
        ui.set_agent_mode_connection_details(
            agent_mode
                .as_ref()
                .map(|config| format!("127.0.0.1:{}", config.external_port))
                .unwrap_or_default()
                .into(),
        );
    }
    util::apply_early_env_overrides(&ui);

    // Load initial tree data.
    let conn_tree = match ConnectionTree::load(repo.as_ref()) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("failed to load connections: {e}");
            ConnectionTree::new(vec![], vec![])
        }
    };
    let keys_panel = match KeysPanel::load(repo.as_ref()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("failed to load credentials: {e}");
            KeysPanel::new(vec![], vec![])
        }
    };

    let hk_pending: HkQueue = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let cert_pending: CertQueue = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let kbd_pending: KbdQueue = Arc::new(Mutex::new(KbdQueueState::default()));
    let resize_debounce = Rc::new(Timer::default());

    let fonts = TerminalFontSystem::shared_fast_startup();
    let font_family = fonts.resolve_family(&stored_settings.font_family);
    let terminal_padding = ui.global::<crate::Theme>().get_terminal_padding();
    let state = Rc::new(RefCell::new(State {
        tabs: Vec::new(),
        active: 0,
        fonts,
        font_family,
        scale,
        surface_w: 0.0,
        surface_h: 0.0,
        session_area_w: 0.0,
        session_area_h: 0.0,
        terminal_padding,
        conn_tree,
        keys_panel,
        // Created lazily; fails soft if arboard has no clipboard (e.g. no display in CI).
        sys_clipboard: PlatformClipboardHandle::spawn(secure_clipboard_root.clone()),
        detached: Vec::new(),
        last_active_tab: 0,
        // persist terminal rendering font size and local shell defaults.
        font_size_px: stored_settings.font_size as f32,
        local_settings: settings_ctl::local_settings_from_app(&stored_settings),
        plain_copy_paste_shortcuts: stored_settings.plain_copy_paste_shortcuts,
        copy_on_select: stored_settings.copy_on_select,
        confirm_close_active_tab: stored_settings.confirm_close_active_tab,
        confirm_quit_active_connections: stored_settings.confirm_quit_active_connections,
        auto_accept_ssh_host_keys: stored_settings.auto_accept_ssh_host_keys,
        auto_accept_rdp_certificates: stored_settings.auto_accept_rdp_certificates,
        pending_close: None,
        pending_rename_tab_num: None,
        pending_layout_dialog: None,
        pending_group_grid_confirm: None,
        close_modal_global_keys: BTreeSet::new(),
        close_modal_rdp_keys: BTreeSet::new(),
        suppressed_rdp_shortcut_keys: BTreeSet::new(),
        keymap: stored_settings.keymap.clone(),
        global_shortcut_latch: crate::shortcuts::GlobalShortcutReleaseLatch::default(),
        shortcut_recorder: settings_ctl::ShortcutRecorderState::default(),
        rdp_modifiers_held: false,
        quit_confirmed: false,
        update_restart_deadline: None,
        terminal_theme: stored_settings.terminal_theme,
        scrollback_limit: stored_settings.scrollback_limit,
        app_state: app_state.clone(),
        // search/filter boxes start empty.
        conn_filter: String::new(),
        cred_filter: String::new(),
        // see the `io` field doc comment.
        io: import_export::ImportExportHandles {
            repo: repo.clone(),
            import_repo: import_repo.clone(),
            secrets: secrets.clone(),
            conn_model: conn_model.clone(),
            cred_model: cred_model.clone(),
            toast_model: toast_model.clone(),
            toast_next_id: toast_next_id.clone(),
            // no import is ever mid-password-prompt at startup.
            pending_import_path: Rc::new(RefCell::new(None)),
            pending_import_password: Rc::new(RefCell::new(String::new())),
        },
        // see the field doc comment.
        session_provider,
        next_endpoint_id: 1,
        clipboard_owner: None,
        clipboard_demand_generation: 0,
        clipboard_bridge_disabled: false,
        next_local_clipboard_revision: 1,
        clipboard_endpoint_sync: HashMap::new(),
        clipboard_pending_remote: HashMap::new(),
        clipboard_remote_origin: None,
        clipboard_staged_lease: None,
        clipboard_source_leases: HashMap::new(),
        clipboard_observed_source: None,
        pending_terminal_buffer_copy: None,
        #[cfg(any(test, feature = "ui-introspection"))]
        ui_text_copy_submission_count: 0,
        pointer_gesture: None,
        scroll_rev: 0,
        secure_clipboard_root,
        // see the field doc comment.
        launchpad_recents_model: launchpad_recents_model.clone(),
        launchpad_saved_layouts_model: launchpad_saved_layouts_model.clone(),
        new_tab_recents_model: new_tab_recents_model.clone(),
        // see the field doc comment.
        tab_model: tab_model.clone(),
        pane_model: pane_model.clone(),
        pane_divider_model: pane_divider_model.clone(),
        bc_check_model: bc_check_model.clone(),
        bc_group_model: bc_group_model.clone(),
        bc_draft: BTreeSet::new(),
        broadcast_active: false,
        hk_pending: hk_pending.clone(),
        cert_pending: cert_pending.clone(),
        kbd_pending: kbd_pending.clone(),
        palette_model: palette_model.clone(),
        palette_payloads: palette_payloads.clone(),
        palette_mode: palette::PaletteMode::Normal,
        // see the field doc comment.
        agent_mode,
        update,
        update_snapshot: None,
        update_auto_started: false,
        update_poll_until: None,
        update_started_at: std::time::Instant::now(),
        redraw: Weak::new(),
        drop_overlay: panes::DropOverlayCache::default(),
        resize_debounce: Rc::downgrade(&resize_debounce),
    }));

    settings_ctl::apply_terminal_font_settings_to_ui(&state.borrow(), &ui);

    {
        let st = state.borrow();
        tree_ctl::refresh_conn_model(&st, &conn_model);
        keys_ctl::refresh_cred_model(&st, &cred_model);
        keys_ctl::refresh_cred_name_list(&st, &ui);
        tree_ctl::refresh_group_name_list(&st, &ui);
        launchpad::refresh_new_tab_recents(&st);
    }

    // Initial tab(s) (empty/launchpad home + restore) -
    // The very first-ever launch always opens a plain local shell (nothing to
    // restore, no recents yet) - established design, unchanged. Otherwise,
    // "restore last session" (when enabled and there is something to
    // restore) takes priority; that needs `ctx` (the credentialed connect
    // path), so it runs just below, after `ctx` exists. A clean start, or a
    // restore attempt with nothing usable to restore, lands on the
    // Launchpad-fronted empty/home tab instead of blindly opening a shell.
    let restore_snapshot = if first_launch {
        None
    } else if stored_settings.startup == cm_core::StartupBehavior::Restore {
        match AppStateService::new(app_state.as_ref()).load_session_tabs_v2() {
            Ok(snap) => snap,
            Err(e) => {
                tracing::warn!("failed to load session-tab v2 snapshot: {e}");
                None
            }
        }
    } else {
        None
    };

    if first_launch {
        tabs::open_local_tab(&state, &tab_model, &ui);
    } else if restore_snapshot.is_none() {
        tabs::open_empty_tab(&state, &tab_model, &ui);
    }
    // else: restored below once `ctx` exists.

    let ctx = Ctx {
        ui,
        state: state.clone(),
        tab_model: tab_model.clone(),
        conn_model: conn_model.clone(),
        cred_model: cred_model.clone(),
        palette_model: palette_model.clone(),
        palette_payloads: palette_payloads.clone(),
        toast_model: toast_model.clone(),
        toast_next_id: toast_next_id.clone(),
        repo: repo.clone(),
        config_store: config_store.clone(),
        config_path,
        app_state: app_state.clone(),
        secrets: secrets.clone(),
        hk_pending: hk_pending.clone(),
        cert_pending: cert_pending.clone(),
        kbd_pending: kbd_pending.clone(),
        resize_debounce: resize_debounce.clone(),
    };

    close::wire_close_confirmation(&ctx);
    tabs::wire_tabs(&ctx);
    sessions::wire_sessions(&ctx);
    search::wire_search(&ctx);
    panes::wire_panes(&ctx);
    tree_ctl::wire_tree_ctl(&ctx);
    keys_ctl::wire_keys_ctl(&ctx);
    settings_ctl::wire_settings_ctl(&ctx);
    updates::wire_settings(&ctx);
    ctx.ui
        .set_update_enabled(ctx.state.borrow().update.is_some());
    if ctx.state.borrow().update.is_none() {
        ctx.ui
            .set_update_status("Automatic updates are unavailable in this build".into());
    }
    palette::wire_palette(&ctx);
    overlays::wire_overlays(&ctx);
    launchpad::wire_launchpad(&ctx);
    layouts::wire_layouts(&ctx);
    import_export::wire_import_export(&ctx);

    // Redraw timer - -------------------------------------------------------
    let redraw = sessions::wire_tick(&ctx);

    if let Some(snap) = restore_snapshot {
        startup::restore_session_tabs(&ctx, snap);
    }

    if migrated_legacy_settings_panel {
        ctx.ui.invoke_open_settings_page();
    }

    let ui_out = ctx.ui.clone_strong();
    Ok((ui_out, ctx, redraw, configured_font_family))
}

/// Build and run the ConMan application.
///
/// # Errors
/// Returns a [`slint::PlatformError`] if the window/backend cannot be created.
pub fn run(config: AppConfig) -> Result<(), slint::PlatformError> {
    // A6: this crate's own share of "how long did startup take" -
    // main.rs already logs A1 (process start) before calling here; this
    // Instant doesn't reach back into that (no shared clock needed), it just
    // times this function's own work (assemble + wiring) through to handing
    // control to the event loop.
    let t0 = std::time::Instant::now();
    // Taken before `assemble` consumes the rest of `config` - only the
    // single-instance listener below needs it, and `assemble` (shared with
    // the test seam, which never has one) has no use for this field.
    let mut config = config;
    let activation_rx = config.activation_rx.take();

    let (_ui, ctx, _redraw, configured_font_family) = assemble(config)?;

    // Enumerate OS monospace and fallback fonts off the startup critical path
    // strictly in production `run` (never in `build_for_test`), keeping all
    // headless element-test binaries hermetic and thread-free while desktop
    // launches paint immediately using the 5 bundled faces.
    //
    // `Rc<RefCell<State>>` is `!Send` and stays strictly on the UI thread; the
    // background thread notifies the event loop via `invoke_from_event_loop`,
    // which claims and executes this one-shot UI-thread hook.
    thread_local! {
        static FONT_SCAN_READY_HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }
    struct FontScanHookGuard;
    impl Drop for FontScanHookGuard {
        fn drop(&mut self) {
            FONT_SCAN_READY_HOOK.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }
    let _font_scan_hook_guard = FontScanHookGuard;
    {
        let fonts = ctx.state.borrow().fonts.clone();
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        FONT_SCAN_READY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let Some(ui) = weak.upgrade() else { return };
                {
                    let mut st = state.borrow_mut();
                    let resolved = st.fonts.resolve_family(&configured_font_family);
                    st.font_family.clone_from(&resolved);
                    for tab in &mut st.tabs {
                        for pane in tab.panes_iter_mut() {
                            pane.renderer.set_preferred_family(&resolved);
                        }
                    }
                    settings_ctl::apply_terminal_font_settings_to_ui(&st, &ui);
                }
                tabs::apply_settled_resize(&state, &ui);
            }));
        });
        TerminalFontSystem::spawn_os_font_scan(fonts, || {
            let _ = slint::invoke_from_event_loop(|| {
                let hook = FONT_SCAN_READY_HOOK.with(|slot| slot.borrow_mut().take());
                if let Some(hook) = hook {
                    hook();
                }
            });
        });
    }

    // Optional headless test hooks - ---------------------------------------
    let mut hooks: Vec<Timer> = Vec::new();
    util::wire_env_hooks(&ctx, &mut hooks);

    // best-effort live OS accent-change watch. `watch_os_accent`
    // is a no-op (returns `false`, spawns nothing) on platforms/desktops with no
    // such signal (Windows in this pass, Linux without a portal) - `os_accent`
    // above already covered the startup value for those.
    {
        let weak = ctx.ui.as_weak();
        cm_platform::accent::watch_os_accent(move |color| {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    util::push_os_accent(&ui, color);
                }
            });
        });
    }

    // single-instance activation — a second `conman` launch asked us to
    // come to the foreground. The composition root already validated the
    // handshake (see `cm_platform::single_instance`); here we just react to
    // each `` on a background thread and hop onto the UI thread to un-
    // minimize and (re)show the window. Actually raising the window above
    // others is best-effort and OS/window-manager dependent — Slint's public
    // `Window` API has no direct "bring to front"/focus primitive, so
    // `set_minimized(false)` + `show` is the most we can portably do.
    if let Some(rx) = activation_rx {
        let weak = ctx.ui.as_weak();
        std::thread::spawn(move || {
            while rx.recv().is_ok() {
                let weak = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = weak.upgrade() else { return };
                    let win = ui.window();
                    win.set_minimized(false);
                    let _ = win.show();
                });
            }
        });
    }

    // A6.
    tracing::info!(
        elapsed_ms = t0.elapsed().as_millis(),
        "startup complete, entering event loop"
    );
    ctx.ui.run()
}

/// — test-only construction seam. Performs [`run`]'s model setup and all
/// `wire_*` registration (via the shared [`assemble`] helper) but does
/// **not** enter the event loop, and skips the production-only bits that are
/// irrelevant or actively non-deterministic for hermetic in-process tests
/// (env-var debug hooks, the OS-accent live-watch thread, the single-instance
/// activation listener). Accepts already-built
/// test doubles via the same [`AppConfig`] `run` takes (an in-memory
/// `SqliteRepository`, a mock/loopback `SessionProvider`, `activation_rx:
/// None`), so callers get a fully-wired `AppWindow` with no real I/O, no
/// display, and no background threads.
///
/// `pub(crate)`: reached from outside this crate only through the tiny public
/// forwarding wrapper `cm_ui::build_for_test` (`lib.rs`), gated the same way
/// - this keeps the seam out of the public `run` surface and preserves the
///   public `cm_ui::run` signature.
///
/// # Panics
/// Panics if `AppWindow::new` fails (e.g. no testing backend installed -
/// callers must call `i_slint_backend_testing::init_no_event_loop` or
/// `init_integration_test_with_mock_time` first). A panic (not a
/// `Result`) is deliberate: every caller is test code where an unwind is the
/// right failure mode, and it keeps this internal seam's signature simple.
#[cfg(any(test, feature = "ui-introspection"))]
pub(crate) fn build_for_test(config: AppConfig) -> (AppWindow, Ctx, Rc<RedrawScheduler>) {
    let (ui, ctx, redraw, _) =
        assemble(config).expect("cm_ui::build_for_test: AppWindow::new() failed");
    (ui, ctx, redraw)
}

#[cfg(test)]
mod toast_tests {
    use super::*;
    use slint::Model;

    #[test]
    fn credential_backend_failure_is_user_visible_and_numbered() {
        let model = Rc::new(VecModel::default());
        let next = Rc::new(RefCell::new(7));

        push_error_toast(&model, &next, "Keychain access denied");

        let toast = model.row_data(0).expect("error toast");
        assert_eq!(toast.id, 7);
        assert_eq!(toast.kind, 3);
        assert_eq!(toast.message.as_str(), "Keychain access denied");
        assert_eq!(*next.borrow(), 8);
    }
}

#[cfg(test)]
mod startup_config_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingConfigStore {
        values: Mutex<BTreeMap<String, String>>,
        get_value_calls: AtomicUsize,
        document_text_calls: AtomicUsize,
    }

    impl CountingConfigStore {
        fn with_values(pairs: &[(&str, &str)]) -> Self {
            let values = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            Self {
                values: Mutex::new(values),
                get_value_calls: AtomicUsize::new(0),
                document_text_calls: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.get_value_calls.store(0, Ordering::SeqCst);
            self.document_text_calls.store(0, Ordering::SeqCst);
        }

        fn get_value_calls(&self) -> usize {
            self.get_value_calls.load(Ordering::SeqCst)
        }

        fn document_text_calls(&self) -> usize {
            self.document_text_calls.load(Ordering::SeqCst)
        }
    }

    impl cm_core::AppConfigStore for CountingConfigStore {
        fn get_value(&self, key: &str) -> Result<Option<String>, cm_core::AppConfigError> {
            self.get_value_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.values.lock().expect("lock").get(key).cloned())
        }

        fn set_value(&self, key: &str, value: &str) -> Result<(), cm_core::AppConfigError> {
            self.values
                .lock()
                .expect("lock")
                .insert(key.to_owned(), value.to_owned());
            Ok(())
        }

        fn set_values(&self, values: &[(&str, &str)]) -> Result<(), cm_core::AppConfigError> {
            let mut map = self.values.lock().expect("lock");
            for (k, v) in values {
                map.insert((*k).to_owned(), (*v).to_owned());
            }
            Ok(())
        }

        fn document_text(&self) -> Result<String, cm_core::AppConfigError> {
            self.document_text_calls.fetch_add(1, Ordering::SeqCst);
            Ok(String::new())
        }

        fn replace_document(&self, _document: &str) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
    }

    struct StubSecrets;
    impl cm_core::CredentialStore for StubSecrets {
        fn store(
            &self,
            _id: &cm_core::CredentialRef,
            _secret: &cm_core::Secret,
        ) -> Result<(), cm_core::CredentialError> {
            Ok(())
        }

        fn get(
            &self,
            _id: &cm_core::CredentialRef,
        ) -> Result<Option<cm_core::Secret>, cm_core::CredentialError> {
            Ok(None)
        }

        fn delete(&self, _id: &cm_core::CredentialRef) -> Result<(), cm_core::CredentialError> {
            Ok(())
        }
    }

    struct StubProvider;
    impl cm_core::SessionProvider for StubProvider {
        fn spawn_local(
            &self,
            _settings: &cm_core::LocalSettings,
            _size: cm_core::TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }

        fn connect_ssh(
            &self,
            _settings: &cm_core::SshSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::ssh::SshAuthInput,
            _verifier: Arc<dyn cm_core::ssh::HostKeyVerifier>,
            _size: cm_core::TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }

        fn connect_rdp(
            &self,
            _settings: &cm_core::RdpSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::rdp::RdpAuthInput,
            _verifier: Arc<dyn cm_core::rdp::CertVerifier>,
            _endpoint_id: cm_core::SessionEndpointId,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }

        fn connect_telnet(
            &self,
            _settings: &cm_core::TelnetSettings,
            _target: cm_core::SessionNetworkTarget,
            _size: cm_core::TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            Err(cm_core::SessionSetupError::new("unused"))
        }
    }

    fn test_app_config(
        store: Arc<CountingConfigStore>,
        preloaded_settings: Option<cm_core::AppSettings>,
    ) -> AppConfig {
        let db = Arc::new(cm_storage::SqliteRepository::open_in_memory().expect("in-memory db"));
        AppConfig {
            repo: db.clone(),
            import_repo: db.clone(),
            config_store: store,
            preloaded_settings,
            config_path: std::path::PathBuf::from("test-conman.ini"),
            app_state: db,
            build_identity: crate::BuildIdentity::default(),
            secrets: Arc::new(StubSecrets),
            session_provider: Arc::new(StubProvider),
            secure_clipboard_root: None,
            activation_rx: None,
            first_launch: true,
            agent_mode: None,
            update: None,
        }
    }

    #[test]
    fn preloaded_settings_skips_startup_reads_and_reload_reads_fresh() {
        i_slint_backend_testing::init_no_event_loop();
        let store = Arc::new(CountingConfigStore::with_values(&[
            ("font-size", "19"),
            ("scrollback-limit", "5555"),
        ]));
        let preloaded = cm_core::AppSettings {
            font_family: "Deferred Os Font".to_owned(),
            font_size: 17,
            scrollback_limit: 1234,
            confirm_close_active_tab: false,
            automation: cm_core::AutomationSettings {
                enabled: true,
                scopes: cm_core::ScopeSet {
                    read: true,
                    write: false,
                    execute: true,
                },
            },
            ..cm_core::AppSettings::default()
        };

        let (ui, ctx, _redraw, configured_font_family) =
            assemble(test_app_config(store.clone(), Some(preloaded))).expect("assemble");

        assert_eq!(
            store.get_value_calls(),
            0,
            "startup must not call get_value"
        );
        assert_eq!(
            store.document_text_calls(),
            0,
            "startup must not call document_text"
        );
        assert_eq!(configured_font_family, "Deferred Os Font");
        assert_eq!(ui.get_settings_font_size(), 17);
        assert_eq!(ctx.state.borrow().scrollback_limit, 1234);
        assert!(!ctx.state.borrow().confirm_close_active_tab);
        #[cfg(feature = "agent-mode")]
        {
            assert!(ui.get_agent_mode_enabled());
            assert!(ui.get_agent_mode_scope_read());
            assert!(!ui.get_agent_mode_scope_write());
            assert!(ui.get_agent_mode_scope_execute());
        }

        // Settings › Reload must still read fresh values from config_store.
        store.reset_counts();
        ui.invoke_settings_reload_config();
        assert!(
            store.get_value_calls() > 0,
            "Settings › Reload must read fresh values from config_store"
        );
        assert_eq!(ui.get_settings_font_size(), 19);
        assert_eq!(ctx.state.borrow().scrollback_limit, 5555);
    }

    #[test]
    fn missing_preloaded_settings_falls_back_to_config_store() {
        i_slint_backend_testing::init_no_event_loop();
        let store = Arc::new(CountingConfigStore::with_values(&[
            ("font-size", "21"),
            ("font-family", "Fallback Configured Font"),
        ]));

        let (ui, ctx, _redraw, configured_font_family) =
            assemble(test_app_config(store.clone(), None)).expect("assemble");

        assert!(
            store.get_value_calls() > 0,
            "startup without preloaded_settings must read from config_store"
        );
        assert_eq!(configured_font_family, "Fallback Configured Font");
        assert_eq!(ui.get_settings_font_size(), 21);
        assert_eq!(ctx.state.borrow().font_size_px, 21.0);
    }
}
