//! `cm-ui` — the Slint user interface for ConMan.
//!
//! Hosts the Slint UI definitions, the glyph-atlas terminal renderer,
//! and the controllers/view-models that translate between the core's ports and
//! the widgets. Receives ready-to-draw snapshots and never imports a protocol
//! or storage library directly.
//!
//! The UI exposes the following components and panels:
//!
//! - [`AppConfig`] carries the repository and credential store into [`run`].
//! - [`tree`] module: `ConnectionTree` flattens groups + connections for the
//!   Connections panel.
//! - [`keys`] module: `KeysPanel` flattens credential folders + credentials
//!   for the Keys panel.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use cm_core::{
    AppConfigStore, AppSettings, AppStateRepository, ConnectionRepository, CredentialStore,
    SessionProvider,
};
#[cfg(not(target_arch = "wasm32"))]
use cm_update::UpdateHandle;

mod application_ui;
#[cfg(not(target_arch = "wasm32"))]
mod clipboard;
#[cfg(not(target_arch = "wasm32"))]
mod controller;
mod domain_ui_id;
mod input;
pub mod keys;
pub mod launchpad_query;
pub(crate) mod overlay_search;
pub(crate) mod palette;
pub(crate) mod pane_drag;
pub(crate) mod pane_split;
mod profile_validation;
mod selection;
pub mod settings_search;
pub mod shortcuts;
pub mod terminal_renderer;
pub mod tree;
mod tree_drag;

// The Slint-generated component types (from `ui/app.slint`). The generated
// code is machine-written and does not follow the workspace lints, so the
// whole module opts out.
#[allow(
    unsafe_code,
    unreachable_pub,
    missing_debug_implementations,
    clippy::all,
    clippy::pedantic,
    clippy::nursery
)]
mod generated_ui {
    slint::include_modules!();
}

// Re-export the Slint-generated types used by the controller and by
// cm-platform or tests. `Theme` is also re-exported so Rust reads shared
// layout metrics (`pane-chrome-height`, `pane-split-gutter`) and tests can
// verify token bindings directly without duplicating constants.
pub use application_ui::{
    ApplicationUiController, BrowserClipboardGesturePort, BrowserClipboardSessionKey,
    BrowserClipboardStatus, BrowserClipboardUiObserver, BrowserClipboardUiState,
    BrowserImportExportFailure, BrowserImportExportOperation, BrowserImportExportPort,
    BrowserImportExportUiObserver, BrowserImportExportUiState, CommonApplicationUiConfig,
    NoopRdpPresentationObserver, RdpGeometryObserver, RdpPresentationObserver,
    TerminalPresentationObserver, UiAttachError, attach_application_ui,
};
pub use generated_ui::{
    AppWindow, ConnRow, CredRow, KbdPromptRow, PaletteAction, PaneCell, PaneDivider, RecentItem,
    RemoteCursor, SavedLayoutItem, SessionActionEntry, SettingsFilterMask, SettingsShortcutItem,
    ShortcutRefItem, TabItem, TabListEntry, Theme, ToastEntry,
};

#[cfg(not(target_arch = "wasm32"))]
pub use controller::run;
pub use terminal_renderer::{
    CellMetrics, Rgb, TerminalFontSystem, TerminalRenderer, TerminalTheme,
};

/// Maximum character count accepted for a session-local custom tab title.
pub(crate) const MAX_CUSTOM_TAB_TITLE_LEN: usize = 64;

/// Normalize a user-supplied custom tab title: trim surrounding whitespace,
/// clamp to [`MAX_CUSTOM_TAB_TITLE_LEN`] Unicode scalar values, and return
/// `None` when empty so the automatic title is restored.
#[must_use]
pub(crate) fn normalize_custom_tab_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(MAX_CUSTOM_TAB_TITLE_LEN).collect())
    }
}

/// What the `conman` composition root exposes to the Settings UI
/// (and, once confirmed, the execute-scope launch gate) about the agent-mode
/// scope-enforcement proxy (`conman/src/agent_mode`). `cm-ui` cannot
/// depend on `conman` (the dependency points the other way — `conman` is the
/// binary crate, `cm-ui` the library it links), so this is a plain,
/// cm-ui-owned mirror of the fields `conman::agent_mode::AgentModeHandle`
/// carries, populated by `main.rs`'s composition root from its own handle.
///
/// Unconditionally defined (not `#[cfg(feature = "agent-mode")]`) so
/// `AppConfig` itself never needs conditional compilation at its call sites —
/// only the *code that acts on* `AppConfig::agent_mode` (the Settings UI
/// wiring, the indicator, the execute-gate) is feature-gated. A build without
/// the `agent-mode` feature simply never constructs a `Some(_)` here.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct AgentModeConfig {
    /// The user-facing (agent-connects-here) loopback port the proxy is
    /// bound to. Shown in the Settings UI's connection-details copy.
    pub external_port: u16,
    /// Live-reloadable granted scopes: the Settings UI's scope checkboxes
    /// write into this lock on every change; the proxy (running on its own
    /// thread in `conman`) reads it on every `tools/call` it gates. Shared,
    /// not owned - this is the exact `Arc` the proxy thread already holds.
    pub scopes: Arc<std::sync::RwLock<cm_core::ScopeSet>>,
    /// The execute-scope launch gate's signal: a count, not
    /// a bool, of agent-driven **write**-tool calls (`click_element`/
    /// `invoke_accessibility_action`/`dispatch_key_event`) currently in
    /// flight through the proxy. A plain bool would race under concurrent
    /// agent connections - each accepted connection gets its own proxy
    /// thread, so two overlapping write-tool calls could have one clear the
    /// flag while the other is still in flight, opening a window where its
    /// own triggered click wouldn't be marked. `> 0` means "an agent write
    /// interaction is in progress right now" - see
    /// [`AgentModeConfig::mcp_interaction_active`].
    ///
    /// Verified (not assumed) that the window this counts actually covers
    /// the launch callback: the vendored Slint MCP server's `click_element`/
    /// etc. handlers run on Slint's own single-threaded event loop and
    /// dispatch the pointer/key event *synchronously* (inline, before their
    /// async handler returns) - the callback a launch button would fire is
    /// guaranteed to complete before the proxy's blocking `forward` call
    /// (which brackets the increment/decrement) returns.
    pub mcp_interaction_count: Arc<std::sync::atomic::AtomicUsize>,
}

/// Display-ready build identity injected by the executable composition root.
/// Keeping owned strings here avoids coupling the UI library to the build
/// metadata crate while still giving Settings a complete, copyable surface.
#[derive(Debug, Clone, Default)]
pub struct BuildIdentity {
    pub version: String,
    pub details: String,
}

#[cfg(not(target_arch = "wasm32"))]
impl AgentModeConfig {
    /// True while at least one agent-driven write-tool call is in flight.
    /// The execute-scope launch gate refuses a launch when this is true AND
    /// `execute` isn't granted - see `sessions::agent_mode_execute_blocked`.
    ///
    /// Fail-safe, not fail-open: this can spuriously refuse a **human**
    /// launch that happens to land in the (short, ~tens-of-milliseconds)
    /// window while an unrelated agent write-tool call is in flight -
    /// over-restricting, never under-restricting. Accepted trade-off for
    /// The current design - distinguishing human
    /// from agent-injected input within the window would need event
    /// tagging inside Slint itself, out of scope here.
    pub fn mcp_interaction_active(&self) -> bool {
        self.mcp_interaction_count
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for AgentModeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentModeConfig")
            .field("external_port", &self.external_port)
            .finish_non_exhaustive()
    }
}

/// Configuration injected by the `conman` binary at startup.
///
/// `repo` and `secrets` are held as `Arc<dyn Trait>` so the controller can
/// share them across closures without lifetime issues. The binary creates the
/// concrete adapters (`SqliteRepository`, `KeyringStore`) and boxes them here.
#[cfg(not(target_arch = "wasm32"))]
pub struct AppConfig {
    /// The SQLite-backed connection and credential repository.
    pub repo: Arc<dyn ConnectionRepository>,
    /// The same SQLite adapter viewed through its atomic import capability.
    pub import_repo: Arc<dyn cm_storage::AtomicImportRepository>,
    /// The user-editable `conman.ini` preferences store.
    pub config_store: Arc<dyn AppConfigStore>,
    /// Settings already loaded by the composition root during startup, if any.
    ///
    /// When `Some`, controller startup (`assemble` and the post-font-scan
    /// hook in `run`) reuses this snapshot instead of re-reading
    /// `config_store`. When `None` (tests and direct callers), startup loads
    /// from `config_store` via `SettingsService::load_with_warnings()`.
    /// `Settings › Reload` always reads fresh from `config_store`.
    pub preloaded_settings: Option<AppSettings>,
    /// Resolved path backing `config_store`, used by Settings' Open action.
    pub config_path: std::path::PathBuf,
    /// SQLite-backed machine-local UI/runtime state.
    pub app_state: Arc<dyn AppStateRepository>,
    /// Version and diagnostic build details shown in Settings.
    pub build_identity: BuildIdentity,
    /// The OS-keychain credential store.
    pub secrets: Arc<dyn CredentialStore>,
    /// Establishes live sessions for Local, SSH, RDP, and Telnet tabs. The
    /// controller calls this port instead of naming the concrete
    /// `cm_session::{LocalTerminalSession, SshTerminalSession, RdpSession}`
    /// adapters directly — the binary builds `cm_session::
    /// SessionProviderImpl` and injects it here, mirroring `repo`/`secrets`.
    pub session_provider: Arc<dyn SessionProvider>,
    /// Process-private CLIPRDR staging root. `None` disables file clipboard
    /// while leaving text clipboard available.
    pub secure_clipboard_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    /// Receives a `` for every activation request from a second
    /// `conman` launch (delivered by `cm_platform::single_instance`). `run`
    /// spawns a small listener thread that brings the window forward on the
    /// UI thread for each message. `None` when the composition root could not
    /// acquire the single-instance lock (see `AcquireOutcome::Unavailable`) —
    /// the app still starts, it just has no activation channel.
    ///
    /// Deliberately typed as a plain `std::sync::mpsc::Receiver` rather than a
    /// `cm-platform` type so `cm-ui` does not need a dependency on
    /// `cm-platform` for this one hook.
    pub activation_rx: Option<std::sync::mpsc::Receiver<()>>,
    /// `true` only on the very first-ever launch (a brand-new DB that
    /// the composition root just seeded with demo data). The first launch
    /// always opens a plain local-shell tab, by established design,
    /// regardless of the "restore last session" setting or the Launchpad
    /// empty-workspace fallback (there is nothing to restore and no recents
    /// to show yet anyway). `false` for every later launch.
    pub first_launch: bool,
    /// `Some(_)` only when `conman` was built with the `agent-mode`
    /// feature AND the user has `automation.enabled` on (the proxy is
    /// actually listening). `None` - agent-mode off, or not compiled in -
    /// is the default/common case; see [`AgentModeConfig`]'s doc comment for
    /// why this field itself is never behind a `cfg`.
    pub agent_mode: Option<AgentModeConfig>,
    /// Shared update worker. The worker owns no UI objects; snapshots are
    /// drained by the Slint controller on its normal timer. `None` is used by
    /// legacy test fixtures that intentionally exercise the UI without a
    /// platform updater. Production builds also use `None` until a concrete
    /// backend is connected; the UI disables manual checks in that case.
    pub update: Option<UpdateHandle>,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig").finish_non_exhaustive()
    }
}

// In-process element-test harness (dev/test-only public surface).

/// A hermetically-constructed, non-event-loop-driven `AppWindow` from
/// [`build_for_test`], plus everything that must stay alive for as long as
/// the caller wants the wired callbacks/timers to keep working (the redraw
/// timer, the resize-debounce timer, every Slint list-model handle the
/// controller closed over,...). That "everything else" is intentionally
/// opaque - callers only ever need `ui` (to drive/introspect the element
/// tree); the rest exists purely to not be dropped.
///
/// Dropping a `TestHarness` tears the whole wired app down (timers stop,
/// callbacks' captured `Rc`/`Arc` handles release) - keep it alive for the
/// duration of a test scenario, same as the real `run` keeps its `Ctx`
/// alive for the duration of the event loop.
#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "ui-introspection")))]
pub struct TestHarness {
    /// The live, wired `AppWindow`. Query/drive it with
    /// `i_slint_backend_testing::ElementHandle`/`ElementRoot` the same way
    /// you would the real app's window.
    pub ui: AppWindow,
    /// The same editable configuration store used by the wired controller.
    /// Exposed only by the test harness so integration tests can verify
    /// persistence without coupling preferences back to SQLite.
    pub config_store: Arc<dyn AppConfigStore>,
    terminal_selection_probe: Box<dyn Fn() -> bool>,
    terminal_paste_request_probe: Box<dyn Fn() -> usize>,
    ui_text_copy_submission_count_probe: Box<dyn Fn() -> usize>,
    active_tab_pane_render_counts_probe: Box<dyn Fn() -> Vec<u64>>,
    #[allow(clippy::type_complexity)]
    tab_layouts_probe: Box<
        dyn Fn() -> Vec<(
            bool,
            usize,
            Vec<(cm_session::PaneRect, Option<cm_core::ConnectionId>, String)>,
        )>,
    >,
    redraw_running_probe: Box<dyn Fn() -> bool>,
    redraw_interval_ms_probe: Box<dyn Fn() -> Option<u64>>,
    _keepalive: Box<dyn std::any::Any>,
}

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "ui-introspection")))]
impl std::fmt::Debug for TestHarness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestHarness").finish_non_exhaustive()
    }
}

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "ui-introspection")))]
impl TestHarness {
    /// Whether the active terminal pane currently owns a text selection.
    /// Intended for pointer-boundary tests; production code consumes the
    /// selection internally through rendering and clipboard actions.
    #[must_use]
    pub fn has_active_terminal_selection(&self) -> bool {
        (self.terminal_selection_probe)()
    }

    /// Number of terminal paste requests currently queued at the clipboard
    /// worker. Intended for key-boundary tests that must distinguish a
    /// modifier press from an actual paste shortcut without depending on a
    /// machine's real clipboard contents.
    #[must_use]
    pub fn pending_terminal_paste_requests(&self) -> usize {
        (self.terminal_paste_request_probe)()
    }

    /// Number of accepted UI text-copy submissions, independent of the host
    /// operating system clipboard backend. Intended for bounded terminal-copy
    /// acceptance tests.
    #[must_use]
    pub fn ui_text_copy_submission_count(&self) -> usize {
        (self.ui_text_copy_submission_count_probe)()
    }

    /// Cumulative `TerminalRenderer::render_to_full` call count for each pane
    /// in the active tab, in pane-id order.
    #[must_use]
    pub fn active_tab_pane_render_counts(&self) -> Vec<u64> {
        (self.active_tab_pane_render_counts_probe)()
    }

    /// Snapshot of all live tabs: `(is_home, focused_pane, Vec<(PaneRect, Option<ConnectionId>, status_dot)>)`.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn tab_layouts_snapshot(
        &self,
    ) -> Vec<(
        bool,
        usize,
        Vec<(cm_session::PaneRect, Option<cm_core::ConnectionId>, String)>,
    )> {
        (self.tab_layouts_probe)()
    }

    /// Cumulative `frame_to_image` RGBA conversion count on the current thread.
    #[must_use]
    pub fn rdp_frame_to_image_count(&self) -> usize {
        controller::rdp_frame_to_image_count()
    }

    /// Whether the adaptive redraw timer is currently running (`false` when
    /// `Hibernated` at 0 wakeups/sec).
    #[must_use]
    pub fn redraw_running(&self) -> bool {
        (self.redraw_running_probe)()
    }

    /// Active redraw timer cadence in milliseconds (`None` when `Hibernated`,
    /// `Some(16)` when `Active`, `Some(120)` when `IdleWatch`).
    #[must_use]
    pub fn redraw_interval_ms(&self) -> Option<u64> {
        (self.redraw_interval_ms_probe)()
    }
}

/// Builds the real `AppWindow` + controller wiring
/// in-process - the same model setup and `wire_*` registration [`run`]
/// does - without entering the event loop, given already-constructed test
/// doubles in `config` (an in-memory `SqliteRepository`, a mock/loopback
/// `SessionProvider`, `activation_rx: None`). Does not change `run`'s public
/// signature or behavior; this is an additional, test-facing entry point.
///
/// Callers must first initialize `i-slint-backend-testing`'s simulated
/// backend (`i_slint_backend_testing::init_no_event_loop` for widget-only
/// checks, or `init_integration_test_with_mock_time` — **once per process**
/// — for anything that needs the redraw timer / mock time to advance). See
/// `crates/cm-ui/tests/`.
///
/// # Panics
/// Panics if the underlying `AppWindow::new` fails (see
/// [`controller::build_for_test`]'s panic doc) - acceptable for a test-only
/// entry point; a failed harness construction should abort that test loudly.
#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "ui-introspection")))]
pub fn build_for_test(config: AppConfig) -> TestHarness {
    let config_store = config.config_store.clone();
    let (ui, ctx, redraw) = controller::build_for_test(config);
    let terminal_selection_probe = controller::terminal_selection_probe(&ctx);
    let terminal_paste_request_probe = controller::terminal_paste_request_probe(&ctx);
    let ui_text_copy_submission_count_probe = controller::ui_text_copy_submission_count_probe(&ctx);
    let active_tab_pane_render_counts_probe = controller::active_tab_pane_render_counts_probe(&ctx);
    let tab_layouts_probe = controller::tab_layouts_probe(&ctx);
    let redraw_weak_running = std::rc::Rc::downgrade(&redraw);
    let redraw_running_probe: Box<dyn Fn() -> bool> = Box::new(move || {
        redraw_weak_running
            .upgrade()
            .is_some_and(|scheduler| scheduler.running())
    });
    let redraw_weak_interval = std::rc::Rc::downgrade(&redraw);
    let redraw_interval_ms_probe: Box<dyn Fn() -> Option<u64>> = Box::new(move || {
        redraw_weak_interval
            .upgrade()
            .and_then(|scheduler| scheduler.current_interval_ms())
    });
    TestHarness {
        ui,
        config_store,
        terminal_selection_probe,
        terminal_paste_request_probe,
        ui_text_copy_submission_count_probe,
        active_tab_pane_render_counts_probe,
        tab_layouts_probe,
        redraw_running_probe,
        redraw_interval_ms_probe,
        _keepalive: Box::new((ctx, redraw)),
    }
}
