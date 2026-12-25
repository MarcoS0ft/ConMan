//! Target-neutral command palette model, saved-connection ordering, and
//! multi-token candidate filter shared by both the native controller and the
//! `Application`-backed browser UI.

// Split-picker and move-pane-picker helpers are wired on native today and will
// be consumed by the browser `application_ui` palette as Part A/B land.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use cm_core::{
    Connection, ConnectionId, ConnectionSettings, Density, Group, GroupId, MAX_FONT_SIZE,
    MAX_LAYOUT_DEPTH, MAX_LAYOUT_PANES, MIN_FONT_SIZE, NamedLayout, PaneTreeSnapshot,
    TerminalTheme, ThemeMode,
    pane::{MAX_PANES, PaneLayout},
};
use slint::{Model, SharedString, VecModel};

use crate::settings_search::SettingsSection;
use crate::shortcuts::{Keymap, ShortcutId, shortcut_keys, shortcut_keys_for};
use crate::tree::conn_host_kind;
use crate::{AppWindow, PaletteAction};

pub(crate) const DEFAULT_PALETTE_PLACEHOLDER: &str = "Type a host, action, or setting\u{2026}";
pub(crate) const SAVED_CONNECTIONS_PALETTE_PLACEHOLDER: &str = "Open saved connection\u{2026}";
pub(crate) const SPLIT_PALETTE_PLACEHOLDER: &str = "Open in split\u{2026}";
pub(crate) const MOVE_PANE_PALETTE_PLACEHOLDER: &str = "Move pane to tab\u{2026}";
pub(crate) const BROWSER_MIN_FONT_SIZE: i32 = 8;
pub(crate) const PALETTE_CONTROL_TOGGLE: i32 = 1;
pub(crate) const PALETTE_CONTROL_CYCLE: i32 = 2;
pub(crate) const PALETTE_CONTROL_STEPPER: i32 = 3;
const MAX_GROUP_PATH_DEPTH: usize = 64;

/// Classification of the currently focused live session, used to show
/// context-sensitive `SESSION` actions in the command palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FocusedSessionKind {
    #[default]
    None,
    Terminal {
        has_selection: bool,
    },
    Rdp,
}

/// Active command-palette mode: normal command launcher, saved-connections
/// picker, split-pane target picker, or move-pane destination tab picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PaletteMode {
    #[default]
    Normal,
    SavedConnections,
    SplitPicker {
        layout: PaneLayout,
    },
    MovePaneTarget {
        src_tab_id: u32,
        src_pane: usize,
    },
}

/// Typed command identifier for static and contextual command-palette entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaletteCommand {
    QuickConnect,
    NewLocalTab,
    NewSshConnection,
    NewRdpConnection,
    NewTelnetConnection,
    CloseCurrentTab,
    ToggleSidebar,
    FocusConnections,
    FocusKeys,
    OpenSettings,
    ExportConnections,
    ImportConnections,
    SplitPane,
    SplitRight,
    SplitDown,
    SplitRightWith,
    SplitDownWith,
    EqualizePanes,
    ToggleZoomPane,
    SwapPaneLeft,
    SwapPaneRight,
    SwapPaneUp,
    SwapPaneDown,
    MovePaneToNewTab,
    SaveLayoutAs,
    ClosePane,
    DetachSession,
    ToggleBroadcast,
    BroadcastTarget,
    CopySelection,
    CopyVisibleScreen,
    CopyAllScrollback,
    Paste,
    Find,
    SendCtrlAltDelete,
    SendWindowsKey,
    SendAltTab,
    ReleaseModifiers,
}

/// Inline live setting control surfaced directly in `Ctrl+K` without closing
/// the palette on interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaletteInlineControl {
    AlwaysShowScrollbar,
    PlainCopyPasteShortcuts,
    CopyOnSelect,
    ConfirmCloseActiveTab,
    ConfirmQuitActiveConnections,
    AutoCheckUpdates,
    UiTheme,
    TerminalTheme,
    Density,
    FontSize,
}

/// Live snapshot of user-configurable preferences displayed as inline controls
/// in the command palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PaletteSettingsSnapshot {
    pub(crate) theme_mode: ThemeMode,
    pub(crate) terminal_theme: TerminalTheme,
    pub(crate) density: Density,
    pub(crate) font_size: i32,
    pub(crate) min_font_size: i32,
    pub(crate) max_font_size: i32,
    pub(crate) always_show_scrollbar: bool,
    pub(crate) plain_copy_paste: bool,
    pub(crate) copy_on_select: bool,
    pub(crate) confirm_close_active_tab: bool,
    pub(crate) confirm_quit_active_connections: bool,
    pub(crate) auto_check_updates: bool,
}

impl Default for PaletteSettingsSnapshot {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            terminal_theme: TerminalTheme::Dark,
            density: Density::Compact,
            font_size: 14,
            min_font_size: MIN_FONT_SIZE,
            max_font_size: MAX_FONT_SIZE,
            always_show_scrollbar: true,
            plain_copy_paste: true,
            copy_on_select: false,
            confirm_close_active_tab: true,
            confirm_quit_active_connections: true,
            auto_check_updates: true,
        }
    }
}

#[must_use]
pub(crate) fn snapshot_palette_settings(
    ui: &AppWindow,
    min_font_size: i32,
) -> PaletteSettingsSnapshot {
    PaletteSettingsSnapshot {
        theme_mode: match ui.get_theme_mode() {
            0 => ThemeMode::Dark,
            1 => ThemeMode::Light,
            _ => ThemeMode::System,
        },
        terminal_theme: if ui.get_settings_terminal_theme() == 1 {
            TerminalTheme::Light
        } else {
            TerminalTheme::Dark
        },
        density: if ui.get_density() == 1 {
            Density::Cosy
        } else {
            Density::Compact
        },
        font_size: ui
            .get_settings_font_size()
            .clamp(min_font_size, MAX_FONT_SIZE),
        min_font_size,
        max_font_size: MAX_FONT_SIZE,
        always_show_scrollbar: ui.get_settings_always_show_scrollbar(),
        plain_copy_paste: ui.get_settings_plain_copy_paste(),
        copy_on_select: ui.get_settings_copy_on_select(),
        confirm_close_active_tab: ui.get_settings_confirm_close_active_tab(),
        confirm_quit_active_connections: ui.get_settings_confirm_quit_active_connections(),
        auto_check_updates: ui.get_settings_auto_check_updates(),
    }
}

#[must_use]
pub(crate) fn step_theme_mode(current: ThemeMode, delta: i32) -> ThemeMode {
    const ORDER: [ThemeMode; 3] = [ThemeMode::Dark, ThemeMode::Light, ThemeMode::System];
    let idx = ORDER.iter().position(|&m| m == current).unwrap_or(0);
    let next = if delta < 0 {
        (idx + ORDER.len() - 1) % ORDER.len()
    } else if delta > 0 {
        (idx + 1) % ORDER.len()
    } else {
        idx
    };
    ORDER[next]
}

#[must_use]
pub(crate) fn step_terminal_theme(current: TerminalTheme, delta: i32) -> TerminalTheme {
    if delta == 0 {
        return current;
    }
    match current {
        TerminalTheme::Dark => TerminalTheme::Light,
        TerminalTheme::Light => TerminalTheme::Dark,
    }
}

#[must_use]
pub(crate) fn step_density(current: Density, delta: i32) -> Density {
    if delta == 0 {
        return current;
    }
    match current {
        Density::Compact => Density::Cosy,
        Density::Cosy => Density::Compact,
    }
}

#[must_use]
pub(crate) fn step_font_size(current: i32, delta: i32, min: i32, max: i32) -> i32 {
    current.saturating_add(delta.signum()).clamp(min, max)
}

fn theme_mode_label(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::Dark => "Dark",
        ThemeMode::Light => "Light",
        ThemeMode::System => "System",
    }
}

fn terminal_theme_label(theme: TerminalTheme) -> &'static str {
    match theme {
        TerminalTheme::Dark => "Dark",
        TerminalTheme::Light => "Light",
    }
}

fn density_label(density: Density) -> &'static str {
    match density {
        Density::Compact => "Compact",
        Density::Cosy => "Cosy",
    }
}

/// Update `pal_model` and `pal_payloads`, updating rows in place whenever the
/// filtered payload sequence is unchanged (e.g. live toggle/stepper edits) so
/// Slint preserves scroll position and avoids repeater teardown.
pub(crate) fn sync_palette_entries(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    filtered: Vec<(PaletteAction, PalettePayload)>,
) {
    let same_structure = {
        let prev = pal_payloads.borrow();
        prev.len() == filtered.len()
            && pal_model.row_count() == filtered.len()
            && prev.iter().zip(filtered.iter()).all(|(a, (_, b))| a == b)
    };
    if same_structure {
        for (idx, (action, _)) in filtered.into_iter().enumerate() {
            if pal_model.row_data(idx).as_ref() != Some(&action) {
                pal_model.set_row_data(idx, action);
            }
        }
        return;
    }
    let mut actions = Vec::with_capacity(filtered.len());
    let mut payloads = Vec::with_capacity(filtered.len());
    for (action, payload) in filtered {
        actions.push(action);
        payloads.push(payload);
    }
    pal_model.set_vec(actions);
    *pal_payloads.borrow_mut() = payloads;
}

/// Typed Rust-side dispatch payload stored parallel to the filtered
/// `VecModel<PaletteAction>`, eliminating fragile label-string matching and
/// disambiguating tabs, saved connections, or detached sessions that share a
/// title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PalettePayload {
    Command(PaletteCommand),
    OpenSettingsSection(SettingsSection),
    ApplyTheme(ThemeMode),
    ApplyTerminalTheme(TerminalTheme),
    InlineControl(PaletteInlineControl),
    ConnectSaved(ConnectionId),
    ConnectInSplitSaved(ConnectionId),
    SelectTab(usize),
    JoinTab(u32),
    ReattachDetached(usize),
    ReattachInSplit(usize),
    OpenLayout(String),
    RenameLayout(String),
    DeleteLayout(String),
    SplitWithSaved {
        conn_id: ConnectionId,
        layout: PaneLayout,
    },
    SplitWithLocal(PaneLayout),
    MovePaneToTab {
        src_tab_id: u32,
        src_pane: usize,
        dst_tab_id: u32,
        layout: PaneLayout,
    },
}

impl PalettePayload {
    /// Whether this payload operates on the occluded session or pane canvas
    /// behind the full-page Settings overlay and must be suppressed while
    /// `settings-page-open` is `true`.
    #[must_use]
    pub(crate) fn is_occluded_by_settings(&self) -> bool {
        matches!(
            self,
            Self::Command(
                PaletteCommand::SplitPane
                    | PaletteCommand::SplitRight
                    | PaletteCommand::SplitDown
                    | PaletteCommand::SplitRightWith
                    | PaletteCommand::SplitDownWith
                    | PaletteCommand::EqualizePanes
                    | PaletteCommand::ToggleZoomPane
                    | PaletteCommand::SwapPaneLeft
                    | PaletteCommand::SwapPaneRight
                    | PaletteCommand::SwapPaneUp
                    | PaletteCommand::SwapPaneDown
                    | PaletteCommand::MovePaneToNewTab
                    | PaletteCommand::SaveLayoutAs
                    | PaletteCommand::ClosePane
                    | PaletteCommand::DetachSession
                    | PaletteCommand::ToggleBroadcast
                    | PaletteCommand::BroadcastTarget
                    | PaletteCommand::CopySelection
                    | PaletteCommand::CopyVisibleScreen
                    | PaletteCommand::CopyAllScrollback
                    | PaletteCommand::Paste
                    | PaletteCommand::Find
                    | PaletteCommand::SendCtrlAltDelete
                    | PaletteCommand::SendWindowsKey
                    | PaletteCommand::SendAltTab
                    | PaletteCommand::ReleaseModifiers
            ) | Self::ConnectInSplitSaved(_)
                | Self::JoinTab(_)
                | Self::ReattachInSplit(_)
                | Self::SplitWithLocal(_)
                | Self::SplitWithSaved { .. }
                | Self::MovePaneToTab { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PaletteTabEntry {
    pub(crate) tab_idx: usize,
    pub(crate) tab_id: u32,
    pub(crate) title: String,
    pub(crate) is_home: bool,
    pub(crate) pane_count: usize,
}

/// Capability flags controlling which static and contextual palette sections
/// are surfaced. Defaults to all native capabilities enabled so native callers
/// preserve existing behavior verbatim while browser callers hide unwired
/// actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PaletteCapabilities {
    pub(crate) local_terminal_available: bool,
    pub(crate) workspace_writable: bool,
    pub(crate) workspace_export_supported: bool,
    pub(crate) workspace_import_supported: bool,
    pub(crate) native_settings_available: bool,
    pub(crate) pane_split_commands_available: bool,
    pub(crate) pane_manip_available: bool,
    pub(crate) pane_detach_available: bool,
    pub(crate) pane_broadcast_available: bool,
    pub(crate) session_copy_visible_available: bool,
    pub(crate) session_copy_all_available: bool,
    pub(crate) session_terminal_paste_available: bool,
}

impl Default for PaletteCapabilities {
    fn default() -> Self {
        Self {
            local_terminal_available: true,
            workspace_writable: true,
            workspace_export_supported: true,
            workspace_import_supported: true,
            native_settings_available: true,
            pane_split_commands_available: true,
            pane_manip_available: true,
            pane_detach_available: true,
            pane_broadcast_available: true,
            session_copy_visible_available: true,
            session_copy_all_available: true,
            session_terminal_paste_available: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PaletteActiveTabContext {
    pub(crate) active_tab: Option<usize>,
    pub(crate) active_is_home: bool,
    pub(crate) active_pane_count: usize,
    pub(crate) active_is_zoomed: bool,
    pub(crate) pane_split_available: bool,
    pub(crate) pane_move_available: bool,
    pub(crate) layouts_available: bool,
    pub(crate) agent_mode_available: bool,
    pub(crate) settings_page_open: bool,
    pub(crate) capabilities: PaletteCapabilities,
    pub(crate) settings: PaletteSettingsSnapshot,
}

impl PaletteActiveTabContext {
    fn can_split_active(self) -> bool {
        self.pane_split_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count < MAX_PANES
    }

    fn can_join_from_active(self) -> bool {
        self.pane_move_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count == 1
    }

    fn can_move_pane_to_new_tab(self) -> bool {
        self.pane_move_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count > 1
    }

    fn can_manipulate_split_panes(self) -> bool {
        self.pane_split_available
            && self.capabilities.pane_manip_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count > 1
    }

    fn can_reattach_in_split(self) -> bool {
        self.pane_move_available
            && self.capabilities.pane_detach_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count < MAX_PANES
    }
}

/// Lightweight snapshot of a saved connection for palette listing and filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedConnectionEntry {
    pub(crate) id: ConnectionId,
    pub(crate) name: String,
    pub(crate) group_path: String,
    pub(crate) host: String,
    pub(crate) kind: &'static str,
    pub(crate) glyph: &'static str,
}

struct PaletteCandidate {
    action: PaletteAction,
    payload: PalettePayload,
    keywords: &'static [&'static str],
    extra_search: Vec<String>,
}

pub(crate) fn initial_palette_entries() -> (Vec<PaletteAction>, Vec<PalettePayload>) {
    let caps = PaletteCapabilities::default();
    let settings = PaletteSettingsSnapshot::default();
    let mut candidates = initial_palette_candidates(caps);
    candidates.extend(inline_settings_palette_candidates(caps, settings));
    candidates.extend(settings_palette_candidates(
        caps.native_settings_available,
        false,
        caps.workspace_writable,
    ));
    apply_keymap_to_candidates(&mut candidates, &Keymap::default(), false);
    candidates
        .into_iter()
        .map(|candidate| (candidate.action, candidate.payload))
        .unzip()
}

fn inline_settings_palette_candidates(
    caps: PaletteCapabilities,
    settings: PaletteSettingsSnapshot,
) -> Vec<PaletteCandidate> {
    if !caps.workspace_writable {
        return Vec::new();
    }

    let toggle = |first_in_group: bool,
                  label: &'static str,
                  checked: bool,
                  control: PaletteInlineControl,
                  keywords: &'static [&'static str]| PaletteCandidate {
        action: PaletteAction {
            category: SharedString::from("QUICK SETTINGS"),
            first_in_group,
            label: SharedString::from(label),
            glyph: SharedString::from("\u{F0493}"), // md-cog
            control_kind: PALETTE_CONTROL_TOGGLE,
            toggle_checked: checked,
            ..PaletteAction::default()
        },
        payload: PalettePayload::InlineControl(control),
        keywords,
        extra_search: Vec::new(),
    };

    let cycle = |first_in_group: bool,
                 label: &'static str,
                 value: &str,
                 control: PaletteInlineControl,
                 keywords: &'static [&'static str]| PaletteCandidate {
        action: PaletteAction {
            category: SharedString::from("QUICK SETTINGS"),
            first_in_group,
            label: SharedString::from(label),
            glyph: SharedString::from("\u{F0493}"), // md-cog
            control_kind: PALETTE_CONTROL_CYCLE,
            control_value: SharedString::from(value),
            can_decrement: true,
            can_increment: true,
            ..PaletteAction::default()
        },
        payload: PalettePayload::InlineControl(control),
        keywords,
        extra_search: Vec::new(),
    };

    let font_value = format!("{} pt", settings.font_size);
    let mut out = vec![
        cycle(
            true,
            "UI theme",
            theme_mode_label(settings.theme_mode),
            PaletteInlineControl::UiTheme,
            &[
                "appearance",
                "dark",
                "light",
                "system",
                "mode",
                "color scheme",
            ],
        ),
        cycle(
            false,
            "Terminal theme",
            terminal_theme_label(settings.terminal_theme),
            PaletteInlineControl::TerminalTheme,
            &[
                "terminal",
                "color scheme",
                "console",
                "dark",
                "light",
                "background",
            ],
        ),
        cycle(
            false,
            "Density",
            density_label(settings.density),
            PaletteInlineControl::Density,
            &[
                "appearance",
                "compact",
                "cosy",
                "comfortable",
                "padding",
                "spacing",
            ],
        ),
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("QUICK SETTINGS"),
                first_in_group: false,
                label: SharedString::from("Font size"),
                glyph: SharedString::from("\u{F0493}"), // md-cog
                control_kind: PALETTE_CONTROL_STEPPER,
                control_value: SharedString::from(font_value.as_str()),
                can_decrement: settings.font_size > settings.min_font_size,
                can_increment: settings.font_size < settings.max_font_size,
                ..PaletteAction::default()
            },
            payload: PalettePayload::InlineControl(PaletteInlineControl::FontSize),
            keywords: &["terminal", "text", "zoom", "pt", "size", "monospace"],
            extra_search: Vec::new(),
        },
        toggle(
            false,
            "Always show scrollbar",
            settings.always_show_scrollbar,
            PaletteInlineControl::AlwaysShowScrollbar,
            &["terminal", "scroll", "bar", "fade", "hide"],
        ),
        toggle(
            false,
            "Ctrl+C / Ctrl+V copy & paste",
            settings.plain_copy_paste,
            PaletteInlineControl::PlainCopyPasteShortcuts,
            &[
                "terminal",
                "clipboard",
                "shortcuts",
                "aliases",
                "plain",
                "copy",
                "paste",
            ],
        ),
        toggle(
            false,
            "Copy on select",
            settings.copy_on_select,
            PaletteInlineControl::CopyOnSelect,
            &["terminal", "clipboard", "selection", "auto", "copy"],
        ),
        toggle(
            false,
            "Confirm closing active tab",
            settings.confirm_close_active_tab,
            PaletteInlineControl::ConfirmCloseActiveTab,
            &["confirmations", "close", "session", "prompt", "warning"],
        ),
    ];

    if caps.native_settings_available {
        out.push(toggle(
            false,
            "Confirm quitting with active connections",
            settings.confirm_quit_active_connections,
            PaletteInlineControl::ConfirmQuitActiveConnections,
            &["confirmations", "quit", "exit", "prompt", "warning"],
        ));
        out.push(toggle(
            false,
            "Auto-check for updates",
            settings.auto_check_updates,
            PaletteInlineControl::AutoCheckUpdates,
            &["updates", "automatic", "check", "version", "upgrade"],
        ));
    }

    out
}

fn initial_palette_candidates(caps: PaletteCapabilities) -> Vec<PaletteCandidate> {
    let entry = |category: &'static str,
                 first_in_group: bool,
                 label: &'static str,
                 detail: &'static str,
                 shortcut: &'static str,
                 glyph: &'static str,
                 cmd: PaletteCommand,
                 keywords: &'static [&'static str]| PaletteCandidate {
        action: PaletteAction {
            category: SharedString::from(category),
            first_in_group,
            label: SharedString::from(label),
            detail: SharedString::from(detail),
            kind: SharedString::from(""),
            shortcut: SharedString::from(shortcut),
            glyph: SharedString::from(glyph),
            status: SharedString::from(""),
            selected: false,
            ..PaletteAction::default()
        },
        payload: PalettePayload::Command(cmd),
        keywords,
        extra_search: Vec::new(),
    };
    let mut out = Vec::with_capacity(20);
    out.push(entry(
        "ACTIONS",
        true,
        "Quick connect\u{2026}",
        "SSH, RDP, Telnet, or local",
        "",
        "\u{EB2D}", // cod-plug
        PaletteCommand::QuickConnect,
        &["connect"],
    ));
    if caps.local_terminal_available {
        out.push(entry(
            "ACTIONS",
            false,
            "New local tab",
            "",
            shortcut_keys(ShortcutId::NewTab),
            "\u{EA60}", // cod-add
            PaletteCommand::NewLocalTab,
            &["shell", "terminal"],
        ));
    }
    if caps.workspace_writable {
        out.push(entry(
            "ACTIONS",
            false,
            "New SSH connection",
            "Save a new SSH profile",
            "",
            "\u{F0317}", // md-lan
            PaletteCommand::NewSshConnection,
            &[],
        ));
        out.push(entry(
            "ACTIONS",
            false,
            "New RDP connection",
            "Save a new RDP profile",
            "",
            "\u{EA7A}", // cod-vm
            PaletteCommand::NewRdpConnection,
            &[],
        ));
        out.push(entry(
            "ACTIONS",
            false,
            "New Telnet connection",
            "Save a new TELNET profile",
            "",
            "\u{F0317}",
            PaletteCommand::NewTelnetConnection,
            &[],
        ));
    }
    out.push(entry(
        "ACTIONS",
        false,
        "Close current tab",
        "",
        "",
        "\u{EA76}", // cod-close
        PaletteCommand::CloseCurrentTab,
        &[],
    ));
    out.push(entry(
        "ACTIONS",
        false,
        "Toggle sidebar",
        "",
        shortcut_keys(ShortcutId::ToggleSidePanel),
        "\u{EB6A}", // cod-three_bars
        PaletteCommand::ToggleSidebar,
        &[],
    ));
    out.push(entry(
        "PANELS",
        true,
        "Focus Connections",
        "",
        "",
        "\u{F0317}", // md-lan
        PaletteCommand::FocusConnections,
        &[],
    ));
    out.push(entry(
        "PANELS",
        false,
        "Focus Keys",
        "",
        "",
        "\u{EB11}", // cod-key
        PaletteCommand::FocusKeys,
        &["credentials"],
    ));
    if caps.workspace_export_supported {
        out.push(entry(
            "DATA",
            true,
            "Export connections\u{2026}",
            "Save groups, connections & credential refs as JSON",
            "",
            "\u{EBAC}", // cod-export
            PaletteCommand::ExportConnections,
            &[],
        ));
    }
    if caps.workspace_import_supported {
        out.push(entry(
            "DATA",
            !caps.workspace_export_supported,
            "Import connections\u{2026}",
            "Load groups, connections & credential refs from JSON",
            "",
            "\u{F02FA}", // md-import
            PaletteCommand::ImportConnections,
            &[],
        ));
    }
    if caps.pane_split_commands_available {
        out.push(entry(
            "PANES",
            true,
            "Split right",
            "Side-by-side panes",
            shortcut_keys(ShortcutId::SplitRight),
            "\u{EB56}", // cod-split_horizontal
            PaletteCommand::SplitRight,
            &[
                "horizontal",
                "side",
                "column",
                "duplicate",
                "clone",
                "same host",
            ],
        ));
        out.push(entry(
            "PANES",
            false,
            "Split down",
            "Stacked panes",
            shortcut_keys(ShortcutId::SplitDown),
            "\u{EB57}", // cod-split_vertical
            PaletteCommand::SplitDown,
            &[
                "vertical",
                "stack",
                "row",
                "duplicate",
                "clone",
                "same host",
            ],
        ));
        out.push(entry(
            "PANES",
            false,
            "Split right with\u{2026}",
            "Choose a connection for the right pane",
            "",
            "\u{EB56}", // cod-split_horizontal
            PaletteCommand::SplitRightWith,
            &["picker", "choose", "open"],
        ));
        out.push(entry(
            "PANES",
            false,
            "Split down with\u{2026}",
            "Choose a connection for the bottom pane",
            "",
            "\u{EB57}", // cod-split_vertical
            PaletteCommand::SplitDownWith,
            &["picker", "choose", "open"],
        ));
        out.push(entry(
            "PANES",
            false,
            "Close pane",
            "Close pane and shut down session",
            shortcut_keys(ShortcutId::ClosePane),
            "\u{EA76}", // cod-close
            PaletteCommand::ClosePane,
            &["disconnect"],
        ));
    }
    if caps.pane_detach_available {
        out.push(entry(
            "PANES",
            !caps.pane_split_commands_available,
            "Detach session",
            "Close pane, keep session running",
            shortcut_keys(ShortcutId::DetachPane),
            "\u{EAD0}", // cod-debug_disconnect
            PaletteCommand::DetachSession,
            &[],
        ));
    }
    if caps.pane_broadcast_available {
        out.push(entry(
            "PANES",
            !caps.pane_split_commands_available && !caps.pane_detach_available,
            "Toggle broadcast",
            "Fan input to the current broadcast target",
            shortcut_keys(ShortcutId::BroadcastInput),
            "\u{EAAD}", // cod-broadcast
            PaletteCommand::ToggleBroadcast,
            &[],
        ));
        out.push(entry(
            "PANES",
            false,
            "Broadcast target\u{2026}",
            "Choose which panes receive broadcast input",
            "",
            "\u{EAAD}", // cod-broadcast
            PaletteCommand::BroadcastTarget,
            &[],
        ));
    }
    out
}

fn settings_palette_candidates(
    native_settings_available: bool,
    agent_mode_available: bool,
    workspace_writable: bool,
) -> Vec<PaletteCandidate> {
    let entry = |first_in_group: bool,
                 label: &'static str,
                 detail: &'static str,
                 shortcut: &'static str,
                 payload: PalettePayload,
                 keywords: &'static [&'static str]| PaletteCandidate {
        action: PaletteAction {
            category: SharedString::from("SETTINGS"),
            first_in_group,
            label: SharedString::from(label),
            detail: SharedString::from(detail),
            kind: SharedString::from(""),
            shortcut: SharedString::from(shortcut),
            glyph: SharedString::from("\u{F0493}"), // md-cog
            status: SharedString::from(""),
            selected: false,
            ..PaletteAction::default()
        },
        payload,
        keywords,
        extra_search: Vec::new(),
    };

    let mut out = vec![
        entry(
            true,
            "Open Settings",
            "",
            shortcut_keys(ShortcutId::OpenSettings),
            PalettePayload::Command(PaletteCommand::OpenSettings),
            &["preferences", "options", "configure"],
        ),
        entry(
            false,
            "Settings: Appearance",
            "Theme, accent color, and UI density",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Appearance),
            &[
                "dark",
                "light",
                "system",
                "colour",
                "compact",
                "cosy",
                "padding",
                "preferences",
            ],
        ),
        entry(
            false,
            "Settings: Terminal",
            "Font, color scheme, shell, scrollback, and clipboard",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Terminal),
            &[
                "family",
                "size",
                "monospace",
                "cwd",
                "working directory",
                "args",
                "scrollbar",
                "copy",
                "paste",
                "selection",
            ],
        ),
    ];

    if native_settings_available {
        out.push(entry(
            false,
            "Settings: Startup",
            "Clean start or restore last session",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Startup),
            &["launch", "boot", "reopen", "preferences"],
        ));
        out.push(entry(
            false,
            "Settings: Updates",
            "Release channel and automatic update checks",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Updates),
            &["version", "stable", "dev", "download", "upgrade"],
        ));
    }

    out.push(entry(
        false,
        "Settings: Confirmations",
        "Active session exit and quit prompts",
        "",
        PalettePayload::OpenSettingsSection(SettingsSection::Confirmations),
        &["confirm", "warning", "disconnect", "exit"],
    ));

    if native_settings_available {
        out.push(entry(
            false,
            "Settings: Security",
            "SSH host key and RDP certificate trust policies",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Security),
            &["tofu", "auto-accept", "fingerprint", "known_hosts", "tls"],
        ));
        out.push(entry(
            false,
            "Settings: Rendering",
            "Auto, software, or hardware renderer backend",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Rendering),
            &["gpu", "accelerated", "skia", "opengl", "wgpu"],
        ));
    }

    if agent_mode_available {
        out.push(entry(
            false,
            "Settings: Agent mode",
            "Local automation listener and permission scopes",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::AgentMode),
            &["automation", "mcp", "read", "write", "execute"],
        ));
    }

    if native_settings_available {
        out.push(entry(
            false,
            "Settings: Configuration file",
            "Open or reload conman.ini from disk",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::ConfigFile),
            &["ini", "config", "reload", "disk"],
        ));
    }

    if workspace_writable {
        out.extend([
            entry(
                false,
                "Theme: Dark",
                "Switch application chrome to dark mode",
                "",
                PalettePayload::ApplyTheme(ThemeMode::Dark),
                &["appearance", "night", "color scheme"],
            ),
            entry(
                false,
                "Theme: Light",
                "Switch application chrome to light mode",
                "",
                PalettePayload::ApplyTheme(ThemeMode::Light),
                &["appearance", "day", "color scheme"],
            ),
            entry(
                false,
                "Theme: Follow system",
                "Match the operating system dark or light appearance",
                "",
                PalettePayload::ApplyTheme(ThemeMode::System),
                &["appearance", "os", "auto", "default"],
            ),
            entry(
                false,
                "Terminal theme: Dark",
                "Use the dark terminal palette across all terminals",
                "",
                PalettePayload::ApplyTerminalTheme(TerminalTheme::Dark),
                &["color scheme", "console", "background"],
            ),
            entry(
                false,
                "Terminal theme: Light",
                "Use the light terminal palette across all terminals",
                "",
                PalettePayload::ApplyTerminalTheme(TerminalTheme::Light),
                &["color scheme", "console", "background"],
            ),
        ]);
    }

    out
}

/// Build the cycle-safe `"Parent / Child"` group path for a connection, or an
/// empty string for root-level connections.
#[must_use]
pub(crate) fn connection_group_path(group_id: Option<GroupId>, groups: &[Group]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut visited: HashSet<i64> = HashSet::new();
    let mut current = group_id;
    for _ in 0..MAX_GROUP_PATH_DEPTH {
        let Some(gid) = current else { break };
        if !visited.insert(gid.get()) {
            break;
        }
        let Some(group) = groups.iter().find(|g| g.id == gid) else {
            break;
        };
        parts.push(group.name.as_str());
        current = group.parent_id;
    }
    parts.reverse();
    parts.join(" / ")
}

fn connection_glyph(settings: &ConnectionSettings) -> &'static str {
    match settings {
        ConnectionSettings::Ssh(_) | ConnectionSettings::Telnet(_) => "\u{F0317}", // md-lan
        ConnectionSettings::Rdp(_) => "\u{EA7A}",                                  // cod-vm
        ConnectionSettings::Local(_) => "\u{EA60}",                                // cod-add
    }
}

fn make_saved_entry(conn: &Connection, groups: &[Group]) -> SavedConnectionEntry {
    let (host, kind) = conn_host_kind(&conn.settings);
    SavedConnectionEntry {
        id: conn.id,
        name: conn.name.clone(),
        group_path: connection_group_path(conn.group_id, groups),
        host,
        kind,
        glyph: connection_glyph(&conn.settings),
    }
}

/// Flatten all saved connections in deterministic tree order (ignoring
/// sidebar collapse state) so both the split picker and normal palette expose
/// every saved profile.
#[must_use]
pub(crate) fn ordered_palette_connections(
    groups: &[Group],
    connections: &[Connection],
) -> Vec<SavedConnectionEntry> {
    fn visit_group(
        group: &Group,
        depth: usize,
        groups: &[Group],
        connections: &[Connection],
        visited_groups: &mut HashSet<i64>,
        emitted_conns: &mut HashSet<i64>,
        out: &mut Vec<SavedConnectionEntry>,
    ) {
        if depth >= MAX_GROUP_PATH_DEPTH || !visited_groups.insert(group.id.get()) {
            return;
        }
        let mut sub_groups: Vec<&Group> = groups
            .iter()
            .filter(|g| g.parent_id == Some(group.id))
            .collect();
        sub_groups.sort_by_key(|g| (g.sort, g.id.get()));
        for sg in sub_groups {
            visit_group(
                sg,
                depth + 1,
                groups,
                connections,
                visited_groups,
                emitted_conns,
                out,
            );
        }
        let mut group_conns: Vec<&Connection> = connections
            .iter()
            .filter(|c| c.group_id == Some(group.id))
            .collect();
        group_conns.sort_by_key(|c| (c.sort, c.id.get()));
        for conn in group_conns {
            if emitted_conns.insert(conn.id.get()) {
                out.push(make_saved_entry(conn, groups));
            }
        }
    }

    let mut out = Vec::with_capacity(connections.len());
    let mut visited_groups = HashSet::new();
    let mut emitted_conns = HashSet::new();

    let mut root_groups: Vec<&Group> = groups.iter().filter(|g| g.parent_id.is_none()).collect();
    root_groups.sort_by_key(|g| (g.sort, g.id.get()));
    for group in root_groups {
        visit_group(
            group,
            0,
            groups,
            connections,
            &mut visited_groups,
            &mut emitted_conns,
            &mut out,
        );
    }

    let mut root_conns: Vec<&Connection> = connections
        .iter()
        .filter(|c| c.group_id.is_none())
        .collect();
    root_conns.sort_by_key(|c| (c.sort, c.id.get()));
    for conn in root_conns {
        if emitted_conns.insert(conn.id.get()) {
            out.push(make_saved_entry(conn, groups));
        }
    }

    // Defensive fallback: include any connections referencing cyclic/missing groups.
    let mut remaining: Vec<&Connection> = connections
        .iter()
        .filter(|c| !emitted_conns.contains(&c.id.get()))
        .collect();
    remaining.sort_by_key(|c| (c.sort, c.id.get()));
    for conn in remaining {
        out.push(make_saved_entry(conn, groups));
    }

    out
}

fn count_snapshot_leaves(panes: &PaneTreeSnapshot) -> usize {
    let mut stack = Vec::with_capacity(MAX_LAYOUT_DEPTH + 1);
    stack.push(panes);
    let mut count = 0usize;
    for _ in 0..(MAX_LAYOUT_PANES * 4) {
        let Some(node) = stack.pop() else { break };
        match node {
            PaneTreeSnapshot::Leaf(_) => count += 1,
            PaneTreeSnapshot::Split { first, second, .. } => {
                stack.push(second.as_ref());
                stack.push(first.as_ref());
            }
        }
    }
    count
}

fn candidate_matches_tokens(candidate: &PaletteCandidate, tokens: &[String]) -> bool {
    let label = candidate.action.label.to_lowercase();
    let detail = candidate.action.detail.to_lowercase();
    let category = candidate.action.category.to_lowercase();
    let kind = candidate.action.kind.to_lowercase();
    let shortcut = candidate.action.shortcut.to_lowercase();
    tokens.iter().all(|token| {
        label.contains(token)
            || detail.contains(token)
            || category.contains(token)
            || kind.contains(token)
            || (!shortcut.is_empty() && shortcut.contains(token))
            || candidate
                .keywords
                .iter()
                .any(|kw| kw.to_lowercase().contains(token))
            || candidate
                .extra_search
                .iter()
                .any(|term| term.to_lowercase().contains(token))
    })
}

fn command_shortcut_id(cmd: PaletteCommand) -> Option<ShortcutId> {
    match cmd {
        PaletteCommand::NewLocalTab => Some(ShortcutId::NewTab),
        PaletteCommand::ToggleSidebar => Some(ShortcutId::ToggleSidePanel),
        PaletteCommand::OpenSettings => Some(ShortcutId::OpenSettings),
        PaletteCommand::SplitRight => Some(ShortcutId::SplitRight),
        PaletteCommand::SplitDown => Some(ShortcutId::SplitDown),
        PaletteCommand::ClosePane => Some(ShortcutId::ClosePane),
        PaletteCommand::DetachSession => Some(ShortcutId::DetachPane),
        PaletteCommand::ToggleBroadcast => Some(ShortcutId::BroadcastInput),
        PaletteCommand::ToggleZoomPane => Some(ShortcutId::ZoomPane),
        PaletteCommand::CopySelection => Some(ShortcutId::CopySelection),
        PaletteCommand::Paste => Some(ShortcutId::Paste),
        PaletteCommand::Find => Some(ShortcutId::FindInTerminal),
        _ => None,
    }
}

fn apply_keymap_to_candidates(
    all: &mut [PaletteCandidate],
    keymap: &Keymap,
    shortcuts_editable: bool,
) {
    for candidate in all {
        if let PalettePayload::Command(cmd) = candidate.payload
            && let Some(id) = command_shortcut_id(cmd)
        {
            candidate.action.shortcut = SharedString::from(shortcut_keys_for(keymap, id));
            candidate.action.shortcut_id = if shortcuts_editable {
                id.index() as i32
            } else {
                -1
            };
        } else {
            candidate.action.shortcut_id = -1;
        }
    }
}

fn finalize_palette_candidates(
    all: Vec<PaletteCandidate>,
    query: &str,
) -> Vec<(PaletteAction, PalettePayload)> {
    let tokens: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut prev_category: Option<SharedString> = None;
    all.into_iter()
        .filter(|c| tokens.is_empty() || candidate_matches_tokens(c, &tokens))
        .map(|mut c| {
            c.action.first_in_group = prev_category.as_ref() != Some(&c.action.category);
            prev_category = Some(c.action.category.clone());
            (c.action, c.payload)
        })
        .collect()
}

#[must_use]
pub(crate) fn filter_saved_connections_entries(
    query: &str,
    saved_connections: &[SavedConnectionEntry],
) -> Vec<(PaletteAction, PalettePayload)> {
    let mut all = Vec::with_capacity(saved_connections.len());
    for (i, conn) in saved_connections.iter().enumerate() {
        let detail = match (conn.group_path.is_empty(), conn.host.is_empty()) {
            (false, false) => format!("{} \u{00B7} {}", conn.group_path, conn.host),
            (false, true) => conn.group_path.clone(),
            (true, false) => conn.host.clone(),
            (true, true) => String::new(),
        };
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("CONNECTIONS"),
                first_in_group: i == 0,
                label: SharedString::from(format!("Connect: {}", conn.name).as_str()),
                detail: SharedString::from(detail.as_str()),
                kind: SharedString::from(conn.kind),
                shortcut: SharedString::from(""),
                shortcut_id: -1,
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::ConnectSaved(conn.id),
            keywords: &[],
            extra_search: vec![conn.group_path.clone(), conn.host.clone()],
        });
    }
    finalize_palette_candidates(all, query)
}

#[must_use]
pub(crate) fn filter_split_picker_entries(
    query: &str,
    layout: PaneLayout,
    local_terminal_available: bool,
    saved_connections: &[SavedConnectionEntry],
) -> Vec<(PaletteAction, PalettePayload)> {
    let mut all =
        Vec::with_capacity(saved_connections.len() + usize::from(local_terminal_available));
    if local_terminal_available {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("OPEN IN SPLIT"),
                first_in_group: true,
                label: SharedString::from("Local shell"),
                detail: SharedString::from(""),
                kind: SharedString::from("LOCAL"),
                shortcut: SharedString::from(""),
                shortcut_id: -1,
                glyph: SharedString::from("\u{EA60}"), // cod-add
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::SplitWithLocal(layout),
            keywords: &["shell", "terminal", "local"],
            extra_search: Vec::new(),
        });
    }
    for (i, conn) in saved_connections.iter().enumerate() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("CONNECTIONS"),
                first_in_group: i == 0,
                label: SharedString::from(conn.name.as_str()),
                detail: SharedString::from(conn.group_path.as_str()),
                kind: SharedString::from(conn.kind),
                shortcut: SharedString::from(""),
                shortcut_id: -1,
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::SplitWithSaved {
                conn_id: conn.id,
                layout,
            },
            keywords: &[],
            extra_search: vec![conn.host.clone()],
        });
    }
    finalize_palette_candidates(all, query)
}

#[must_use]
pub(crate) fn filter_move_pane_picker_entries(
    query: &str,
    src_tab_id: u32,
    src_pane: usize,
    tabs: &[PaletteTabEntry],
) -> Vec<(PaletteAction, PalettePayload)> {
    let mut all = Vec::new();
    for tab in tabs {
        if tab.tab_id == src_tab_id || tab.is_home || tab.pane_count >= MAX_PANES {
            continue;
        }
        let detail = format!("tab {}", tab.tab_idx + 1);
        for (prefix, layout, glyph, keywords) in [
            (
                "Right of",
                PaneLayout::HSplit,
                "\u{EB56}", // cod-split_horizontal
                &["right", "horizontal", "side"][..],
            ),
            (
                "Below",
                PaneLayout::VSplit,
                "\u{EB57}", // cod-split_vertical
                &["below", "down", "vertical", "stack"][..],
            ),
        ] {
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("MOVE PANE TO TAB"),
                    first_in_group: all.is_empty(),
                    label: SharedString::from(format!("{prefix} {}", tab.title).as_str()),
                    detail: SharedString::from(detail.as_str()),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    shortcut_id: -1,
                    glyph: SharedString::from(glyph),
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::MovePaneToTab {
                    src_tab_id,
                    src_pane,
                    dst_tab_id: tab.tab_id,
                    layout,
                },
                keywords,
                extra_search: vec![tab.title.clone()],
            });
        }
    }
    finalize_palette_candidates(all, query)
}

#[must_use]
pub(crate) fn filter_palette_entries_for(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[PaletteTabEntry],
    saved_connections: &[SavedConnectionEntry],
    saved_layouts: &[NamedLayout],
    focused: FocusedSessionKind,
    active_ctx: PaletteActiveTabContext,
) -> Vec<(PaletteAction, PalettePayload)> {
    filter_palette_entries_for_keymap(
        query,
        detached_labels,
        tab_entries,
        saved_connections,
        saved_layouts,
        focused,
        active_ctx,
        &Keymap::default(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn filter_palette_entries_for_keymap(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[PaletteTabEntry],
    saved_connections: &[SavedConnectionEntry],
    saved_layouts: &[NamedLayout],
    focused: FocusedSessionKind,
    active_ctx: PaletteActiveTabContext,
    keymap: &Keymap,
    shortcuts_editable: bool,
) -> Vec<(PaletteAction, PalettePayload)> {
    let mut all = initial_palette_candidates(active_ctx.capabilities);
    if active_ctx.capabilities.pane_split_commands_available && active_ctx.can_split_active() {
        let candidate = PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Split pane"),
                detail: SharedString::from("Auto-split right or down by pane shape"),
                kind: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::Command(PaletteCommand::SplitPane),
            keywords: &["auto", "smart", "axis", "split pane"],
            extra_search: Vec::new(),
        };
        if let Some(pos) = all.iter().position(|c| {
            matches!(
                c.payload,
                PalettePayload::Command(PaletteCommand::SplitDownWith)
            )
        }) {
            all.insert(pos + 1, candidate);
        } else {
            all.push(candidate);
        }
    }
    all.extend(inline_settings_palette_candidates(
        active_ctx.capabilities,
        active_ctx.settings,
    ));
    all.extend(settings_palette_candidates(
        active_ctx.capabilities.native_settings_available,
        active_ctx.agent_mode_available,
        active_ctx.capabilities.workspace_writable,
    ));
    if active_ctx.can_manipulate_split_panes() {
        let (zoom_label, zoom_detail) = if active_ctx.active_is_zoomed {
            ("Restore panes", "Exit pane zoom and restore split layout")
        } else {
            (
                "Zoom pane",
                "Temporarily expand the focused pane to fill the session area",
            )
        };
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from(zoom_label),
                detail: SharedString::from(zoom_detail),
                kind: SharedString::from(""),
                shortcut: SharedString::from(shortcut_keys(ShortcutId::ZoomPane)),
                glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::Command(PaletteCommand::ToggleZoomPane),
            keywords: &["zoom", "restore", "maximize", "unzoom", "focus"],
            extra_search: Vec::new(),
        });
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Equalize panes"),
                detail: SharedString::from("Reset pane dividers to equal sizes"),
                kind: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::Command(PaletteCommand::EqualizePanes),
            keywords: &["balance", "reset", "divider", "even", "size"],
            extra_search: Vec::new(),
        });
        for (label, detail, cmd) in [
            (
                "Swap pane left",
                "Exchange focused pane with left neighbour",
                PaletteCommand::SwapPaneLeft,
            ),
            (
                "Swap pane right",
                "Exchange focused pane with right neighbour",
                PaletteCommand::SwapPaneRight,
            ),
            (
                "Swap pane up",
                "Exchange focused pane with upper neighbour",
                PaletteCommand::SwapPaneUp,
            ),
            (
                "Swap pane down",
                "Exchange focused pane with lower neighbour",
                PaletteCommand::SwapPaneDown,
            ),
        ] {
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("PANES"),
                    first_in_group: false,
                    label: SharedString::from(label),
                    detail: SharedString::from(detail),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EBCB}"), // cod-arrow_swap
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::Command(cmd),
                keywords: &["exchange", "reorder", "swap"],
                extra_search: Vec::new(),
            });
        }
    }
    if active_ctx.can_move_pane_to_new_tab() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Move pane to new tab"),
                detail: SharedString::from("Separate focused pane into its own tab"),
                kind: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EBCB}"), // cod-arrow_swap
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::Command(PaletteCommand::MovePaneToNewTab),
            keywords: &["separate", "extract", "split", "tab"],
            extra_search: Vec::new(),
        });
    }
    if active_ctx.layouts_available {
        if !active_ctx.settings_page_open && active_ctx.active_tab.is_some() {
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("LAYOUTS"),
                    first_in_group: false,
                    label: SharedString::from("Save layout as\u{2026}"),
                    detail: SharedString::from("Save the active tab's pane arrangement"),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::Command(PaletteCommand::SaveLayoutAs),
                keywords: &["layout", "save", "workspace", "preset"],
                extra_search: Vec::new(),
            });
        }
        for layout in saved_layouts {
            let pane_count = count_snapshot_leaves(&layout.tab.panes);
            let detail = if pane_count == 1 {
                "1 pane".to_owned()
            } else {
                format!("{pane_count} panes")
            };
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("LAYOUTS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Open layout: {}", layout.name).as_str()),
                    detail: SharedString::from(detail.as_str()),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::OpenLayout(layout.name.clone()),
                keywords: &["layout", "open", "restore", "workspace"],
                extra_search: vec![layout.name.clone()],
            });
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("LAYOUTS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Rename layout: {}", layout.name).as_str()),
                    detail: SharedString::from("Manage layouts"),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{F03EB}"), // md-pencil
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::RenameLayout(layout.name.clone()),
                keywords: &["layout", "manage", "rename", "edit"],
                extra_search: vec![layout.name.clone()],
            });
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("LAYOUTS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Delete layout: {}", layout.name).as_str()),
                    detail: SharedString::from("Manage layouts"),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EA81}"), // cod-trash
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::DeleteLayout(layout.name.clone()),
                keywords: &["layout", "manage", "delete", "remove"],
                extra_search: vec![layout.name.clone()],
            });
        }
    }
    all.extend(session_palette_candidates(focused, active_ctx.capabilities));
    // One "Connect: <name>" entry per saved connection, followed by
    // "Connect in split: <name>" when the active tab can accept another pane.
    for (i, conn) in saved_connections.iter().enumerate() {
        let detail = match (conn.group_path.is_empty(), conn.host.is_empty()) {
            (false, false) => format!("{} \u{00B7} {}", conn.group_path, conn.host),
            (false, true) => conn.group_path.clone(),
            (true, false) => conn.host.clone(),
            (true, true) => String::new(),
        };
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("CONNECTIONS"),
                first_in_group: i == 0,
                label: SharedString::from(format!("Connect: {}", conn.name).as_str()),
                detail: SharedString::from(detail.as_str()),
                kind: SharedString::from(conn.kind),
                shortcut: SharedString::from(""),
                shortcut_id: -1,
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::ConnectSaved(conn.id),
            keywords: &[],
            extra_search: vec![conn.group_path.clone(), conn.host.clone()],
        });
    }
    if active_ctx.can_split_active() {
        for conn in saved_connections {
            let detail = match (conn.group_path.is_empty(), conn.host.is_empty()) {
                (false, false) => format!("{} \u{00B7} {}", conn.group_path, conn.host),
                (false, true) => conn.group_path.clone(),
                (true, false) => conn.host.clone(),
                (true, true) => String::new(),
            };
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("CONNECTIONS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Connect in split: {}", conn.name).as_str()),
                    detail: SharedString::from(detail.as_str()),
                    kind: SharedString::from(conn.kind),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::ConnectInSplitSaved(conn.id),
                keywords: &["split", "pane"],
                extra_search: vec![conn.group_path.clone(), conn.host.clone()],
            });
        }
    }
    // One "Switch to: <title>" entry per open tab, plus "Join tab: <title>"
    // for eligible target tabs when the active tab is a single-pane session tab.
    for (i, tab) in tab_entries.iter().enumerate() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("TABS"),
                first_in_group: i == 0,
                label: SharedString::from(format!("Switch to: {}", tab.title).as_str()),
                detail: SharedString::from(format!("tab {}", tab.tab_idx + 1).as_str()),
                kind: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EBCB}"), // cod-arrow_swap
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::SelectTab(tab.tab_idx),
            keywords: &[],
            extra_search: Vec::new(),
        });
    }
    if active_ctx.can_join_from_active() {
        for tab in tab_entries {
            if tab.is_home
                || Some(tab.tab_idx) == active_ctx.active_tab
                || tab.pane_count >= MAX_PANES
            {
                continue;
            }
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("TABS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Join tab: {}", tab.title).as_str()),
                    detail: SharedString::from(
                        format!("Move active tab right of tab {}", tab.tab_idx + 1).as_str(),
                    ),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::JoinTab(tab.tab_id),
                keywords: &["join", "split", "merge", "move"],
                extra_search: Vec::new(),
            });
        }
    }
    // One "Reattach: <label>" per detached session, with "Reattach in split:
    // <label>" right beside it when the active tab can accept another pane.
    let mut first_session_entry = true;
    for (i, label) in detached_labels.iter().enumerate() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("SESSIONS"),
                first_in_group: first_session_entry,
                label: SharedString::from(format!("Reattach: {label}").as_str()),
                detail: SharedString::from("Restore detached session to a new tab"),
                kind: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB3A}"), // cod-remote
                status: SharedString::from(""),
                selected: false,
                ..PaletteAction::default()
            },
            payload: PalettePayload::ReattachDetached(i),
            keywords: &[],
            extra_search: Vec::new(),
        });
        first_session_entry = false;
        if active_ctx.can_reattach_in_split() {
            all.push(PaletteCandidate {
                action: PaletteAction {
                    category: SharedString::from("SESSIONS"),
                    first_in_group: false,
                    label: SharedString::from(format!("Reattach in split: {label}").as_str()),
                    detail: SharedString::from("Restore detached session into a split pane"),
                    kind: SharedString::from(""),
                    shortcut: SharedString::from(""),
                    glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                    status: SharedString::from(""),
                    selected: false,
                    ..PaletteAction::default()
                },
                payload: PalettePayload::ReattachInSplit(i),
                keywords: &["split", "pane"],
                extra_search: Vec::new(),
            });
        }
    }
    if active_ctx.settings_page_open {
        all.retain(|c| !c.payload.is_occluded_by_settings());
    }
    apply_keymap_to_candidates(&mut all, keymap, shortcuts_editable);
    finalize_palette_candidates(all, query)
}

fn session_palette_candidates(
    focused: FocusedSessionKind,
    caps: PaletteCapabilities,
) -> Vec<PaletteCandidate> {
    let candidate = |label: &'static str,
                     detail: &'static str,
                     shortcut: &'static str,
                     cmd: PaletteCommand| PaletteCandidate {
        action: PaletteAction {
            category: SharedString::from("SESSION"),
            first_in_group: false,
            label: SharedString::from(label),
            detail: SharedString::from(detail),
            kind: SharedString::from(""),
            shortcut: SharedString::from(shortcut),
            glyph: SharedString::from("\u{EB6A}"),
            status: SharedString::from(""),
            selected: false,
            ..PaletteAction::default()
        },
        payload: PalettePayload::Command(cmd),
        keywords: &[],
        extra_search: Vec::new(),
    };
    let mut actions = match focused {
        FocusedSessionKind::None => return Vec::new(),
        FocusedSessionKind::Terminal { has_selection } => {
            let mut entries = Vec::with_capacity(5);
            if has_selection {
                entries.push(candidate(
                    "Copy Selection",
                    "Focused terminal pane",
                    shortcut_keys(ShortcutId::CopySelection),
                    PaletteCommand::CopySelection,
                ));
            }
            if caps.session_copy_visible_available {
                entries.push(candidate(
                    "Copy Visible Screen",
                    "Focused terminal pane",
                    "",
                    PaletteCommand::CopyVisibleScreen,
                ));
            }
            if caps.session_copy_all_available {
                entries.push(candidate(
                    "Copy All Scrollback",
                    "Focused terminal pane",
                    "",
                    PaletteCommand::CopyAllScrollback,
                ));
            }
            if caps.session_terminal_paste_available {
                entries.push(candidate(
                    "Paste",
                    "Focused terminal pane",
                    shortcut_keys(ShortcutId::Paste),
                    PaletteCommand::Paste,
                ));
            }
            entries.push(candidate(
                "Find",
                "Focused terminal pane",
                shortcut_keys(ShortcutId::FindInTerminal),
                PaletteCommand::Find,
            ));
            entries
        }
        FocusedSessionKind::Rdp => vec![
            candidate(
                "Send Ctrl+Alt+Delete",
                "Focused RDP pane",
                "",
                PaletteCommand::SendCtrlAltDelete,
            ),
            candidate(
                "Send Windows/Super",
                "Focused RDP pane",
                "",
                PaletteCommand::SendWindowsKey,
            ),
            candidate(
                "Send Alt+Tab",
                "Focused RDP pane",
                "",
                PaletteCommand::SendAltTab,
            ),
            candidate(
                "Release Modifiers",
                "Focused RDP pane",
                "",
                PaletteCommand::ReleaseModifiers,
            ),
        ],
    };
    if let Some(first) = actions.first_mut() {
        first.action.first_in_group = true;
    }
    actions
}
