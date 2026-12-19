//! Command palette: open/filter/navigate/dispatch, and the static action list.
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use cm_core::{
    AppConfigStore, Connection, ConnectionId, ConnectionSettings, Group, GroupId, TerminalTheme,
    ThemeMode,
};
use cm_session::{FocusDir, PaneLayout, Side};
use slint::{ComponentHandle, Model, SharedString, VecModel};

use crate::settings_search::SettingsSection;
use crate::shortcuts::{ShortcutId, shortcut_keys};
use crate::tree::{conn_host_kind, cred_name_idx};
use crate::{AppWindow, PaletteAction, TabItem};

use crate::generated_ui::ConnProfile;

use super::*;

pub(super) const DEFAULT_PALETTE_PLACEHOLDER: &str = "Type a host, action, or setting\u{2026}";
pub(super) const SAVED_CONNECTIONS_PALETTE_PLACEHOLDER: &str = "Open saved connection\u{2026}";
pub(super) const SPLIT_PALETTE_PLACEHOLDER: &str = "Open in split\u{2026}";
pub(super) const MOVE_PANE_PALETTE_PLACEHOLDER: &str = "Move pane to tab\u{2026}";
const MAX_GROUP_PATH_DEPTH: usize = 64;

/// Active command-palette mode: normal command launcher, saved-connections
/// picker, split-pane target picker, or move-pane destination tab picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum PaletteMode {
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
pub(super) enum PaletteCommand {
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

/// Typed Rust-side dispatch payload stored parallel to the filtered
/// `VecModel<PaletteAction>`, eliminating fragile label-string matching and
/// disambiguating tabs, saved connections, or detached sessions that share a
/// title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PalettePayload {
    Command(PaletteCommand),
    OpenSettingsSection(SettingsSection),
    ApplyTheme(ThemeMode),
    ApplyTerminalTheme(TerminalTheme),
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
    fn is_occluded_by_settings(&self) -> bool {
        matches!(
            self,
            Self::Command(
                PaletteCommand::SplitRight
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
pub(super) struct PaletteTabEntry {
    pub(super) tab_idx: usize,
    pub(super) tab_id: u32,
    pub(super) title: String,
    pub(super) is_home: bool,
    pub(super) pane_count: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct PaletteActiveTabContext {
    pub(super) active_tab: Option<usize>,
    pub(super) active_is_home: bool,
    pub(super) active_pane_count: usize,
    pub(super) active_is_zoomed: bool,
    pub(super) pane_split_available: bool,
    pub(super) pane_move_available: bool,
    pub(super) layouts_available: bool,
    pub(super) agent_mode_available: bool,
    pub(super) settings_page_open: bool,
}

impl PaletteActiveTabContext {
    fn can_split_active(self) -> bool {
        self.pane_split_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count < cm_session::MAX_PANES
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
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count > 1
    }

    fn can_reattach_in_split(self) -> bool {
        self.pane_move_available
            && self.active_tab.is_some()
            && !self.active_is_home
            && self.active_pane_count < cm_session::MAX_PANES
    }
}

/// Lightweight snapshot of a saved connection for palette listing and filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SavedConnectionEntry {
    pub(super) id: ConnectionId,
    pub(super) name: String,
    pub(super) group_path: String,
    pub(super) host: String,
    pub(super) kind: &'static str,
    pub(super) glyph: &'static str,
}

struct PaletteCandidate {
    action: PaletteAction,
    payload: PalettePayload,
    keywords: &'static [&'static str],
    extra_search: Vec<String>,
}

pub(super) fn wire_palette(ctx: &Ctx) {
    wire_open_palette(ctx);
    wire_open_saved_connection_palette(ctx);
    wire_palette_closed(ctx);
    wire_palette_edited(ctx);
    wire_palette_activated(ctx);
}

fn collect_palette_tabs(st: &State, tab_model: &Rc<VecModel<TabItem>>) -> Vec<PaletteTabEntry> {
    st.tabs
        .iter()
        .enumerate()
        .map(|(tab_idx, tab)| {
            let title = tab_model
                .row_data(tab_idx)
                .map(|row| row.title.to_string())
                .unwrap_or_else(|| tab.effective_title());
            PaletteTabEntry {
                tab_idx,
                tab_id: tab.num,
                title,
                is_home: tab.is_empty,
                pane_count: tab.pane_group.count(),
            }
        })
        .collect()
}

fn collect_active_tab_context(st: &State, ui: &AppWindow) -> PaletteActiveTabContext {
    let settings_page_open = ui.get_settings_page_open();
    let agent_mode_available = ui.get_agent_mode_available();
    let layouts_available = ui.get_layouts_available();
    match st.tabs.get(st.active) {
        Some(tab) => PaletteActiveTabContext {
            active_tab: Some(st.active),
            active_is_home: tab.is_empty,
            active_pane_count: tab.pane_group.count(),
            active_is_zoomed: tab.zoomed_pane.is_some(),
            pane_split_available: ui.get_pane_split_available() && !settings_page_open,
            pane_move_available: ui.get_pane_move_available() && !settings_page_open,
            layouts_available,
            agent_mode_available,
            settings_page_open,
        },
        None => PaletteActiveTabContext {
            layouts_available,
            agent_mode_available,
            settings_page_open,
            ..PaletteActiveTabContext::default()
        },
    }
}

fn wire_open_palette(ctx: &Ctx) {
    ctx.ui.on_open_palette({
        let weak = ctx.ui.as_weak();
        let pal_model = ctx.palette_model.clone();
        let pal_payloads = ctx.palette_payloads.clone();
        let tab_model_op = ctx.tab_model.clone();
        let state = ctx.state.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                let (labels, saved, saved_layouts, focused, tabs, active_ctx) = {
                    let mut st = state.borrow_mut();
                    st.palette_mode = PaletteMode::Normal;
                    let labels: Vec<String> = st.detached.iter().map(|d| d.label.clone()).collect();
                    let saved = ordered_palette_connections(
                        st.conn_tree.groups(),
                        st.conn_tree.connections(),
                    );
                    let saved_layouts = if ui.get_layouts_available() {
                        layouts::list_named_layouts_for_palette(&st)
                    } else {
                        Vec::new()
                    };
                    let focused = if ui.get_settings_page_open() {
                        sessions::FocusedSessionKind::None
                    } else {
                        sessions::focused_session_kind(&st)
                    };
                    let tabs = collect_palette_tabs(&st, &tab_model_op);
                    let active_ctx = collect_active_tab_context(&st, &ui);
                    (labels, saved, saved_layouts, focused, tabs, active_ctx)
                };
                let q = SharedString::default();
                ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
                ui.set_palette_hint(SharedString::default());
                ui.set_palette_query(q.clone());
                rebuild_palette_model_for(
                    &pal_model,
                    &pal_payloads,
                    &q,
                    &labels,
                    &tabs,
                    &saved,
                    &saved_layouts,
                    focused,
                    active_ctx,
                );
                ui.set_session_actions_open(false);
                ui.set_tab_list_open(false);
                ui.set_palette_selected(0);
                ui.set_palette_open(true);
                ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
            }
        }
    });
}

fn wire_open_saved_connection_palette(ctx: &Ctx) {
    ctx.ui.on_open_saved_connection_palette({
        let weak = ctx.ui.as_weak();
        let pal_model = ctx.palette_model.clone();
        let pal_payloads = ctx.palette_payloads.clone();
        let state = ctx.state.clone();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let saved = {
                let mut st = state.borrow_mut();
                st.palette_mode = PaletteMode::SavedConnections;
                ordered_palette_connections(st.conn_tree.groups(), st.conn_tree.connections())
            };
            let q = SharedString::default();
            apply_palette_entries(
                &pal_model,
                &pal_payloads,
                filter_saved_connections_entries(q.as_str(), &saved),
            );
            ui.set_session_actions_open(false);
            ui.set_tab_list_open(false);
            ui.set_palette_placeholder(SharedString::from(SAVED_CONNECTIONS_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::default());
            ui.set_palette_query(q);
            ui.set_palette_selected(0);
            ui.set_palette_open(true);
            ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
        }
    });
}

fn wire_palette_closed(ctx: &Ctx) {
    ctx.ui.on_palette_closed({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            state.borrow_mut().palette_mode = PaletteMode::Normal;
            // Defer Settings focus restoration past any synchronous
            // `palette-activated` dispatch that follows `close-palette()`.
            // Otherwise activating an action that dismisses Settings (e.g.
            // Reattach, Switch to, New local tab, Connect) or opens a modal
            // would still trigger `changed open-revision` on the unmounting
            // or occluded `SettingsPanel` and strand `EditableFocus`.
            let weak = weak.clone();
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(ui) = weak.upgrade()
                    && ui.get_settings_page_open()
                    && !ui.get_palette_open()
                    && !ui.get_blocking_modal_open()
                {
                    ui.set_settings_open_revision(ui.get_settings_open_revision().wrapping_add(1));
                }
            });
        }
    });
}

/// Reopen the command palette in split-picker mode ("Open in split…") for the
/// given layout and optional hint. Rejects Home and emits the pane-limit toast
/// when the active tab is already at `cm_session::MAX_PANES`.
pub(super) fn open_split_picker(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    layout: PaneLayout,
    reason: panes::SplitPickerReason,
) {
    enum PickerGuard {
        Unavailable,
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        Ready {
            pal_model: Rc<VecModel<PaletteAction>>,
            pal_payloads: Rc<RefCell<Vec<PalettePayload>>>,
            saved: Vec<SavedConnectionEntry>,
        },
    }

    let guard = {
        let mut st = state.borrow_mut();
        match st.tabs.get(st.active) {
            None => PickerGuard::Unavailable,
            Some(tab) if tab.is_empty => PickerGuard::Unavailable,
            Some(tab) if tab.pane_group.count() >= cm_session::MAX_PANES => {
                PickerGuard::AtLimit(st.io.toast_model.clone(), st.io.toast_next_id.clone())
            }
            Some(_) => {
                st.palette_mode = PaletteMode::SplitPicker { layout };
                let saved =
                    ordered_palette_connections(st.conn_tree.groups(), st.conn_tree.connections());
                PickerGuard::Ready {
                    pal_model: st.palette_model.clone(),
                    pal_payloads: st.palette_payloads.clone(),
                    saved,
                }
            }
        }
    };

    match guard {
        PickerGuard::Unavailable => {}
        PickerGuard::AtLimit(toast_model, toast_next_id) => {
            panes::push_pane_limit_toast(&toast_model, &toast_next_id);
        }
        PickerGuard::Ready {
            pal_model,
            pal_payloads,
            saved,
        } => {
            let q = SharedString::default();
            let local_available = ui.get_local_terminal_available();
            apply_palette_entries(
                &pal_model,
                &pal_payloads,
                filter_split_picker_entries(q.as_str(), layout, local_available, &saved),
            );
            ui.set_session_actions_open(false);
            ui.set_tab_list_open(false);
            ui.set_palette_placeholder(SharedString::from(SPLIT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::from(reason.hint()));
            ui.set_palette_query(q);
            ui.set_palette_selected(0);
            ui.set_palette_open(true);
            ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
        }
    }
}

/// Open the command palette in move-pane target picker mode ("Move pane to
/// tab…") listing "Right of <title>" and "Below <title>" for every other
/// session tab below `cm_session::MAX_PANES`.
pub(super) fn open_move_pane_picker(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    src_tab: usize,
    src_pane: usize,
) {
    let ready = {
        let mut st = state.borrow_mut();
        let Some(tab) = st.tabs.get(src_tab) else {
            return;
        };
        if tab.is_empty || src_pane >= tab.pane_group.count() {
            return;
        }
        let src_tab_id = tab.num;
        let tabs = collect_palette_tabs(&st, tab_model);
        let has_target = tabs
            .iter()
            .any(|t| t.tab_id != src_tab_id && !t.is_home && t.pane_count < cm_session::MAX_PANES);
        if !has_target {
            return;
        }
        st.palette_mode = PaletteMode::MovePaneTarget {
            src_tab_id,
            src_pane,
        };
        (
            st.palette_model.clone(),
            st.palette_payloads.clone(),
            src_tab_id,
            tabs,
        )
    };
    let (pal_model, pal_payloads, src_tab_id, tabs) = ready;
    let q = SharedString::default();
    apply_palette_entries(
        &pal_model,
        &pal_payloads,
        filter_move_pane_picker_entries(q.as_str(), src_tab_id, src_pane, &tabs),
    );
    ui.set_session_actions_open(false);
    ui.set_tab_list_open(false);
    ui.set_palette_placeholder(SharedString::from(MOVE_PANE_PALETTE_PLACEHOLDER));
    ui.set_palette_hint(SharedString::default());
    ui.set_palette_query(q);
    ui.set_palette_selected(0);
    ui.set_palette_open(true);
    ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
}

fn wire_palette_edited(ctx: &Ctx) {
    ctx.ui.on_palette_edited({
        let weak = ctx.ui.as_weak();
        let pal_model = ctx.palette_model.clone();
        let pal_payloads = ctx.palette_payloads.clone();
        let tab_model_pe = ctx.tab_model.clone();
        let state = ctx.state.clone();
        move |query| {
            let mode = state.borrow().palette_mode;
            match mode {
                PaletteMode::Normal => {
                    let (labels, saved, saved_layouts, focused, tabs, active_ctx) = {
                        let st = state.borrow();
                        let ui_opt = weak.upgrade();
                        let settings_open = ui_opt
                            .as_ref()
                            .is_some_and(|ui| ui.get_settings_page_open());
                        let layouts_avail =
                            ui_opt.as_ref().is_some_and(|ui| ui.get_layouts_available());
                        let labels: Vec<String> =
                            st.detached.iter().map(|d| d.label.clone()).collect();
                        let saved = ordered_palette_connections(
                            st.conn_tree.groups(),
                            st.conn_tree.connections(),
                        );
                        let saved_layouts = if layouts_avail {
                            layouts::list_named_layouts_for_palette(&st)
                        } else {
                            Vec::new()
                        };
                        let focused = if settings_open {
                            sessions::FocusedSessionKind::None
                        } else {
                            sessions::focused_session_kind(&st)
                        };
                        let tabs = collect_palette_tabs(&st, &tab_model_pe);
                        let active_ctx = ui_opt
                            .as_ref()
                            .map(|ui| collect_active_tab_context(&st, ui))
                            .unwrap_or_default();
                        (labels, saved, saved_layouts, focused, tabs, active_ctx)
                    };
                    rebuild_palette_model_for(
                        &pal_model,
                        &pal_payloads,
                        &query,
                        &labels,
                        &tabs,
                        &saved,
                        &saved_layouts,
                        focused,
                        active_ctx,
                    );
                }
                PaletteMode::SavedConnections => {
                    let saved = {
                        let st = state.borrow();
                        ordered_palette_connections(
                            st.conn_tree.groups(),
                            st.conn_tree.connections(),
                        )
                    };
                    apply_palette_entries(
                        &pal_model,
                        &pal_payloads,
                        filter_saved_connections_entries(query.as_str(), &saved),
                    );
                }
                PaletteMode::SplitPicker { layout } => {
                    let saved = {
                        let st = state.borrow();
                        ordered_palette_connections(
                            st.conn_tree.groups(),
                            st.conn_tree.connections(),
                        )
                    };
                    let local_available = weak
                        .upgrade()
                        .is_none_or(|ui| ui.get_local_terminal_available());
                    apply_palette_entries(
                        &pal_model,
                        &pal_payloads,
                        filter_split_picker_entries(
                            query.as_str(),
                            layout,
                            local_available,
                            &saved,
                        ),
                    );
                }
                PaletteMode::MovePaneTarget {
                    src_tab_id,
                    src_pane,
                } => {
                    let tabs = {
                        let st = state.borrow();
                        collect_palette_tabs(&st, &tab_model_pe)
                    };
                    apply_palette_entries(
                        &pal_model,
                        &pal_payloads,
                        filter_move_pane_picker_entries(
                            query.as_str(),
                            src_tab_id,
                            src_pane,
                            &tabs,
                        ),
                    );
                }
            }
            if let Some(ui) = weak.upgrade() {
                ui.set_palette_query(query);
                ui.set_palette_selected(0);
            }
        }
    });
}

fn wire_palette_activated(ctx: &Ctx) {
    ctx.ui.on_palette_activated({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let pal_payloads = ctx.palette_payloads.clone();
        let toast_model = ctx.toast_model.clone();
        let toast_next_id = ctx.toast_next_id.clone();
        let config_store = ctx.config_store.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                dispatch_palette_action(
                    &state,
                    &tab_model,
                    &pal_payloads,
                    &toast_model,
                    &toast_next_id,
                    config_store.as_ref(),
                    &ui,
                    idx as usize,
                );
            }
        }
    });
}

fn apply_palette_entries(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    filtered: Vec<(PaletteAction, PalettePayload)>,
) {
    let mut payloads = Vec::with_capacity(filtered.len());
    while pal_model.row_count() > 0 {
        pal_model.remove(0);
    }
    for (action, payload) in filtered {
        pal_model.push(action);
        payloads.push(payload);
    }
    *pal_payloads.borrow_mut() = payloads;
}

#[cfg(test)]
fn rebuild_palette_model(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    query: &SharedString,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
) {
    let tabs: Vec<PaletteTabEntry> = tab_entries
        .iter()
        .map(|(tab_idx, title)| PaletteTabEntry {
            tab_idx: *tab_idx,
            tab_id: (*tab_idx + 1) as u32,
            title: title.clone(),
            is_home: false,
            pane_count: 1,
        })
        .collect();
    rebuild_palette_model_for(
        pal_model,
        pal_payloads,
        query,
        detached_labels,
        &tabs,
        &[],
        &[],
        sessions::FocusedSessionKind::None,
        PaletteActiveTabContext::default(),
    );
}

#[allow(clippy::too_many_arguments)]
fn rebuild_palette_model_for(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    query: &SharedString,
    detached_labels: &[String],
    tab_entries: &[PaletteTabEntry],
    saved_connections: &[SavedConnectionEntry],
    saved_layouts: &[cm_core::NamedLayout],
    focused: sessions::FocusedSessionKind,
    active_ctx: PaletteActiveTabContext,
) {
    let filtered = filter_palette_entries_for(
        query.as_str(),
        detached_labels,
        tab_entries,
        saved_connections,
        saved_layouts,
        focused,
        active_ctx,
    );
    apply_palette_entries(pal_model, pal_payloads, filtered);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_palette_action(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    palette_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    config_store: &dyn AppConfigStore,
    ui: &AppWindow,
    idx: usize,
) {
    let Some(payload) = palette_payloads.borrow().get(idx).cloned() else {
        return;
    };
    // Guard occluded session/pane actions (PANES, FOCUSED SESSION, split/join
    // payloads) so stale or direct palette dispatches never mutate an occluded
    // session invisibly behind the Settings overlay.
    if ui.get_settings_page_open() && payload.is_occluded_by_settings() {
        return;
    }
    match payload {
        // ── ACTIONS ───────────────────────────────────────────────────────────
        PalettePayload::Command(PaletteCommand::QuickConnect) => {
            ui.set_qc_save_as_connection(false);
            ui.set_quick_connect_open(true);
        }
        PalettePayload::Command(PaletteCommand::NewLocalTab) => {
            tabs::open_local_tab(state, tab_model, ui)
        }
        PalettePayload::Command(PaletteCommand::NewSshConnection) => {
            // Open the profile editor pre-set for SSH (kind index 0).
            let st = state.borrow();
            let selected_group_idx = tree_ctl::group_name_idx(None, st.conn_tree.groups());
            let cred_idx =
                cred_name_idx(None, st.keys_panel.credentials(), st.keys_panel.folders());
            drop(st);
            let form = ConnProfile {
                id: SharedString::from(""),
                name: SharedString::from(""),
                group_id: SharedString::from(""),
                kind: 0, // SSH
                host: SharedString::from(""),
                port: SharedString::from("22"),
                username: SharedString::from(""),
                auth_method: 1,
                selected_cred_idx: cred_idx,
                effective_cred_name: SharedString::from(""),
                effective_cred_username: SharedString::from(""),
                effective_inherited: false,
                selected_group_idx,
                rdp_domain: SharedString::from(""),
                rdp_resolution: SharedString::from(tree_ctl::default_rdp_resolution().as_str()),
                cred_mode: 0,
                inline_password: SharedString::from(""),
                inline_has_secret: false,
                color: 0,
                inherited_color: 0,
                ssh_keepalive_secs: SharedString::from(""),
                ssh_startup_command: SharedString::from(""),
            };
            ui.set_profile_save_error(SharedString::default());
            ui.set_profile_ssh_keepalive_error(SharedString::default());
            ui.set_profile_ssh_startup_command_error(SharedString::default());
            ui.set_profile_ssh_advanced_expanded(false);
            ui.set_profile_form(form);
            ui.set_profile_editor_open(true);
        }
        PalettePayload::Command(PaletteCommand::NewRdpConnection) => {
            // Open the profile editor pre-set for RDP (kind index 1).
            let st = state.borrow();
            let selected_group_idx = tree_ctl::group_name_idx(None, st.conn_tree.groups());
            let cred_idx =
                cred_name_idx(None, st.keys_panel.credentials(), st.keys_panel.folders());
            drop(st);
            let form = ConnProfile {
                id: SharedString::from(""),
                name: SharedString::from(""),
                group_id: SharedString::from(""),
                kind: 1, // RDP
                host: SharedString::from(""),
                port: SharedString::from("3389"),
                username: SharedString::from(""),
                auth_method: 1,
                selected_cred_idx: cred_idx,
                effective_cred_name: SharedString::from(""),
                effective_cred_username: SharedString::from(""),
                effective_inherited: false,
                selected_group_idx,
                rdp_domain: SharedString::from(""),
                rdp_resolution: SharedString::from(tree_ctl::default_rdp_resolution().as_str()),
                cred_mode: 0,
                inline_password: SharedString::from(""),
                inline_has_secret: false,
                color: 0,
                inherited_color: 0,
                ssh_keepalive_secs: SharedString::from(""),
                ssh_startup_command: SharedString::from(""),
            };
            ui.set_profile_save_error(SharedString::default());
            ui.set_profile_ssh_keepalive_error(SharedString::default());
            ui.set_profile_ssh_startup_command_error(SharedString::default());
            ui.set_profile_ssh_advanced_expanded(false);
            ui.set_profile_form(form);
            ui.set_profile_editor_open(true);
        }
        PalettePayload::Command(PaletteCommand::NewTelnetConnection) => {
            let st = state.borrow();
            let selected_group_idx = tree_ctl::group_name_idx(None, st.conn_tree.groups());
            drop(st);
            let form = ConnProfile {
                id: SharedString::from(""),
                name: SharedString::from(""),
                group_id: SharedString::from(""),
                kind: 2,
                host: SharedString::from(""),
                port: SharedString::from("23"),
                username: SharedString::from(""),
                auth_method: 1,
                selected_cred_idx: 0,
                effective_cred_name: SharedString::from(""),
                effective_cred_username: SharedString::from(""),
                effective_inherited: false,
                selected_group_idx,
                rdp_domain: SharedString::from(""),
                rdp_resolution: SharedString::from(tree_ctl::default_rdp_resolution().as_str()),
                cred_mode: 2,
                inline_password: SharedString::from(""),
                inline_has_secret: false,
                color: 0,
                inherited_color: 0,
                ssh_keepalive_secs: SharedString::from(""),
                ssh_startup_command: SharedString::from(""),
            };
            ui.set_profile_save_error(SharedString::default());
            ui.set_profile_ssh_keepalive_error(SharedString::default());
            ui.set_profile_ssh_startup_command_error(SharedString::default());
            ui.set_profile_ssh_advanced_expanded(false);
            ui.set_profile_form(form);
            ui.set_profile_editor_open(true);
        }
        PalettePayload::Command(PaletteCommand::CloseCurrentTab) => {
            let active = state.borrow().active;
            close::request_tab_close(state, tab_model, ui, active);
        }
        PalettePayload::Command(PaletteCommand::ToggleSidebar) => {
            ui.set_sidebar_collapsed(!ui.get_sidebar_collapsed())
        }
        // ── PANELS ────────────────────────────────────────────────────────────
        PalettePayload::Command(PaletteCommand::FocusConnections) => ui.invoke_select_panel(0),
        PalettePayload::Command(PaletteCommand::FocusKeys) => ui.invoke_select_panel(1),
        PalettePayload::Command(PaletteCommand::OpenSettings) => ui.invoke_open_settings_page(),
        // ── SETTINGS DEEP-LINKS & QUICK THEME TOGGLES ────────────────────────
        PalettePayload::OpenSettingsSection(section) => {
            ui.invoke_open_settings_page_section(section as i32);
        }
        PalettePayload::ApplyTheme(mode) => {
            settings_ctl::set_theme_mode(config_store, ui, mode);
            if !ui.get_settings_page_open() {
                tabs::defer_focus_active_session(ui);
            }
        }
        PalettePayload::ApplyTerminalTheme(theme) => {
            settings_ctl::set_terminal_theme(config_store, state, ui, theme);
            if !ui.get_settings_page_open() {
                tabs::defer_focus_active_session(ui);
            }
        }
        // ── DATA ──────────────────────────────────────────────────────────────
        // native save/open dialogs (`rfd`) wired to `cm_storage::json_io`.
        // Secrets are excluded by default on export; see
        // `import_export.rs` and.
        PalettePayload::Command(PaletteCommand::ExportConnections) => {
            let io = state.borrow().io.clone();
            import_export::export_via_dialog(&io);
        }
        PalettePayload::Command(PaletteCommand::ImportConnections) => {
            let io = state.borrow().io.clone();
            import_export::import_via_dialog(&io, state, ui);
        }
        // ── PANES ─────────────────────────────────────────────────────────────
        PalettePayload::Command(PaletteCommand::SplitRight) => {
            panes::do_split(state, tab_model, ui, PaneLayout::HSplit)
        }
        PalettePayload::Command(PaletteCommand::SplitDown) => {
            panes::do_split(state, tab_model, ui, PaneLayout::VSplit)
        }
        PalettePayload::Command(PaletteCommand::SplitRightWith) => open_split_picker(
            state,
            ui,
            PaneLayout::HSplit,
            panes::SplitPickerReason::Explicit,
        ),
        PalettePayload::Command(PaletteCommand::SplitDownWith) => open_split_picker(
            state,
            ui,
            PaneLayout::VSplit,
            panes::SplitPickerReason::Explicit,
        ),
        PalettePayload::Command(PaletteCommand::EqualizePanes) => {
            panes::equalize_panes(state, ui);
        }
        PalettePayload::Command(PaletteCommand::ToggleZoomPane) => {
            panes::toggle_zoom_active_tab(state, ui);
        }
        PalettePayload::Command(PaletteCommand::SwapPaneLeft) => {
            panes::swap_focused_pane_dir(state, ui, FocusDir::Left);
        }
        PalettePayload::Command(PaletteCommand::SwapPaneRight) => {
            panes::swap_focused_pane_dir(state, ui, FocusDir::Right);
        }
        PalettePayload::Command(PaletteCommand::SwapPaneUp) => {
            panes::swap_focused_pane_dir(state, ui, FocusDir::Up);
        }
        PalettePayload::Command(PaletteCommand::SwapPaneDown) => {
            panes::swap_focused_pane_dir(state, ui, FocusDir::Down);
        }
        PalettePayload::Command(PaletteCommand::MovePaneToNewTab) => {
            let (active, pane_id) = {
                let st = state.borrow();
                (
                    st.active,
                    st.tabs.get(st.active).map(|t| t.pane_group.focused()),
                )
            };
            if let Some(pane_id) = pane_id {
                panes::move_pane_to_new_tab(state, tab_model, ui, active, pane_id);
            }
        }
        PalettePayload::Command(PaletteCommand::SaveLayoutAs) => {
            let active = state.borrow().active;
            layouts::open_save_layout_dialog(state, ui, active);
        }
        PalettePayload::Command(PaletteCommand::ClosePane) => {
            if let Some(pane_id) = panes::focused_pane_id(state) {
                close::request_pane_close(state, tab_model, ui, pane_id);
            }
        }
        PalettePayload::Command(PaletteCommand::DetachSession) => {
            if let Some(pane_id) = panes::focused_pane_id(state) {
                panes::do_close_pane(state, tab_model, ui, pane_id, true);
            }
        }
        PalettePayload::Command(PaletteCommand::ToggleBroadcast) => {
            panes::toggle_broadcast(state, ui)
        }
        PalettePayload::Command(PaletteCommand::BroadcastTarget) => {
            ui.invoke_open_broadcast_target()
        }
        // ── FOCUSED SESSION ──────────────────────────────────
        PalettePayload::Command(PaletteCommand::CopySelection) => sessions::copy_selection(state),
        PalettePayload::Command(PaletteCommand::CopyVisibleScreen) => {
            sessions::copy_visible_screen(state)
        }
        PalettePayload::Command(PaletteCommand::CopyAllScrollback) => {
            sessions::copy_all_scrollback(state, toast_model, toast_next_id)
        }
        PalettePayload::Command(PaletteCommand::Paste) => sessions::paste(state),
        PalettePayload::Command(PaletteCommand::Find) => search::open_search(ui, state),
        PalettePayload::Command(PaletteCommand::SendCtrlAltDelete) => {
            sessions::send_focused_rdp_action(state, crate::input::rdp_ctrl_alt_delete_sequence())
        }
        PalettePayload::Command(PaletteCommand::SendWindowsKey) => {
            sessions::send_focused_rdp_action(state, crate::input::rdp_windows_key_sequence())
        }
        PalettePayload::Command(PaletteCommand::SendAltTab) => {
            sessions::send_focused_rdp_action(state, crate::input::rdp_alt_tab_sequence())
        }
        PalettePayload::Command(PaletteCommand::ReleaseModifiers) => {
            sessions::send_focused_rdp_action(
                state,
                crate::input::rdp_release_all_modifiers_sequence(),
            )
        }
        // ── CONNECTIONS (dynamic, by exact connection id) ─────────────────────
        PalettePayload::ConnectSaved(conn_id) => {
            state.borrow_mut().palette_mode = PaletteMode::Normal;
            let launch = {
                let st = state.borrow();
                st.conn_tree.conn_by_id(conn_id.get()).cloned().map(|conn| {
                    (
                        conn,
                        st.hk_pending.clone(),
                        st.kbd_pending.clone(),
                        st.cert_pending.clone(),
                        st.io.secrets.clone(),
                    )
                })
            };
            if let Some((conn, hk_pending, kbd_pending, cert_pending, secrets)) = launch {
                let weak = ui.as_weak();
                sessions::launch_saved_connection(
                    state,
                    tab_model,
                    ui,
                    &weak,
                    &hk_pending,
                    &kbd_pending,
                    &cert_pending,
                    &secrets,
                    &conn,
                );
            }
        }
        PalettePayload::ConnectInSplitSaved(conn_id) => {
            panes::connect_in_split_from_state(
                state,
                tab_model,
                ui,
                conn_id.get(),
                PaneLayout::HSplit,
            );
        }
        // ── TABS (dynamic, by exact tab index / stable tab id) ────────────────
        PalettePayload::SelectTab(tab_idx) => {
            if tab_idx < tab_model.row_count() {
                // User-triggered selection shares the same deferred focus
                // settlement as tab clicks and keyboard shortcuts.
                ui.invoke_request_tab_select(tab_idx as i32);
            }
        }
        PalettePayload::JoinTab(dst_tab_id) => {
            let target = {
                let st = state.borrow();
                let src_tab = st.active;
                let dst_tab = st.tabs.iter().position(|t| t.num == dst_tab_id);
                dst_tab.map(|d| (src_tab, d, st.tabs[d].pane_group.focused()))
            };
            if let Some((src_tab, dst_tab, dst_pane)) = target {
                panes::move_pane_to_tab(
                    state,
                    tab_model,
                    ui,
                    src_tab,
                    0,
                    dst_tab,
                    dst_pane,
                    PaneLayout::HSplit,
                    Side::After,
                );
            }
        }
        // ── SESSIONS (dynamic, by exact detached index) ───────────────────────
        PalettePayload::ReattachDetached(detached_idx) => {
            let entry = {
                let mut st = state.borrow_mut();
                if detached_idx < st.detached.len() {
                    Some(st.detached.remove(detached_idx))
                } else {
                    None
                }
            };
            if let Some(d) = entry {
                panes::reattach_session(state, tab_model, ui, d);
            }
        }
        PalettePayload::ReattachInSplit(detached_idx) => {
            let target = {
                let st = state.borrow();
                st.tabs
                    .get(st.active)
                    .map(|tab| (st.active, tab.pane_group.focused()))
            };
            if let Some((dst_tab, dst_pane)) = target {
                panes::reattach_into_split(
                    state,
                    tab_model,
                    ui,
                    detached_idx,
                    dst_tab,
                    dst_pane,
                    PaneLayout::HSplit,
                    Side::After,
                );
            }
        }
        // ── LAYOUTS (dynamic, by layout name) ────────────────────────────────
        PalettePayload::OpenLayout(name) => {
            layouts::open_named_layout(state, tab_model, ui, &name);
        }
        PalettePayload::RenameLayout(old_name) => {
            layouts::open_rename_layout_dialog(state, ui, old_name);
        }
        PalettePayload::DeleteLayout(name) => {
            layouts::delete_named_layout(state, &name);
        }
        // ── SPLIT PICKER (dynamic, by exact connection id or local shell) ────
        PalettePayload::SplitWithLocal(layout) => {
            state.borrow_mut().palette_mode = PaletteMode::Normal;
            ui.set_palette_open(false);
            ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::default());
            if ui.get_local_terminal_available() {
                panes::do_local_split(state, tab_model, ui, layout, None, None);
            }
        }
        PalettePayload::SplitWithSaved { conn_id, layout } => {
            state.borrow_mut().palette_mode = PaletteMode::Normal;
            ui.set_palette_open(false);
            ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::default());
            panes::connect_in_split_from_state(state, tab_model, ui, conn_id.get(), layout);
        }
        PalettePayload::MovePaneToTab {
            src_tab_id,
            src_pane,
            dst_tab_id,
            layout,
        } => {
            state.borrow_mut().palette_mode = PaletteMode::Normal;
            ui.set_palette_open(false);
            ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::default());
            let resolved = {
                let st = state.borrow();
                let src_idx = st.tabs.iter().position(|t| t.num == src_tab_id);
                let dst_idx = st.tabs.iter().position(|t| t.num == dst_tab_id);
                match (src_idx, dst_idx) {
                    (Some(s), Some(d)) => Some((s, d, st.tabs[d].pane_group.focused())),
                    _ => None,
                }
            };
            if let Some((src_idx, dst_idx, dst_pane)) = resolved {
                panes::move_pane_to_tab(
                    state,
                    tab_model,
                    ui,
                    src_idx,
                    src_pane,
                    dst_idx,
                    dst_pane,
                    layout,
                    Side::After,
                );
            }
        }
    }
}

pub(super) fn initial_palette_entries() -> (Vec<PaletteAction>, Vec<PalettePayload>) {
    let mut candidates = initial_palette_candidates();
    candidates.extend(settings_palette_candidates(false));
    candidates
        .into_iter()
        .map(|candidate| (candidate.action, candidate.payload))
        .unzip()
}

#[cfg(test)]
fn initial_palette_actions() -> Vec<PaletteAction> {
    initial_palette_entries().0
}

fn initial_palette_candidates() -> Vec<PaletteCandidate> {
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
        },
        payload: PalettePayload::Command(cmd),
        keywords,
        extra_search: Vec::new(),
    };
    vec![
        entry(
            "ACTIONS",
            true,
            "Quick connect\u{2026}",
            "SSH, RDP, Telnet, or local",
            "",
            "\u{EB2D}", // cod-plug
            PaletteCommand::QuickConnect,
            &["connect"],
        ),
        entry(
            "ACTIONS",
            false,
            "New local tab",
            "",
            shortcut_keys(ShortcutId::NewTab),
            "\u{EA60}", // cod-add
            PaletteCommand::NewLocalTab,
            &["shell", "terminal"],
        ),
        entry(
            "ACTIONS",
            false,
            "New SSH connection",
            "Save a new SSH profile",
            "",
            "\u{F0317}", // md-lan
            PaletteCommand::NewSshConnection,
            &[],
        ),
        entry(
            "ACTIONS",
            false,
            "New RDP connection",
            "Save a new RDP profile",
            "",
            "\u{EA7A}", // cod-vm
            PaletteCommand::NewRdpConnection,
            &[],
        ),
        entry(
            "ACTIONS",
            false,
            "New Telnet connection",
            "Save a new TELNET profile",
            "",
            "\u{F0317}",
            PaletteCommand::NewTelnetConnection,
            &[],
        ),
        entry(
            "ACTIONS",
            false,
            "Close current tab",
            "",
            "",
            "\u{EA76}", // cod-close
            PaletteCommand::CloseCurrentTab,
            &[],
        ),
        entry(
            "ACTIONS",
            false,
            "Toggle sidebar",
            "",
            shortcut_keys(ShortcutId::ToggleSidePanel),
            "\u{EB6A}", // cod-three_bars
            PaletteCommand::ToggleSidebar,
            &[],
        ),
        entry(
            "PANELS",
            true,
            "Focus Connections",
            "",
            "",
            "\u{F0317}", // md-lan
            PaletteCommand::FocusConnections,
            &[],
        ),
        entry(
            "PANELS",
            false,
            "Focus Keys",
            "",
            "",
            "\u{EB11}", // cod-key
            PaletteCommand::FocusKeys,
            &["credentials"],
        ),
        // export/import the full connection tree as versioned JSON
        // (secrets excluded by default; native save/open dialogs via `rfd`).
        entry(
            "DATA",
            true,
            "Export connections\u{2026}",
            "Save groups, connections & credential refs as JSON",
            "",
            "\u{EBAC}", // cod-export
            PaletteCommand::ExportConnections,
            &[],
        ),
        entry(
            "DATA",
            false,
            "Import connections\u{2026}",
            "Load groups, connections & credential refs from JSON",
            "",
            "\u{F02FA}", // md-import
            PaletteCommand::ImportConnections,
            &[],
        ),
        // Split-pane + broadcast actions.
        entry(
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
        ),
        entry(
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
        ),
        entry(
            "PANES",
            false,
            "Split right with\u{2026}",
            "Choose a connection for the right pane",
            "",
            "\u{EB56}", // cod-split_horizontal
            PaletteCommand::SplitRightWith,
            &["picker", "choose", "open"],
        ),
        entry(
            "PANES",
            false,
            "Split down with\u{2026}",
            "Choose a connection for the bottom pane",
            "",
            "\u{EB57}", // cod-split_vertical
            PaletteCommand::SplitDownWith,
            &["picker", "choose", "open"],
        ),
        entry(
            "PANES",
            false,
            "Close pane",
            "Close pane and shut down session",
            shortcut_keys(ShortcutId::ClosePane),
            "\u{EA76}", // cod-close
            PaletteCommand::ClosePane,
            &["disconnect"],
        ),
        entry(
            "PANES",
            false,
            "Detach session",
            "Close pane, keep session running",
            shortcut_keys(ShortcutId::DetachPane),
            "\u{EAD0}", // cod-debug_disconnect
            PaletteCommand::DetachSession,
            &[],
        ),
        entry(
            "PANES",
            false,
            "Toggle broadcast",
            "Fan input to the current broadcast target",
            shortcut_keys(ShortcutId::BroadcastInput),
            "\u{EAAD}", // cod-broadcast
            PaletteCommand::ToggleBroadcast,
            &[],
        ),
        // keyboard-reachable entry point for the targeting
        // menu (which is otherwise a click-only popup off the broadcast
        // affordance) - also gives the QA harness / xvfb-only test runs a
        // way to open it without real X11 pointer injection.
        entry(
            "PANES",
            false,
            "Broadcast target\u{2026}",
            "Choose which panes receive broadcast input",
            "",
            "\u{EAAD}", // cod-broadcast (same family as "Toggle broadcast")
            PaletteCommand::BroadcastTarget,
            &[],
        ),
    ]
}

fn settings_palette_candidates(agent_mode_available: bool) -> Vec<PaletteCandidate> {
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
        entry(
            false,
            "Settings: Startup",
            "Clean start or restore last session",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Startup),
            &["launch", "boot", "reopen", "preferences"],
        ),
        entry(
            false,
            "Settings: Updates",
            "Release channel and automatic update checks",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Updates),
            &["version", "stable", "dev", "download", "upgrade"],
        ),
        entry(
            false,
            "Settings: Confirmations",
            "Active session exit and quit prompts",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Confirmations),
            &["confirm", "warning", "disconnect", "exit"],
        ),
        entry(
            false,
            "Settings: Security",
            "SSH host key and RDP certificate trust policies",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Security),
            &["tofu", "auto-accept", "fingerprint", "known_hosts", "tls"],
        ),
        entry(
            false,
            "Settings: Rendering",
            "Auto, software, or hardware renderer backend",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::Rendering),
            &["gpu", "accelerated", "skia", "opengl", "wgpu"],
        ),
    ];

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

    out.extend([
        entry(
            false,
            "Settings: Configuration file",
            "Open or reload conman.ini from disk",
            "",
            PalettePayload::OpenSettingsSection(SettingsSection::ConfigFile),
            &["ini", "config", "reload", "disk"],
        ),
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

    out
}

/// Build the cycle-safe `"Parent / Child"` group path for a connection, or an
/// empty string for root-level connections.
pub(super) fn connection_group_path(group_id: Option<GroupId>, groups: &[Group]) -> String {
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
pub(super) fn ordered_palette_connections(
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

#[cfg(test)]
fn filter_palette_actions(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
) -> Vec<PaletteAction> {
    filter_palette_actions_for(
        query,
        detached_labels,
        tab_entries,
        sessions::FocusedSessionKind::None,
    )
}

#[cfg(test)]
fn filter_palette_actions_for(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
    focused: sessions::FocusedSessionKind,
) -> Vec<PaletteAction> {
    let tabs: Vec<PaletteTabEntry> = tab_entries
        .iter()
        .map(|(tab_idx, title)| PaletteTabEntry {
            tab_idx: *tab_idx,
            tab_id: (*tab_idx + 1) as u32,
            title: title.clone(),
            is_home: false,
            pane_count: 1,
        })
        .collect();
    filter_palette_entries_for(
        query,
        detached_labels,
        &tabs,
        &[],
        &[],
        focused,
        PaletteActiveTabContext::default(),
    )
    .into_iter()
    .map(|(action, _)| action)
    .collect()
}

fn candidate_matches_tokens(candidate: &PaletteCandidate, tokens: &[String]) -> bool {
    let label = candidate.action.label.to_lowercase();
    let detail = candidate.action.detail.to_lowercase();
    let category = candidate.action.category.to_lowercase();
    let kind = candidate.action.kind.to_lowercase();
    tokens.iter().all(|token| {
        label.contains(token)
            || detail.contains(token)
            || category.contains(token)
            || kind.contains(token)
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

pub(super) fn filter_saved_connections_entries(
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
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::ConnectSaved(conn.id),
            keywords: &[],
            extra_search: vec![conn.group_path.clone(), conn.host.clone()],
        });
    }
    finalize_palette_candidates(all, query)
}

pub(super) fn filter_split_picker_entries(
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
                glyph: SharedString::from("\u{EA60}"), // cod-add
                status: SharedString::from(""),
                selected: false,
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
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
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

pub(super) fn filter_move_pane_picker_entries(
    query: &str,
    src_tab_id: u32,
    src_pane: usize,
    tabs: &[PaletteTabEntry],
) -> Vec<(PaletteAction, PalettePayload)> {
    let mut all = Vec::new();
    for tab in tabs {
        if tab.tab_id == src_tab_id || tab.is_home || tab.pane_count >= cm_session::MAX_PANES {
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
                    glyph: SharedString::from(glyph),
                    status: SharedString::from(""),
                    selected: false,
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

fn filter_palette_entries_for(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[PaletteTabEntry],
    saved_connections: &[SavedConnectionEntry],
    saved_layouts: &[cm_core::NamedLayout],
    focused: sessions::FocusedSessionKind,
    active_ctx: PaletteActiveTabContext,
) -> Vec<(PaletteAction, PalettePayload)> {
    // Build the full list: static actions + contextual PANES + SETTINGS + SESSION + CONNECTIONS + TABS + SESSIONS.
    let mut all = initial_palette_candidates();
    all.extend(settings_palette_candidates(active_ctx.agent_mode_available));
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
                },
                payload: PalettePayload::Command(PaletteCommand::SaveLayoutAs),
                keywords: &["layout", "save", "workspace", "preset"],
                extra_search: Vec::new(),
            });
        }
        for layout in saved_layouts {
            let pane_count = layouts::count_snapshot_leaves(&layout.tab.panes);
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
                },
                payload: PalettePayload::DeleteLayout(layout.name.clone()),
                keywords: &["layout", "manage", "delete", "remove"],
                extra_search: vec![layout.name.clone()],
            });
        }
    }
    all.extend(session_palette_candidates(focused));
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
                glyph: SharedString::from(conn.glyph),
                status: SharedString::from(""),
                selected: false,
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
                || tab.pane_count >= cm_session::MAX_PANES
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
    finalize_palette_candidates(all, query)
}

fn session_palette_candidates(focused: sessions::FocusedSessionKind) -> Vec<PaletteCandidate> {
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
        },
        payload: PalettePayload::Command(cmd),
        keywords: &[],
        extra_search: Vec::new(),
    };
    let mut actions = match focused {
        sessions::FocusedSessionKind::None => return Vec::new(),
        sessions::FocusedSessionKind::Terminal { has_selection } => {
            let mut entries = Vec::with_capacity(5);
            if has_selection {
                entries.push(candidate(
                    "Copy Selection",
                    "Focused terminal pane",
                    shortcut_keys(ShortcutId::CopySelection),
                    PaletteCommand::CopySelection,
                ));
            }
            entries.extend([
                candidate(
                    "Copy Visible Screen",
                    "Focused terminal pane",
                    "",
                    PaletteCommand::CopyVisibleScreen,
                ),
                candidate(
                    "Copy All Scrollback",
                    "Focused terminal pane",
                    "",
                    PaletteCommand::CopyAllScrollback,
                ),
                candidate(
                    "Paste",
                    "Focused terminal pane",
                    shortcut_keys(ShortcutId::Paste),
                    PaletteCommand::Paste,
                ),
                candidate(
                    "Find",
                    "Focused terminal pane",
                    shortcut_keys(ShortcutId::FindInTerminal),
                    PaletteCommand::Find,
                ),
            ]);
            entries
        }
        sessions::FocusedSessionKind::Rdp => vec![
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_filter_empty_query_returns_all() {
        let all = filter_palette_actions("", &[], &[]);
        let initial = initial_palette_actions();
        assert_eq!(all.len(), initial.len());
        for (a, b) in all.iter().zip(initial.iter()) {
            assert_eq!(a.label, b.label);
        }
    }

    #[test]
    fn palette_filter_no_match_returns_empty() {
        let result = filter_palette_actions("xyzzy_no_such_action", &[], &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn palette_contains_new_ssh_connection() {
        let all = initial_palette_actions();
        assert!(all.iter().any(|a| a.label.as_str() == "New SSH connection"));
    }

    #[test]
    fn palette_contains_new_rdp_connection() {
        let all = initial_palette_actions();
        assert!(all.iter().any(|a| a.label.as_str() == "New RDP connection"));
    }

    #[test]
    fn palette_contains_new_telnet_connection() {
        let all = initial_palette_actions();
        assert!(
            all.iter()
                .any(|a| a.label.as_str() == "New Telnet connection")
        );
    }

    #[test]
    fn palette_contains_close_current_tab() {
        let all = initial_palette_actions();
        assert!(all.iter().any(|a| a.label.as_str() == "Close current tab"));
    }

    #[test]
    fn palette_contains_quick_connect() {
        let all = initial_palette_actions();
        assert!(
            all.iter()
                .any(|a| a.label.as_str().starts_with("Quick connect"))
        );
    }

    #[test]
    fn palette_filter_narrows_by_label() {
        let result = filter_palette_actions("sidebar", &[], &[]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].label.as_str(), "Toggle sidebar");
    }

    #[test]
    fn palette_filter_first_row_always_has_group_header() {
        let result = filter_palette_actions("split", &[], &[]);
        assert!(
            !result.is_empty(),
            "expected at least one result for 'split'"
        );
        assert!(result[0].first_in_group);
    }

    #[test]
    fn palette_filter_includes_reattach_entries() {
        let labels = vec!["server1".to_owned(), "server2".to_owned()];
        let all = filter_palette_actions("", &labels, &[]);
        let reattach: Vec<_> = all
            .iter()
            .filter(|a| a.label.as_str().starts_with("Reattach: "))
            .collect();
        assert_eq!(reattach.len(), 2);
        assert_eq!(reattach[0].label.as_str(), "Reattach: server1");
        assert_eq!(reattach[0].category.as_str(), "SESSIONS");
        assert!(reattach[0].first_in_group);
        assert!(!reattach[1].first_in_group);
    }

    #[test]
    fn palette_filter_reattach_matches_query() {
        let labels = vec!["prod-server".to_owned(), "staging".to_owned()];
        let result = filter_palette_actions("prod", &labels, &[]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].label.as_str(), "Reattach: prod-server");
    }

    #[test]
    fn palette_filter_includes_switch_to_tab_entries() {
        let tabs = vec![
            (0usize, "web-dev-01".to_owned()),
            (1usize, "local".to_owned()),
        ];
        let all = filter_palette_actions("", &[], &tabs);
        let switch: Vec<_> = all
            .iter()
            .filter(|a| a.label.as_str().starts_with("Switch to: "))
            .collect();
        assert_eq!(switch.len(), 2);
        assert_eq!(switch[0].label.as_str(), "Switch to: web-dev-01");
        assert_eq!(switch[0].category.as_str(), "TABS");
        assert!(switch[0].first_in_group);
    }

    #[test]
    fn palette_filter_switch_to_tab_matches_query() {
        let tabs = vec![
            (0usize, "web-dev-01".to_owned()),
            (1usize, "local".to_owned()),
        ];
        let result = filter_palette_actions("web", &[], &tabs);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].label.as_str(), "Switch to: web-dev-01");
    }

    #[test]
    fn terminal_session_actions_are_contextual() {
        let without_selection = filter_palette_actions_for(
            "",
            &[],
            &[],
            sessions::FocusedSessionKind::Terminal {
                has_selection: false,
            },
        );
        assert!(
            without_selection
                .iter()
                .any(|action| action.label.as_str() == "Copy Visible Screen")
        );
        assert!(
            !without_selection
                .iter()
                .any(|action| action.label.as_str() == "Copy Selection")
        );

        let with_selection = filter_palette_actions_for(
            "",
            &[],
            &[],
            sessions::FocusedSessionKind::Terminal {
                has_selection: true,
            },
        );
        assert!(
            with_selection
                .iter()
                .any(|action| action.label.as_str() == "Copy Selection")
        );
        assert!(
            !with_selection
                .iter()
                .any(|action| action.label.as_str() == "Send Alt+Tab")
        );
    }

    #[test]
    fn rdp_session_actions_hide_terminal_commands() {
        let actions = filter_palette_actions_for("", &[], &[], sessions::FocusedSessionKind::Rdp);
        assert!(
            actions
                .iter()
                .any(|action| action.label.as_str() == "Send Ctrl+Alt+Delete")
        );
        assert!(
            !actions
                .iter()
                .any(|action| action.label.as_str() == "Copy Visible Screen")
        );
    }

    #[test]
    fn rebuild_palette_model_replaces_not_appends() {
        let model: Rc<VecModel<PaletteAction>> = Rc::new(VecModel::default());
        let payloads: Rc<RefCell<Vec<PalettePayload>>> = Rc::new(RefCell::new(Vec::new()));
        rebuild_palette_model(&model, &payloads, &SharedString::from(""), &[], &[]);
        let first_count = model.row_count();
        assert_eq!(payloads.borrow().len(), first_count);
        rebuild_palette_model(&model, &payloads, &SharedString::from(""), &[], &[]);
        assert_eq!(model.row_count(), first_count);
        assert_eq!(payloads.borrow().len(), first_count);
    }

    #[test]
    fn palette_contains_export_and_import_actions() {
        let all = initial_palette_actions();
        assert!(
            all.iter()
                .any(|a| a.label.as_str() == "Export connections\u{2026}"),
            "Export action must exist"
        );
        assert!(
            all.iter()
                .any(|a| a.label.as_str() == "Import connections\u{2026}"),
            "Import action must exist"
        );
    }

    #[test]
    fn palette_split_vocabulary_keywords_and_multi_token_matching() {
        let split_labels: Vec<String> = filter_palette_actions("split", &[], &[])
            .into_iter()
            .map(|a| a.label.to_string())
            .collect();
        assert_eq!(
            split_labels,
            vec![
                "Split right",
                "Split down",
                "Split right with\u{2026}",
                "Split down with\u{2026}",
            ]
        );

        for query in ["duplicate", "clone", "same host"] {
            let labels: Vec<String> = filter_palette_actions(query, &[], &[])
                .into_iter()
                .map(|a| a.label.to_string())
                .collect();
            assert_eq!(
                labels,
                vec!["Split right", "Split down"],
                "query {query:?} must surface Split right / Split down"
            );
        }

        let horiz = filter_palette_actions("horizontal", &[], &[]);
        assert_eq!(horiz.len(), 1);
        assert_eq!(horiz[0].label.as_str(), "Split right");

        let vert = filter_palette_actions("vertical", &[], &[]);
        assert_eq!(vert.len(), 1);
        assert_eq!(vert[0].label.as_str(), "Split down");

        let multi_split = filter_palette_actions("split horiz", &[], &[]);
        assert_eq!(multi_split.len(), 1);
        assert_eq!(multi_split[0].label.as_str(), "Split right");

        let multi_detach = filter_palette_actions("pane detach", &[], &[]);
        assert_eq!(multi_detach.len(), 1);
        assert_eq!(multi_detach[0].label.as_str(), "Detach session");

        let multi_close = filter_palette_actions("pane close", &[], &[]);
        assert!(
            multi_close.iter().any(|a| a.label.as_str() == "Close pane"),
            "multi-token query 'pane close' must match Close pane"
        );
        assert_eq!(multi_close[0].label.as_str(), "Close pane");

        let tabs = vec![
            (0usize, "shell 1".to_owned()),
            (1usize, "web-01".to_owned()),
        ];
        let multi_tab = filter_palette_actions("tab shell", &[], &tabs);
        assert!(
            multi_tab
                .iter()
                .any(|a| a.label.as_str() == "Switch to: shell 1"),
            "order-independent multi-token query must match TABS entries"
        );
    }

    #[test]
    fn palette_payload_disambiguates_duplicate_tab_and_detached_titles() {
        let tabs = vec![
            PaletteTabEntry {
                tab_idx: 0,
                tab_id: 1,
                title: "shell".to_owned(),
                is_home: false,
                pane_count: 1,
            },
            PaletteTabEntry {
                tab_idx: 1,
                tab_id: 2,
                title: "shell".to_owned(),
                is_home: false,
                pane_count: 1,
            },
        ];
        let detached = vec!["prod [pane 1]".to_owned(), "prod [pane 1]".to_owned()];
        let entries = filter_palette_entries_for(
            "",
            &detached,
            &tabs,
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext::default(),
        );
        let tab_payloads: Vec<PalettePayload> = entries
            .iter()
            .filter(|(a, _)| a.label.as_str() == "Switch to: shell")
            .map(|(_, p)| p.clone())
            .collect();
        assert_eq!(
            tab_payloads,
            vec![PalettePayload::SelectTab(0), PalettePayload::SelectTab(1)]
        );
        let detached_payloads: Vec<PalettePayload> = entries
            .iter()
            .filter(|(a, _)| a.label.as_str() == "Reattach: prod [pane 1]")
            .map(|(_, p)| p.clone())
            .collect();
        assert_eq!(
            detached_payloads,
            vec![
                PalettePayload::ReattachDetached(0),
                PalettePayload::ReattachDetached(1),
            ]
        );
    }

    fn test_group(id: i64, parent_id: Option<i64>, name: &str, sort: i64) -> Group {
        Group {
            id: GroupId::new(id),
            parent_id: parent_id.map(GroupId::new),
            name: name.to_owned(),
            sort,
            default_credential: None,
            color: None,
        }
    }

    #[test]
    fn split_picker_lists_local_and_saved_connections_by_id_with_multi_token_filter() {
        let groups = vec![
            test_group(1, None, "Prod", 0),
            test_group(2, Some(1), "EU", 0),
            test_group(3, None, "Staging", 1),
        ];
        let conns = vec![
            Connection::new(
                ConnectionId::new(10),
                Some(GroupId::new(2)),
                "bastion".to_owned(),
                cm_core::ConnectionKind::Ssh,
                ConnectionSettings::Ssh(cm_core::SshSettings::new(
                    "10.0.4.11",
                    22,
                    "ops",
                    cm_core::SshAuthMethod::Agent,
                )),
                None,
                0,
                0,
                0,
            )
            .unwrap(),
            Connection::new(
                ConnectionId::new(20),
                Some(GroupId::new(3)),
                "bastion".to_owned(),
                cm_core::ConnectionKind::Telnet,
                ConnectionSettings::Telnet(cm_core::TelnetSettings {
                    host: "10.0.9.55".to_owned(),
                    port: 23,
                }),
                Some(cm_core::CredentialSource::Prompt),
                0,
                0,
                0,
            )
            .unwrap(),
        ];
        let saved = ordered_palette_connections(&groups, &conns);
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].group_path, "Prod / EU");
        assert_eq!(saved[1].group_path, "Staging");

        let entries = filter_split_picker_entries("", PaneLayout::VSplit, true, &saved);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.label.as_str(), "Local shell");
        assert_eq!(entries[0].0.kind.as_str(), "LOCAL");
        assert_eq!(
            entries[0].1,
            PalettePayload::SplitWithLocal(PaneLayout::VSplit)
        );
        assert_eq!(entries[1].0.label.as_str(), "bastion");
        assert_eq!(entries[1].0.detail.as_str(), "Prod / EU");
        assert_eq!(entries[1].0.kind.as_str(), "SSH");
        assert_eq!(
            entries[1].1,
            PalettePayload::SplitWithSaved {
                conn_id: ConnectionId::new(10),
                layout: PaneLayout::VSplit,
            }
        );
        assert_eq!(entries[2].0.label.as_str(), "bastion");
        assert_eq!(entries[2].0.detail.as_str(), "Staging");
        assert_eq!(entries[2].0.kind.as_str(), "TELNET");
        assert_eq!(
            entries[2].1,
            PalettePayload::SplitWithSaved {
                conn_id: ConnectionId::new(20),
                layout: PaneLayout::VSplit,
            }
        );

        // Multi-token filter matches group path + host even when host is not in detail.
        let filtered =
            filter_split_picker_entries("prod 10.0.4.11", PaneLayout::HSplit, true, &saved);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].1,
            PalettePayload::SplitWithSaved {
                conn_id: ConnectionId::new(10),
                layout: PaneLayout::HSplit,
            }
        );

        // Local shell omitted when local_terminal_available is false.
        let no_local = filter_split_picker_entries("", PaneLayout::HSplit, false, &saved);
        assert_eq!(no_local.len(), 2);
        assert!(no_local[0].0.first_in_group);
    }

    #[test]
    fn connection_group_path_terminates_on_cycle() {
        let cyclic = vec![
            test_group(1, Some(2), "A", 0),
            test_group(2, Some(1), "B", 0),
        ];
        assert_eq!(
            connection_group_path(Some(GroupId::new(1)), &cyclic),
            "B / A"
        );
    }

    #[test]
    fn normal_palette_connections_group_filters_by_name_group_host_and_keeps_ids() {
        let groups = vec![
            test_group(1, None, "Prod", 0),
            test_group(2, Some(1), "EU", 0),
            test_group(3, None, "Staging", 1),
        ];
        let conns = vec![
            Connection::new(
                ConnectionId::new(11),
                Some(GroupId::new(2)),
                "api".to_owned(),
                cm_core::ConnectionKind::Ssh,
                ConnectionSettings::Ssh(cm_core::SshSettings::new(
                    "10.42.0.10",
                    22,
                    "ops",
                    cm_core::SshAuthMethod::Agent,
                )),
                None,
                0,
                0,
                0,
            )
            .unwrap(),
            Connection::new(
                ConnectionId::new(22),
                Some(GroupId::new(3)),
                "api".to_owned(),
                cm_core::ConnectionKind::Telnet,
                ConnectionSettings::Telnet(cm_core::TelnetSettings {
                    host: "10.99.0.20".to_owned(),
                    port: 23,
                }),
                Some(cm_core::CredentialSource::Prompt),
                0,
                0,
                0,
            )
            .unwrap(),
        ];
        let saved = ordered_palette_connections(&groups, &conns);

        // Name query surfaces both duplicate-named entries with distinct ConnectionIds.
        let by_name = filter_palette_entries_for(
            "api",
            &[],
            &[],
            &saved,
            &[],
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext::default(),
        );
        assert_eq!(by_name.len(), 2);
        assert_eq!(by_name[0].0.category.as_str(), "CONNECTIONS");
        assert_eq!(by_name[0].0.label.as_str(), "Connect: api");
        assert_eq!(by_name[0].0.kind.as_str(), "SSH");
        assert!(by_name[0].0.first_in_group);
        assert_eq!(
            by_name[0].1,
            PalettePayload::ConnectSaved(ConnectionId::new(11))
        );
        assert_eq!(by_name[1].0.label.as_str(), "Connect: api");
        assert_eq!(by_name[1].0.kind.as_str(), "TELNET");
        assert!(!by_name[1].0.first_in_group);
        assert_eq!(
            by_name[1].1,
            PalettePayload::ConnectSaved(ConnectionId::new(22))
        );

        // Multi-token group + host query narrows to the exact match.
        let by_group_host = filter_palette_entries_for(
            "prod 10.42.0.10",
            &[],
            &[],
            &saved,
            &[],
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext::default(),
        );
        assert_eq!(by_group_host.len(), 1);
        assert_eq!(
            by_group_host[0].1,
            PalettePayload::ConnectSaved(ConnectionId::new(11))
        );

        // With an active splittable session tab, Connect in split entries appear
        // with typed ConnectionId payloads alongside Connect entries.
        let active_ctx = PaletteActiveTabContext {
            active_tab: Some(0),
            active_is_home: false,
            active_pane_count: 1,
            active_is_zoomed: false,
            pane_split_available: true,
            pane_move_available: true,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: false,
        };
        let split_entries = filter_palette_entries_for(
            "connect in split api",
            &[],
            &[],
            &saved,
            &[],
            sessions::FocusedSessionKind::None,
            active_ctx,
        );
        assert_eq!(split_entries.len(), 2);
        assert_eq!(split_entries[0].0.label.as_str(), "Connect in split: api");
        assert_eq!(
            split_entries[0].1,
            PalettePayload::ConnectInSplitSaved(ConnectionId::new(11))
        );
        assert_eq!(split_entries[1].0.label.as_str(), "Connect in split: api");
        assert_eq!(
            split_entries[1].1,
            PalettePayload::ConnectInSplitSaved(ConnectionId::new(22))
        );
    }

    #[test]
    fn palette_join_separate_reattach_in_split_and_move_picker_payloads() {
        let tabs = vec![
            PaletteTabEntry {
                tab_idx: 0,
                tab_id: 1,
                title: "Home".to_owned(),
                is_home: true,
                pane_count: 1,
            },
            PaletteTabEntry {
                tab_idx: 1,
                tab_id: 2,
                title: "dup".to_owned(),
                is_home: false,
                pane_count: 1,
            },
            PaletteTabEntry {
                tab_idx: 2,
                tab_id: 3,
                title: "dup".to_owned(),
                is_home: false,
                pane_count: 2,
            },
            PaletteTabEntry {
                tab_idx: 3,
                tab_id: 4,
                title: "full".to_owned(),
                is_home: false,
                pane_count: cm_session::MAX_PANES,
            },
        ];
        let detached = vec!["bg-1".to_owned()];

        // Active single-pane session tab (idx 1, id 2): Join tab lists only other
        // non-Home tabs below MAX_PANES (tab_id 3), never Home, self, or full;
        // Move pane to new tab is omitted; Reattach in split appears next to Reattach.
        let single_ctx = PaletteActiveTabContext {
            active_tab: Some(1),
            active_is_home: false,
            active_pane_count: 1,
            active_is_zoomed: false,
            pane_split_available: true,
            pane_move_available: true,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: false,
        };
        let entries = filter_palette_entries_for(
            "",
            &detached,
            &tabs,
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            single_ctx,
        );
        let join_payloads: Vec<_> = entries
            .iter()
            .filter(|(a, _)| a.label.as_str().starts_with("Join tab: "))
            .map(|(a, p)| (a.label.to_string(), p.clone()))
            .collect();
        assert_eq!(
            join_payloads,
            vec![("Join tab: dup".to_owned(), PalettePayload::JoinTab(3))]
        );
        assert!(
            !entries
                .iter()
                .any(|(a, _)| a.label.as_str() == "Move pane to new tab")
        );
        let session_labels: Vec<_> = entries
            .iter()
            .filter(|(a, _)| a.category.as_str() == "SESSIONS")
            .map(|(a, p)| (a.label.to_string(), p.clone()))
            .collect();
        assert_eq!(
            session_labels,
            vec![
                (
                    "Reattach: bg-1".to_owned(),
                    PalettePayload::ReattachDetached(0)
                ),
                (
                    "Reattach in split: bg-1".to_owned(),
                    PalettePayload::ReattachInSplit(0)
                ),
            ]
        );

        // Active multi-pane session tab (idx 2): Move pane to new tab appears;
        // Join tab is omitted.
        let multi_ctx = PaletteActiveTabContext {
            active_tab: Some(2),
            active_is_home: false,
            active_pane_count: 2,
            active_is_zoomed: false,
            pane_split_available: true,
            pane_move_available: true,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: false,
        };
        let multi_entries = filter_palette_entries_for(
            "",
            &detached,
            &tabs,
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            multi_ctx,
        );
        assert!(multi_entries.iter().any(|(a, p)| {
            a.label.as_str() == "Move pane to new tab"
                && *p == PalettePayload::Command(PaletteCommand::MovePaneToNewTab)
        }));
        assert!(
            !multi_entries
                .iter()
                .any(|(a, _)| a.label.as_str().starts_with("Join tab: "))
        );

        // Move-pane picker for src_tab_id=3 lists Right of / Below for tab_id 2 only.
        let picker = filter_move_pane_picker_entries("", 3, 1, &tabs);
        assert_eq!(picker.len(), 2);
        assert_eq!(picker[0].0.label.as_str(), "Right of dup");
        assert_eq!(
            picker[0].1,
            PalettePayload::MovePaneToTab {
                src_tab_id: 3,
                src_pane: 1,
                dst_tab_id: 2,
                layout: PaneLayout::HSplit,
            }
        );
        assert_eq!(picker[1].0.label.as_str(), "Below dup");
        assert_eq!(
            picker[1].1,
            PalettePayload::MovePaneToTab {
                src_tab_id: 3,
                src_pane: 1,
                dst_tab_id: 2,
                layout: PaneLayout::VSplit,
            }
        );
    }

    #[test]
    fn palette_pane_manipulation_entries_are_contextual_and_capability_gated() {
        // Single-pane tab or browser (`pane_split_available: false`) must omit
        // equalize, zoom/restore, and swap commands.
        for ctx in [
            PaletteActiveTabContext {
                active_tab: Some(0),
                active_is_home: false,
                active_pane_count: 1,
                active_is_zoomed: false,
                pane_split_available: true,
                pane_move_available: true,
                layouts_available: false,
                agent_mode_available: false,
                settings_page_open: false,
            },
            PaletteActiveTabContext {
                active_tab: Some(0),
                active_is_home: false,
                active_pane_count: 2,
                active_is_zoomed: false,
                pane_split_available: false,
                pane_move_available: false,
                layouts_available: false,
                agent_mode_available: false,
                settings_page_open: false,
            },
        ] {
            let entries = filter_palette_entries_for(
                "",
                &[],
                &[],
                &[],
                &[],
                sessions::FocusedSessionKind::None,
                ctx,
            );
            for label in [
                "Zoom pane",
                "Restore panes",
                "Equalize panes",
                "Swap pane left",
                "Swap pane right",
                "Swap pane up",
                "Swap pane down",
            ] {
                assert!(
                    !entries.iter().any(|(a, _)| a.label.as_str() == label),
                    "unexpected palette entry {label:?} for ctx={ctx:?}"
                );
            }
        }

        // Unzoomed multi-pane tab exposes Zoom pane, Equalize panes, and all 4 Swap actions.
        let split_ctx = PaletteActiveTabContext {
            active_tab: Some(0),
            active_is_home: false,
            active_pane_count: 2,
            active_is_zoomed: false,
            pane_split_available: true,
            pane_move_available: true,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: false,
        };
        let split_entries = filter_palette_entries_for(
            "",
            &[],
            &[],
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            split_ctx,
        );
        assert!(split_entries.iter().any(|(a, p)| {
            a.label.as_str() == "Zoom pane"
                && a.shortcut.as_str() == "Ctrl+Shift+Enter"
                && *p == PalettePayload::Command(PaletteCommand::ToggleZoomPane)
        }));
        assert!(split_entries.iter().any(|(a, p)| {
            a.label.as_str() == "Equalize panes"
                && *p == PalettePayload::Command(PaletteCommand::EqualizePanes)
        }));
        for (label, cmd) in [
            ("Swap pane left", PaletteCommand::SwapPaneLeft),
            ("Swap pane right", PaletteCommand::SwapPaneRight),
            ("Swap pane up", PaletteCommand::SwapPaneUp),
            ("Swap pane down", PaletteCommand::SwapPaneDown),
        ] {
            assert!(
                split_entries.iter().any(|(a, p)| {
                    a.label.as_str() == label && *p == PalettePayload::Command(cmd)
                })
            );
        }

        // Zoomed multi-pane tab flips label to "Restore panes" and still matches "zoom".
        let zoomed_ctx = PaletteActiveTabContext {
            active_is_zoomed: true,
            ..split_ctx
        };
        let zoomed_matches = filter_palette_entries_for(
            "zoom",
            &[],
            &[],
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            zoomed_ctx,
        );
        assert!(zoomed_matches.iter().any(|(a, p)| {
            a.label.as_str() == "Restore panes"
                && *p == PalettePayload::Command(PaletteCommand::ToggleZoomPane)
        }));
    }

    #[test]
    fn filter_saved_connections_entries_scopes_to_connections_only() {
        let saved = vec![
            SavedConnectionEntry {
                id: ConnectionId::new(11),
                name: "prod-ssh".to_owned(),
                group_path: "Prod".to_owned(),
                host: "10.0.0.1".to_owned(),
                kind: "SSH",
                glyph: "\u{EA85}",
            },
            SavedConnectionEntry {
                id: ConnectionId::new(22),
                name: "staging-rdp".to_owned(),
                group_path: "Staging".to_owned(),
                host: "10.0.0.2".to_owned(),
                kind: "RDP",
                glyph: "\u{EA7A}",
            },
        ];
        let all = filter_saved_connections_entries("", &saved);
        assert_eq!(all.len(), 2);
        assert!(
            all.iter()
                .all(|(a, _)| a.category.as_str() == "CONNECTIONS")
        );
        assert_eq!(
            all[0].1,
            PalettePayload::ConnectSaved(ConnectionId::new(11))
        );
        assert_eq!(
            all[1].1,
            PalettePayload::ConnectSaved(ConnectionId::new(22))
        );

        let filtered = filter_saved_connections_entries("staging", &saved);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0.label.as_str(), "Connect: staging-rdp");
        assert_eq!(
            filtered[0].1,
            PalettePayload::ConnectSaved(ConnectionId::new(22))
        );
    }

    #[test]
    fn palette_shortcuts_match_shared_shortcuts_table_and_home_reference() {
        use std::collections::HashMap;

        let home_shortcuts: HashMap<String, String> = crate::shortcuts::home_shortcut_items()
            .into_iter()
            .map(|item| (item.label.to_string(), item.shortcut.to_string()))
            .collect();

        let split_ctx = PaletteActiveTabContext {
            active_tab: Some(0),
            active_is_home: false,
            active_pane_count: 2,
            active_is_zoomed: false,
            pane_split_available: true,
            pane_move_available: true,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: false,
        };
        let entries = filter_palette_entries_for(
            "",
            &[],
            &[],
            &[],
            &[],
            sessions::FocusedSessionKind::Terminal {
                has_selection: true,
            },
            split_ctx,
        );

        let shortcut_for_cmd = |cmd: PaletteCommand| -> String {
            entries
                .iter()
                .find(|(_, payload)| *payload == PalettePayload::Command(cmd))
                .unwrap_or_else(|| panic!("missing palette entry for {cmd:?}"))
                .0
                .shortcut
                .to_string()
        };

        // Every palette command backed by `crate::shortcuts` must expose the
        // exact string from `shortcut_keys`, and when also displayed on Home
        // must match the Home reference verbatim.
        let expected: &[(PaletteCommand, ShortcutId, Option<&str>)] = &[
            (
                PaletteCommand::NewLocalTab,
                ShortcutId::NewTab,
                Some("New tab"),
            ),
            (
                PaletteCommand::ToggleSidebar,
                ShortcutId::ToggleSidePanel,
                Some("Toggle side panel"),
            ),
            (
                PaletteCommand::OpenSettings,
                ShortcutId::OpenSettings,
                Some("Settings"),
            ),
            (
                PaletteCommand::SplitRight,
                ShortcutId::SplitRight,
                Some("Split right"),
            ),
            (
                PaletteCommand::SplitDown,
                ShortcutId::SplitDown,
                Some("Split down"),
            ),
            (
                PaletteCommand::ClosePane,
                ShortcutId::ClosePane,
                Some("Close pane"),
            ),
            (
                PaletteCommand::DetachSession,
                ShortcutId::DetachPane,
                Some("Detach pane"),
            ),
            (
                PaletteCommand::ToggleBroadcast,
                ShortcutId::BroadcastInput,
                Some("Broadcast input"),
            ),
            (
                PaletteCommand::Find,
                ShortcutId::FindInTerminal,
                Some("Find in terminal"),
            ),
            (PaletteCommand::ToggleZoomPane, ShortcutId::ZoomPane, None),
            (
                PaletteCommand::CopySelection,
                ShortcutId::CopySelection,
                None,
            ),
            (PaletteCommand::Paste, ShortcutId::Paste, None),
        ];

        for &(cmd, id, home_label) in expected {
            let palette_shortcut = shortcut_for_cmd(cmd);
            let table_shortcut = shortcut_keys(id);
            assert!(
                !palette_shortcut.is_empty(),
                "palette command {cmd:?} must expose a non-empty shortcut"
            );
            assert_eq!(
                palette_shortcut, table_shortcut,
                "palette command {cmd:?} drifted from shortcuts table"
            );
            if let Some(label) = home_label {
                assert_eq!(
                    home_shortcuts.get(label).map(String::as_str),
                    Some(palette_shortcut.as_str()),
                    "Home shortcut reference for {label:?} drifted from palette command {cmd:?}"
                );
            }
        }
    }

    #[test]
    fn palette_settings_deep_links_and_quick_theme_toggles() {
        let base = filter_palette_entries_for(
            "",
            &[],
            &[],
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext::default(),
        );
        // Open Settings lives in SETTINGS with empty detail (stable a11y label).
        let open_settings = base
            .iter()
            .find(|(_, p)| *p == PalettePayload::Command(PaletteCommand::OpenSettings))
            .expect("Open Settings must be present");
        assert_eq!(open_settings.0.category.as_str(), "SETTINGS");
        assert_eq!(open_settings.0.label.as_str(), "Open Settings");
        assert_eq!(open_settings.0.detail.as_str(), "");
        assert_eq!(
            open_settings.0.shortcut.as_str(),
            shortcut_keys(ShortcutId::OpenSettings)
        );

        // Agent mode deep-link is gated by `agent_mode_available`.
        assert!(!base.iter().any(|(_, p)| {
            *p == PalettePayload::OpenSettingsSection(SettingsSection::AgentMode)
        }));
        let with_agent = filter_palette_entries_for(
            "settings mcp",
            &[],
            &[],
            &[],
            &[],
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext {
                agent_mode_available: true,
                ..PaletteActiveTabContext::default()
            },
        );
        assert_eq!(with_agent.len(), 1);
        assert_eq!(with_agent[0].0.label.as_str(), "Settings: Agent mode");
        assert_eq!(
            with_agent[0].1,
            PalettePayload::OpenSettingsSection(SettingsSection::AgentMode)
        );

        // Multi-token keyword queries resolve to their exact section / theme payloads.
        let cases: &[(&str, &str, PalettePayload)] = &[
            (
                "settings padding",
                "Settings: Appearance",
                PalettePayload::OpenSettingsSection(SettingsSection::Appearance),
            ),
            (
                "settings font",
                "Settings: Terminal",
                PalettePayload::OpenSettingsSection(SettingsSection::Terminal),
            ),
            (
                "settings scrollbar",
                "Settings: Terminal",
                PalettePayload::OpenSettingsSection(SettingsSection::Terminal),
            ),
            (
                "settings host key",
                "Settings: Security",
                PalettePayload::OpenSettingsSection(SettingsSection::Security),
            ),
            (
                "settings gpu",
                "Settings: Rendering",
                PalettePayload::OpenSettingsSection(SettingsSection::Rendering),
            ),
            (
                "settings conman.ini",
                "Settings: Configuration file",
                PalettePayload::OpenSettingsSection(SettingsSection::ConfigFile),
            ),
            (
                "theme dark",
                "Theme: Dark",
                PalettePayload::ApplyTheme(ThemeMode::Dark),
            ),
            (
                "theme light",
                "Theme: Light",
                PalettePayload::ApplyTheme(ThemeMode::Light),
            ),
            (
                "theme follow system",
                "Theme: Follow system",
                PalettePayload::ApplyTheme(ThemeMode::System),
            ),
            (
                "terminal theme dark",
                "Terminal theme: Dark",
                PalettePayload::ApplyTerminalTheme(TerminalTheme::Dark),
            ),
            (
                "terminal theme light",
                "Terminal theme: Light",
                PalettePayload::ApplyTerminalTheme(TerminalTheme::Light),
            ),
        ];
        for (query, expected_label, expected_payload) in cases {
            let matches = filter_palette_entries_for(
                query,
                &[],
                &[],
                &[],
                &[],
                sessions::FocusedSessionKind::None,
                PaletteActiveTabContext::default(),
            );
            assert!(
                matches
                    .iter()
                    .any(|(a, p)| a.label.as_str() == *expected_label && p == expected_payload),
                "query {query:?} must match {expected_label:?} ({expected_payload:?}), got {:?}",
                matches
                    .iter()
                    .map(|(a, p)| (a.label.to_string(), p.clone()))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn palette_over_settings_omits_occluded_pane_and_session_actions() {
        let tabs = vec![
            PaletteTabEntry {
                tab_idx: 0,
                tab_id: 1,
                title: "shell 1".to_owned(),
                is_home: false,
                pane_count: 1,
            },
            PaletteTabEntry {
                tab_idx: 1,
                tab_id: 2,
                title: "shell 2".to_owned(),
                is_home: false,
                pane_count: 1,
            },
        ];
        let saved = vec![SavedConnectionEntry {
            id: ConnectionId::new(11),
            name: "prod-ssh".to_owned(),
            group_path: "Prod".to_owned(),
            host: "10.0.0.1".to_owned(),
            kind: "SSH",
            glyph: "\u{F0317}",
        }];
        let detached = vec!["bg-1".to_owned()];
        let settings_ctx = PaletteActiveTabContext {
            active_tab: Some(0),
            active_is_home: false,
            active_pane_count: 2,
            active_is_zoomed: false,
            pane_split_available: false,
            pane_move_available: false,
            layouts_available: false,
            agent_mode_available: false,
            settings_page_open: true,
        };

        let entries = filter_palette_entries_for(
            "",
            &detached,
            &tabs,
            &saved,
            &[],
            sessions::FocusedSessionKind::None,
            settings_ctx,
        );
        assert!(
            entries.iter().all(|(a, p)| {
                a.category.as_str() != "PANES"
                    && a.category.as_str() != "SESSION"
                    && !p.is_occluded_by_settings()
            }),
            "Settings overlay must suppress all occluded PANES/SESSION/split entries"
        );
        for required_label in [
            "Open Settings",
            "Settings: Appearance",
            "Theme: Light",
            "Connect: prod-ssh",
            "Switch to: shell 1",
            "Reattach: bg-1",
            "New local tab",
            "Quick connect\u{2026}",
        ] {
            assert!(
                entries
                    .iter()
                    .any(|(a, _)| a.label.as_str() == required_label),
                "expected allowed entry {required_label:?} to remain visible over Settings"
            );
        }
    }

    #[test]
    fn palette_layouts_category_is_capability_gated_and_lists_all_actions() {
        let saved_layouts = vec![cm_core::NamedLayout {
            name: "Prod Cluster".to_owned(),
            tab: cm_core::TabLayoutSnapshot {
                panes: cm_core::PaneTreeSnapshot::Split {
                    dir: cm_core::SplitDir::Right,
                    ratio: 0.5,
                    first: Box::new(cm_core::PaneTreeSnapshot::Leaf(
                        cm_core::SessionTabEntry::Connection(ConnectionId::new(1)),
                    )),
                    second: Box::new(cm_core::PaneTreeSnapshot::Leaf(
                        cm_core::SessionTabEntry::Local,
                    )),
                },
                focused: 0,
            },
        }];

        // When `layouts_available == false`, zero LAYOUTS entries appear.
        let disabled = filter_palette_entries_for(
            "",
            &[],
            &[],
            &[],
            &saved_layouts,
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext {
                active_tab: Some(0),
                layouts_available: false,
                ..PaletteActiveTabContext::default()
            },
        );
        assert!(
            !disabled
                .iter()
                .any(|(a, _)| a.category.as_str() == "LAYOUTS"),
            "LAYOUTS entries must be hidden when layouts_available is false"
        );

        // When `layouts_available == true`, Save / Open / Rename / Delete appear.
        let enabled = filter_palette_entries_for(
            "",
            &[],
            &[],
            &[],
            &saved_layouts,
            sessions::FocusedSessionKind::None,
            PaletteActiveTabContext {
                active_tab: Some(0),
                layouts_available: true,
                ..PaletteActiveTabContext::default()
            },
        );
        assert!(enabled.iter().any(|(a, p)| {
            a.category.as_str() == "LAYOUTS"
                && a.label.as_str() == "Save layout as\u{2026}"
                && *p == PalettePayload::Command(PaletteCommand::SaveLayoutAs)
        }));
        assert!(enabled.iter().any(|(a, p)| {
            a.label.as_str() == "Open layout: Prod Cluster"
                && a.detail.as_str() == "2 panes"
                && *p == PalettePayload::OpenLayout("Prod Cluster".to_owned())
        }));
        assert!(enabled.iter().any(|(a, p)| {
            a.label.as_str() == "Rename layout: Prod Cluster"
                && *p == PalettePayload::RenameLayout("Prod Cluster".to_owned())
        }));
        assert!(enabled.iter().any(|(a, p)| {
            a.label.as_str() == "Delete layout: Prod Cluster"
                && *p == PalettePayload::DeleteLayout("Prod Cluster".to_owned())
        }));
    }
}
