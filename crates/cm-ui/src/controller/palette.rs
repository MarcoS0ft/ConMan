//! Command palette: open/filter/navigate/dispatch, and the static action list.
use std::cell::RefCell;
use std::rc::Rc;

use cm_session::PaneLayout;
use slint::{ComponentHandle, Model, SharedString, VecModel};

use crate::tree::cred_name_idx;
use crate::{AppWindow, PaletteAction, TabItem};

use crate::generated_ui::ConnProfile;

use super::*;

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
/// disambiguating tabs or detached sessions that share a title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PalettePayload {
    Command(PaletteCommand),
    SelectTab(usize),
    ReattachDetached(usize),
}

struct PaletteCandidate {
    action: PaletteAction,
    payload: PalettePayload,
    keywords: &'static [&'static str],
}

pub(super) fn wire_palette(ctx: &Ctx) {
    wire_open_palette(ctx);
    wire_palette_edited(ctx);
    wire_palette_activated(ctx);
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
                let labels: Vec<String> = state
                    .borrow()
                    .detached
                    .iter()
                    .map(|d| d.label.clone())
                    .collect();
                let tabs: Vec<(usize, String)> = (0..tab_model_op.row_count())
                    .filter_map(|i| tab_model_op.row_data(i).map(|t| (i, t.title.to_string())))
                    .collect();
                let q = SharedString::default();
                ui.set_palette_query(q.clone());
                rebuild_palette_model_for(
                    &pal_model,
                    &pal_payloads,
                    &q,
                    &labels,
                    &tabs,
                    sessions::focused_session_kind(&state.borrow()),
                );
                ui.set_session_actions_open(false);
                ui.set_palette_selected(0);
                ui.set_palette_open(true);
            }
        }
    });
}

fn wire_palette_edited(ctx: &Ctx) {
    ctx.ui.on_palette_edited({
        let weak = ctx.ui.as_weak();
        let pal_model = ctx.palette_model.clone();
        let pal_payloads = ctx.palette_payloads.clone();
        let tab_model_pe = ctx.tab_model.clone();
        let state = ctx.state.clone();
        move |query| {
            let labels: Vec<String> = state
                .borrow()
                .detached
                .iter()
                .map(|d| d.label.clone())
                .collect();
            let tabs: Vec<(usize, String)> = (0..tab_model_pe.row_count())
                .filter_map(|i| tab_model_pe.row_data(i).map(|t| (i, t.title.to_string())))
                .collect();
            rebuild_palette_model_for(
                &pal_model,
                &pal_payloads,
                &query,
                &labels,
                &tabs,
                sessions::focused_session_kind(&state.borrow()),
            );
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
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                dispatch_palette_action(
                    &state,
                    &tab_model,
                    &pal_payloads,
                    &toast_model,
                    &toast_next_id,
                    &ui,
                    idx as usize,
                );
            }
        }
    });
}

#[cfg(test)]
fn rebuild_palette_model(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    query: &SharedString,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
) {
    rebuild_palette_model_for(
        pal_model,
        pal_payloads,
        query,
        detached_labels,
        tab_entries,
        sessions::FocusedSessionKind::None,
    );
}

fn rebuild_palette_model_for(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    query: &SharedString,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
    focused: sessions::FocusedSessionKind,
) {
    let filtered =
        filter_palette_entries_for(query.as_str(), detached_labels, tab_entries, focused);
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

pub(super) fn dispatch_palette_action(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    palette_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    ui: &AppWindow,
    idx: usize,
) {
    let Some(payload) = palette_payloads.borrow().get(idx).copied() else {
        return;
    };
    match payload {
        // ── ACTIONS ───────────────────────────────────────────────────────────
        PalettePayload::Command(PaletteCommand::QuickConnect) => ui.set_quick_connect_open(true),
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
            };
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
            };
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
            };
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
        PalettePayload::Command(PaletteCommand::FocusConnections) => ui.set_active_panel(0),
        PalettePayload::Command(PaletteCommand::FocusKeys) => ui.set_active_panel(1),
        PalettePayload::Command(PaletteCommand::OpenSettings) => ui.set_active_panel(2),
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
        // ── TABS (dynamic, by exact tab index) ────────────────────────────────
        PalettePayload::SelectTab(tab_idx) => {
            if tab_idx < tab_model.row_count() {
                // User-triggered selection shares the same deferred focus
                // settlement as tab clicks and keyboard shortcuts.
                ui.invoke_request_tab_select(tab_idx as i32);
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
    }
}

pub(super) fn initial_palette_entries() -> (Vec<PaletteAction>, Vec<PalettePayload>) {
    initial_palette_candidates()
        .into_iter()
        .map(|candidate| (candidate.action, candidate.payload))
        .unzip()
}

#[cfg(test)]
fn initial_palette_actions() -> Vec<PaletteAction> {
    initial_palette_entries().0
}

fn initial_palette_candidates() -> Vec<PaletteCandidate> {
    vec![
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: true,
                label: SharedString::from("Quick connect\u{2026}"),
                detail: SharedString::from("SSH, RDP, Telnet, or local"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB2D}"), // cod-plug
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::QuickConnect),
            keywords: &["connect"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("New local tab"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EA60}"), // cod-add
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::NewLocalTab),
            keywords: &["shell", "terminal"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("New SSH connection"),
                detail: SharedString::from("Save a new SSH profile"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{F0317}"), // md-lan
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::NewSshConnection),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("New RDP connection"),
                detail: SharedString::from("Save a new RDP profile"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EA7A}"), // cod-vm
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::NewRdpConnection),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("New Telnet connection"),
                detail: SharedString::from("Save a new TELNET profile"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{F0317}"),
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::NewTelnetConnection),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("Close current tab"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EA76}"), // cod-close
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::CloseCurrentTab),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("ACTIONS"),
                first_in_group: false,
                label: SharedString::from("Toggle sidebar"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB6A}"), // cod-three_bars
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::ToggleSidebar),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANELS"),
                first_in_group: true,
                label: SharedString::from("Focus Connections"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{F0317}"), // md-lan
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::FocusConnections),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANELS"),
                first_in_group: false,
                label: SharedString::from("Focus Keys"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB11}"), // cod-key
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::FocusKeys),
            keywords: &["credentials"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANELS"),
                first_in_group: false,
                label: SharedString::from("Open Settings"),
                detail: SharedString::from(""),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{F0493}"), // md-cog
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::OpenSettings),
            keywords: &["preferences"],
        },
        // export/import the full connection tree as versioned JSON
        // (secrets excluded by default; native save/open dialogs via `rfd`).
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("DATA"),
                first_in_group: true,
                label: SharedString::from("Export connections\u{2026}"),
                detail: SharedString::from("Save groups, connections & credential refs as JSON"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EBAC}"), // cod-export
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::ExportConnections),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("DATA"),
                first_in_group: false,
                label: SharedString::from("Import connections\u{2026}"),
                detail: SharedString::from("Load groups, connections & credential refs from JSON"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{F02FA}"), // md-import
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::ImportConnections),
            keywords: &[],
        },
        // Split-pane + broadcast actions.
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: true,
                label: SharedString::from("Split right"),
                detail: SharedString::from("Side-by-side panes"),
                shortcut: SharedString::from("Ctrl+Shift+\\"),
                glyph: SharedString::from("\u{EB56}"), // cod-split_horizontal
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::SplitRight),
            keywords: &["horizontal", "side", "column"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Split down"),
                detail: SharedString::from("Stacked panes"),
                shortcut: SharedString::from("Ctrl+Shift+-"),
                glyph: SharedString::from("\u{EB57}"), // cod-split_vertical
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::SplitDown),
            keywords: &["vertical", "stack", "row"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Close pane"),
                detail: SharedString::from("Close pane and shut down session"),
                shortcut: SharedString::from("Ctrl+Shift+W"),
                glyph: SharedString::from("\u{EA76}"), // cod-close
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::ClosePane),
            keywords: &["disconnect"],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Detach session"),
                detail: SharedString::from("Close pane, keep session running"),
                shortcut: SharedString::from("Ctrl+Shift+D"),
                glyph: SharedString::from("\u{EAD0}"), // cod-debug_disconnect
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::DetachSession),
            keywords: &[],
        },
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Toggle broadcast"),
                detail: SharedString::from("Fan input to the current broadcast target"),
                shortcut: SharedString::from("Ctrl+Shift+B"),
                glyph: SharedString::from("\u{EAAD}"), // cod-broadcast
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::ToggleBroadcast),
            keywords: &[],
        },
        // keyboard-reachable entry point for the targeting
        // menu (which is otherwise a click-only popup off the broadcast
        // affordance) - also gives the QA harness / xvfb-only test runs a
        // way to open it without real X11 pointer injection.
        PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("PANES"),
                first_in_group: false,
                label: SharedString::from("Broadcast target\u{2026}"),
                detail: SharedString::from("Choose which panes receive broadcast input"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EAAD}"), // cod-broadcast (same family as "Toggle broadcast")
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::Command(PaletteCommand::BroadcastTarget),
            keywords: &[],
        },
    ]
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
    filter_palette_entries_for(query, detached_labels, tab_entries, focused)
        .into_iter()
        .map(|(action, _)| action)
        .collect()
}

fn candidate_matches_tokens(candidate: &PaletteCandidate, tokens: &[String]) -> bool {
    let label = candidate.action.label.to_lowercase();
    let detail = candidate.action.detail.to_lowercase();
    let category = candidate.action.category.to_lowercase();
    tokens.iter().all(|token| {
        label.contains(token)
            || detail.contains(token)
            || category.contains(token)
            || candidate
                .keywords
                .iter()
                .any(|kw| kw.to_lowercase().contains(token))
    })
}

fn filter_palette_entries_for(
    query: &str,
    detached_labels: &[String],
    tab_entries: &[(usize, String)],
    focused: sessions::FocusedSessionKind,
) -> Vec<(PaletteAction, PalettePayload)> {
    // Build the full list: static actions + SESSION + TABS + SESSIONS.
    let mut all = initial_palette_candidates();
    all.extend(session_palette_candidates(focused));
    // One "Switch to: <title>" entry per open tab.
    for (i, (tab_idx, title)) in tab_entries.iter().enumerate() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("TABS"),
                first_in_group: i == 0,
                label: SharedString::from(format!("Switch to: {title}").as_str()),
                detail: SharedString::from(format!("tab {}", tab_idx + 1).as_str()),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EBCB}"), // cod-arrow_swap
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::SelectTab(*tab_idx),
            keywords: &[],
        });
    }
    // One "Reattach: <label>" per detached session.
    for (i, label) in detached_labels.iter().enumerate() {
        all.push(PaletteCandidate {
            action: PaletteAction {
                category: SharedString::from("SESSIONS"),
                first_in_group: i == 0,
                label: SharedString::from(format!("Reattach: {label}").as_str()),
                detail: SharedString::from("Restore detached session to a new tab"),
                shortcut: SharedString::from(""),
                glyph: SharedString::from("\u{EB3A}"), // cod-remote
                status: SharedString::from(""),
                selected: false,
            },
            payload: PalettePayload::ReattachDetached(i),
            keywords: &[],
        });
    }
    let tokens: Vec<String> = query
        .trim()
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    if tokens.is_empty() {
        return all.into_iter().map(|c| (c.action, c.payload)).collect();
    }
    let mut prev_category: Option<SharedString> = None;
    all.into_iter()
        .filter(|c| candidate_matches_tokens(c, &tokens))
        .map(|mut c| {
            c.action.first_in_group = prev_category.as_ref() != Some(&c.action.category);
            prev_category = Some(c.action.category.clone());
            (c.action, c.payload)
        })
        .collect()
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
            shortcut: SharedString::from(shortcut),
            glyph: SharedString::from("\u{EB6A}"),
            status: SharedString::from(""),
            selected: false,
        },
        payload: PalettePayload::Command(cmd),
        keywords: &[],
    };
    let mut actions = match focused {
        sessions::FocusedSessionKind::None => return Vec::new(),
        sessions::FocusedSessionKind::Terminal { has_selection } => {
            let mut entries = Vec::with_capacity(5);
            if has_selection {
                entries.push(candidate(
                    "Copy Selection",
                    "Focused terminal pane",
                    "Ctrl+Shift+C",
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
                    "Ctrl+Shift+V",
                    PaletteCommand::Paste,
                ),
                candidate(
                    "Find",
                    "Focused terminal pane",
                    "Ctrl+Shift+F",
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
        assert_eq!(split_labels, vec!["Split right", "Split down"]);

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
        let tabs = vec![(0usize, "shell".to_owned()), (1usize, "shell".to_owned())];
        let detached = vec!["prod [pane 1]".to_owned(), "prod [pane 1]".to_owned()];
        let entries =
            filter_palette_entries_for("", &detached, &tabs, sessions::FocusedSessionKind::None);
        let tab_payloads: Vec<PalettePayload> = entries
            .iter()
            .filter(|(a, _)| a.label.as_str() == "Switch to: shell")
            .map(|(_, p)| *p)
            .collect();
        assert_eq!(
            tab_payloads,
            vec![PalettePayload::SelectTab(0), PalettePayload::SelectTab(1)]
        );
        let detached_payloads: Vec<PalettePayload> = entries
            .iter()
            .filter(|(a, _)| a.label.as_str() == "Reattach: prod [pane 1]")
            .map(|(_, p)| *p)
            .collect();
        assert_eq!(
            detached_payloads,
            vec![
                PalettePayload::ReattachDetached(0),
                PalettePayload::ReattachDetached(1),
            ]
        );
    }
}
