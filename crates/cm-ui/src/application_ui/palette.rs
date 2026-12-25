//! Browser (`Application`-backed) command palette wiring, sharing the
//! target-neutral [`crate::palette`] model and multi-token filter with the
//! native controller.

use std::cell::RefCell;
use std::rc::Rc;

use cm_core::pane::{FocusDir, MAX_PANES, PaneLayout, Side};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::palette::{
    BROWSER_MIN_FONT_SIZE, DEFAULT_PALETTE_PLACEHOLDER, FocusedSessionKind,
    MOVE_PANE_PALETTE_PLACEHOLDER, PaletteActiveTabContext, PaletteCapabilities, PaletteCommand,
    PaletteInlineControl, PaletteMode, PalettePayload, PaletteTabEntry,
    SAVED_CONNECTIONS_PALETTE_PLACEHOLDER, SPLIT_PALETTE_PLACEHOLDER, SavedConnectionEntry,
    filter_move_pane_picker_entries, filter_palette_entries_for, filter_saved_connections_entries,
    filter_split_picker_entries, ordered_palette_connections, snapshot_palette_settings,
    step_density, step_font_size, step_terminal_theme, step_theme_mode, sync_palette_entries,
};
use crate::pane_split::SplitPickerReason;
use crate::{AppWindow, PaletteAction};

use super::state::{SharedUiState, UiState};

pub(super) fn wire(ui: &AppWindow, shared: &SharedUiState) {
    let model = shared.borrow().palette_model.clone();
    ui.set_palette_actions(ModelRc::from(model));

    wire_open_palette(ui, shared);
    wire_open_saved_connection_palette(ui, shared);
    wire_palette_closed(ui, shared);
    wire_palette_edited(ui, shared);
    wire_palette_activated(ui, shared);
    wire_palette_stepped(ui, shared);
}

fn collect_saved_connections(state: &UiState) -> Vec<SavedConnectionEntry> {
    state.workspace.as_ref().map_or_else(Vec::new, |ws| {
        ordered_palette_connections(&ws.groups, &ws.connections)
    })
}

fn collect_active_tab_context(ui: &AppWindow, state: &UiState) -> PaletteActiveTabContext {
    let settings_page_open = ui.get_settings_page_open();
    let launchpad_open = ui.get_launchpad_open();
    let (active_tab, active_pane_count, active_is_zoomed) =
        super::sessions::active_tab_pane_summary(ui, state);
    let pane_split_available = ui.get_pane_split_available();
    let pane_manip_available = ui.get_pane_manip_available();
    let pane_move_available = ui.get_pane_move_available();
    PaletteActiveTabContext {
        active_tab: if launchpad_open { None } else { active_tab },
        active_is_home: launchpad_open || active_tab.is_none(),
        active_pane_count: if launchpad_open { 0 } else { active_pane_count },
        active_is_zoomed: !launchpad_open && active_is_zoomed,
        pane_split_available: pane_split_available && !settings_page_open,
        pane_move_available: pane_move_available && !settings_page_open,
        layouts_available: ui.get_layouts_available(),
        agent_mode_available: ui.get_agent_mode_available(),
        settings_page_open,
        capabilities: PaletteCapabilities {
            local_terminal_available: ui.get_local_terminal_available(),
            workspace_writable: ui.get_workspace_writable(),
            workspace_export_supported: ui.get_workspace_export_supported(),
            workspace_import_supported: ui.get_workspace_import_supported(),
            native_settings_available: ui.get_native_settings_available(),
            pane_split_commands_available: pane_split_available,
            pane_manip_available,
            pane_detach_available: ui.get_pane_detach_available(),
            pane_broadcast_available: ui.get_pane_broadcast_available(),
            session_copy_visible_available: true,
            session_copy_all_available: ui.get_session_copy_all_available(),
            session_terminal_paste_available: ui.get_session_terminal_paste_available(),
        },
        settings: snapshot_palette_settings(ui, BROWSER_MIN_FONT_SIZE),
    }
}

fn apply_palette_entries(
    pal_model: &Rc<VecModel<PaletteAction>>,
    pal_payloads: &Rc<RefCell<Vec<PalettePayload>>>,
    filtered: Vec<(PaletteAction, PalettePayload)>,
) {
    sync_palette_entries(pal_model, pal_payloads, filtered);
}

pub(super) fn refresh_open_normal_palette(ui: &AppWindow, shared: &SharedUiState) {
    if !ui.get_palette_open() {
        return;
    }
    if shared.borrow().palette_mode != PaletteMode::Normal {
        return;
    }
    let query = ui.get_palette_query();
    let selected = ui.get_palette_selected();
    rebuild_normal_palette(ui, shared, query.as_str());
    let count = shared.borrow().palette_model.row_count() as i32;
    if count > 0 {
        ui.set_palette_selected(selected.clamp(0, count - 1));
    } else {
        ui.set_palette_selected(0);
    }
}

fn rebuild_normal_palette(ui: &AppWindow, shared: &SharedUiState, query: &str) {
    let (pal_model, pal_payloads, saved, tabs, focused, active_ctx) = {
        let state = shared.borrow();
        let saved = collect_saved_connections(&state);
        let tabs: Vec<PaletteTabEntry> = super::sessions::palette_tabs(ui, &state);
        let focused = if ui.get_settings_page_open() || ui.get_launchpad_open() {
            FocusedSessionKind::None
        } else {
            super::sessions::focused_session_kind(&state)
        };
        let active_ctx = collect_active_tab_context(ui, &state);
        (
            state.palette_model.clone(),
            state.palette_payloads.clone(),
            saved,
            tabs,
            focused,
            active_ctx,
        )
    };
    let filtered = filter_palette_entries_for(query, &[], &tabs, &saved, &[], focused, active_ctx);
    apply_palette_entries(&pal_model, &pal_payloads, filtered);
}

fn wire_open_palette(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_open_palette(move || {
        let Some(ui) = weak.upgrade() else { return };
        shared.borrow_mut().palette_mode = PaletteMode::Normal;
        rebuild_normal_palette(&ui, &shared, "");
        ui.invoke_dismiss_session_actions();
        ui.invoke_dismiss_tab_list();
        ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
        ui.set_palette_hint(SharedString::default());
        ui.set_palette_query(SharedString::default());
        ui.set_palette_selected(0);
        ui.set_palette_open(true);
        ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
    });
}

fn wire_open_saved_connection_palette(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_open_saved_connection_palette(move || {
        let Some(ui) = weak.upgrade() else { return };
        let (pal_model, pal_payloads, saved) = {
            let mut state = shared.borrow_mut();
            state.palette_mode = PaletteMode::SavedConnections;
            (
                state.palette_model.clone(),
                state.palette_payloads.clone(),
                collect_saved_connections(&state),
            )
        };
        apply_palette_entries(
            &pal_model,
            &pal_payloads,
            filter_saved_connections_entries("", &saved),
        );
        ui.invoke_dismiss_session_actions();
        ui.invoke_dismiss_tab_list();
        ui.set_palette_placeholder(SharedString::from(SAVED_CONNECTIONS_PALETTE_PLACEHOLDER));
        ui.set_palette_hint(SharedString::default());
        ui.set_palette_query(SharedString::default());
        ui.set_palette_selected(0);
        ui.set_palette_open(true);
        ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
    });
}

/// Open the browser command palette in split-picker mode ("Open in split…") for
/// `layout` and `reason`. Enforces controller-authority read-only gating and
/// emits the single pane-limit toast when the active tab already has
/// [`MAX_PANES`] panes.
pub(super) fn open_split_picker(
    ui: &AppWindow,
    shared: &SharedUiState,
    layout: PaneLayout,
    reason: SplitPickerReason,
) {
    enum PickerGuard {
        ReadOnly,
        Unavailable,
        AtLimit,
        TooSmall,
        Ready {
            pal_model: Rc<VecModel<PaletteAction>>,
            pal_payloads: Rc<RefCell<Vec<PalettePayload>>>,
            saved: Vec<SavedConnectionEntry>,
            local_available: bool,
        },
    }

    let guard = {
        let mut state = shared.borrow_mut();
        if super::sessions::is_browser_session_launch_blocked(&state) {
            PickerGuard::ReadOnly
        } else if ui.get_launchpad_open() || ui.get_settings_page_open() {
            PickerGuard::Unavailable
        } else {
            match super::sessions::active_tab_split_check(ui, &state, layout) {
                cm_core::pane::SplitCheck::InvalidTarget => PickerGuard::Unavailable,
                cm_core::pane::SplitCheck::AtLimit => PickerGuard::AtLimit,
                cm_core::pane::SplitCheck::TooSmall => PickerGuard::TooSmall,
                cm_core::pane::SplitCheck::Allowed => {
                    state.palette_mode = PaletteMode::SplitPicker { layout };
                    let saved = collect_saved_connections(&state);
                    let local_available = super::sessions::can_open_gateway_terminal(ui, &state);
                    PickerGuard::Ready {
                        pal_model: state.palette_model.clone(),
                        pal_payloads: state.palette_payloads.clone(),
                        saved,
                        local_available,
                    }
                }
            }
        }
    };

    match guard {
        PickerGuard::ReadOnly => {
            super::push_toast(
                ui,
                shared,
                "This workspace is read-only in the current browser.",
            );
        }
        PickerGuard::Unavailable => {}
        PickerGuard::AtLimit => {
            super::push_toast(
                ui,
                shared,
                &format!("This tab already has the maximum of {MAX_PANES} panes."),
            );
        }
        PickerGuard::TooSmall => {
            super::push_warning_toast(ui, shared, crate::pane_split::PANE_TOO_SMALL_TOAST);
        }
        PickerGuard::Ready {
            pal_model,
            pal_payloads,
            saved,
            local_available,
        } => {
            apply_palette_entries(
                &pal_model,
                &pal_payloads,
                filter_split_picker_entries("", layout, local_available, &saved),
            );
            ui.invoke_dismiss_session_actions();
            ui.invoke_dismiss_tab_list();
            ui.set_palette_placeholder(SharedString::from(SPLIT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::from(reason.hint()));
            ui.set_palette_query(SharedString::default());
            ui.set_palette_selected(0);
            ui.set_palette_open(true);
            ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
        }
    }
}

/// Open the browser command palette in move-pane target picker mode
/// ("Move pane to tab…") listing "Right of <title>" and "Below <title>" for
/// every other live session tab below [`MAX_PANES`].
pub(super) fn open_move_pane_picker(
    ui: &AppWindow,
    shared: &SharedUiState,
    src_tab: usize,
    src_pane: usize,
) {
    let ready = {
        let mut state = shared.borrow_mut();
        if ui.get_launchpad_open() || ui.get_settings_page_open() {
            return;
        }
        let tabs = super::sessions::palette_tabs(ui, &state);
        let Some(src_entry) = tabs.get(src_tab) else {
            return;
        };
        if src_pane >= src_entry.pane_count {
            return;
        }
        let src_tab_id = src_entry.tab_id;
        let has_target = tabs
            .iter()
            .any(|t| t.tab_id != src_tab_id && !t.is_home && t.pane_count < MAX_PANES);
        if !has_target {
            return;
        }
        state.palette_mode = PaletteMode::MovePaneTarget {
            src_tab_id,
            src_pane,
        };
        (
            state.palette_model.clone(),
            state.palette_payloads.clone(),
            src_tab_id,
            tabs,
        )
    };
    let (pal_model, pal_payloads, src_tab_id, tabs) = ready;
    apply_palette_entries(
        &pal_model,
        &pal_payloads,
        filter_move_pane_picker_entries("", src_tab_id, src_pane, &tabs),
    );
    ui.invoke_dismiss_session_actions();
    ui.invoke_dismiss_tab_list();
    ui.set_palette_placeholder(SharedString::from(MOVE_PANE_PALETTE_PLACEHOLDER));
    ui.set_palette_hint(SharedString::default());
    ui.set_palette_query(SharedString::default());
    ui.set_palette_selected(0);
    ui.set_palette_open(true);
    ui.set_palette_open_revision(ui.get_palette_open_revision().wrapping_add(1));
}

fn wire_palette_closed(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_palette_closed(move || {
        shared.borrow_mut().palette_mode = PaletteMode::Normal;
        let Some(ui) = weak.upgrade() else { return };
        let editable_rev = ui.get_editable_focus_revision();
        let weak = weak.clone();
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_palette_open()
                || ui.get_close_confirm_open()
                || ui.get_tab_rename_open()
                || ui.get_blocking_modal_open()
                || (ui.get_editable_focus_active()
                    && ui.get_editable_focus_revision() != editable_rev)
            {
                return;
            }
            if ui.get_settings_page_open() {
                ui.set_settings_open_revision(ui.get_settings_open_revision().wrapping_add(1));
            } else if !ui.get_launchpad_open() {
                ui.invoke_focus_active_session();
            }
        });
    });
}

fn wire_palette_edited(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_palette_edited(move |query| {
        let Some(ui) = weak.upgrade() else { return };
        let mode = shared.borrow().palette_mode;
        match mode {
            PaletteMode::Normal => {
                rebuild_normal_palette(&ui, &shared, query.as_str());
            }
            PaletteMode::SavedConnections => {
                let (pal_model, pal_payloads, saved) = {
                    let state = shared.borrow();
                    (
                        state.palette_model.clone(),
                        state.palette_payloads.clone(),
                        collect_saved_connections(&state),
                    )
                };
                apply_palette_entries(
                    &pal_model,
                    &pal_payloads,
                    filter_saved_connections_entries(query.as_str(), &saved),
                );
            }
            PaletteMode::SplitPicker { layout } => {
                let (pal_model, pal_payloads, saved, local_available) = {
                    let state = shared.borrow();
                    (
                        state.palette_model.clone(),
                        state.palette_payloads.clone(),
                        collect_saved_connections(&state),
                        super::sessions::can_open_gateway_terminal(&ui, &state),
                    )
                };
                apply_palette_entries(
                    &pal_model,
                    &pal_payloads,
                    filter_split_picker_entries(query.as_str(), layout, local_available, &saved),
                );
            }
            PaletteMode::MovePaneTarget {
                src_tab_id,
                src_pane,
            } => {
                let (pal_model, pal_payloads, tabs) = {
                    let state = shared.borrow();
                    (
                        state.palette_model.clone(),
                        state.palette_payloads.clone(),
                        super::sessions::palette_tabs(&ui, &state),
                    )
                };
                apply_palette_entries(
                    &pal_model,
                    &pal_payloads,
                    filter_move_pane_picker_entries(query.as_str(), src_tab_id, src_pane, &tabs),
                );
            }
        }
        ui.set_palette_query(query);
        ui.set_palette_selected(0);
    });
}

fn wire_palette_activated(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_palette_activated(move |idx| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(idx) = usize::try_from(idx) else {
            return;
        };
        let payload = {
            let payloads = shared.borrow().palette_payloads.clone();
            let borrowed = payloads.borrow();
            borrowed.get(idx).cloned()
        };
        let Some(payload) = payload else { return };
        if ui.get_settings_page_open() && payload.is_occluded_by_settings() {
            return;
        }
        dispatch_palette_payload(&ui, &shared, payload);
    });
}

fn wire_palette_stepped(ui: &AppWindow, shared: &SharedUiState) {
    let weak = ui.as_weak();
    let shared = shared.clone();
    ui.on_palette_stepped(move |idx, delta| {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(idx) = usize::try_from(idx) else {
            return;
        };
        let payload = {
            let payloads = shared.borrow().palette_payloads.clone();
            let borrowed = payloads.borrow();
            borrowed.get(idx).cloned()
        };
        let Some(PalettePayload::InlineControl(control)) = payload else {
            return;
        };
        if apply_inline_control(&ui, &shared, control, delta) {
            refresh_open_normal_palette(&ui, &shared);
        }
    });
}

fn apply_inline_control(
    ui: &AppWindow,
    shared: &SharedUiState,
    control: PaletteInlineControl,
    delta: i32,
) -> bool {
    if !ui.get_workspace_writable() {
        return false;
    }
    let snap = snapshot_palette_settings(ui, BROWSER_MIN_FONT_SIZE);
    match control {
        PaletteInlineControl::AlwaysShowScrollbar => {
            super::preferences::apply_always_show_scrollbar(
                ui,
                shared,
                !snap.always_show_scrollbar,
            );
            true
        }
        PaletteInlineControl::PlainCopyPasteShortcuts => {
            super::preferences::apply_plain_copy_paste(ui, shared, !snap.plain_copy_paste);
            true
        }
        PaletteInlineControl::CopyOnSelect => {
            super::preferences::apply_copy_on_select(ui, shared, !snap.copy_on_select);
            true
        }
        PaletteInlineControl::ConfirmCloseActiveTab => {
            super::preferences::apply_confirm_close_active_tab(
                ui,
                shared,
                !snap.confirm_close_active_tab,
            );
            true
        }
        // Native-only controls are never surfaced in browser and never mutate state.
        PaletteInlineControl::ConfirmQuitActiveConnections
        | PaletteInlineControl::AutoCheckUpdates => false,
        PaletteInlineControl::UiTheme => {
            let next = step_theme_mode(snap.theme_mode, delta);
            super::preferences::apply_theme_mode(ui, shared, next);
            true
        }
        PaletteInlineControl::TerminalTheme => {
            let next = step_terminal_theme(snap.terminal_theme, delta);
            super::preferences::apply_terminal_theme(ui, shared, next);
            true
        }
        PaletteInlineControl::Density => {
            let next = step_density(snap.density, delta);
            super::preferences::apply_density(ui, shared, next);
            true
        }
        PaletteInlineControl::FontSize => {
            let next = step_font_size(
                snap.font_size,
                delta,
                snap.min_font_size,
                snap.max_font_size,
            );
            if next == snap.font_size {
                return false;
            }
            super::preferences::apply_font_size(ui, shared, next);
            true
        }
    }
}

fn dispatch_palette_payload(ui: &AppWindow, shared: &SharedUiState, payload: PalettePayload) {
    match payload {
        PalettePayload::Command(PaletteCommand::QuickConnect) => {
            ui.set_qc_save_as_connection(false);
            ui.set_quick_connect_open(true);
        }
        PalettePayload::Command(PaletteCommand::NewLocalTab) => {
            if ui.get_local_terminal_available() {
                ui.invoke_dismiss_settings_page();
                ui.invoke_new_tab();
            }
        }
        PalettePayload::Command(PaletteCommand::NewSshConnection) => {
            if ui.get_workspace_writable() {
                super::workspace::open_new_profile_editor(ui, shared, 0);
            }
        }
        PalettePayload::Command(PaletteCommand::NewRdpConnection) => {
            if ui.get_workspace_writable() {
                super::workspace::open_new_profile_editor(ui, shared, 1);
            }
        }
        PalettePayload::Command(PaletteCommand::NewTelnetConnection) => {
            if ui.get_workspace_writable() {
                super::workspace::open_new_profile_editor(ui, shared, 2);
            }
        }
        PalettePayload::Command(PaletteCommand::CloseCurrentTab) => {
            if ui.get_tabs().row_count() > 0 && !ui.get_launchpad_open() {
                ui.invoke_close_tab(ui.get_active_tab());
            }
        }
        PalettePayload::Command(PaletteCommand::ToggleSidebar) => {
            ui.set_sidebar_collapsed(!ui.get_sidebar_collapsed());
        }
        PalettePayload::Command(PaletteCommand::FocusConnections) => {
            ui.invoke_select_panel(0);
        }
        PalettePayload::Command(PaletteCommand::FocusKeys) => {
            ui.invoke_select_panel(1);
        }
        PalettePayload::Command(PaletteCommand::OpenSettings) => {
            ui.invoke_open_settings_page();
        }
        PalettePayload::OpenSettingsSection(section) => {
            ui.invoke_open_settings_page_section(section as i32);
        }
        PalettePayload::ApplyTheme(mode) => {
            if !ui.get_workspace_writable() {
                return;
            }
            super::preferences::apply_theme_mode(ui, shared, mode);
            if !ui.get_settings_page_open() && !ui.get_launchpad_open() {
                super::sessions::defer_focus_active_session(ui);
            }
        }
        PalettePayload::ApplyTerminalTheme(theme) => {
            if !ui.get_workspace_writable() {
                return;
            }
            super::preferences::apply_terminal_theme(ui, shared, theme);
            if !ui.get_settings_page_open() && !ui.get_launchpad_open() {
                super::sessions::defer_focus_active_session(ui);
            }
        }
        PalettePayload::InlineControl(control) => {
            apply_inline_control(ui, shared, control, 1);
        }
        PalettePayload::Command(PaletteCommand::ExportConnections) => {
            if ui.get_workspace_export_supported() {
                ui.invoke_browser_export_requested();
            }
        }
        PalettePayload::Command(PaletteCommand::ImportConnections) => {
            if ui.get_workspace_import_supported() {
                ui.invoke_browser_import_requested();
            }
        }
        PalettePayload::Command(PaletteCommand::CopySelection) => {
            ui.invoke_session_copy_selection();
        }
        PalettePayload::Command(PaletteCommand::CopyVisibleScreen) => {
            ui.invoke_session_copy_visible();
        }
        PalettePayload::Command(PaletteCommand::CopyAllScrollback) => {
            ui.invoke_session_copy_all();
        }
        PalettePayload::Command(PaletteCommand::Paste) => {
            ui.invoke_session_paste();
        }
        PalettePayload::Command(PaletteCommand::Find) => {
            ui.invoke_session_find();
        }
        PalettePayload::Command(PaletteCommand::SendCtrlAltDelete) => {
            ui.invoke_session_rdp_ctrl_alt_delete();
        }
        PalettePayload::Command(PaletteCommand::SendWindowsKey) => {
            ui.invoke_session_rdp_windows_key();
        }
        PalettePayload::Command(PaletteCommand::SendAltTab) => {
            ui.invoke_session_rdp_alt_tab();
        }
        PalettePayload::Command(PaletteCommand::ReleaseModifiers) => {
            ui.invoke_session_rdp_release_modifiers();
        }
        PalettePayload::ConnectSaved(conn_id) => {
            ui.invoke_dismiss_settings_page();
            super::sessions::open_saved_connection_new_tab(ui, shared, conn_id);
        }
        PalettePayload::SelectTab(tab_idx) => {
            ui.invoke_dismiss_settings_page();
            if tab_idx < ui.get_tabs().row_count() {
                ui.invoke_request_tab_select(tab_idx as i32);
            }
        }
        PalettePayload::ConnectInSplitSaved(conn_id) => {
            if ui.get_pane_split_available() {
                ui.invoke_dismiss_settings_page();
                super::sessions::open_saved_connection_in_split(
                    ui,
                    shared,
                    conn_id,
                    PaneLayout::HSplit,
                    Side::After,
                );
            }
        }
        PalettePayload::Command(PaletteCommand::SplitPane) => {
            if ui.get_pane_split_available() {
                super::sessions::do_browser_split_auto(ui, shared);
            }
        }
        PalettePayload::Command(PaletteCommand::SplitRight) => {
            if ui.get_pane_split_available() {
                super::sessions::do_browser_split(ui, shared, PaneLayout::HSplit);
            }
        }
        PalettePayload::Command(PaletteCommand::SplitDown) => {
            if ui.get_pane_split_available() {
                super::sessions::do_browser_split(ui, shared, PaneLayout::VSplit);
            }
        }
        PalettePayload::Command(PaletteCommand::SplitRightWith) => {
            if ui.get_pane_split_available() {
                open_split_picker(ui, shared, PaneLayout::HSplit, SplitPickerReason::Explicit);
            }
        }
        PalettePayload::Command(PaletteCommand::SplitDownWith) => {
            if ui.get_pane_split_available() {
                open_split_picker(ui, shared, PaneLayout::VSplit, SplitPickerReason::Explicit);
            }
        }
        PalettePayload::Command(PaletteCommand::ClosePane) => {
            if ui.get_pane_split_available() {
                super::sessions::close_focused_browser_pane(ui, shared);
            }
        }
        PalettePayload::SplitWithSaved { conn_id, layout } => {
            if ui.get_pane_split_available() {
                super::sessions::open_saved_connection_in_split(
                    ui,
                    shared,
                    conn_id,
                    layout,
                    Side::After,
                );
            }
        }
        PalettePayload::SplitWithLocal(layout) => {
            if ui.get_pane_split_available() {
                super::sessions::open_gateway_terminal_in_split(ui, shared, layout, Side::After);
            }
        }
        PalettePayload::Command(PaletteCommand::EqualizePanes) => {
            if ui.get_pane_manip_available() {
                super::sessions::equalize_browser_panes(ui, shared);
            }
        }
        PalettePayload::Command(PaletteCommand::ToggleZoomPane) => {
            if ui.get_pane_manip_available() {
                super::sessions::toggle_browser_pane_zoom(ui, shared);
            }
        }
        PalettePayload::Command(PaletteCommand::SwapPaneLeft) => {
            if ui.get_pane_manip_available() {
                super::sessions::swap_browser_pane_dir(ui, shared, FocusDir::Left);
            }
        }
        PalettePayload::Command(PaletteCommand::SwapPaneRight) => {
            if ui.get_pane_manip_available() {
                super::sessions::swap_browser_pane_dir(ui, shared, FocusDir::Right);
            }
        }
        PalettePayload::Command(PaletteCommand::SwapPaneUp) => {
            if ui.get_pane_manip_available() {
                super::sessions::swap_browser_pane_dir(ui, shared, FocusDir::Up);
            }
        }
        PalettePayload::Command(PaletteCommand::SwapPaneDown) => {
            if ui.get_pane_manip_available() {
                super::sessions::swap_browser_pane_dir(ui, shared, FocusDir::Down);
            }
        }
        PalettePayload::Command(PaletteCommand::MovePaneToNewTab) => {
            if ui.get_pane_move_available() {
                super::sessions::move_focused_browser_pane_to_new_tab(ui, shared);
            }
        }
        PalettePayload::JoinTab(dst_tab_id) => {
            if ui.get_pane_move_available() {
                super::sessions::join_active_browser_tab_into_tab_id(
                    ui,
                    shared,
                    dst_tab_id,
                    PaneLayout::HSplit,
                    Side::After,
                );
            }
        }
        PalettePayload::MovePaneToTab {
            src_tab_id,
            src_pane,
            dst_tab_id,
            layout,
        } => {
            shared.borrow_mut().palette_mode = PaletteMode::Normal;
            ui.set_palette_open(false);
            ui.set_palette_placeholder(SharedString::from(DEFAULT_PALETTE_PLACEHOLDER));
            ui.set_palette_hint(SharedString::default());
            if ui.get_pane_move_available() {
                super::sessions::move_browser_pane_by_tab_id(
                    ui,
                    shared,
                    src_tab_id,
                    src_pane,
                    dst_tab_id,
                    layout,
                    Side::After,
                );
            }
        }
        // Permanently hidden in browser (gated behind capability flags that stay `false`).
        PalettePayload::Command(
            PaletteCommand::SaveLayoutAs
            | PaletteCommand::DetachSession
            | PaletteCommand::ToggleBroadcast
            | PaletteCommand::BroadcastTarget,
        )
        | PalettePayload::ReattachDetached(_)
        | PalettePayload::ReattachInSplit(_)
        | PalettePayload::OpenLayout(_)
        | PalettePayload::RenameLayout(_)
        | PalettePayload::DeleteLayout(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use cm_core::application::{
        AppCommand, AppEvent, AppResult, Application, ApplicationControl, ApplicationMailbox,
        ApplicationSessionStatus, BootstrapDto, BundledFont, EffectiveLimits, GatewayPreferences,
        RequestId, ResultClass, SessionDto, SessionId, SessionTarget, SubmitError, WorkspaceDto,
        WorkspaceMutation, WorkspaceRevision,
    };
    use cm_core::{
        AccentColor, Connection, ConnectionId, ConnectionKind, ConnectionSettings, Density, Group,
        GroupId, SshAuthMethod, SshSettings, TerminalTheme, ThemeMode,
    };
    use slint::Model;

    use super::*;
    use crate::application_ui::{
        CommonApplicationUiConfig, NoopRdpPresentationObserver, TerminalPresentationObserver,
        attach_application_ui,
    };

    #[derive(Default)]
    struct NoopTerminalObserver;
    impl TerminalPresentationObserver for NoopTerminalObserver {
        fn presented(
            &self,
            _session_id: SessionId,
            _generation: u64,
            _snapshot: &std::sync::Arc<cm_core::terminal::GridSnapshot>,
        ) {
        }
        fn retired(
            &self,
            _session_id: SessionId,
            _generation: u64,
            _snapshot: std::sync::Arc<cm_core::terminal::GridSnapshot>,
        ) {
        }
    }

    #[derive(Default)]
    struct TestApp(RefCell<ApplicationMailbox>);

    impl Application for TestApp {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            let class = if matches!(
                command,
                AppCommand::Bootstrap | AppCommand::ListWorkspace | AppCommand::QueryOutcome { .. }
            ) {
                ResultClass::Workspace
            } else {
                ResultClass::Standard
            };
            let mut mailbox = self.0.borrow_mut();
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, class)?;
            Ok(id)
        }

        fn try_recv(&self) -> Option<AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }

    fn setup_bootstrapped_browser() -> (
        Rc<TestApp>,
        AppWindow,
        crate::application_ui::ApplicationUiController,
    ) {
        i_slint_backend_testing::init_no_event_loop();
        let app = Rc::new(TestApp::default());
        let ui = AppWindow::new().expect("AppWindow::new");
        let mut controller = attach_application_ui(
            &ui,
            CommonApplicationUiConfig {
                application: app.clone(),
                terminal_presentation_observer: Rc::new(NoopTerminalObserver),
                rdp_presentation_observer: Rc::new(NoopRdpPresentationObserver),
                rdp_geometry_observer: None,
                browser_clipboard: None,
                browser_import_export: None,
                native_local_terminal_available: false,
                stream_staging_budget: cm_core::StreamStagingBudget::browser(),
                build_identity: crate::BuildIdentity::default(),
            },
        )
        .expect("attach_application_ui");

        let (bootstrap_req, _) = app.0.borrow_mut().take_command().expect("bootstrap");
        let group = Group {
            id: GroupId::new(10),
            parent_id: None,
            name: "Production".into(),
            sort: 0,
            color: None,
            default_credential: None,
        };
        let prod_web = Connection::new(
            ConnectionId::new(101),
            Some(group.id),
            "Prod Web".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "web.prod.example",
                22,
                "deploy",
                SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let staging_db = Connection::new(
            ConnectionId::new(102),
            None,
            "Staging DB".into(),
            ConnectionKind::Ssh,
            ConnectionSettings::Ssh(SshSettings::new(
                "db.staging.example",
                2222,
                "postgres",
                SshAuthMethod::Password,
            )),
            None,
            1,
            0,
            0,
        )
        .unwrap();
        let bootstrap = BootstrapDto {
            workspace_revision: WorkspaceRevision(1),
            control: ApplicationControl::ControlledByThisApplication,
            capabilities: Vec::new(),
            limits: EffectiveLimits {
                max_sessions: 8,
                max_rdp_sessions: 2,
                max_terminal_cols: 512,
                max_terminal_rows: 256,
                max_rdp_width: 1920,
                max_rdp_height: 1080,
                max_rdp_aggregate_pixels: 4_000_000,
                max_terminal_history_bytes: 64 * 1024 * 1024,
                max_import_bytes: 1024 * 1024,
                max_clipboard_bytes: 1024 * 1024,
                max_secret_bytes: 64 * 1024,
            },
            workspace: WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(1),
                groups: vec![group],
                connections: vec![prod_web, staging_db],
                credentials: Vec::new(),
                credential_folders: Vec::new(),
            },
            preferences: GatewayPreferences {
                theme: ThemeMode::Dark,
                accent_color: AccentColor::Blue,
                density: Density::Compact,
                terminal_theme: TerminalTheme::Dark,
                bundled_font: BundledFont::JetBrainsMonoNerdFontMono,
                font_size: 14,
                scrollback_limit: 10_000,
                always_show_scrollbar: false,
                plain_copy_paste_shortcuts: false,
                copy_on_select: false,
                confirm_close_active_tab: true,
            },
            sessions: vec![
                SessionDto {
                    id: SessionId(1),
                    generation: 1,
                    kind: ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(101)),
                    rdp_resize_ready: false,
                },
                SessionDto {
                    id: SessionId(2),
                    generation: 1,
                    kind: ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connected,
                    saved_connection_id: Some(ConnectionId::new(102)),
                    rdp_resize_ready: false,
                },
            ],
        };
        app.0
            .borrow_mut()
            .enqueue_completion(bootstrap_req, Ok(AppResult::Bootstrap(bootstrap)))
            .unwrap();
        controller.poll();
        // Drain any post-bootstrap SetViewport commands.
        while app.0.borrow_mut().take_command().is_some() {}
        (app, ui, controller)
    }

    #[test]
    fn browser_palette_gates_unwired_commands_and_dispatches_wired_actions() {
        let (app, ui, _controller) = setup_bootstrapped_browser();
        assert!(!ui.get_native_settings_available());
        assert!(ui.get_pane_split_available());
        assert!(ui.get_pane_manip_available());
        assert!(ui.get_session_drag_available());
        assert!(ui.get_pane_move_available());
        assert!(!ui.get_pane_detach_available());
        assert!(!ui.get_pane_broadcast_available());
        assert!(!ui.get_layouts_available());

        ui.invoke_open_palette();
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_placeholder().as_str(),
            DEFAULT_PALETTE_PLACEHOLDER
        );

        let labels: Vec<String> = (0..ui.get_palette_actions().row_count())
            .filter_map(|i| ui.get_palette_actions().row_data(i))
            .map(|row| row.label.to_string())
            .collect();
        for required in [
            "Split pane",
            "Split right",
            "Split down",
            "Split right with\u{2026}",
            "Split down with\u{2026}",
            "Close pane",
        ] {
            assert!(
                labels.iter().any(|label| label == required),
                "expected wired split command {required:?} in palette, got: {labels:?}"
            );
        }
        for forbidden in [
            "Equalize panes",
            "Zoom pane",
            "Move pane to new tab",
            "Detach session",
            "Toggle broadcast",
            "Save layout as\u{2026}",
            "Settings: Startup",
            "Settings: Updates",
            "Settings: Security",
            "Settings: Rendering",
            "Settings: Configuration file",
        ] {
            assert!(
                !labels.iter().any(|l| l == forbidden),
                "unwired/native-only palette action must stay hidden in browser: {forbidden}"
            );
        }
        for required in [
            "Settings: Appearance",
            "Settings: Terminal",
            "Settings: Confirmations",
            "Theme: Light",
            "Terminal theme: Light",
            "Connect: Prod Web",
            "Connect: Staging DB",
        ] {
            assert!(
                labels.iter().any(|l| l == required),
                "expected wired browser palette action: {required}"
            );
        }

        // Multi-token filter against saved connection group + name and activate.
        ui.invoke_palette_edited("production web".into());
        assert_eq!(ui.get_palette_actions().row_count(), 2);
        assert_eq!(
            ui.get_palette_actions().row_data(0).unwrap().label.as_str(),
            "Connect: Prod Web"
        );
        assert_eq!(
            ui.get_palette_actions().row_data(1).unwrap().label.as_str(),
            "Connect in split: Prod Web"
        );
        ui.invoke_palette_activated(0);
        let (_, cmd) = app.0.borrow_mut().take_command().expect("open saved");
        assert!(matches!(
            cmd,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                ..
            } if connection_id == ConnectionId::new(101)
        ));

        // Switch to tab 1 via palette SelectTab.
        ui.invoke_open_palette();
        ui.invoke_palette_edited("switch to staging".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        ui.invoke_palette_activated(0);
        assert_eq!(ui.get_active_tab(), 1);

        // Quick Theme: Light toggle persists preferences.
        ui.invoke_open_palette();
        ui.invoke_palette_edited("theme light day".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        assert_eq!(
            ui.get_palette_actions().row_data(0).unwrap().label.as_str(),
            "Theme: Light"
        );
        ui.invoke_palette_activated(0);
        assert_eq!(ui.get_theme_mode(), 1);
        let (_, pref_cmd) = app.0.borrow_mut().take_command().expect("theme pref");
        assert!(matches!(
            pref_cmd,
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } if value.theme == ThemeMode::Light
        ));

        // Quick Terminal theme: Light updates terminal theme.
        ui.invoke_open_palette();
        ui.invoke_palette_edited("terminal theme: light".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        assert_eq!(
            ui.get_palette_actions().row_data(0).unwrap().label.as_str(),
            "Terminal theme: Light"
        );
        ui.invoke_palette_activated(0);
        assert_eq!(ui.get_settings_terminal_theme(), 1);

        // Settings deep-link opens Settings page.
        ui.invoke_open_palette();
        ui.invoke_palette_edited("settings: appearance".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        ui.invoke_palette_activated(0);
        assert!(ui.get_settings_page_open());

        // Saved-connections-only palette mode.
        ui.invoke_open_saved_connection_palette();
        assert_eq!(
            ui.get_palette_placeholder().as_str(),
            SAVED_CONNECTIONS_PALETTE_PLACEHOLDER
        );
        assert_eq!(ui.get_palette_actions().row_count(), 2);
        ui.invoke_palette_edited("db.staging".into());
        assert_eq!(ui.get_palette_actions().row_count(), 1);
        ui.invoke_palette_activated(0);
        assert!(!ui.get_settings_page_open());
        let (_, saved_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("open staging saved");
        assert!(matches!(
            saved_cmd,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                ..
            } if connection_id == ConnectionId::new(102)
        ));
        let _ = TerminalTheme::Light;
    }

    #[test]
    fn browser_launchpad_greeting_search_and_open_recent() {
        let (app, ui, _controller) = setup_bootstrapped_browser();
        let greeting = ui.get_launchpad_greeting().to_string();
        assert!(
            matches!(
                greeting.as_str(),
                "Good morning." | "Good afternoon." | "Good evening." | "Welcome back."
            ),
            "unexpected greeting: {greeting}"
        );

        ui.invoke_launchpad_edited("staging".into());
        assert_eq!(ui.get_launchpad_recents().row_count(), 1);
        let row = ui.get_launchpad_recents().row_data(0).unwrap();
        assert_eq!(row.name.as_str(), "Staging DB");
        assert_eq!(row.status.as_str(), "connected");

        ui.invoke_open_recent(0);
        let (_, cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("open recent connection");
        assert!(matches!(
            cmd,
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                ..
            } if connection_id == ConnectionId::new(102)
        ));

        // Clearing the search query restores session-local recents with the
        // most recently opened connection ("Staging DB") first.
        ui.invoke_launchpad_edited("".into());
        assert!(ui.get_launchpad_recents().row_count() >= 1);
        assert_eq!(
            ui.get_launchpad_recents()
                .row_data(0)
                .unwrap()
                .name
                .as_str(),
            "Staging DB"
        );
    }

    #[test]
    fn browser_read_only_hides_theme_toggles_blocks_preferences_and_blocks_launches() {
        let (app, ui, mut controller) = setup_bootstrapped_browser();
        // Also advertise GatewayTerminal so '+' would normally try to open a local shell.
        {
            let mut state = controller.state.borrow_mut();
            if let Some(bs) = state.bootstrap.as_mut() {
                bs.capabilities
                    .push(cm_core::application::Capability::GatewayTerminal);
            }
        }
        ui.set_local_terminal_available(true);

        // Transition browser to read-only via ControlChanged notification.
        app.0
            .borrow_mut()
            .enqueue_notification(cm_core::application::AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            })
            .unwrap();
        controller.poll();
        assert!(!ui.get_workspace_writable());
        while app.0.borrow_mut().take_command().is_some() {}

        // 1. Palette omits Theme:* and Terminal theme:* toggles when read-only.
        ui.invoke_open_palette();
        let labels: Vec<String> = (0..ui.get_palette_actions().row_count())
            .filter_map(|i| ui.get_palette_actions().row_data(i))
            .map(|row| row.label.to_string())
            .collect();
        for forbidden in [
            "Theme: Dark",
            "Theme: Light",
            "Theme: Follow system",
            "Terminal theme: Dark",
            "Terminal theme: Light",
        ] {
            assert!(
                !labels.iter().any(|l| l == forbidden),
                "read-only palette must hide theme toggle: {forbidden}"
            );
        }

        // Direct ApplyTheme / ApplyTerminalTheme / queue_preferences never mutate
        // UI state or latch desired_preferences when read-only.
        let before_theme = ui.get_theme_mode();
        let before_term_theme = ui.get_settings_terminal_theme();
        dispatch_palette_payload(
            &ui,
            &controller.state,
            PalettePayload::ApplyTheme(ThemeMode::Light),
        );
        dispatch_palette_payload(
            &ui,
            &controller.state,
            PalettePayload::ApplyTerminalTheme(TerminalTheme::Light),
        );
        crate::application_ui::preferences::queue_preferences(&ui, &controller.state);
        assert_eq!(ui.get_theme_mode(), before_theme);
        assert_eq!(ui.get_settings_terminal_theme(), before_term_theme);
        assert!(controller.state.borrow().desired_preferences.is_none());
        assert!(app.0.borrow_mut().take_command().is_none());

        // 2. Launching a saved connection (new tab or in split) via Palette or
        // Launchpad in read-only mode submits no OpenSession, sets no
        // ErrorOverlay, and never mutates session_recents.
        let recents_before = controller.state.borrow().session_recents.clone();
        ui.invoke_palette_edited("production web".into());
        assert_eq!(ui.get_palette_actions().row_count(), 2);
        ui.invoke_palette_activated(0);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_overlay_error());
        assert_eq!(controller.state.borrow().session_recents, recents_before);

        ui.invoke_palette_activated(1);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_overlay_error());
        assert_eq!(controller.state.borrow().session_recents, recents_before);

        ui.invoke_launchpad_edited("staging".into());
        assert_eq!(ui.get_launchpad_recents().row_count(), 1);
        ui.invoke_open_recent(0);
        assert!(app.0.borrow_mut().take_command().is_none());
        assert!(!ui.get_overlay_error());
        assert_eq!(controller.state.borrow().session_recents, recents_before);

        // 3. Clicking '+' in read-only mode falls back to Home/Launchpad instead
        // of submitting GatewayTerminal.
        ui.set_launchpad_open(false);
        ui.invoke_new_tab();
        assert!(ui.get_launchpad_open());
        assert!(app.0.borrow_mut().take_command().is_none());
    }

    #[test]
    fn browser_palette_inline_live_controls_step_clamp_gate_native_and_block_readonly() {
        let (app, ui, mut controller) = setup_bootstrapped_browser();
        assert!(ui.get_workspace_writable());
        assert!(!ui.get_native_settings_available());

        ui.invoke_open_palette();
        assert!(ui.get_palette_open());

        let labels = |ui: &AppWindow| -> Vec<String> {
            (0..ui.get_palette_actions().row_count())
                .filter_map(|i| ui.get_palette_actions().row_data(i))
                .map(|r| r.label.to_string())
                .collect()
        };

        // Native-only toggles are absent in browser; browser-supported live controls are present.
        let all_labels = labels(&ui);
        for forbidden in [
            "Confirm quitting with active connections",
            "Auto-check for updates",
        ] {
            assert!(
                !all_labels.iter().any(|l| l == forbidden),
                "native-only toggle must stay hidden in browser: {forbidden}"
            );
        }
        for required in [
            "UI theme",
            "Terminal theme",
            "Density",
            "Font size",
            "Always show scrollbar",
            "Ctrl+C / Ctrl+V copy & paste",
            "Copy on select",
            "Confirm closing active tab",
        ] {
            assert!(
                all_labels.iter().any(|l| l == required),
                "expected browser inline control {required:?}"
            );
        }

        // Direct dispatch of native-only controls is a no-op in browser.
        assert!(!apply_inline_control(
            &ui,
            &controller.state,
            PaletteInlineControl::ConfirmQuitActiveConnections,
            1,
        ));
        assert!(!apply_inline_control(
            &ui,
            &controller.state,
            PaletteInlineControl::AutoCheckUpdates,
            1,
        ));
        assert!(app.0.borrow_mut().take_command().is_none());

        // Toggle Always show scrollbar live without closing palette; queues SetPreferences.
        ui.invoke_palette_edited("scrollbar".into());
        let sb_row = ui.get_palette_actions().row_data(0).unwrap();
        assert_eq!(sb_row.label.as_str(), "Always show scrollbar");
        assert!(!sb_row.toggle_checked);
        ui.invoke_palette_stepped(0, 1);
        assert!(
            ui.get_palette_open(),
            "inline toggle must keep palette open"
        );
        assert!(ui.get_settings_always_show_scrollbar());
        assert!(ui.get_palette_actions().row_data(0).unwrap().toggle_checked);
        let (req_id, cmd) = app.0.borrow_mut().take_command().expect("set prefs");
        let saved_prefs = match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } => {
                assert!(value.always_show_scrollbar);
                value
            }
            other => panic!("expected SetPreferences, got {other:?}"),
        };
        app.0
            .borrow_mut()
            .enqueue_completion(
                req_id,
                Ok(AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: WorkspaceRevision(2),
                        result: cm_core::application::MutationResult::Preferences(saved_prefs),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        // Step Density and Font size live without closing; verify browser min clamp (8 pt).
        ui.invoke_palette_edited("density".into());
        assert_eq!(
            ui.get_palette_actions()
                .row_data(0)
                .unwrap()
                .control_value
                .as_str(),
            "Compact"
        );
        ui.invoke_palette_stepped(0, 1);
        assert!(ui.get_palette_open());
        assert_eq!(ui.get_density(), 1);
        assert_eq!(
            ui.get_palette_actions()
                .row_data(0)
                .unwrap()
                .control_value
                .as_str(),
            "Cosy"
        );
        let (req_id, cmd) = app.0.borrow_mut().take_command().expect("density prefs");
        let saved_prefs = match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } => {
                assert_eq!(value.density, Density::Cosy);
                value
            }
            other => panic!("expected SetPreferences, got {other:?}"),
        };
        app.0
            .borrow_mut()
            .enqueue_completion(
                req_id,
                Ok(AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: WorkspaceRevision(3),
                        result: cm_core::application::MutationResult::Preferences(saved_prefs),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        ui.set_settings_font_size(BROWSER_MIN_FONT_SIZE);
        ui.invoke_palette_edited("font".into());
        let font_row = ui.get_palette_actions().row_data(0).unwrap();
        assert_eq!(font_row.label.as_str(), "Font size");
        assert_eq!(font_row.control_value.as_str(), "8 pt");
        assert!(!font_row.can_decrement);
        assert!(font_row.can_increment);
        // Stepping down at browser min (8) is a no-op emitting no command.
        ui.invoke_palette_stepped(0, -1);
        assert_eq!(ui.get_settings_font_size(), BROWSER_MIN_FONT_SIZE);
        assert!(app.0.borrow_mut().take_command().is_none());
        // Stepping up increments to 9 pt and submits SetPreferences.
        ui.invoke_palette_stepped(0, 1);
        assert!(ui.get_palette_open());
        assert_eq!(ui.get_settings_font_size(), 9);
        assert_eq!(
            ui.get_palette_actions()
                .row_data(0)
                .unwrap()
                .control_value
                .as_str(),
            "9 pt"
        );
        let (req_id, cmd) = app.0.borrow_mut().take_command().expect("font prefs");
        let saved_prefs = match cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } => {
                assert_eq!(value.font_size, 9);
                value
            }
            other => panic!("expected SetPreferences, got {other:?}"),
        };
        app.0
            .borrow_mut()
            .enqueue_completion(
                req_id,
                Ok(AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: WorkspaceRevision(4),
                        result: cm_core::application::MutationResult::Preferences(saved_prefs),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        // Transition to read-only: inline controls are hidden and direct stepping is blocked.
        app.0
            .borrow_mut()
            .enqueue_notification(cm_core::application::AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            })
            .unwrap();
        controller.poll();
        assert!(!ui.get_workspace_writable());
        while app.0.borrow_mut().take_command().is_some() {}

        ui.invoke_open_palette();
        let ro_labels = labels(&ui);
        for hidden in [
            "UI theme",
            "Terminal theme",
            "Density",
            "Font size",
            "Always show scrollbar",
            "Ctrl+C / Ctrl+V copy & paste",
            "Copy on select",
            "Confirm closing active tab",
        ] {
            assert!(
                !ro_labels.iter().any(|l| l == hidden),
                "read-only browser palette must hide inline control {hidden:?}"
            );
        }
        let font_before = ui.get_settings_font_size();
        let sb_before = ui.get_settings_always_show_scrollbar();
        assert!(!apply_inline_control(
            &ui,
            &controller.state,
            PaletteInlineControl::FontSize,
            1,
        ));
        assert!(!apply_inline_control(
            &ui,
            &controller.state,
            PaletteInlineControl::AlwaysShowScrollbar,
            1,
        ));
        assert_eq!(ui.get_settings_font_size(), font_before);
        assert_eq!(ui.get_settings_always_show_scrollbar(), sb_before);
        assert!(controller.state.borrow().desired_preferences.is_none());
        assert!(app.0.borrow_mut().take_command().is_none());
    }

    #[test]
    fn browser_palette_rapid_steps_do_not_revert_when_earlier_generation_settles() {
        let (app, ui, mut controller) = setup_bootstrapped_browser();
        ui.invoke_open_palette();
        ui.invoke_palette_edited("font".into());
        assert_eq!(ui.get_settings_font_size(), 14);

        // Rapid gen-1 (+1 -> 15) then gen-2 (+1 -> 16) before gen-1 settles.
        ui.invoke_palette_stepped(0, 1);
        let (gen1_req, gen1_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("gen1 SetPreferences");
        let gen1_prefs = match gen1_cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } => {
                assert_eq!(value.font_size, 15);
                value
            }
            other => panic!("expected gen1 SetPreferences, got {other:?}"),
        };

        ui.invoke_palette_stepped(0, 1);
        assert_eq!(ui.get_settings_font_size(), 16);
        assert_eq!(
            ui.get_palette_actions()
                .row_data(0)
                .unwrap()
                .control_value
                .as_str(),
            "16 pt"
        );
        // Gen-2 waits behind in-flight gen-1.
        assert!(app.0.borrow_mut().take_command().is_none());

        // Gen-1 settles with font_size=15: open palette and UI must stay at 16 pt (no flash backward),
        // and gen-2 (font_size=16) must immediately submit.
        app.0
            .borrow_mut()
            .enqueue_completion(
                gen1_req,
                Ok(AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: WorkspaceRevision(2),
                        result: cm_core::application::MutationResult::Preferences(gen1_prefs),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_settings_font_size(),
            16,
            "settling stale gen-1 must not revert UI font size back to 15"
        );
        assert_eq!(
            ui.get_palette_actions()
                .row_data(0)
                .unwrap()
                .control_value
                .as_str(),
            "16 pt",
            "settling stale gen-1 must not revert open palette display back to 15 pt"
        );

        let (gen2_req, gen2_cmd) = app
            .0
            .borrow_mut()
            .take_command()
            .expect("gen2 SetPreferences");
        let gen2_prefs = match gen2_cmd {
            AppCommand::Mutate {
                operation: WorkspaceMutation::SetPreferences { value },
                ..
            } => {
                assert_eq!(value.font_size, 16);
                value
            }
            other => panic!("expected gen2 SetPreferences, got {other:?}"),
        };
        app.0
            .borrow_mut()
            .enqueue_completion(
                gen2_req,
                Ok(AppResult::MutationOutcome(
                    cm_core::application::MutationOutcome::Committed {
                        revision: WorkspaceRevision(3),
                        result: cm_core::application::MutationResult::Preferences(gen2_prefs),
                    },
                )),
            )
            .unwrap();
        controller.poll();

        assert_eq!(ui.get_settings_font_size(), 16);
        assert!(controller.state.borrow().desired_preferences.is_none());
    }

    #[test]
    fn browser_palette_prunes_inline_controls_live_on_async_readonly_transition() {
        let (app, ui, mut controller) = setup_bootstrapped_browser();
        ui.invoke_open_palette();
        ui.invoke_palette_edited("scrollbar".into());
        assert!(ui.get_palette_open());
        assert_eq!(
            ui.get_palette_actions().row_data(0).unwrap().label.as_str(),
            "Always show scrollbar"
        );

        // Async authority revocation while Ctrl+K is open must prune inline controls immediately.
        app.0
            .borrow_mut()
            .enqueue_notification(cm_core::application::AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            })
            .unwrap();
        controller.poll();

        assert!(ui.get_palette_open());
        assert!(!ui.get_workspace_writable());
        let labels: Vec<String> = (0..ui.get_palette_actions().row_count())
            .filter_map(|i| ui.get_palette_actions().row_data(i))
            .map(|r| r.label.to_string())
            .collect();
        assert!(
            !labels.iter().any(|l| l == "Always show scrollbar"),
            "open palette must live-prune inline controls when control transitions to read-only; got {labels:?}"
        );
    }
}
