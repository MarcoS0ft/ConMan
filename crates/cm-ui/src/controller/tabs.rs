//! Tab lifecycle: push/open/select/close, and the resize-tab debounce path.
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::thread;

use cm_core::{
    AdmissionResult, GridSnapshot, LocalSettings, SessionCancelHandle, SessionCommand, StagedArc,
    TerminalBufferExportReply, TerminalSearchOperation, TerminalSearchOutcome, TerminalSearchReply,
    latest::{LatestSender, latest_channel},
};
use cm_session::{PaneGroup, Session, SessionStatus, Surface};
use slint::{ComponentHandle, Model, SharedString, TimerMode, VecModel};

use crate::selection::PaneSelectionState;
use crate::terminal_renderer::TerminalRenderer;
use crate::{AppWindow, TabItem};

use super::*;

pub(super) fn wire_tabs(ctx: &Ctx) {
    ctx.ui.set_new_tab_available(true);
    ctx.ui.set_tab_management_available(true);
    wire_new_tab(ctx);
    wire_open_home_tab(ctx);
    wire_select_tab(ctx);
    wire_request_tab_select(ctx);
    wire_defer_tab_select(ctx);
    wire_move_tab(ctx);
    wire_close_tab(ctx);
    wire_close_other_tabs(ctx);
    wire_close_tabs_to_right(ctx);
    wire_tab_rename(ctx);
    wire_tab_reconnect(ctx);
    wire_tab_disconnect(ctx);
    wire_tab_duplicate(ctx);
    wire_surface_resized(ctx);
    wire_split_area_resized(ctx);
}

/// Request Slint `FocusScope` transfer to the currently active session surface
/// or focused split pane after conditional-surface/pane bindings settle.
/// Skips transfer if a modal opened or an editable field gained focus after
/// this transition was scheduled.
pub(super) fn defer_focus_active_session(ui: &AppWindow) {
    let weak = ui.as_weak();
    let editable_rev = ui.get_editable_focus_revision();
    slint::Timer::single_shot(std::time::Duration::from_millis(1), move || {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_close_confirm_open()
            || ui.get_palette_open()
            || ui.get_tab_rename_open()
            || ui.get_settings_page_open()
            || ui.get_blocking_modal_open()
            || ui.get_launchpad_open()
            || (ui.get_editable_focus_active() && ui.get_editable_focus_revision() != editable_rev)
        {
            return;
        }
        ui.invoke_focus_active_session();
    });
}

fn wire_request_tab_select(ctx: &Ctx) {
    ctx.ui.on_request_tab_select({
        let weak = ctx.ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            ui.invoke_select_tab(idx);
            // Let the selector's frame/conditional-surface bindings settle
            // before focusing the newly active surface or pane.
            defer_focus_active_session(&ui);
        }
    });
}

fn wire_defer_tab_select(ctx: &Ctx) {
    ctx.ui.on_defer_tab_select({
        let weak = ctx.ui.as_weak();
        move |idx| {
            let weak = weak.clone();
            // Keyboard capture cannot remove its focused conditional surface
            // while that surface's key event is still unwinding.
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_request_tab_select(idx);
                }
            });
        }
    });
}

fn wire_move_tab(ctx: &Ctx) {
    ctx.ui.on_move_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |from, to| {
            if let Some(ui) = weak.upgrade() {
                move_tab(&state, &tab_model, &ui, from as usize, to as usize);
            }
        }
    });
}

fn wire_new_tab(ctx: &Ctx) {
    ctx.ui.on_new_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                open_local_tab(&state, &tab_model, &ui);
            }
        }
    });
}

fn wire_open_home_tab(ctx: &Ctx) {
    ctx.ui.on_open_home_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                open_or_focus_home_tab(&state, &tab_model, &ui);
            }
        }
    });
}

fn wire_select_tab(ctx: &Ctx) {
    ctx.ui.on_select_tab({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                select_tab(&state, &ui, idx);
            }
        }
    });
}

fn wire_close_tab(ctx: &Ctx) {
    ctx.ui.on_close_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                close::request_tab_close(&state, &tab_model, &ui, idx as usize);
            }
        }
    });
}

fn wire_close_other_tabs(ctx: &Ctx) {
    ctx.ui.on_tab_close_others({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                close::request_close_other_tabs(&state, &tab_model, &ui, idx as usize);
            }
        }
    });
}

fn wire_close_tabs_to_right(ctx: &Ctx) {
    ctx.ui.on_tab_close_right({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                close::request_close_tabs_to_right(&state, &tab_model, &ui, idx as usize);
            }
        }
    });
}

fn wire_tab_rename(ctx: &Ctx) {
    ctx.ui.on_open_tab_rename({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = idx as usize;
            let initial = {
                let mut st = state.borrow_mut();
                let Some(tab) = st.tabs.get(idx) else {
                    return;
                };
                if tab.is_empty {
                    return;
                }
                let title = tab.effective_title();
                let num = tab.num;
                st.pending_rename_tab_num = Some(num);
                title
            };
            ui.invoke_dismiss_tab_list();
            ui.invoke_dismiss_session_actions();
            ui.set_tab_rename_text(SharedString::from(initial));
            ui.set_tab_rename_open(true);
            ui.set_tab_rename_open_revision(ui.get_tab_rename_open_revision().wrapping_add(1));
        }
    });

    ctx.ui.on_commit_tab_rename({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |raw| {
            let Some(ui) = weak.upgrade() else { return };
            let updated = {
                let mut st = state.borrow_mut();
                let Some(tab_num) = st.pending_rename_tab_num.take() else {
                    ui.set_tab_rename_open(false);
                    return;
                };
                st.tabs
                    .iter_mut()
                    .enumerate()
                    .find(|(_, tab)| tab.num == tab_num && !tab.is_empty)
                    .map(|(idx, tab)| {
                        tab.custom_title = normalize_custom_tab_title(raw.as_str());
                        (idx, tab.effective_title())
                    })
            };
            ui.set_tab_rename_open(false);
            if let Some((idx, title)) = updated {
                if let Some(mut item) = tab_model.row_data(idx) {
                    item.title = SharedString::from(title);
                    tab_model.set_row_data(idx, item);
                }
                panes::refresh_pane_move_targets(&state, &tab_model, &ui);
            }
            defer_focus_active_session(&ui);
        }
    });

    ctx.ui.on_cancel_tab_rename({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            state.borrow_mut().pending_rename_tab_num = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_tab_rename_open(false);
                defer_focus_active_session(&ui);
            }
        }
    });
}

/// #1: the tab context menu's "Reconnect" - `sessions::reconnect_tab`
/// does the real work (shared with the ErrorOverlay's own Reconnect button),
/// but it writes AppWindow-level properties that are shared by whichever
/// tab is ACTIVE, not per-tab (see `reconnect_tab`'s own doc comment). Bring
/// the right-clicked tab into view first - mirrors how choosing "Connect"
/// on a tree row already opens+focuses a new tab rather than acting
/// off-screen - so those properties land on the tab the user actually
/// asked to reconnect.
fn wire_tab_reconnect(ctx: &Ctx) {
    ctx.ui.on_tab_reconnect({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        let hk_pending = ctx.hk_pending.clone();
        let kbd_pending = ctx.kbd_pending.clone();
        let cert_pending = ctx.cert_pending.clone();
        let secrets = ctx.secrets.clone();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = idx as usize;
            if idx >= state.borrow().tabs.len() {
                return;
            }
            select_tab(&state, &ui, idx as i32);
            sessions::reconnect_tab(
                &state,
                &tab_model,
                &ui,
                &weak,
                &hk_pending,
                &kbd_pending,
                &cert_pending,
                &secrets,
                idx,
            );
        }
    });
}

/// #1: the tab context menu's "Disconnect" - same active-tab-first
/// reasoning as [`wire_tab_reconnect`] (`sessions::disconnect_tab` writes
/// the same kind of AppWindow-shared overlay properties via
/// `fail_reconnect_in_place`).
fn wire_tab_disconnect(ctx: &Ctx) {
    ctx.ui.on_tab_disconnect({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = idx as usize;
            if idx >= state.borrow().tabs.len() {
                return;
            }
            select_tab(&state, &ui, idx as i32);
            close::request_tab_disconnect(&state, &tab_model, &ui, idx);
        }
    });
}

/// #1: the tab context menu's "Duplicate" - reuses
/// `sessions::launch_saved_connection` (the exact same stored-credential
/// connect path a tree-row double-click/Enter/context-menu Connect already
/// goes through) for a tab whose `origin_connection_id` is known, or
/// `open_local_tab` for a plain local shell with none. The UI already omits
/// this menu item when neither applies (`TabItem::can_duplicate`); the
/// `None` arm below is defense in depth, not the primary guard.
/// Inert [`Session`] backing the sessionless Home / Launchpad tab
/// (`Tab::is_empty == true`).
///
/// Retains both ends of an idle `latest_channel` so its receiver never reports
/// closed, spawns zero OS processes or threads, and keeps `Tab::session`
/// non-optional across the controller.
struct HomePlaceholderSession {
    _tx: LatestSender<StagedArc<GridSnapshot>>,
    surface: Surface,
    cancellation: SessionCancelHandle,
}

impl HomePlaceholderSession {
    fn new() -> Self {
        let (tx, rx) = latest_channel::<StagedArc<GridSnapshot>>();
        Self {
            _tx: tx,
            surface: Surface::TerminalGrid(rx),
            cancellation: SessionCancelHandle::new(|| {}),
        }
    }
}

impl Session for HomePlaceholderSession {
    fn surface(&self) -> &Surface {
        &self.surface
    }

    fn rdp_resize_ready(&self) -> bool {
        false
    }

    fn take_rdp_resize_ready_event(&self) -> bool {
        false
    }

    fn status(&self) -> SessionStatus {
        SessionStatus::Disconnected
    }

    fn shutdown(&self) {
        self.cancellation.cancel();
    }

    fn cancel_handle(&self) -> &SessionCancelHandle {
        &self.cancellation
    }

    fn try_admit(&self, _command: SessionCommand) -> AdmissionResult {
        AdmissionResult::Closed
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
                    outcome: TerminalSearchOutcome::NotTerminal,
                }
            }
            TerminalSearchOperation::Cancel { search_id } => TerminalSearchReply::Rejected {
                search_id,
                outcome: TerminalSearchOutcome::NotTerminal,
            },
        };
        let _ = reply.send(response);
    }

    fn request_terminal_buffer_export(&self, reply: Sender<TerminalBufferExportReply>) {
        let _ = reply.send(TerminalBufferExportReply::NotTerminal);
    }
}

fn wire_tab_duplicate(ctx: &Ctx) {
    ctx.ui.on_tab_duplicate({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        let hk_pending = ctx.hk_pending.clone();
        let kbd_pending = ctx.kbd_pending.clone();
        let cert_pending = ctx.cert_pending.clone();
        let secrets = ctx.secrets.clone();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = idx as usize;
            let target = {
                let st = state.borrow();
                st.tabs.get(idx).filter(|t| !t.is_empty).map(|t| {
                    let primary = t.primary_pane();
                    (primary.origin_connection_id, primary.is_remote)
                })
            };
            let Some((origin_connection_id, is_remote)) = target else {
                return;
            };
            match origin_connection_id {
                Some(conn_id) => {
                    let conn = {
                        let st = state.borrow();
                        st.conn_tree
                            .connections()
                            .iter()
                            .find(|c| c.id == conn_id)
                            .cloned()
                    };
                    if let Some(conn) = conn {
                        sessions::launch_saved_connection(
                            &state,
                            &tab_model,
                            &ui,
                            &weak,
                            &hk_pending,
                            &kbd_pending,
                            &cert_pending,
                            &secrets,
                            &conn,
                        );
                    }
                }
                None if !is_remote => open_local_tab(&state, &tab_model, &ui),
                None => {}
            }
        }
    });
}

fn wire_surface_resized(ctx: &Ctx) {
    {
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        let debounce = ctx.resize_debounce.clone();
        ctx.ui.on_surface_resized(move |w, h| {
            if let Some(ui) = weak.upgrade() {
                let pad = ui.global::<crate::Theme>().get_terminal_padding();
                let inset = 2.0 * pad;
                let mut st = state.borrow_mut();
                st.scale = ui.window().scale_factor();
                st.terminal_padding = pad;
                st.surface_w = w;
                st.surface_h = h;
                st.session_area_w = if w > 0.0 { w + inset } else { 0.0 };
                st.session_area_h = if h > 0.0 { h + inset } else { 0.0 };
                tracing::debug!("resize event  {w:.0}x{h:.0} logical (debouncing)");
                st.wake_if_live();
            }
            let state = state.clone();
            let weak = weak.clone();
            debounce.start(TimerMode::SingleShot, RESIZE_DEBOUNCE, move || {
                if let Some(ui) = weak.upgrade() {
                    apply_settled_resize(&state, &ui);
                }
            });
        });
    }
    {
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        let debounce = ctx.resize_debounce.clone();
        ctx.ui.on_rdp_surface_resized(move |w, h| {
            if let Some(ui) = weak.upgrade() {
                let pad = ui.global::<crate::Theme>().get_terminal_padding();
                let inset = 2.0 * pad;
                let mut st = state.borrow_mut();
                st.scale = ui.window().scale_factor();
                st.terminal_padding = pad;
                st.session_area_w = w;
                st.session_area_h = h;
                st.surface_w = if w > 0.0 { (w - inset).max(1.0) } else { 0.0 };
                st.surface_h = if h > 0.0 { (h - inset).max(1.0) } else { 0.0 };
                tracing::debug!("rdp resize event  {w:.0}x{h:.0} logical (debouncing)");
                st.wake_if_live();
            }
            let state = state.clone();
            let weak = weak.clone();
            debounce.start(TimerMode::SingleShot, RESIZE_DEBOUNCE, move || {
                if let Some(ui) = weak.upgrade() {
                    apply_settled_resize(&state, &ui);
                }
            });
        });
    }
}

fn wire_split_area_resized(ctx: &Ctx) {
    let state = ctx.state.clone();
    let weak = ctx.ui.as_weak();
    let debounce = ctx.resize_debounce.clone();
    ctx.ui.on_split_area_resized(move |w, h| {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        if let Some(ui) = weak.upgrade() {
            let pad = ui.global::<crate::Theme>().get_terminal_padding();
            let inset = 2.0 * pad;
            let mut st = state.borrow_mut();
            st.scale = ui.window().scale_factor();
            st.terminal_padding = pad;
            st.session_area_w = w;
            st.session_area_h = h;
            st.surface_w = (w - inset).max(1.0);
            st.surface_h = (h - inset).max(1.0);
            let active = st.active;
            for (idx, tab) in st.tabs.iter_mut().enumerate() {
                if idx != active && !tab.is_empty {
                    tab.needs_resize = true;
                }
            }
            tracing::debug!("split-area resize event  {w:.0}x{h:.0} logical (debouncing)");
            st.wake_if_live();
        }
        let state = state.clone();
        let weak = weak.clone();
        debounce.start(TimerMode::SingleShot, RESIZE_DEBOUNCE, move || {
            if let Some(ui) = weak.upgrade() {
                apply_settled_resize(&state, &ui);
            }
        });
    });
}

pub(super) fn lowest_free_number(used: &[u32]) -> u32 {
    let mut n = 1;
    while used.contains(&n) {
        n += 1;
    }
    n
}

pub(super) struct PushTabArgs {
    pub(super) session: Box<dyn Session>,
    pub(super) endpoint_id: Option<cm_core::SessionEndpointId>,
    pub(super) connect_info: Option<ConnectInfo>,
    pub(super) is_remote: bool,
    pub(super) title: String,
    pub(super) initial_status: &'static str,
    /// The stored connection id this tab was launched from, if any (
    /// see `Tab::origin_connection_id`).
    pub(super) origin_connection_id: Option<cm_core::ConnectionId>,
    /// See `Tab::is_empty`. `false` for every real connect path.
    pub(super) is_empty: bool,
    /// See `Tab::identity` ( #3). Whatever the caller is about to (or
    /// just did) pass to `ui.set_session_identity`.
    pub(super) identity: String,
    /// See `Tab::kind` ( #3). `"SSH"`/`"RDP"`, or empty for local shells.
    pub(super) kind: String,
    /// See `Tab::insecure_transport`. True only for plain Telnet.
    pub(super) insecure_transport: bool,
}

pub(super) fn tab_color_label(tab: &Tab, conn_tree: &crate::tree::ConnectionTree) -> i32 {
    if tab.is_empty {
        return 0;
    }
    let origin = tab
        .focused_pane()
        .map_or(tab.primary_pane().origin_connection_id, |p| {
            p.origin_connection_id
        });
    crate::tree::effective_connection_color_idx(origin, conn_tree.connections(), conn_tree.groups())
}

pub(super) fn push_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    args: PushTabArgs,
) {
    let PushTabArgs {
        session,
        endpoint_id,
        connect_info,
        is_remote,
        title,
        initial_status,
        origin_connection_id,
        is_empty,
        identity,
        kind,
        insecure_transport,
    } = args;
    let mut st = state.borrow_mut();
    let scale = st.scale;
    let renderer = TerminalRenderer::with_font_system(
        st.fonts.clone(),
        &st.font_family,
        st.font_size_px,
        scale,
        // pick dark/light from the live app theme at spawn time
        // instead of always hardcoding dark.
        util::terminal_theme_for(ui),
    );
    let size = if st.surface_w > 0.0 && st.surface_h > 0.0 {
        util::grid_for(&renderer, st.surface_w, st.surface_h, scale)
    } else {
        INITIAL_SIZE
    };
    let used: Vec<u32> = st.tabs.iter().map(|t| t.num).collect();
    let num = lowest_free_number(&used);
    let Some(endpoint_id) = endpoint_id.or_else(|| st.allocate_endpoint_id()) else {
        tracing::error!("session endpoint ID space exhausted");
        session.shutdown();
        return;
    };
    let is_rdp = matches!(session.surface(), Surface::Framebuffer(_));
    let (surface_w, surface_h) = st.single_pane_surface_dims(is_rdp);
    st.tabs.push(Tab {
        panes: vec![PaneState {
            endpoint_id,
            session,
            renderer,
            last: None,
            snapshot_gen: 0,
            cached_terminal_image: None,
            cached_terminal_key: None,
            cols: size.cols,
            rows: size.rows,
            scale,
            surface_w,
            surface_h,
            sel: PaneSelectionState::default(),
            last_frame: None,
            rdp_w: 0,
            rdp_h: 0,
            last_rdp_resize_px: None,
            connect_info,
            is_remote,
            origin_connection_id,
            identity,
            title: title.clone(),
            insecure_transport,
            kind: kind.clone(),
            connect_started: std::time::Instant::now(),
        }],
        pane_group: PaneGroup::single(),
        num,
        is_empty,
        custom_title: None,
        last_focused_pane: 0,
        broadcast_target: panes::BroadcastTarget::default(),
        broadcast_saved_groups: Vec::new(),
        search: super::search::SearchState::default(),
        needs_resize: false,
        zoomed_pane: None,
    });
    st.active = st.tabs.len() - 1;
    st.drop_overlay = panes::DropOverlayCache::default();
    let active = st.active;
    let effective_title = st.tabs[active].effective_title();
    let color_label = tab_color_label(&st.tabs[active], &st.conn_tree);
    if !is_empty {
        st.wake_redraw();
    }
    drop(st);

    tab_model.push(TabItem {
        title: SharedString::from(effective_title),
        id: num as i32,
        status: SharedString::from(initial_status),
        image: slint::Image::default(),
        pane_count: 1,
        // #3: mirrors this exact tab's own `is_empty` - the Home tab
        // (and only the Home tab) is pushed with `is_empty: true`.
        is_home: is_empty,
        // #1: see `TabItem::can_duplicate`'s doc comment.
        can_duplicate: !is_empty && (origin_connection_id.is_some() || !is_remote),
        move_targets: Default::default(),
        color_label,
    });
    ui.invoke_dismiss_settings_page();
    ui.set_active_tab(active as i32);
    ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
    ui.set_pane_layout(0);
    ui.set_active_pane(0);
    panes::rebuild_pane_cells(state);
    ui.set_pane_zoomed(false);
    ui.set_session_status(SharedString::from(initial_status));
    ui.set_connecting_kind(SharedString::from(kind));
    ui.set_session_insecure(insecure_transport);
    panes::refresh_pane_move_targets(state, tab_model, ui);
    panes::sync_broadcast_on_tab_transition(state, ui);
    // keep the "restore last session" snapshot current on every tab
    // open (write-through rather than a single on-exit hook - robust
    // against a crash/kill, matching how other UI prefs already persist
    // eagerly on change, e.g. `sidebar_collapsed`/`active_panel`).
    startup::persist_session_tabs(state);
}

/// Opens a plain local-shell tab (terminal visible immediately).
pub(super) fn open_local_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    let (size, ls) = {
        let st = state.borrow();
        (st.current_grid(), st.local_settings.clone())
    };
    spawn_local_tab(state, tab_model, ui, ls, size, None);
}

/// Opens the sessionless Home / Launchpad tab (`Tab::is_empty == true`) without
/// spawning any local shell, PTY, or pump threads. Used for the app's
/// empty-workspace slot (non-first-launch startup with nothing to restore) and
/// when closing the last real tab instead of quitting (see `close_tab`).
pub(super) fn open_empty_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    let session: Box<dyn Session> = Box::new(HomePlaceholderSession::new());
    push_tab(
        state,
        tab_model,
        ui,
        PushTabArgs {
            session,
            endpoint_id: None,
            connect_info: None,
            is_remote: false,
            title: "Home".to_string(),
            initial_status: "",
            origin_connection_id: None,
            is_empty: true,
            identity: "Home".to_string(),
            kind: String::new(),
            insecure_transport: false,
        },
    );
    ui.set_session_identity(SharedString::from("Home"));
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_rdp_active(false);
    ui.set_rdp_frame(slint::Image::default());
    ui.set_session_insecure(false);
    ui.set_launchpad_open(true);
    launchpad::refresh_recents(state, ui);
}

/// Focuses the existing Home tab when present, or inserts a pinned Home tab at
/// index 0 so `home-pinned` and `Ctrl+0` invariants always hold.
pub(super) fn open_or_focus_home_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    let existing = {
        let st = state.borrow();
        st.tabs.iter().position(|tab| tab.is_empty)
    };
    if let Some(idx) = existing {
        select_tab(state, ui, idx as i32);
        launchpad::refresh_recents(state, ui);
        return;
    }

    let session: Box<dyn Session> = Box::new(HomePlaceholderSession::new());
    let num = {
        let mut st = state.borrow_mut();
        let scale = st.scale;
        let renderer = TerminalRenderer::with_font_system(
            st.fonts.clone(),
            &st.font_family,
            st.font_size_px,
            scale,
            util::terminal_theme_for(ui),
        );
        let size = if st.surface_w > 0.0 && st.surface_h > 0.0 {
            util::grid_for(&renderer, st.surface_w, st.surface_h, scale)
        } else {
            INITIAL_SIZE
        };
        let used: Vec<u32> = st.tabs.iter().map(|t| t.num).collect();
        let num = lowest_free_number(&used);
        let Some(endpoint_id) = st.allocate_endpoint_id() else {
            tracing::error!("session endpoint ID space exhausted");
            session.shutdown();
            return;
        };
        let is_rdp = matches!(session.surface(), Surface::Framebuffer(_));
        let (surface_w, surface_h) = st.single_pane_surface_dims(is_rdp);
        let old_active = st.active;
        let old_last_active = st.last_active_tab;
        st.tabs.insert(
            0,
            Tab {
                panes: vec![PaneState {
                    endpoint_id,
                    session,
                    renderer,
                    last: None,
                    snapshot_gen: 0,
                    cached_terminal_image: None,
                    cached_terminal_key: None,
                    cols: size.cols,
                    rows: size.rows,
                    scale,
                    surface_w,
                    surface_h,
                    sel: PaneSelectionState::default(),
                    last_frame: None,
                    rdp_w: 0,
                    rdp_h: 0,
                    last_rdp_resize_px: None,
                    connect_info: None,
                    is_remote: false,
                    origin_connection_id: None,
                    identity: "Home".to_owned(),
                    title: "Home".to_owned(),
                    insecure_transport: false,
                    kind: String::new(),
                    connect_started: std::time::Instant::now(),
                }],
                pane_group: PaneGroup::single(),
                num,
                is_empty: true,
                custom_title: None,
                last_focused_pane: 0,
                broadcast_target: panes::BroadcastTarget::default(),
                broadcast_saved_groups: Vec::new(),
                search: super::search::SearchState::default(),
                needs_resize: false,
                zoomed_pane: None,
            },
        );
        // Clean up the outgoing active tab (now shifted right by 1, plus any
        // un-ticked `last_active_tab` shifted by 1) before landing on Home.
        for outgoing_idx in [old_active + 1, old_last_active + 1] {
            if let Some(tab) = st.tabs.get_mut(outgoing_idx) {
                for pane in tab.panes_iter_mut() {
                    pane.sel.clear();
                }
                if tab.search.is_open() {
                    let target = tab.search.target_pane();
                    if let Some((search, pane)) = tab.search_and_pane_mut(target) {
                        search.close(pane.session.as_ref());
                    }
                }
            }
        }
        st.bc_draft.clear();
        if ui.get_terminal_search_open() {
            ui.set_terminal_search_open(false);
        }
        st.active = 0;
        st.last_active_tab = 0;
        st.drop_overlay = panes::DropOverlayCache::default();
        num
    };

    tab_model.insert(
        0,
        TabItem {
            title: SharedString::from("Home"),
            id: num as i32,
            status: SharedString::from(""),
            image: slint::Image::default(),
            pane_count: 1,
            is_home: true,
            can_duplicate: false,
            move_targets: Default::default(),
            color_label: 0,
        },
    );
    ui.invoke_dismiss_settings_page();
    ui.set_active_tab(0);
    ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
    ui.set_pane_layout(0);
    ui.set_active_pane(0);
    panes::rebuild_pane_cells(state);
    ui.set_pane_zoomed(false);
    ui.set_session_status(SharedString::from(""));
    ui.set_session_identity(SharedString::from("Home"));
    ui.set_connecting_kind(SharedString::from(""));
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_rdp_active(false);
    ui.set_rdp_frame(slint::Image::default());
    ui.set_session_insecure(false);
    ui.set_launchpad_open(true);
    panes::refresh_pane_move_targets(state, tab_model, ui);
    panes::sync_broadcast_on_tab_transition(state, ui);
    launchpad::refresh_recents(state, ui);
    startup::persist_session_tabs(state);
}

/// opens a local-shell tab for the quick-connect dialog's
/// "Local" kind, using the settings typed directly into the dialog instead
/// of the app-wide `local_settings` default. Never persisted - mirrors how
/// quick-connect SSH/RDP auth is `Direct`-provenance, in-memory only.
pub(super) fn open_local_tab_quick(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    ls: LocalSettings,
    origin_connection_id: Option<cm_core::ConnectionId>,
) {
    let size = state.borrow().current_grid();
    spawn_local_tab(state, tab_model, ui, ls, size, origin_connection_id);
}

/// Shared tail of [`open_local_tab`] / [`open_local_tab_quick`]: spawn
/// the local shell and push its tab.
fn spawn_local_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    ls: LocalSettings,
    size: TerminalSize,
    origin_connection_id: Option<cm_core::ConnectionId>,
) {
    let provider = state.borrow().session_provider.clone();
    let options = cm_core::TerminalOptions {
        max_scrollback: state.borrow().scrollback_limit,
    };
    let session = match provider.spawn_local(&ls, size, options) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("failed to open terminal: {e}");
            return;
        }
    };
    let used: Vec<u32> = state.borrow().tabs.iter().map(|t| t.num).collect();
    let num = lowest_free_number(&used);
    let title = format!("shell {num}");
    let identity = title.clone();
    push_tab(
        state,
        tab_model,
        ui,
        PushTabArgs {
            session,
            endpoint_id: None,
            connect_info: None,
            is_remote: false,
            title,
            initial_status: "connected",
            origin_connection_id,
            is_empty: false,
            identity: identity.clone(),
            kind: String::new(),
            insecure_transport: false,
        },
    );
    ui.set_session_identity(SharedString::from(identity));
    ui.set_overlay_connecting(false);
    ui.set_overlay_error(false);
    ui.set_rdp_active(false);
    ui.set_rdp_frame(slint::Image::default());
    ui.set_session_insecure(false);
    ui.set_launchpad_open(false);
    defer_focus_active_session(ui);
}

pub(super) fn select_tab(state: &Rc<RefCell<State>>, ui: &AppWindow, idx: i32) {
    ui.invoke_dismiss_settings_page();
    let mut st = state.borrow_mut();
    let idx = idx.max(0) as usize;
    if idx >= st.tabs.len() {
        return;
    }
    let tab_changed = st.active != idx;
    st.drop_overlay = panes::DropOverlayCache::default();
    st.active = idx;
    ui.set_active_tab(idx as i32);
    ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
    let pane_layout = st.tabs[idx].pane_group.layout();
    ui.set_pane_layout(panes::layout_to_int(pane_layout));
    ui.set_active_pane(st.tabs[idx].pane_group.focused() as i32);
    let status = st.tabs[idx].primary_pane().session.status();
    let tab = &st.tabs[idx];
    let primary = tab.primary_pane();
    overlays::update_overlays_from_status(ui, tab, &status);
    // #3: re-push THIS tab's own cached identity/kind (PaneState::identity /
    // PaneState::kind) - these two are the only overlay-relevant properties
    // `update_overlays_from_status` doesn't already refresh from live status
    // (it derives `overlay_connecting`/`overlay_error`/`error_reason`/
    // `error_detail` fresh every call), so without this a switch to a tab
    // that's also Connecting/Failed kept showing whichever OTHER tab last
    // called `set_session_identity`/`set_connecting_kind` - the tab-content
    // bleed the user reported.
    ui.set_session_identity(SharedString::from(primary.identity.as_str()));
    ui.set_connecting_kind(SharedString::from(primary.kind.as_str()));
    ui.set_session_insecure(tab.has_insecure_transport());
    // Flash the overlay scrollbar when switching into a scrolled-back
    // viewport. Bump first so the split cells stamped inside `render_active`
    // carry the new `rev`; the single-pane `rev` prop is set after (values
    // first, then `rev`) so `TerminalScrollbar` evaluates against fresh values.
    if st.tabs[idx].needs_resize {
        let metrics = panes::split_pane_metrics(ui);
        let geom = st.viewport_geometry();
        reconcile_tab_resize(&mut st.tabs[idx], geom, metrics);
    }
    st.scroll_rev = st.scroll_rev.wrapping_add(1);
    sessions::render_active_structural(&mut st, ui);
    ui.set_term_scroll_rev(st.scroll_rev as i32);
    st.wake_if_live();
    panes::refresh_has_move_target_tabs(&st, ui);
    drop(st);
    if tab_changed {
        panes::sync_broadcast_on_tab_transition(state, ui);
    } else {
        panes::refresh_broadcast_label(state, ui);
    }
    startup::persist_session_tabs(state);
}

/// Moves one visual tab while keeping the controller vector, Slint model,
/// active tab, and tick-time active identity in lockstep.
fn move_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    from: usize,
    to: usize,
) {
    if from == to {
        return;
    }

    // Snapshot and validate every cross-model invariant before either owner
    // is mutated. A stale UI/controller seam is recoverable: log and ignore
    // the drag instead of crashing or leaving half the state reordered.
    let rows = (0..tab_model.row_count())
        .map(|idx| tab_model.row_data(idx))
        .collect::<Option<Vec<_>>>();
    let plan = {
        let st = state.borrow();
        let state_tabs = st
            .tabs
            .iter()
            .map(|tab| i32::try_from(tab.num).ok().map(|id| (id, tab.is_empty)))
            .collect::<Option<Vec<_>>>();
        match (state_tabs, rows.as_deref()) {
            (Some(state_tabs), Some(rows)) => {
                validated_move_plan(&state_tabs, rows, st.active, st.last_active_tab, from, to)
            }
            _ => None,
        }
    };
    let (Some(mut rows), Some(plan)) = (rows, plan) else {
        tracing::warn!(
            from,
            to,
            "tab reorder ignored because state/model invariants drifted"
        );
        return;
    };

    let row = rows.remove(from);
    rows.insert(to, row);
    {
        let mut st = state.borrow_mut();
        let tab = st.tabs.remove(from);
        st.tabs.insert(to, tab);
        st.active = plan.active;
        st.last_active_tab = plan.last_active;
    }
    tab_model.set_vec(rows);
    panes::refresh_pane_move_targets(state, tab_model, ui);
    select_tab(state, ui, plan.active as i32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MovePlan {
    active: usize,
    last_active: usize,
}

fn validated_move_plan(
    state_tabs: &[(i32, bool)],
    model_tabs: &[TabItem],
    active: usize,
    last_active: usize,
    from: usize,
    to: usize,
) -> Option<MovePlan> {
    let len = state_tabs.len();
    if len == 0
        || model_tabs.len() != len
        || from >= len
        || to >= len
        || active >= len
        || last_active >= len
        || state_tabs
            .iter()
            .zip(model_tabs)
            .any(|(&(id, home), row)| id != row.id || home != row.is_home)
    {
        return None;
    }

    let mut ids = state_tabs.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }

    let home_positions = state_tabs
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, home))| home.then_some(idx))
        .collect::<Vec<_>>();
    if home_positions.len() > 1
        || home_positions.first().is_some_and(|idx| *idx != 0)
        || (home_positions == [0] && (from == 0 || to == 0))
    {
        return None;
    }

    let remap = |index: usize| {
        if index == from {
            to
        } else if from < to && (from + 1..=to).contains(&index) {
            index - 1
        } else if to < from && (to..from).contains(&index) {
            index + 1
        } else {
            index
        }
    };
    Some(MovePlan {
        active: remap(active),
        last_active: remap(last_active),
    })
}

/// What to do with a tab's session when its tab is closed.
enum Disposition {
    /// Connected, disconnected, or already stopped; shut down synchronously.
    Shutdown,
    /// Still `Connecting`: hand teardown to a detached thread (see
    /// [`abort_connecting`]) instead of blocking the UI or parking it in the
    /// detached pool.
    AbortConnecting,
}

fn disposition(s: &dyn Session) -> Disposition {
    match s.status() {
        SessionStatus::Connecting => Disposition::AbortConnecting,
        SessionStatus::Connected
        | SessionStatus::Disconnected
        | SessionStatus::Exited(_)
        | SessionStatus::Failed(_)
        | SessionStatus::ResourceLimit => Disposition::Shutdown,
    }
}

/// Tear down a session that was still `Connecting` when its tab closed.
///
/// `Session::shutdown` joins the driver thread, but a `Connecting` SSH/RDP
/// driver may be blocked inside the TCP connect/handshake (a blackholed host
/// can hold it for the OS-level connect timeout - tens of seconds). Calling
/// `shutdown` straight from the UI callback would freeze the whole app for
/// that long. Move the join to a detached thread instead: the connect
/// attempt still tears down completely (no leaked driver thread/socket),
/// just not on the UI's clock.
fn abort_connecting(session: Box<dyn Session>) {
    let _ = thread::Builder::new()
        .name("abort-connecting".to_owned())
        .spawn(move || session.shutdown());
}

pub(super) fn close_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    idx: usize,
) {
    let mut st = state.borrow_mut();
    if idx >= st.tabs.len() {
        return;
    }
    st.drop_overlay = panes::DropOverlayCache::default();
    let prev_active = st.active;
    let prev_active_num = st.tabs.get(prev_active).map(|tab| tab.num);
    let closing_endpoints: Vec<_> = st.tabs[idx]
        .panes_iter()
        .map(|pane| pane.endpoint_id)
        .collect();
    for endpoint in closing_endpoints {
        sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
    }
    let tab = st.tabs.remove(idx);
    let retired_pane_frames = tab
        .panes_iter()
        .filter_map(|pane| pane.last_frame.clone())
        .collect::<Vec<_>>();
    // Closing a tab terminates every session in it. Keeping a session alive
    // is an explicit action handled by the separate Detach command. A session
    // still `Connecting` is torn down off the UI thread because its driver
    // may be inside a blocking connect/handshake (see `abort_connecting`).
    for pane in tab.into_panes() {
        match disposition(pane.session.as_ref()) {
            Disposition::Shutdown => pane.session.shutdown(),
            Disposition::AbortConnecting => abort_connecting(pane.session),
        }
    }
    tab_model.remove(idx);

    // Update detached count so the palette can show "Reattach" actions.
    ui.set_detached_count(st.detached.len() as i32);

    if st.tabs.is_empty() {
        drop(st);
        // closing the last real tab lands on the Launchpad
        // home tab ("explicitly emptied") instead of quitting the app -
        // `open_empty_tab` persists its own snapshot (empty tab list).
        open_empty_tab(state, tab_model, ui);
        panes::rebuild_pane_cells(state);
        ui.invoke_cancel_active_drags();
        drop(retired_pane_frames);
        return;
    }
    if st.active >= idx && st.active > 0 {
        st.active -= 1;
    }
    if st.active >= st.tabs.len() {
        st.active = st.tabs.len() - 1;
    }
    let active = st.active;
    let active_changed = st.tabs.get(active).map(|tab| tab.num) != prev_active_num;
    if !active_changed && st.last_active_tab == prev_active {
        st.last_active_tab = active;
    }
    ui.set_active_tab(active as i32);
    ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
    // Reset pane layout when switching to a single-pane tab.
    let pane_layout = st.tabs[active].pane_group.layout();
    ui.set_pane_layout(panes::layout_to_int(pane_layout));
    ui.set_active_pane(st.tabs[active].pane_group.focused() as i32);
    let status = st.tabs[active].primary_pane().session.status();
    overlays::update_overlays_from_status(ui, &st.tabs[active], &status);
    let primary = st.tabs[active].primary_pane();
    ui.set_session_identity(SharedString::from(primary.identity.as_str()));
    ui.set_connecting_kind(SharedString::from(primary.kind.as_str()));
    if st.tabs[active].needs_resize {
        let metrics = panes::split_pane_metrics(ui);
        let geom = st.viewport_geometry();
        reconcile_tab_resize(&mut st.tabs[active], geom, metrics);
    }
    ui.set_session_insecure(st.tabs[active].has_insecure_transport());
    sessions::render_active_structural(&mut st, ui);
    st.wake_if_live();
    panes::refresh_pane_move_targets_for_state(&st, tab_model, ui);
    drop(st);
    ui.invoke_cancel_active_drags();
    drop(retired_pane_frames);
    if active_changed {
        panes::sync_broadcast_on_tab_transition(state, ui);
    } else {
        panes::refresh_broadcast_label(state, ui);
    }
    startup::persist_session_tabs(state);
}

/// Unconditionally close every non-Home tab whose stable `Tab::num` appears in
/// `tab_nums`, updating UI state and session persistence once for the whole batch.
pub(super) fn close_tabs_by_num(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    tab_nums: &[u32],
) {
    if tab_nums.is_empty() {
        return;
    }
    let mut st = state.borrow_mut();
    let indices: Vec<usize> = st
        .tabs
        .iter()
        .enumerate()
        .filter(|(_, tab)| !tab.is_empty && tab_nums.contains(&tab.num))
        .map(|(idx, _)| idx)
        .collect();
    if indices.is_empty() {
        return;
    }
    st.drop_overlay = panes::DropOverlayCache::default();
    let prev_active_num = st.tabs.get(st.active).map(|tab| tab.num);
    let prev_last_active_num = st.tabs.get(st.last_active_tab).map(|tab| tab.num);
    let mut retired_pane_frames = Vec::new();
    for &idx in indices.iter().rev() {
        let closing_endpoints: Vec<_> = st.tabs[idx]
            .panes_iter()
            .map(|pane| pane.endpoint_id)
            .collect();
        for endpoint in closing_endpoints {
            sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
        }
        let tab = st.tabs.remove(idx);
        retired_pane_frames.extend(tab.panes_iter().filter_map(|pane| pane.last_frame.clone()));
        for pane in tab.into_panes() {
            match disposition(pane.session.as_ref()) {
                Disposition::Shutdown => pane.session.shutdown(),
                Disposition::AbortConnecting => abort_connecting(pane.session),
            }
        }
        tab_model.remove(idx);
    }

    ui.set_detached_count(st.detached.len() as i32);

    if st.tabs.is_empty() {
        st.last_active_tab = 0;
        st.bc_draft.clear();
        ui.set_terminal_search_open(false);
        drop(st);
        open_empty_tab(state, tab_model, ui);
        panes::rebuild_pane_cells(state);
        ui.invoke_cancel_active_drags();
        drop(retired_pane_frames);
        return;
    }

    let surviving_idx =
        prev_active_num.and_then(|num| st.tabs.iter().position(|tab| tab.num == num));
    let mut active_transition = false;
    if let Some(surviving_idx) = surviving_idx {
        st.active = surviving_idx;
        if let Some(last_idx) =
            prev_last_active_num.and_then(|num| st.tabs.iter().position(|tab| tab.num == num))
        {
            st.last_active_tab = last_idx;
        } else {
            // An un-ticked outgoing tab (`prev_last_active_num`) was closed;
            // flush cross-tab state it would have cleared on the next tick.
            active_transition = true;
            st.bc_draft.clear();
            if ui.get_terminal_search_open() {
                ui.set_terminal_search_open(false);
            }
            for pane in st.tabs[surviving_idx].panes_iter_mut() {
                pane.sel.clear();
            }
            st.last_active_tab = surviving_idx;
        }
    } else {
        active_transition = true;
        if st.active >= st.tabs.len() {
            st.active = st.tabs.len() - 1;
        }
        let active = st.active;
        if let Some(old_idx) =
            prev_last_active_num.and_then(|num| st.tabs.iter().position(|tab| tab.num == num))
        {
            for pane in st.tabs[old_idx].panes_iter_mut() {
                pane.sel.clear();
            }
            if st.tabs[old_idx].search.is_open() {
                let target = st.tabs[old_idx].search.target_pane();
                if let Some((search, pane)) = st.tabs[old_idx].search_and_pane_mut(target) {
                    search.close(pane.session.as_ref());
                }
            }
        }
        for pane in st.tabs[active].panes_iter_mut() {
            pane.sel.clear();
        }
        st.bc_draft.clear();
        if ui.get_terminal_search_open() {
            ui.set_terminal_search_open(false);
        }
        st.last_active_tab = active;
    }
    let active = st.active;
    ui.set_active_tab(active as i32);
    ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
    let pane_layout = st.tabs[active].pane_group.layout();
    ui.set_pane_layout(panes::layout_to_int(pane_layout));
    ui.set_active_pane(st.tabs[active].pane_group.focused() as i32);
    let status = st.tabs[active].primary_pane().session.status();
    overlays::update_overlays_from_status(ui, &st.tabs[active], &status);
    let primary = st.tabs[active].primary_pane();
    ui.set_session_identity(SharedString::from(primary.identity.as_str()));
    ui.set_connecting_kind(SharedString::from(primary.kind.as_str()));
    if st.tabs[active].needs_resize {
        let metrics = panes::split_pane_metrics(ui);
        let geom = st.viewport_geometry();
        reconcile_tab_resize(&mut st.tabs[active], geom, metrics);
    }
    ui.set_session_insecure(st.tabs[active].has_insecure_transport());
    sessions::render_active_structural(&mut st, ui);
    st.wake_if_live();
    panes::refresh_pane_move_targets_for_state(&st, tab_model, ui);
    drop(st);
    ui.invoke_cancel_active_drags();
    drop(retired_pane_frames);
    if active_transition {
        panes::sync_broadcast_on_tab_transition(state, ui);
    } else {
        panes::refresh_broadcast_label(state, ui);
    }
    startup::persist_session_tabs(state);
}

pub(super) fn resize_pane_settled(
    pane: &mut PaneState,
    w: f32,
    h: f32,
    scale: f32,
    font_size_px: f32,
) {
    if (pane.scale - scale).abs() > f32::EPSILON {
        pane.renderer.set_scale(font_size_px, scale);
        pane.scale = scale;
        pane.cached_terminal_key = None;
    }
    match pane.session.surface() {
        Surface::TerminalGrid(_) => {
            let size = util::grid_for(&pane.renderer, w, h, scale);
            if size.cols != pane.cols || size.rows != pane.rows {
                admit_session_resize_cells(pane.session.as_ref(), size.cols, size.rows);
                pane.cols = size.cols;
                pane.rows = size.rows;
                tracing::debug!(
                    "resize commit -> {}x{} cells (settled)",
                    size.cols,
                    size.rows
                );
            }
        }
        Surface::Framebuffer(_) => {
            let pw = (w * scale).round().max(1.0) as u32;
            let ph = (h * scale).round().max(1.0) as u32;
            if pane.last_rdp_resize_px != Some((pw, ph))
                && matches!(
                    admit_session_resize_pixels(pane.session.as_ref(), pw, ph),
                    AdmissionResult::Accepted { .. }
                )
            {
                pane.last_rdp_resize_px = Some((pw, ph));
            }
        }
    }
}

/// Restore a tab's sole surviving pane to the full unsplit session area
/// (inner terminal dimensions for terminals, unpadded session area for RDP)
/// after collapsing from a split back to a single pane (2→1 transition).
pub(super) fn restore_single_pane_surface_size(st: &mut State, tab_idx: usize) {
    let (scale, font_size_px) = (st.scale, st.font_size_px);
    let is_rdp = match st.tabs.get(tab_idx) {
        Some(tab) if !tab.is_empty && tab.pane_group.count() == 1 => {
            matches!(
                tab.primary_pane().session.surface(),
                Surface::Framebuffer(_)
            )
        }
        _ => return,
    };
    let (w, h) = st.single_pane_surface_dims(is_rdp);
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let Some(tab) = st.tabs.get_mut(tab_idx) else {
        return;
    };
    let primary = tab.primary_pane_mut();
    primary.surface_w = w;
    primary.surface_h = h;
    resize_pane_settled(primary, w, h, scale, font_size_px);
}

pub(super) fn reconcile_tab_resize(
    tab: &mut Tab,
    geom: ViewportGeometry,
    metrics: panes::SplitPaneMetrics,
) {
    if tab.is_empty {
        tab.needs_resize = false;
        return;
    }
    tab.needs_resize = false;
    if tab.pane_group.count() <= 1 {
        let pane = tab.primary_pane_mut();
        let (w, h) = match pane.session.surface() {
            Surface::Framebuffer(_) => (geom.area_w, geom.area_h),
            Surface::TerminalGrid(_) => (geom.term_w, geom.term_h),
        };
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        pane.surface_w = w;
        pane.surface_h = h;
        resize_pane_settled(pane, w, h, geom.scale, geom.font_size_px);
    } else if geom.area_w > 0.0 && geom.area_h > 0.0 {
        // Recompute every visible split pane's content rect from the full split
        // area `(area_w, area_h)`. `effective_pane_rects` omits hidden siblings while a
        // pane is zoomed so they never receive resizes until restore (when
        // `settle_tab_pane_sizes` catches them up using updated `State` geometry),
        // while background split tabs switched into after a window/sidebar/broadcast-bar
        // resize immediately settle to fresh dims. Terminal panes subtract
        // `2 * Theme.terminal-padding`; RDP panes keep the full `pane-content` rect.
        for rect in panes::effective_pane_rects(tab) {
            let (content_w, content_h) = panes::split_pane_rect_dims(
                rect,
                geom.area_w,
                geom.area_h,
                metrics.chrome_height,
                metrics.gutter,
            );
            let Some(pane) = tab.pane_mut(rect.pane) else {
                continue;
            };
            let (pane_w, pane_h) = match pane.session.surface() {
                Surface::TerminalGrid(_) => {
                    panes::inset_terminal_dims(content_w, content_h, metrics.terminal_padding)
                }
                Surface::Framebuffer(_) => (content_w, content_h),
            };
            if (pane.surface_w - pane_w).abs() > 0.5
                || (pane.surface_h - pane_h).abs() > 0.5
                || (pane.scale - geom.scale).abs() > f32::EPSILON
            {
                pane.surface_w = pane_w;
                pane.surface_h = pane_h;
                pane.cached_terminal_key = None;
            }
            resize_pane_settled(
                pane,
                pane.surface_w,
                pane.surface_h,
                geom.scale,
                geom.font_size_px,
            );
        }
    } else {
        let zoomed_pane = tab.zoomed_pane;
        for (pane_id, pane) in tab.panes.iter_mut().enumerate() {
            // While a pane is zoomed, hidden sibling panes skip resize until
            // restore so we never flood hidden sessions on window resize.
            if zoomed_pane.is_some_and(|z| z != pane_id) {
                continue;
            }
            if (pane.scale - geom.scale).abs() > f32::EPSILON {
                pane.renderer.set_scale(geom.font_size_px, geom.scale);
                pane.scale = geom.scale;
            }
            if pane.surface_w <= 0.0 || pane.surface_h <= 0.0 {
                continue;
            }
            let (pw, ph) = (pane.surface_w, pane.surface_h);
            resize_pane_settled(pane, pw, ph, geom.scale, geom.font_size_px);
        }
    }
}

pub(super) fn apply_settled_resize(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let metrics = panes::split_pane_metrics(ui);
    let mut st = state.borrow_mut();
    let geom = st.viewport_geometry();
    let has_split_tab = st.tabs.iter().any(|tab| tab.pane_group.count() > 1);
    if (geom.term_w <= 0.0 || geom.term_h <= 0.0)
        && (geom.area_w <= 0.0 || geom.area_h <= 0.0)
        && !has_split_tab
    {
        return;
    }
    let active = st.active;
    for (idx, tab) in st.tabs.iter_mut().enumerate() {
        if tab.is_empty {
            continue;
        }
        if idx != active {
            tab.needs_resize = true;
            continue;
        }
        reconcile_tab_resize(tab, geom, metrics);
    }
    sessions::render_active(&mut st, ui);
    st.wake_if_live();
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_session::ExitStatus;

    /// A session whose `status` is fixed at construction, for exercising
    /// [`disposition`] against every [`SessionStatus`] variant without a real
    /// transport.
    struct FakeSession {
        status: SessionStatus,
        surface: Surface,
        cancellation: cm_core::SessionCancelHandle,
    }

    impl FakeSession {
        fn with_status(status: SessionStatus) -> Self {
            let (_tx, rx) = cm_core::latest::latest_channel::<
                cm_core::StagedArc<cm_core::terminal::GridSnapshot>,
            >();
            Self {
                status,
                surface: Surface::TerminalGrid(rx),
                cancellation: cm_core::SessionCancelHandle::new(|| {}),
            }
        }
    }

    impl Session for FakeSession {
        fn cancel_handle(&self) -> &cm_core::SessionCancelHandle {
            &self.cancellation
        }
        fn surface(&self) -> &Surface {
            &self.surface
        }
        fn rdp_resize_ready(&self) -> bool {
            false
        }
        fn take_rdp_resize_ready_event(&self) -> bool {
            false
        }
        fn status(&self) -> SessionStatus {
            self.status.clone()
        }
        fn shutdown(&self) {}
        fn try_admit(&self, _command: cm_core::SessionCommand) -> cm_core::AdmissionResult {
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        }
        fn search_terminal(
            &self,
            operation: cm_core::TerminalSearchOperation,
            reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
        ) {
            let _ =
                reply.send(operation.rejection_reply(cm_core::TerminalSearchOutcome::NotTerminal));
        }
        fn request_terminal_buffer_export(
            &self,
            reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
        ) {
            let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
        }
    }

    #[test]
    fn lowest_free_number_reuses_gaps() {
        assert_eq!(lowest_free_number(&[]), 1);
        assert_eq!(lowest_free_number(&[1, 2, 3]), 4);
        assert_eq!(lowest_free_number(&[1, 3]), 2);
        assert_eq!(lowest_free_number(&[3, 1]), 2);
        assert_eq!(lowest_free_number(&[2, 3]), 1);
    }

    fn row(id: i32, home: bool) -> TabItem {
        TabItem {
            id,
            is_home: home,
            ..Default::default()
        }
    }

    #[test]
    fn move_plan_remaps_active_indices_without_identity_lookups() {
        let state = [(1, false), (2, false), (3, false)];
        let model = [row(1, false), row(2, false), row(3, false)];
        assert_eq!(
            validated_move_plan(&state, &model, 1, 2, 0, 2),
            Some(MovePlan {
                active: 0,
                last_active: 1,
            })
        );
    }

    #[test]
    fn move_plan_rejects_drift_and_home_displacement() {
        let state = [(1, true), (2, false), (3, false)];
        let model = [row(1, true), row(2, false), row(3, false)];
        assert!(validated_move_plan(&state, &model, 0, 0, 0, 2).is_none());
        assert!(validated_move_plan(&state, &model, 0, 0, 2, 0).is_none());

        let drifted_ids = [row(1, true), row(9, false), row(3, false)];
        assert!(validated_move_plan(&state, &drifted_ids, 0, 0, 1, 2).is_none());
        let duplicate_state = [(1, false), (1, false), (3, false)];
        let duplicate_model = [row(1, false), row(1, false), row(3, false)];
        assert!(validated_move_plan(&duplicate_state, &duplicate_model, 0, 0, 1, 2).is_none());
        assert!(validated_move_plan(&state, &model, 3, 0, 1, 2).is_none());
    }

    /// (fixes): a `Connecting` session must abort, never detach
    /// - this is the crux of the Cancel/close-during-Connecting fix.
    #[test]
    fn disposition_aborts_connecting_instead_of_detaching() {
        let s = FakeSession::with_status(SessionStatus::Connecting);
        assert!(matches!(disposition(&s), Disposition::AbortConnecting));
    }

    #[test]
    fn disposition_shuts_down_connected_and_disconnected() {
        let connected = FakeSession::with_status(SessionStatus::Connected);
        assert!(matches!(disposition(&connected), Disposition::Shutdown));
        let disconnected = FakeSession::with_status(SessionStatus::Disconnected);
        assert!(matches!(disposition(&disconnected), Disposition::Shutdown));
    }

    #[test]
    fn disposition_shuts_down_exited_and_failed() {
        let exited = FakeSession::with_status(SessionStatus::Exited(ExitStatus {
            success: true,
            code: 0,
        }));
        assert!(matches!(disposition(&exited), Disposition::Shutdown));
        let failed = FakeSession::with_status(SessionStatus::Failed("boom".to_owned()));
        assert!(matches!(disposition(&failed), Disposition::Shutdown));
        let resource_limited = FakeSession::with_status(SessionStatus::ResourceLimit);
        assert!(matches!(
            disposition(&resource_limited),
            Disposition::Shutdown
        ));
    }

    #[test]
    fn normalize_custom_tab_title_trims_clamps_64_chars_and_clears_empty() {
        assert_eq!(normalize_custom_tab_title(""), None);
        assert_eq!(normalize_custom_tab_title("   \t\n  "), None);
        assert_eq!(
            normalize_custom_tab_title("  Prod Core  "),
            Some("Prod Core".to_owned())
        );
        let overlong = "é".repeat(80);
        let clamped = normalize_custom_tab_title(&overlong).expect("non-empty");
        assert_eq!(clamped.chars().count(), MAX_CUSTOM_TAB_TITLE_LEN);
    }
}
