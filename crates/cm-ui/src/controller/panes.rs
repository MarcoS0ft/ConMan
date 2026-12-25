//! Split-pane management: split/close/broadcast/detach/focus/resize, and
//! reattaching a previously-detached session.
//!
//! N-way recursive split tree (`cm_session::PaneGroup`, up to `MAX_PANES`).
//! All panes in a tab live uniformly in `Tab::panes: Vec<PaneState>`, indexed
//! directly by `PaneGroup` leaf id (`0..count`, never empty). `PaneGroup` keeps
//! ids dense on every split/close (see `cm_session::pane`'s module docs), so
//! `Vec::push`/`Vec::remove` on `Tab::panes` always lines up with the tree's
//! id bookkeeping without a separate remap pass.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

use cm_core::LocalSettings;
use cm_core::terminal::TerminalSize;
use cm_session::{FocusDir, PaneGroup, PaneLayout, SessionInput, SessionStatus, Side, Surface};
use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, TimerMode, VecModel};

use crate::pane_drag as drag_drop;
pub(super) use crate::pane_split::{
    FocusedPaneFacts, SplitDecision, SplitPickerReason, classify_split_action,
    keyboard_resize_target,
};
use crate::selection::PaneSelectionState;
use crate::terminal_renderer::{TerminalFontSystem, TerminalRenderer};
use crate::{AppWindow, TabItem, ToastEntry};

use super::HkQueue;
use super::*;

pub(super) fn wire_panes(ctx: &Ctx) {
    ctx.ui.set_pane_split_available(true);
    ctx.ui.set_pane_move_available(true);
    ctx.ui.set_pane_detach_available(true);
    ctx.ui.set_pane_broadcast_available(true);
    ctx.ui.set_max_panes(cm_session::MAX_PANES as i32);
    ctx.ui.set_min_split_ratio(cm_session::MIN_SPLIT_RATIO);
    ctx.ui.set_max_split_ratio(cm_session::MAX_SPLIT_RATIO);
    wire_toggle_broadcast(ctx);
    wire_split_pane(ctx);
    wire_split_pane_h(ctx);
    wire_split_pane_v(ctx);
    wire_split_pane_h_with(ctx);
    wire_split_pane_v_with(ctx);
    wire_equalize_panes(ctx);
    wire_toggle_pane_zoom(ctx);
    wire_restore_pane_zoom(ctx);
    wire_swap_with_next_pane(ctx);
    wire_tab_move_into_split(ctx);
    wire_pane_move_to_new_tab(ctx);
    wire_open_move_pane_to_tab(ctx);
    wire_close_pane(ctx);
    wire_detach_session(ctx);
    wire_pane_disconnect(ctx);
    wire_pane_focused(ctx);
    wire_pane_resized(ctx);
    wire_pane_divider_moved(ctx);
    wire_pane_scroll(ctx);
    wire_pane_rdp_scroll(ctx);
    wire_broadcast_target(ctx);
    wire_tab_dock_drag(ctx);
    wire_pane_chrome_drag(ctx);
    wire_tree_session_drag(ctx);
}

// broadcast targeting

/// Which of a tab's panes receive input while broadcast (`Ctrl⇧B`) is active.
///
/// Scoped to the active tab, same as broadcast always has been — extending
/// broadcast across tabs is a separate, larger behavior change not asked for
/// here (see the API contract).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) enum BroadcastTarget {
    /// Every pane currently in the tab's `PaneGroup` — the earlier "always
    /// all panes" behavior, and the default.
    #[default]
    Visible,
    /// An explicit set of pane ids. `name` is `Some(..)` when this selection
    /// was saved as a "named group" from the targeting menu (session-only —
    /// see `Tab::broadcast_saved_groups`); `None` for an ad hoc custom pick
    /// that was applied but not saved.
    Custom {
        name: Option<String>,
        panes: BTreeSet<usize>,
    },
}

impl BroadcastTarget {
    /// Resolve to the concrete pane ids that should receive input, given the
    /// tab's *current* pane count. A `Custom` set referencing a pane id that
    /// no longer exists (closed since the target was picked) is silently
    /// dropped — broadcast never sends to a stale/absent pane, and never
    /// panics on out-of-range indices.
    pub(super) fn resolve(&self, pane_count: usize) -> BTreeSet<usize> {
        match self {
            BroadcastTarget::Visible => (0..pane_count).collect(),
            BroadcastTarget::Custom { panes, .. } => {
                panes.iter().copied().filter(|&p| p < pane_count).collect()
            }
        }
    }

    /// Human-readable label for the "never silent" status/broadcast-bar
    /// indicator (GUI_DESIGN principle — see the API contract).
    pub(super) fn label(&self, pane_count: usize) -> String {
        match self {
            BroadcastTarget::Visible => "all panes".to_string(),
            BroadcastTarget::Custom {
                name: Some(name), ..
            } => format!("group: {name}"),
            BroadcastTarget::Custom { name: None, panes } => {
                let n = panes.iter().filter(|&&p| p < pane_count).count();
                format!("{n} of {pane_count} panes")
            }
        }
    }
}

/// Remap a dense pane-id set after removing `removed_id`: drops `removed_id`
/// and shifts every surviving pane id `p > removed_id` down to `p - 1` in
/// lockstep with `PaneGroup`'s dense renumbering.
pub(super) fn remap_pane_set_after_removal(panes: &mut BTreeSet<usize>, removed_id: usize) {
    *panes = panes
        .iter()
        .copied()
        .filter_map(|p| {
            if p == removed_id {
                None
            } else if p > removed_id {
                Some(p - 1)
            } else {
                Some(p)
            }
        })
        .collect();
}

/// Whether a single pane can actually accept terminal broadcast input.
///
/// RDP panes (`Surface::Framebuffer`, `kind == "RDP"`, or `ConnectInfo::Rdp`)
/// reject terminal `SessionInput::Key`/`Paste` commands, and dead panes
/// (`Disconnected`, `Exited`, `Failed`, `ResourceLimit`) can no longer accept
/// input. Sharing this predicate inside [`resolve_broadcast_recipients`] keeps
/// `broadcast_fan_out` and `PaneCell.receives_broadcast` strictly identical
/// with zero unsupported-input log spam.
pub(super) fn pane_can_receive_broadcast(pane: &PaneState) -> bool {
    matches!(pane.session.surface(), Surface::TerminalGrid(_))
        && !pane.kind.eq_ignore_ascii_case("RDP")
        && !matches!(pane.connect_info, Some(ConnectInfo::Rdp(_)))
        && matches!(
            pane.session.status(),
            SessionStatus::Connecting | SessionStatus::Connected
        )
}

/// Resolve the exact set of pane ids in `tab` that receive broadcast input
/// when `broadcast_active` is `true` (or an empty set when `false`).
///
/// Single source of truth shared by [`broadcast_fan_out`] and
/// `PaneCell.receives_broadcast` so the visual marking on split panes can
/// never disagree with actual input fan-out.
pub(super) fn resolve_broadcast_recipients(tab: &Tab, broadcast_active: bool) -> BTreeSet<usize> {
    if !broadcast_active {
        return BTreeSet::new();
    }
    tab.broadcast_target
        .resolve(tab.pane_group.count())
        .into_iter()
        .filter(|&id| tab.pane(id).is_some_and(pane_can_receive_broadcast))
        .collect()
}

/// Fan `evs` out to exactly the panes selected by `tab.broadcast_target`
/// (— targeted, not always "all panes"). Extracted from
/// `wire_key_input`'s broadcast branch (`sessions.rs`) so the targeting
/// behavior is unit-testable without a live `AppWindow`/Slint event loop —
/// see the `broadcast_targets_only_selected_panes` test below.
pub(super) fn broadcast_fan_out(tab: &Tab, evs: &[SessionInput]) {
    for id in resolve_broadcast_recipients(tab, true) {
        if let Some(pane) = tab.pane(id) {
            for ev in evs {
                admit_session_input(pane.session.as_ref(), ev.clone());
            }
        }
    }
}

/// Recompute `broadcast-target-label` for the active tab and push it to the
/// UI. Called after anything that can change the label's meaning: a pane
/// split/close (pane count changed), a tab switch, broadcast being toggled
/// on, or the target itself being changed via the targeting menu.
pub(super) fn refresh_broadcast_label(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let st = state.borrow();
    refresh_broadcast_label_from(&st, ui);
}

pub(super) fn refresh_broadcast_label_from(st: &State, ui: &AppWindow) {
    let label = st
        .tabs
        .get(st.active)
        .map(|t| t.broadcast_target.label(t.pane_group.count()))
        .unwrap_or_else(|| "all panes".to_string());
    ui.set_broadcast_target_label(SharedString::from(label));
}

/// Dismiss any open broadcast-target popover, clear any in-progress `bc_draft`
/// pane selection from the outgoing tab, refresh the popover's models if it was
/// open, and sync `broadcast-target-label` for the newly active tab.
pub(super) fn sync_broadcast_on_tab_transition(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    {
        state.borrow_mut().bc_draft.clear();
    }
    refresh_broadcast_label(state, ui);
    if ui.get_broadcast_target_open() {
        ui.set_broadcast_target_open(false);
        refresh_broadcast_menu_models_for_state(&state.borrow());
    }
}

/// Same broadcast-target popover cleanup for call sites that already hold a
/// live `&mut State` borrow (e.g. `sessions::tick` detecting a tab switch).
pub(super) fn dismiss_broadcast_target_for_state(st: &mut State, ui: &AppWindow) {
    st.bc_draft.clear();
    refresh_broadcast_label_from(st, ui);
    if ui.get_broadcast_target_open() {
        ui.set_broadcast_target_open(false);
        refresh_broadcast_menu_models_for_state(st);
    }
}

pub(super) fn refresh_broadcast_menu_models_for_state(st: &State) {
    let Some(tab) = st.tabs.get(st.active) else {
        st.bc_check_model.set_vec(Vec::new());
        st.bc_group_model.set_vec(Vec::new());
        return;
    };
    let checks: Vec<bool> = (0..tab.pane_group.count())
        .map(|id| st.bc_draft.contains(&id))
        .collect();
    st.bc_check_model.set_vec(checks);
    let names: Vec<SharedString> = tab
        .broadcast_saved_groups
        .iter()
        .map(|(name, _)| SharedString::from(name.as_str()))
        .collect();
    st.bc_group_model.set_vec(names);
}

/// Update `PaneCell.receives_broadcast` in place via `set_row_data` (never
/// `set_vec`) for the active split tab so live `PaneSlot` elements and
/// keyboard focus survive broadcast toggles and target changes.
pub(super) fn sync_pane_broadcast_marks(state: &Rc<RefCell<State>>) {
    let update = {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(st.active) else {
            return;
        };
        if tab.pane_group.count() <= 1 {
            return;
        }
        let recipients = resolve_broadcast_recipients(tab, st.broadcast_active);
        (st.pane_model.clone(), recipients)
    };
    apply_pane_broadcast_marks(&update.0, &update.1);
}

fn apply_pane_broadcast_marks(
    pane_model: &Rc<VecModel<crate::PaneCell>>,
    recipients: &BTreeSet<usize>,
) {
    for row in 0..pane_model.row_count() {
        let Some(mut cell) = pane_model.row_data(row) else {
            continue;
        };
        let next = usize::try_from(cell.pane)
            .ok()
            .is_some_and(|id| recipients.contains(&id));
        if cell.receives_broadcast != next {
            cell.receives_broadcast = next;
            pane_model.set_row_data(row, cell);
        }
    }
}

/// Set the window-level `broadcast-active` flag, keep `State::broadcast_active`
/// in sync, and update `PaneCell.receives_broadcast` in place via
/// `set_row_data` without rebuilding `pane_model`.
pub(super) fn set_broadcast_active(state: &Rc<RefCell<State>>, ui: &AppWindow, active: bool) {
    {
        state.borrow_mut().broadcast_active = active;
    }
    sync_pane_broadcast_marks(state);
    ui.set_broadcast_active(active);
}

pub(super) fn toggle_broadcast(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let now_on = !ui.get_broadcast_active();
    if now_on {
        // Spec P14.7 Item 4: hidden panes receiving broadcast input is
        // dangerous; restore layout first while leaving broadcast recipients
        // unchanged.
        restore_zoom_active_tab(state, ui);
    }
    set_broadcast_active(state, ui, now_on);
    if now_on {
        refresh_broadcast_label(state, ui);
    }
}

fn wire_toggle_broadcast(ctx: &Ctx) {
    ctx.ui.on_toggle_broadcast({
        let weak = ctx.ui.as_weak();
        let state = ctx.state.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                toggle_broadcast(&state, &ui);
            }
        }
    });
}

fn wire_broadcast_target(ctx: &Ctx) {
    ctx.ui.on_open_broadcast_target({
        let ctx = BroadcastCtx::from(ctx);
        move || {
            {
                let mut st = ctx.state.borrow_mut();
                let active = st.active;
                let selected = st
                    .tabs
                    .get(active)
                    .and_then(|tab| match &tab.broadcast_target {
                        BroadcastTarget::Custom { panes, .. } => Some(panes.clone()),
                        BroadcastTarget::Visible => None,
                    });
                st.bc_draft.clear();
                if let Some(panes) = selected {
                    st.bc_draft.extend(panes);
                }
            }
            ctx.refresh_menu_models();
            if let Some(ui) = ctx.weak.upgrade() {
                ui.set_broadcast_group_name_draft(SharedString::default());
                ui.set_broadcast_target_open(true);
            }
        }
    });

    ctx.ui.on_close_broadcast_target({
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_broadcast_target_open(false);
            }
        }
    });

    ctx.ui.on_select_broadcast_visible({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            {
                let mut st = state.borrow_mut();
                let active = st.active;
                if let Some(tab) = st.tabs.get_mut(active) {
                    tab.broadcast_target = BroadcastTarget::Visible;
                }
            }
            if let Some(ui) = weak.upgrade() {
                sync_pane_broadcast_marks(&state);
                refresh_broadcast_label(&state, &ui);
                ui.set_broadcast_target_open(false);
            }
        }
    });

    ctx.ui.on_toggle_broadcast_pane_check({
        let ctx = BroadcastCtx::from(ctx);
        move |pane_id| {
            {
                let mut st = ctx.state.borrow_mut();
                let id = pane_id as usize;
                if !st.bc_draft.remove(&id) {
                    st.bc_draft.insert(id);
                }
            }
            ctx.refresh_menu_models();
        }
    });

    ctx.ui.on_apply_broadcast_custom({
        let ctx = BroadcastCtx::from(ctx);
        move || {
            let Some(ui) = ctx.weak.upgrade() else { return };
            if !ui.get_broadcast_target_open() {
                return;
            }
            {
                let mut st = ctx.state.borrow_mut();
                let panes = st.bc_draft.clone();
                let active = st.active;
                if let Some(tab) = st.tabs.get_mut(active) {
                    tab.broadcast_target = BroadcastTarget::Custom { name: None, panes };
                }
            }
            sync_pane_broadcast_marks(&ctx.state);
            refresh_broadcast_label(&ctx.state, &ui);
            ui.set_broadcast_target_open(false);
        }
    });

    ctx.ui.on_save_broadcast_group({
        let ctx = BroadcastCtx::from(ctx);
        move || {
            let Some(ui) = ctx.weak.upgrade() else { return };
            if !ui.get_broadcast_target_open() {
                return;
            }
            let name = ui.get_broadcast_group_name_draft().trim().to_string();
            if name.is_empty() {
                return;
            }
            {
                let mut st = ctx.state.borrow_mut();
                let panes = st.bc_draft.clone();
                let active = st.active;
                if let Some(tab) = st.tabs.get_mut(active) {
                    tab.broadcast_saved_groups
                        .push((name.clone(), panes.clone()));
                    tab.broadcast_target = BroadcastTarget::Custom {
                        name: Some(name),
                        panes,
                    };
                }
            }
            sync_pane_broadcast_marks(&ctx.state);
            refresh_broadcast_label(&ctx.state, &ui);
            ui.set_broadcast_group_name_draft(SharedString::default());
            ui.set_broadcast_target_open(false);
        }
    });

    ctx.ui.on_select_broadcast_group({
        let ctx = BroadcastCtx::from(ctx);
        move |idx| {
            {
                let mut st = ctx.state.borrow_mut();
                let active = st.active;
                if let Some(tab) = st.tabs.get_mut(active)
                    && let Some((name, panes)) =
                        tab.broadcast_saved_groups.get(idx as usize).cloned()
                {
                    tab.broadcast_target = BroadcastTarget::Custom {
                        name: Some(name),
                        panes,
                    };
                }
            }
            if let Some(ui) = ctx.weak.upgrade() {
                sync_pane_broadcast_marks(&ctx.state);
                refresh_broadcast_label(&ctx.state, &ui);
                ui.set_broadcast_target_open(false);
            }
        }
    });
}

/// Just the handles the broadcast-targeting-menu callbacks need, cloned out
/// of `Ctx` once per `wire_broadcast_target` closure (mirrors how the other
/// `wire_*` functions in this module pull individual `Rc`/`Arc` clones out of
/// `ctx` before moving into a callback).
struct BroadcastCtx {
    state: Rc<RefCell<State>>,
    weak: slint::Weak<AppWindow>,
}

impl From<&Ctx> for BroadcastCtx {
    fn from(ctx: &Ctx) -> Self {
        Self {
            state: ctx.state.clone(),
            weak: ctx.ui.as_weak(),
        }
    }
}

impl BroadcastCtx {
    fn refresh_menu_models(&self) {
        let st = self.state.borrow();
        refresh_broadcast_menu_models_for_state(&st);
    }
}

// N-way pane repeater model (`app.slint`'s `pane-cells`)

/// Rebuild the `pane-cells` model for the active tab from scratch: geometry
/// (via `PaneGroup::rects`) plus each pane's current frame image and surface
/// kind. Only meaningful — and only expensive — when the active tab has more
/// than one pane; single-pane tabs (the common case) clear the model and
/// keep using the original `root.frame`/`rdp-active`/`rdp-frame` path
/// untouched, so this feature is zero-cost when unsplit.
///
/// Convenience wrapper around [`rebuild_pane_cells_for_state`] for call
/// sites (split/close/reattach) that don't already hold a `State` borrow.
pub(super) fn rebuild_pane_cells(state: &Rc<RefCell<State>>) {
    let mut st = state.borrow_mut();
    rebuild_pane_cells_for_state(&mut st);
}

/// Same as [`rebuild_pane_cells`], for call sites (`render_active_structural`,
/// structural split/close/tab-switch transitions) that already hold a live
/// `&mut State` borrow and would otherwise double-borrow the `RefCell` by going
/// through the `Rc` wrapper.
pub(super) fn effective_pane_rects(tab: &Tab) -> Vec<cm_session::PaneRect> {
    if let Some(zoomed) = tab.zoomed_pane
        && tab.pane_group.count() > 1
        && zoomed < tab.pane_group.count()
    {
        return vec![cm_session::PaneRect {
            pane: zoomed,
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
        }];
    }
    tab.pane_group.rects()
}

/// Refresh `TabItem.color_label` for every open tab and `PaneCell.color_label`
/// for the active split tab in place via `set_row_data` (never `set_vec`, so
/// live `PaneSlot`s and focus survive). Drops the `RefCell<State>` borrow before
/// writing to Slint models to guarantee zero re-entrancy.
pub(super) fn refresh_live_colors(state: &Rc<RefCell<State>>) {
    let (tab_model, tab_updates, pane_model, pane_updates) = {
        let st = state.borrow();
        let tab_model = st.tab_model.clone();
        let pane_model = st.pane_model.clone();
        let mut tab_updates = Vec::new();
        for (idx, tab) in st.tabs.iter().enumerate() {
            let color = tabs::tab_color_label(tab, &st.conn_tree);
            if let Some(row) = tab_model.row_data(idx)
                && row.color_label != color
            {
                tab_updates.push((idx, color));
            }
        }
        let mut pane_updates = Vec::new();
        if let Some(tab) = st.tabs.get(st.active)
            && tab.pane_group.count() > 1
        {
            for row in 0..pane_model.row_count() {
                if let Some(cell) = pane_model.row_data(row) {
                    let color = crate::tree::effective_connection_color_idx(
                        tab.pane(cell.pane as usize)
                            .and_then(|p| p.origin_connection_id),
                        st.conn_tree.connections(),
                        st.conn_tree.groups(),
                    );
                    if cell.color_label != color {
                        pane_updates.push((row, color));
                    }
                }
            }
        }
        (tab_model, tab_updates, pane_model, pane_updates)
    };
    for (idx, color) in tab_updates {
        if let Some(mut row) = tab_model.row_data(idx) {
            row.color_label = color;
            tab_model.set_row_data(idx, row);
        }
    }
    for (row, color) in pane_updates {
        if let Some(mut cell) = pane_model.row_data(row) {
            cell.color_label = color;
            pane_model.set_row_data(row, cell);
        }
    }
}

pub(super) fn rebuild_pane_cells_for_state(st: &mut State) {
    let active = st.active;
    let broadcast_active = st.broadcast_active;
    let pane_model = st.pane_model.clone();
    let divider_model = st.pane_divider_model.clone();
    let scroll_rev = st.scroll_rev;
    let connections = st.conn_tree.connections();
    let groups = st.conn_tree.groups();
    let Some(tab) = st.tabs.get_mut(active) else {
        pane_model.set_vec(Vec::new());
        divider_model.set_vec(Vec::new());
        return;
    };
    if tab.pane_group.count() <= 1 {
        pane_model.set_vec(Vec::new());
        divider_model.set_vec(Vec::new());
        return;
    }
    divider_model.set_vec(build_pane_divider_rows(tab));
    pane_model.set_vec(build_pane_cells(
        tab,
        scroll_rev,
        broadcast_active,
        connections,
        groups,
    ));
}

/// Update live `pane-cells` rows in place via `set_row_data` without tearing
/// down `PaneSlot` instances. Falls back to [`rebuild_pane_cells_for_state`]
/// only when split topology or normalized rect geometry no longer matches the
/// live model.
///
/// When `dirty_panes` is `Some(set)`, only rows whose `rect.pane` is in `set`
/// are rebuilt and updated; untouched sibling panes keep their live `PaneSlot`
/// hover/drag/focus state and cached terminal `Image`.
pub(super) fn sync_pane_cells_in_place_for_state(
    st: &mut State,
    dirty_panes: Option<&BTreeSet<usize>>,
) {
    let active = st.active;
    let broadcast_active = st.broadcast_active;
    let pane_model = st.pane_model.clone();
    let divider_model = st.pane_divider_model.clone();
    let fallback_scroll_rev = st.scroll_rev as i32;
    let Some(tab) = st.tabs.get_mut(active) else {
        if pane_model.row_count() > 0 {
            pane_model.set_vec(Vec::new());
        }
        if divider_model.row_count() > 0 {
            divider_model.set_vec(Vec::new());
        }
        return;
    };
    if tab.pane_group.count() <= 1 {
        if pane_model.row_count() > 0 {
            pane_model.set_vec(Vec::new());
        }
        if divider_model.row_count() > 0 {
            divider_model.set_vec(Vec::new());
        }
        return;
    }
    let rects = effective_pane_rects(tab);
    let geometry_matches = pane_model.row_count() == rects.len()
        && rects.iter().enumerate().all(|(row, rect)| {
            pane_model.row_data(row).is_some_and(|cell| {
                cell.pane == rect.pane as i32
                    && cell.x == rect.x
                    && cell.y == rect.y
                    && cell.w == rect.w
                    && cell.h == rect.h
            })
        });
    if !geometry_matches {
        rebuild_pane_cells_for_state(st);
        return;
    }
    let focused_pane = tab.pane_group.focused();
    let recipients = resolve_broadcast_recipients(tab, broadcast_active);
    let connections = st.conn_tree.connections();
    let groups = st.conn_tree.groups();
    for (row, rect) in rects.into_iter().enumerate() {
        if dirty_panes.is_some_and(|dirty| !dirty.contains(&rect.pane)) {
            continue;
        }
        let cell_scroll_rev = pane_model
            .row_data(row)
            .map_or(fallback_scroll_rev, |cell| cell.scroll_rev);
        let receives_broadcast = recipients.contains(&rect.pane);
        let color_label = crate::tree::effective_connection_color_idx(
            tab.pane(rect.pane).and_then(|p| p.origin_connection_id),
            connections,
            groups,
        );
        let updated = build_pane_cell(
            tab,
            rect,
            focused_pane,
            cell_scroll_rev,
            receives_broadcast,
            color_label,
        );
        pane_model.set_row_data(row, updated);
    }
}

fn pane_kind_tag(kind: &str, is_remote: bool) -> &str {
    if !kind.is_empty() {
        kind
    } else if !is_remote {
        "LOCAL"
    } else {
        ""
    }
}

fn render_pane_terminal_image(tab: &mut Tab, pane_id: usize, focused: bool) -> Option<Image> {
    let (snap, target) = {
        let pane = tab.pane(pane_id)?;
        if !matches!(pane.session.surface(), Surface::TerminalGrid(_)) {
            return None;
        }
        (pane.last.clone()?, pane.target_px())
    };
    sessions::render_pane_frame(tab, pane_id, &snap, target, focused)
}

/// Re-render both the outgoing and incoming focused terminal panes in place
/// (via `set_row_data`, never `set_vec`) so the outgoing pane's block cursor
/// flips to a hollow outline (`▯`) and the incoming pane's flips to solid (`█`)
/// without tearing down live `PaneSlot` focus.
pub(super) fn refresh_pane_frames_for_focus_change(
    state: &Rc<RefCell<State>>,
    old_focused: usize,
    new_focused: usize,
) {
    let update = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let pane_model = st.pane_model.clone();
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.pane_group.count() <= 1 {
            return;
        }
        let zoomed_pane = tab.zoomed_pane;
        let mut frames = Vec::with_capacity(2);
        if old_focused != new_focused
            && zoomed_pane.is_none_or(|z| z == old_focused)
            && let Some(img) = render_pane_terminal_image(tab, old_focused, false)
        {
            frames.push((old_focused as i32, img));
        }
        if zoomed_pane.is_none_or(|z| z == new_focused)
            && let Some(img) = render_pane_terminal_image(tab, new_focused, true)
        {
            frames.push((new_focused as i32, img));
        }
        st.scroll_rev = st.scroll_rev.wrapping_add(1);
        (pane_model, frames, st.scroll_rev as i32)
    };

    let (pane_model, frames, scroll_rev) = update;
    let new_pane_i32 = new_focused as i32;
    for row in 0..pane_model.row_count() {
        let Some(mut cell) = pane_model.row_data(row) else {
            continue;
        };
        let mut changed = false;
        if let Some((_, frame)) = frames.iter().find(|(id, _)| *id == cell.pane) {
            cell.frame = frame.clone();
            changed = true;
        }
        if cell.pane == new_pane_i32 {
            cell.scroll_rev = scroll_rev;
            changed = true;
        }
        if changed {
            pane_model.set_row_data(row, cell);
        }
    }
    // Focused pane may belong to a different saved connection; keep the tab
    // strip's effective colour stripe synchronized with the focused pane.
    refresh_live_colors(state);
}

fn build_pane_cell(
    tab: &mut Tab,
    rect: cm_session::PaneRect,
    focused_pane: usize,
    scroll_rev: i32,
    receives_broadcast: bool,
    color_label: i32,
) -> crate::PaneCell {
    let pane_focused = rect.pane == focused_pane;
    let render_plan = tab
        .pane_mut(rect.pane)
        .map(|pane| match pane.session.surface() {
            Surface::TerminalGrid(_) => {
                (false, pane.last.clone(), pane.target_px(), Image::default())
            }
            Surface::Framebuffer(_) => (
                true,
                None,
                None,
                pane.last_frame
                    .as_mut()
                    .map(PresentedRdpFrame::ensure_image)
                    .unwrap_or_default(),
            ),
        });
    let (frame, is_rdp) = match render_plan {
        Some((false, Some(snap), target, _)) => (
            sessions::render_pane_frame(tab, rect.pane, &snap, target, pane_focused)
                .unwrap_or_default(),
            false,
        ),
        Some((false, None, _, _)) => (Image::default(), false),
        Some((true, _, _, img)) => (img, true),
        None => (Image::default(), false),
    };
    // Latest scrollback viewport for this pane's overlay scrollbar
    // (`None` before the first snapshot / for RDP panes → zeros hide it).
    let (scrollback_len, scroll_offset, view_rows) = tab
        .pane(rect.pane)
        .and_then(|pane| pane.last.as_deref())
        .map_or((0, 0, 0), |snap| {
            (
                snap.scrollback_len as i32,
                snap.scroll_offset as i32,
                snap.size.rows as i32,
            )
        });
    let cursor = sessions::cursor_to_ui(
        tab.pane(rect.pane)
            .and_then(|pane| pane.session.rdp_cursor()),
    );
    let (title, kind, status) = match tab.pane(rect.pane) {
        Some(pane) => {
            let title = if !pane.title.is_empty() {
                pane.title.as_str()
            } else if !pane.identity.is_empty() {
                pane.identity.as_str()
            } else {
                "Local shell"
            };
            (
                title,
                pane_kind_tag(&pane.kind, pane.is_remote),
                super::session_status_dot(&pane.session.status()),
            )
        }
        None => ("", "", "disconnected"),
    };
    crate::PaneCell {
        pane: rect.pane as i32,
        session_id: String::new().into(),
        session_generation: String::new().into(),
        title: title.into(),
        kind: kind.into(),
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        frame,
        is_rdp,
        status: status.into(),
        cursor,
        scrollback_len,
        scroll_offset,
        view_rows,
        scroll_rev,
        receives_broadcast,
        color_label,
    }
}

fn build_pane_cells(
    tab: &mut Tab,
    scroll_rev: u64,
    broadcast_active: bool,
    connections: &[cm_core::Connection],
    groups: &[cm_core::Group],
) -> Vec<crate::PaneCell> {
    let rects = effective_pane_rects(tab);
    let focused_pane = tab.pane_group.focused();
    let recipients = resolve_broadcast_recipients(tab, broadcast_active);
    let scroll_rev = scroll_rev as i32;
    let mut out = Vec::with_capacity(rects.len());
    for rect in rects {
        let receives_broadcast = recipients.contains(&rect.pane);
        let color_label = crate::tree::effective_connection_color_idx(
            tab.pane(rect.pane).and_then(|p| p.origin_connection_id),
            connections,
            groups,
        );
        out.push(build_pane_cell(
            tab,
            rect,
            focused_pane,
            scroll_rev,
            receives_broadcast,
            color_label,
        ));
    }
    out
}

fn wire_split_pane(ctx: &Ctx) {
    ctx.ui.on_split_pane({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                do_split_auto(&state, &tab_model, &ui);
            }
        }
    });
}

fn wire_split_pane_h(ctx: &Ctx) {
    ctx.ui.on_split_pane_h({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                do_split(&state, &tab_model, &ui, PaneLayout::HSplit);
            }
        }
    });
}

fn wire_split_pane_v(ctx: &Ctx) {
    ctx.ui.on_split_pane_v({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                do_split(&state, &tab_model, &ui, PaneLayout::VSplit);
            }
        }
    });
}

fn wire_split_pane_h_with(ctx: &Ctx) {
    ctx.ui.on_split_pane_h_with({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                palette::open_split_picker(
                    &state,
                    &ui,
                    PaneLayout::HSplit,
                    SplitPickerReason::Explicit,
                );
            }
        }
    });
}

fn wire_split_pane_v_with(ctx: &Ctx) {
    ctx.ui.on_split_pane_v_with({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                palette::open_split_picker(
                    &state,
                    &ui,
                    PaneLayout::VSplit,
                    SplitPickerReason::Explicit,
                );
            }
        }
    });
}

fn wire_tab_move_into_split(ctx: &Ctx) {
    ctx.ui.on_tab_move_into_split({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |src_tab_id, dst_tab_id, layout_int| {
            let Some(ui) = weak.upgrade() else { return };
            let layout = match layout_int {
                1 => PaneLayout::HSplit,
                2 => PaneLayout::VSplit,
                _ => return,
            };
            let resolved = {
                let st = state.borrow();
                let src_idx = st
                    .tabs
                    .iter()
                    .position(|t| i32::try_from(t.num).ok() == Some(src_tab_id));
                let dst_idx = st
                    .tabs
                    .iter()
                    .position(|t| i32::try_from(t.num).ok() == Some(dst_tab_id));
                match (src_idx, dst_idx) {
                    (Some(s), Some(d)) => Some((s, d, st.tabs[d].pane_group.focused())),
                    _ => None,
                }
            };
            if let Some((src_idx, dst_idx, dst_pane)) = resolved {
                move_pane_to_tab(
                    &state,
                    &tab_model,
                    &ui,
                    src_idx,
                    0,
                    dst_idx,
                    dst_pane,
                    layout,
                    Side::After,
                );
            }
        }
    });
}

fn wire_pane_move_to_new_tab(ctx: &Ctx) {
    ctx.ui.on_pane_move_to_new_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |pane_id| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane_id) = usize::try_from(pane_id) else {
                return;
            };
            let active = state.borrow().active;
            move_pane_to_new_tab(&state, &tab_model, &ui, active, pane_id);
        }
    });
}

fn wire_open_move_pane_to_tab(ctx: &Ctx) {
    ctx.ui.on_open_move_pane_to_tab({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |pane_id| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(pane_id) = usize::try_from(pane_id) else {
                return;
            };
            let active = state.borrow().active;
            palette::open_move_pane_picker(&state, &tab_model, &ui, active, pane_id);
        }
    });
}

/// The active tab's currently-focused pane id - every "close/detach
/// whatever I'm looking at" caller of the now-generalized [`do_close_pane`]
/// (the keyboard shortcuts here, the command palette, `wire_key_input`'s own
/// shortcut handling in `sessions.rs`) passes this explicitly, preserving
/// their exact prior behavior.
pub(super) fn focused_pane_id(state: &Rc<RefCell<State>>) -> Option<usize> {
    let st = state.borrow();
    let active = st.active;
    st.tabs.get(active).map(|t| t.pane_group.focused())
}

fn wire_close_pane(ctx: &Ctx) {
    ctx.ui.on_close_pane({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(pane_id) = focused_pane_id(&state) else {
                return;
            };
            close::request_pane_close(&state, &tab_model, &ui, pane_id);
        }
    });
}

fn wire_detach_session(ctx: &Ctx) {
    ctx.ui.on_detach_session({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(pane_id) = focused_pane_id(&state) else {
                return;
            };
            do_close_pane(&state, &tab_model, &ui, pane_id, true);
        }
    });
}

/// #2: per-pane disconnect inside a split - the corner affordance on
/// each `PaneSlot` (or a future context menu) targets a SPECIFIC pane id,
/// never "whichever pane is focused" (unlike the two callbacks above).
/// Always a plain disconnect (`detach: false`), matching the "close ==
/// disconnect == collapse split" naming this whole lane's other items
/// use for a session teardown that isn't kept running in the background.
fn wire_pane_disconnect(ctx: &Ctx) {
    ctx.ui.on_pane_disconnect({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |pane_id| {
            let Some(ui) = weak.upgrade() else { return };
            close::request_pane_close(&state, &tab_model, &ui, pane_id as usize);
        }
    });
}

fn wire_pane_focused(ctx: &Ctx) {
    ctx.ui.on_pane_focused({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |pane_idx| {
            let Some(ui) = weak.upgrade() else { return };
            let unzoom_first = {
                let st = state.borrow();
                usize::try_from(pane_idx).ok().is_some_and(|requested| {
                    st.tabs.get(st.active).is_some_and(|tab| {
                        requested < tab.pane_group.count()
                            && tab.zoomed_pane.is_some_and(|z| z != requested)
                    })
                })
            };
            if unzoom_first {
                restore_zoom_active_tab(&state, &ui);
            }
            let focus_transition = {
                let mut st = state.borrow_mut();
                let active = st.active;
                let old_endpoint = st.tabs.get(active).and_then(|tab| {
                    let old_focused = tab.pane_group.focused();
                    let requested = usize::try_from(pane_idx).ok()?;
                    if requested == old_focused || requested >= tab.pane_group.count() {
                        return None;
                    }
                    tab.pane(old_focused).map(|pane| pane.endpoint_id)
                });
                if let Some(endpoint) = old_endpoint {
                    sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
                }
                let mut transition = None;
                if let Some(tab) = st.tabs.get_mut(active) {
                    let focused_before = tab.pane_group.focused();
                    tab.pane_group.set_focused(pane_idx as usize);
                    let focused_now = tab.pane_group.focused();
                    if focused_now != focused_before {
                        // PaneSlot reports focus before forwarding the same
                        // pointer press. Clear synchronously and acknowledge the
                        // new focus now, so the following press/drag can create a
                        // selection that tick_tab's defensive fallback preserves.
                        for pane in tab.panes_iter_mut() {
                            pane.sel.clear();
                        }
                        tab.last_focused_pane = focused_now;
                    }
                    if tab.pane_group.count() > 1 {
                        transition = Some((focused_before, focused_now));
                    }
                }
                if transition.is_some() {
                    st.wake_if_live();
                }
                transition
            };
            // This property update can synchronously trigger focus/resize
            // callbacks, so all RefCell state borrows must be released first.
            ui.set_active_pane(pane_idx);
            // Update the outgoing/incoming pane frames (hollow vs solid cursor)
            // and flash the newly focused pane's overlay scrollbar in place via
            // `set_row_data` — never `set_vec`, which destroys live PaneSlots.
            if let Some((old_focused, new_focused)) = focus_transition {
                refresh_pane_frames_for_focus_change(&state, old_focused, new_focused);
                if old_focused != new_focused {
                    startup::persist_session_tabs(&state);
                }
            }
        }
    });
}

fn wire_pane_resized(ctx: &Ctx) {
    ctx.ui.on_pane_resized({
        let state = ctx.state.clone();
        let debounce = ctx.resize_debounce.clone();
        let weak = ctx.ui.as_weak();
        move |pane_idx, w, h| {
            {
                let mut st = state.borrow_mut();
                if let Some(ui) = weak.upgrade() {
                    st.scale = ui.window().scale_factor();
                }
                let scale = st.scale;
                let active = st.active;
                // Update only the resized sub-pane's own `PaneState::{surface_w,
                // surface_h, scale}`. Global `State::{surface_w, surface_h}`
                // stays strictly the full session area, written only by
                // `tabs::wire_surface_resized` and `tabs::wire_split_area_resized`.
                if let Ok(pane_id) = usize::try_from(pane_idx)
                    && let Some(pane) = st
                        .tabs
                        .get_mut(active)
                        .and_then(|tab| tab.pane_mut(pane_id))
                {
                    pane.surface_w = w;
                    pane.surface_h = h;
                    pane.scale = scale;
                    st.wake_if_live();
                }
            }
            let state = state.clone();
            let weak2 = weak.clone();
            debounce.start(TimerMode::SingleShot, RESIZE_DEBOUNCE, move || {
                if let Some(ui) = weak2.upgrade() {
                    tabs::apply_settled_resize(&state, &ui);
                }
            });
        }
    });
}

fn build_pane_divider_rows(tab: &Tab) -> Vec<crate::PaneDivider> {
    if tab.pane_group.count() <= 1 || tab.zoomed_pane.is_some() {
        return Vec::new();
    }
    tab.pane_group
        .dividers()
        .into_iter()
        .map(|divider| crate::PaneDivider {
            split: divider.split as i32,
            is_vertical: divider.is_vertical,
            x: divider.x,
            y: divider.y,
            extent: divider.extent,
            axis_extent: divider.axis_extent,
            ratio: divider.ratio,
        })
        .collect()
}

/// Apply updated pane/divider geometry to `pane-cells` and `pane-dividers`
/// while dropping the `RefCell<State>` borrow before mutating Slint models
/// (so any synchronous Slint `changed width/height` -> `pane-resized` callback
/// never conflicts with an active borrow). Uses `set_row_data` in place when
/// topology and pane order are unchanged so live `PaneSlot` focus stays intact.
fn sync_pane_geometry_update(state: &Rc<RefCell<State>>, rerender_frames: bool) {
    enum ModelUpdate {
        Clear {
            pane_model: Rc<VecModel<crate::PaneCell>>,
            divider_model: Rc<VecModel<crate::PaneDivider>>,
        },
        InPlace {
            pane_model: Rc<VecModel<crate::PaneCell>>,
            divider_model: Rc<VecModel<crate::PaneDivider>>,
            cells: Vec<crate::PaneCell>,
            dividers: Vec<crate::PaneDivider>,
        },
        Rebuild {
            pane_model: Rc<VecModel<crate::PaneCell>>,
            divider_model: Rc<VecModel<crate::PaneDivider>>,
            cells: Vec<crate::PaneCell>,
            dividers: Vec<crate::PaneDivider>,
        },
    }

    let update = {
        let mut st = state.borrow_mut();
        let st = &mut *st;
        let active = st.active;
        let broadcast_active = st.broadcast_active;
        let pane_model = st.pane_model.clone();
        let divider_model = st.pane_divider_model.clone();
        let scroll_rev = st.scroll_rev;
        let connections = st.conn_tree.connections();
        let groups = st.conn_tree.groups();
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.pane_group.count() <= 1 {
            ModelUpdate::Clear {
                pane_model,
                divider_model,
            }
        } else {
            let rects = effective_pane_rects(tab);
            let dividers = build_pane_divider_rows(tab);
            let same_slots = pane_model.row_count() == rects.len()
                && rects.iter().enumerate().all(|(row, rect)| {
                    pane_model
                        .row_data(row)
                        .is_some_and(|cell| cell.pane == rect.pane as i32)
                });
            if same_slots {
                let focused_pane = tab.pane_group.focused();
                let recipients = resolve_broadcast_recipients(tab, broadcast_active);
                let mut cells = Vec::with_capacity(rects.len());
                for (row, rect) in rects.into_iter().enumerate() {
                    let receives_broadcast = recipients.contains(&rect.pane);
                    let color_label = crate::tree::effective_connection_color_idx(
                        tab.pane(rect.pane).and_then(|p| p.origin_connection_id),
                        connections,
                        groups,
                    );
                    if rerender_frames {
                        let cell_scroll_rev = pane_model
                            .row_data(row)
                            .map_or(scroll_rev as i32, |cell| cell.scroll_rev);
                        cells.push(build_pane_cell(
                            tab,
                            rect,
                            focused_pane,
                            cell_scroll_rev,
                            receives_broadcast,
                            color_label,
                        ));
                    } else if let Some(mut cell) = pane_model.row_data(row) {
                        cell.x = rect.x;
                        cell.y = rect.y;
                        cell.w = rect.w;
                        cell.h = rect.h;
                        cell.receives_broadcast = receives_broadcast;
                        cell.color_label = color_label;
                        cells.push(cell);
                    }
                }
                ModelUpdate::InPlace {
                    pane_model,
                    divider_model,
                    cells,
                    dividers,
                }
            } else {
                let cells =
                    build_pane_cells(tab, scroll_rev, broadcast_active, connections, groups);
                ModelUpdate::Rebuild {
                    pane_model,
                    divider_model,
                    cells,
                    dividers,
                }
            }
        }
    };

    match update {
        ModelUpdate::Clear {
            pane_model,
            divider_model,
        } => {
            if pane_model.row_count() > 0 {
                pane_model.set_vec(Vec::new());
            }
            if divider_model.row_count() > 0 {
                divider_model.set_vec(Vec::new());
            }
        }
        ModelUpdate::InPlace {
            pane_model,
            divider_model,
            cells,
            dividers,
        } => {
            if divider_model.row_count() == dividers.len() {
                for (row, divider) in dividers.into_iter().enumerate() {
                    divider_model.set_row_data(row, divider);
                }
            } else {
                divider_model.set_vec(dividers);
            }
            for (row, cell) in cells.into_iter().enumerate() {
                pane_model.set_row_data(row, cell);
            }
        }
        ModelUpdate::Rebuild {
            pane_model,
            divider_model,
            cells,
            dividers,
        } => {
            divider_model.set_vec(dividers);
            pane_model.set_vec(cells);
        }
    }
}

/// Fixed step (5% of the split's axis) used by keyboard pane resize
/// (`Ctrl+Shift+Alt+Arrows`).
fn wire_equalize_panes(ctx: &Ctx) {
    ctx.ui.on_equalize_panes({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                equalize_panes(&state, &ui);
            }
        }
    });
}

fn wire_toggle_pane_zoom(ctx: &Ctx) {
    ctx.ui.on_toggle_pane_zoom({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                toggle_zoom_active_tab(&state, &ui);
            }
        }
    });
}

fn wire_restore_pane_zoom(ctx: &Ctx) {
    ctx.ui.on_restore_pane_zoom({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                restore_zoom_active_tab(&state, &ui);
            }
        }
    });
}

fn wire_swap_with_next_pane(ctx: &Ctx) {
    ctx.ui.on_swap_with_next_pane({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                swap_focused_pane_next(&state, &ui);
            }
        }
    });
}

/// Toggle presentation-only zoom on the active multi-pane tab's focused pane.
///
/// The `PaneGroup` tree is never modified, so restoring returns the exact
/// previous layout. While zoomed, hidden sibling panes keep draining `Latest`
/// surface updates without rasterizing pixels until restore.
pub(super) fn toggle_zoom_active_tab(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let is_currently_zoomed = {
        let st = state.borrow();
        st.tabs
            .get(st.active)
            .is_some_and(|tab| tab.zoomed_pane.is_some())
    };
    if is_currently_zoomed {
        restore_zoom_active_tab(state, ui);
        return;
    }

    let can_zoom = {
        let st = state.borrow();
        st.tabs
            .get(st.active)
            .is_some_and(|tab| !tab.is_empty && tab.pane_group.count() > 1)
    };
    if !can_zoom {
        return;
    }

    // Prevent hidden panes from ever receiving unseen broadcast input while
    // leaving `Tab::broadcast_target` (recipients) untouched.
    if ui.get_broadcast_active() {
        set_broadcast_active(state, ui, false);
        let (toast_model, toast_next_id) = {
            let st = state.borrow();
            (st.io.toast_model.clone(), st.io.toast_next_id.clone())
        };
        push_toast_with_kind(
            &toast_model,
            &toast_next_id,
            "Broadcast turned off while pane is zoomed.".to_owned(),
            2,
        );
    }

    let metrics = split_pane_metrics(ui);
    let update = {
        let mut st = state.borrow_mut();
        let st = &mut *st;
        let active = st.active;
        let broadcast_active = st.broadcast_active;
        let geom = st.viewport_geometry();
        let pane_model = st.pane_model.clone();
        let divider_model = st.pane_divider_model.clone();
        let scroll_rev = st.scroll_rev;
        let connections = st.conn_tree.connections();
        let groups = st.conn_tree.groups();
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.is_empty || tab.pane_group.count() <= 1 {
            return;
        }
        let focused = tab.pane_group.focused();
        tab.zoomed_pane = Some(focused);
        settle_tab_pane_sizes(tab, geom, metrics);
        let cells = build_pane_cells(tab, scroll_rev, broadcast_active, connections, groups);
        st.drop_overlay = DropOverlayCache::default();
        st.wake_if_live();
        (pane_model, divider_model, cells)
    };

    let (pane_model, divider_model, cells) = update;
    // Flip `pane-zoomed` BEFORE shrinking `pane-cells` to 1 entry so
    // `split-surface-active` stays true continuously without unmounting
    // `pane-area`.
    ui.set_pane_zoomed(true);
    divider_model.set_vec(Vec::new());
    pane_model.set_vec(cells);
    tabs::defer_focus_active_session(ui);
}

/// Restore the active tab's split layout if zoomed, settling the previously
/// zoomed pane back to its split rect and catching up hidden sibling frames
/// once. Returns `true` if zoom was active and restored.
pub(super) fn restore_zoom_active_tab(state: &Rc<RefCell<State>>, ui: &AppWindow) -> bool {
    let metrics = split_pane_metrics(ui);
    let update = {
        let mut st = state.borrow_mut();
        let st = &mut *st;
        let active = st.active;
        let broadcast_active = st.broadcast_active;
        let geom = st.viewport_geometry();
        let pane_model = st.pane_model.clone();
        let divider_model = st.pane_divider_model.clone();
        let scroll_rev = st.scroll_rev;
        let connections = st.conn_tree.connections();
        let groups = st.conn_tree.groups();
        let Some(tab) = st.tabs.get_mut(active) else {
            return false;
        };
        if tab.zoomed_pane.take().is_none() {
            return false;
        }
        settle_tab_pane_sizes(tab, geom, metrics);
        let dividers = build_pane_divider_rows(tab);
        let cells = build_pane_cells(tab, scroll_rev, broadcast_active, connections, groups);
        st.drop_overlay = DropOverlayCache::default();
        st.wake_if_live();
        (pane_model, divider_model, cells, dividers)
    };

    let (pane_model, divider_model, cells, dividers) = update;
    // Restore all split cells BEFORE clearing `pane-zoomed` so
    // `split-surface-active` stays true continuously without flicker.
    divider_model.set_vec(dividers);
    pane_model.set_vec(cells);
    ui.set_pane_zoomed(false);
    tabs::defer_focus_active_session(ui);
    true
}

/// Swap the focused pane with the neighbour that `PaneGroup::focus_dir(dir)`
/// would pick, keeping focus, search, broadcast targets, and selections on
/// their same sessions and settling affected pane sizes once.
pub(super) fn swap_focused_pane_dir(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    dir: FocusDir,
) -> bool {
    restore_zoom_active_tab(state, ui);
    swap_focused_pane_with(state, ui, |group| {
        let focused = group.focused();
        let mut probe = group.clone();
        let neighbour = probe.focus_dir(dir);
        (neighbour != focused).then_some(neighbour)
    })
}

/// Swap the focused pane with the next pane id (`(focused + 1) % count`).
pub(super) fn swap_focused_pane_next(state: &Rc<RefCell<State>>, ui: &AppWindow) -> bool {
    restore_zoom_active_tab(state, ui);
    swap_focused_pane_with(state, ui, |group| {
        let count = group.count();
        (count > 1).then(|| (group.focused() + 1) % count)
    })
}

/// Swap two explicit panes (`source_pane`, `target_pane`) within the active
/// unzoomed multi-pane tab, keeping sessions, selections, scrollback,
/// broadcast membership, and focus (on the moved `source_pane`) intact with a
/// single settled resize pass.
pub(super) fn swap_panes_in_active_tab(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    source_pane: usize,
    target_pane: usize,
) -> bool {
    let metrics = split_pane_metrics(ui);
    let swapped = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let geom = st.viewport_geometry();
        let Some(tab) = st.tabs.get_mut(active) else {
            return false;
        };
        if tab.is_empty
            || tab.pane_group.count() <= 1
            || tab.zoomed_pane.is_some()
            || source_pane == target_pane
            || source_pane >= tab.pane_group.count()
            || target_pane >= tab.pane_group.count()
        {
            return false;
        }
        if !tab.pane_group.swap(source_pane, target_pane) {
            return false;
        }
        tab.pane_group.set_focused(source_pane);
        tab.last_focused_pane = source_pane;
        settle_tab_pane_sizes(tab, geom, metrics);
        st.wake_if_live();
        true
    };
    if swapped {
        ui.set_active_pane(source_pane as i32);
        sync_pane_geometry_update(state, true);
        refresh_live_colors(state);
        startup::persist_session_tabs(state);
        tabs::defer_focus_active_session(ui);
    }
    swapped
}

fn swap_focused_pane_with(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    pick_neighbour: impl FnOnce(&PaneGroup) -> Option<usize>,
) -> bool {
    let metrics = split_pane_metrics(ui);
    let swapped = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let geom = st.viewport_geometry();
        let Some(tab) = st.tabs.get_mut(active) else {
            return false;
        };
        if tab.is_empty || tab.pane_group.count() <= 1 {
            return false;
        }
        let focused = tab.pane_group.focused();
        let Some(neighbour) = pick_neighbour(&tab.pane_group) else {
            return false;
        };
        if !tab.pane_group.swap(focused, neighbour) {
            return false;
        }
        settle_tab_pane_sizes(tab, geom, metrics);
        st.wake_if_live();
        true
    };
    if swapped {
        sync_pane_geometry_update(state, true);
        startup::persist_session_tabs(state);
        tabs::defer_focus_active_session(ui);
    }
    swapped
}

/// Equalize every split divider in the active tab via `PaneGroup::equalize()`,
/// settle affected pane sizes once, and refresh `pane-cells`/`pane-dividers`.
pub(super) fn equalize_panes(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    restore_zoom_active_tab(state, ui);
    let metrics = split_pane_metrics(ui);
    let changed = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let geom = st.viewport_geometry();
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.is_empty || tab.pane_group.count() <= 1 {
            return;
        }
        tab.pane_group.equalize();
        settle_tab_pane_sizes(tab, geom, metrics);
        st.wake_if_live();
        true
    };
    if changed {
        sync_pane_geometry_update(state, true);
        startup::persist_session_tabs(state);
    }
}

/// Commit a single completed divider drag (`split`, `ratio`), settling each
/// affected session's size once and updating `pane-cells`/`pane-dividers`.
pub(super) fn move_pane_divider(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    split: usize,
    ratio: f32,
) {
    let metrics = split_pane_metrics(ui);
    let changed = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let geom = st.viewport_geometry();
        let limits = extent_limits(geom.area_w, geom.area_h, metrics);
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        if tab.is_empty || tab.pane_group.count() <= 1 || tab.zoomed_pane.is_some() {
            return;
        }
        let Some(clamped_ratio) = tab.pane_group.clamp_divider_ratio(split, ratio, limits) else {
            return;
        };
        if !tab.pane_group.resize_split(split, clamped_ratio) {
            return;
        }
        settle_tab_pane_sizes(tab, geom, metrics);
        st.wake_if_live();
        true
    };
    if changed {
        sync_pane_geometry_update(state, true);
        startup::persist_session_tabs(state);
    }
}

/// Step the divider adjacent to the focused pane in `dir` by `KEY_RESIZE_STEP`
/// (5% of its split axis), updating visual geometry immediately in place and
/// coalescing remote PTY/RDP resizes through the shared `RESIZE_DEBOUNCE` timer.
pub(super) fn keyboard_resize_pane(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    dir: FocusDir,
) -> bool {
    let metrics = split_pane_metrics(ui);
    let debounce = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let (area_w, area_h) = st.effective_session_area();
        let scale = st.scale;
        let debounce = st.resize_debounce.upgrade();
        let Some(tab) = st.tabs.get_mut(active) else {
            return false;
        };
        if tab.is_empty || tab.pane_group.count() <= 1 || tab.zoomed_pane.is_some() {
            return false;
        }
        let Some((split, next_ratio)) = keyboard_resize_target(&tab.pane_group, dir) else {
            return false;
        };
        let limits = extent_limits(area_w, area_h, metrics);
        let Some(clamped_ratio) = tab
            .pane_group
            .clamp_divider_ratio(split, next_ratio, limits)
        else {
            return false;
        };
        let current_ratio = tab
            .pane_group
            .dividers()
            .into_iter()
            .find(|d| d.split == split)
            .map(|d| d.ratio);
        if current_ratio.is_some_and(|r| (clamped_ratio - r).abs() <= 1e-5) {
            return false;
        }
        if !tab.pane_group.resize_split(split, clamped_ratio) {
            return false;
        }
        if area_w > 0.0 && area_h > 0.0 {
            for rect in tab.pane_group.rects() {
                let (content_w, content_h) = split_pane_rect_dims(
                    rect,
                    area_w,
                    area_h,
                    metrics.chrome_height,
                    metrics.gutter,
                );
                if let Some(pane) = tab.pane_mut(rect.pane) {
                    let (pane_w, pane_h) = match pane.session.surface() {
                        Surface::TerminalGrid(_) => {
                            inset_terminal_dims(content_w, content_h, metrics.terminal_padding)
                        }
                        Surface::Framebuffer(_) => (content_w, content_h),
                    };
                    if (pane.surface_w - pane_w).abs() > 0.5
                        || (pane.surface_h - pane_h).abs() > 0.5
                        || (pane.scale - scale).abs() > f32::EPSILON
                    {
                        pane.surface_w = pane_w;
                        pane.surface_h = pane_h;
                        pane.scale = scale;
                        pane.cached_terminal_key = None;
                    }
                }
            }
        }
        st.wake_if_live();
        debounce
    };
    sync_pane_geometry_update(state, false);
    startup::persist_session_tabs(state);
    if let Some(debounce) = debounce {
        let state = state.clone();
        let weak = ui.as_weak();
        debounce.start(TimerMode::SingleShot, RESIZE_DEBOUNCE, move || {
            if let Some(ui) = weak.upgrade() {
                tabs::apply_settled_resize(&state, &ui);
            }
        });
    }
    true
}

fn wire_pane_divider_moved(ctx: &Ctx) {
    ctx.ui.on_pane_divider_moved({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |split, ratio| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(split) = usize::try_from(split) else {
                return;
            };
            move_pane_divider(&state, &ui, split, ratio);
        }
    });
}

fn wire_pane_scroll(ctx: &Ctx) {
    ctx.ui.on_pane_scroll({
        let state = ctx.state.clone();
        move |pane_idx, _dx, dy| {
            let Ok(pane_idx) = usize::try_from(pane_idx) else {
                return;
            };
            let st = state.borrow();
            let Some(tab) = st.tabs.get(st.active) else {
                return;
            };
            sessions::scroll_terminal_pane(tab, pane_idx, dy);
            st.wake_if_live();
        }
    });
}

fn wire_pane_rdp_scroll(ctx: &Ctx) {
    ctx.ui.on_pane_rdp_scroll({
        let state = ctx.state.clone();
        move |pane_idx, x, y, _dx, dy, surface_w, surface_h| {
            let Ok(pane_idx) = usize::try_from(pane_idx) else {
                return;
            };
            let st = state.borrow();
            let Some(tab) = st.tabs.get(st.active) else {
                return;
            };
            sessions::scroll_rdp_pane(tab, pane_idx, x, y, dy, surface_w, surface_h);
            st.wake_if_live();
        }
    });
}

pub(super) fn layout_to_int(layout: PaneLayout) -> i32 {
    match layout {
        PaneLayout::Single => 0,
        PaneLayout::HSplit => 1,
        PaneLayout::VSplit => 2,
    }
}

/// Everything a caller needs, once a pane slot has been reserved, to size and
/// spawn whatever session goes into it.
struct SplitSlot {
    prev_focused: usize,
    incumbent_pane_idx: usize,
    incumbent_has_chrome: bool,
    new_pane_idx: usize,
    scale: f32,
    surface_w: f32,
    surface_h: f32,
    fonts: Arc<TerminalFontSystem>,
    font_family: String,
    font_size_px: f32,
    local_settings: LocalSettings,
}

/// Session-owned metadata that must follow a split pane if it is later
/// promoted into the tab's primary slot. Saved SSH/RDP panes retain only the
/// profile id used to re-resolve credentials; resolved secrets are never
/// stored here.
struct SplitPaneMetadata {
    endpoint_id: cm_core::SessionEndpointId,
    connect_info: Option<ConnectInfo>,
    is_remote: bool,
    origin_connection_id: Option<cm_core::ConnectionId>,
    identity: String,
    title: String,
    insecure_transport: bool,
    kind: String,
}

/// Reserve a pane slot in the active tab's `PaneGroup` (any focused
/// pane, N-way). Shared by [`do_split`] and [`connect_in_split`] — the single
/// funnel for every split entry point (tab-strip buttons, pane-header buttons,
/// menus, command palette, keyboard shortcuts, and connect-in-split). Emits
/// one pane-limit toast when the tab is already at `cm_session::MAX_PANES`.
fn reserve_split_slot_at(
    state: &Rc<RefCell<State>>,
    ui: &AppWindow,
    target_pane: Option<usize>,
    layout: PaneLayout,
    side: Side,
) -> Option<SplitSlot> {
    let metrics = split_pane_metrics(ui);
    // Validate count & extent floor BEFORE restoring zoom so a refused
    // `TooSmall` or `AtLimit` split leaves `zoomed_pane` untouched.
    enum Precheck {
        Proceed(bool /* should_unzoom */),
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        TooSmall(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        Unavailable,
    }
    let precheck = {
        let st = state.borrow();
        let primary_surface = st.effective_session_area();
        let limits = extent_limits(primary_surface.0, primary_surface.1, metrics);
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        match st.tabs.get(st.active) {
            None => Precheck::Unavailable,
            Some(tab) if tab.is_empty => Precheck::Unavailable,
            Some(tab) => {
                let target = match target_pane {
                    Some(tp) if tp < tab.pane_group.count() => tp,
                    Some(_) => return None,
                    None => tab.pane_group.focused(),
                };
                match tab.pane_group.check_split_at(target, layout, side, limits) {
                    cm_core::pane::SplitCheck::AtLimit => {
                        Precheck::AtLimit(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::TooSmall => {
                        Precheck::TooSmall(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::InvalidTarget => Precheck::Unavailable,
                    cm_core::pane::SplitCheck::Allowed => {
                        Precheck::Proceed(tab.zoomed_pane.is_some())
                    }
                }
            }
        }
    };
    let should_unzoom = match precheck {
        Precheck::Proceed(unzoom) => unzoom,
        Precheck::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
            return None;
        }
        Precheck::TooSmall(toast_model, toast_next_id) => {
            push_pane_too_small_toast(&toast_model, &toast_next_id);
            return None;
        }
        Precheck::Unavailable => return None,
    };
    // Spec P14.7 Item 4: splitting while zoomed restores the layout first so
    // the incumbent pane reports its true split dimensions before halving.
    if should_unzoom {
        restore_zoom_active_tab(state, ui);
    }
    enum ReserveOutcome {
        Reserved(SplitSlot),
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        TooSmall(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        Unavailable,
    }
    enum ReserveErr {
        AtLimit,
        TooSmall,
        Unavailable,
    }
    let outcome = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let primary_surface = st.effective_session_area();
        let limits = extent_limits(primary_surface.0, primary_surface.1, metrics);
        let terminal_padding = st.terminal_padding;
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        let split_info = match st.tabs.get_mut(active) {
            None => Err(ReserveErr::Unavailable),
            Some(tab) if tab.is_empty => Err(ReserveErr::Unavailable),
            Some(tab) => {
                let prev_focused = tab.pane_group.focused();
                let incumbent_pane_idx = match target_pane {
                    Some(tp) if tp < tab.pane_group.count() => tp,
                    Some(_) => return None,
                    None => prev_focused,
                };
                let incumbent_has_chrome = tab.pane_group.count() > 1;
                let dims = if !incumbent_has_chrome {
                    Some(primary_surface)
                } else {
                    tab.pane(incumbent_pane_idx).map(|incumbent| {
                        match incumbent.session.surface() {
                            Surface::TerminalGrid(_) => (
                                incumbent.surface_w + 2.0 * terminal_padding,
                                incumbent.surface_h + 2.0 * terminal_padding,
                            ),
                            Surface::Framebuffer(_) => (incumbent.surface_w, incumbent.surface_h),
                        }
                    })
                };
                match dims {
                    None => Err(ReserveErr::Unavailable),
                    Some((surface_w, surface_h)) => {
                        match tab.pane_group.check_split_at(
                            incumbent_pane_idx,
                            layout,
                            side,
                            limits,
                        ) {
                            cm_core::pane::SplitCheck::AtLimit => Err(ReserveErr::AtLimit),
                            cm_core::pane::SplitCheck::TooSmall => Err(ReserveErr::TooSmall),
                            cm_core::pane::SplitCheck::InvalidTarget => {
                                Err(ReserveErr::Unavailable)
                            }
                            cm_core::pane::SplitCheck::Allowed => {
                                match tab.pane_group.split_at(incumbent_pane_idx, layout, side) {
                                    Some(new_pane_idx) => Ok((
                                        prev_focused,
                                        incumbent_pane_idx,
                                        incumbent_has_chrome,
                                        surface_w,
                                        surface_h,
                                        new_pane_idx,
                                    )),
                                    None => Err(ReserveErr::AtLimit),
                                }
                            }
                        }
                    }
                }
            }
        };
        match split_info {
            Ok((
                prev_focused,
                incumbent_pane_idx,
                incumbent_has_chrome,
                surface_w,
                surface_h,
                new_pane_idx,
            )) => ReserveOutcome::Reserved(SplitSlot {
                prev_focused,
                incumbent_pane_idx,
                incumbent_has_chrome,
                new_pane_idx,
                scale: st.scale,
                surface_w,
                surface_h,
                fonts: st.fonts.clone(),
                font_family: st.font_family.clone(),
                font_size_px: st.font_size_px,
                local_settings: st.local_settings.clone(),
            }),
            Err(ReserveErr::AtLimit) => ReserveOutcome::AtLimit(toast_model, toast_next_id),
            Err(ReserveErr::TooSmall) => ReserveOutcome::TooSmall(toast_model, toast_next_id),
            Err(ReserveErr::Unavailable) => ReserveOutcome::Unavailable,
        }
    };
    match outcome {
        ReserveOutcome::Reserved(slot) => Some(slot),
        ReserveOutcome::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
            None
        }
        ReserveOutcome::TooSmall(toast_model, toast_next_id) => {
            push_pane_too_small_toast(&toast_model, &toast_next_id);
            None
        }
        ReserveOutcome::Unavailable => None,
    }
}

/// Emit the single pane-limit warning toast when the active tab is already at
/// `cm_session::MAX_PANES`.
pub(super) fn push_pane_limit_toast(
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
) {
    push_toast_with_kind(
        toast_model,
        toast_next_id,
        format!(
            "This tab already has the maximum of {} panes.",
            cm_session::MAX_PANES
        ),
        2, // warning
    );
}

/// Emit the warning toast when splitting would drop an affected pane below
/// `cm_core::pane::MIN_PANE_CONTENT_WIDTH` × `MIN_PANE_CONTENT_HEIGHT`.
pub(super) fn push_pane_too_small_toast(
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
) {
    push_toast_with_kind(
        toast_model,
        toast_next_id,
        crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
        2, // warning
    );
}

/// Undo a `reserve_split_slot` reservation after the session for it failed to
/// spawn/connect — mirrors the pane-group state to before the split.
fn rollback_split_slot(state: &Rc<RefCell<State>>, prev_focused: usize) {
    let mut st = state.borrow_mut();
    let active = st.active;
    if let Some(tab) = st.tabs.get_mut(active) {
        let _ = tab.pane_group.close_focused();
        if prev_focused < tab.pane_group.count() {
            tab.pane_group.set_focused(prev_focused);
        }
    }
}

fn endpoint_or_rollback(
    endpoint: Option<cm_core::SessionEndpointId>,
    rollback: impl FnOnce(),
) -> Option<cm_core::SessionEndpointId> {
    match endpoint {
        Some(endpoint) => Some(endpoint),
        None => {
            rollback();
            None
        }
    }
}

/// Authoritative split-pane chrome height, Comfortable Cards gutter, and
/// uniform terminal inner padding read from `Theme` in `theme.slint`.
#[derive(Clone, Copy, Debug)]
pub(super) struct SplitPaneMetrics {
    pub(super) chrome_height: f32,
    pub(super) gutter: f32,
    pub(super) terminal_padding: f32,
}

/// Read the authoritative split-pane chrome height, gutter, and terminal
/// padding metrics from `Theme` in `theme.slint` (`export { Theme };` in
/// `app.slint`), avoiding hand-synced magic constants in Rust.
pub(super) fn split_pane_metrics(ui: &AppWindow) -> SplitPaneMetrics {
    let theme = ui.global::<crate::Theme>();
    SplitPaneMetrics {
        chrome_height: theme.get_pane_chrome_height(),
        gutter: theme.get_pane_split_gutter(),
        terminal_padding: theme.get_terminal_padding(),
    }
}

pub(super) fn extent_limits(
    area_w: f32,
    area_h: f32,
    metrics: SplitPaneMetrics,
) -> cm_core::pane::PaneExtentLimits {
    cm_core::pane::PaneExtentLimits::new(area_w, area_h, metrics.chrome_height, metrics.gutter)
}

/// Inset a terminal pane's `pane-content` dimensions by `2 * terminal_padding`
/// on each axis to match `TerminalSurface::viewport` in `app.slint`.
pub(super) fn inset_terminal_dims(w: f32, h: f32, terminal_padding: f32) -> (f32, f32) {
    let inset = 2.0 * terminal_padding;
    ((w - inset).max(1.0), (h - inset).max(1.0))
}

/// Content dimensions for a split pane's fractional `rect` inside a split area
/// of size `(area_w, area_h)` using `Theme.pane-chrome-height` and
/// `Theme.pane-split-gutter` (mirrors `pane-area` -> `pane-cards-area` ->
/// `PaneSlot::pane-content` in `app.slint`).
pub(super) fn split_pane_rect_dims(
    rect: cm_session::PaneRect,
    area_w: f32,
    area_h: f32,
    chrome_height: f32,
    gutter: f32,
) -> (f32, f32) {
    let cards_w = (area_w - gutter).max(0.0);
    let cards_h = (area_h - gutter).max(0.0);
    (
        (rect.w * cards_w - gutter).max(1.0),
        (rect.h * cards_h - gutter - chrome_height).max(1.0),
    )
}

/// Session-content size of each half produced by splitting the focused pane.
/// `surface_w`/`surface_h` are the incumbent terminal/RDP content dimensions,
/// not its outer `PaneSlot` card dimensions. When splitting a single-pane tab
/// (`!incumbent_has_chrome`), the split container insets its card grid by
/// `gutter / 2` on all four sides and each card retracts `gutter / 2` on all
/// four sides (producing a `gutter` outer margin and `gutter` inter-pane gap).
/// Existing split panes already exclude their `gutter` and `chrome_height`, so
/// reconstruct their fractional grid cell before halving; every resulting child
/// then subtracts its own `gutter` and `chrome_height`.
fn split_pane_dims(
    layout: PaneLayout,
    surface_w: f32,
    surface_h: f32,
    incumbent_has_chrome: bool,
    chrome_height: f32,
    gutter: f32,
) -> (f32, f32) {
    let (cell_w, cell_h) = if incumbent_has_chrome {
        (surface_w + gutter, surface_h + chrome_height + gutter)
    } else {
        (surface_w - gutter, surface_h - gutter)
    };
    let child_cell_w = match layout {
        PaneLayout::HSplit => cell_w / 2.0,
        PaneLayout::VSplit | PaneLayout::Single => cell_w,
    };
    let child_cell_h = match layout {
        PaneLayout::VSplit => cell_h / 2.0,
        PaneLayout::HSplit | PaneLayout::Single => cell_h,
    };
    (
        (child_cell_w - gutter).max(1.0),
        (child_cell_h - gutter - chrome_height).max(1.0),
    )
}

/// Apply the split's immediately-known dimensions to the incumbent pane and
/// request the matching terminal grid or framebuffer size. Waiting for a
/// later Slint `pane-resized` callback leaves the incumbent frame rendered at
/// its old full-pane target on Windows, so the UI bitmap-scales it until the
/// outer window happens to resize.
fn settle_split_incumbent(
    tab: &mut Tab,
    incumbent_pane_idx: usize,
    pane_w: f32,
    pane_h: f32,
    scale: f32,
) {
    let Some(pane) = tab.pane_mut(incumbent_pane_idx) else {
        return;
    };
    pane.surface_w = pane_w;
    pane.surface_h = pane_h;
    pane.scale = scale;
    pane.cached_terminal_key = None;
    match pane.session.surface() {
        Surface::TerminalGrid(_) => {
            let size = util::grid_for(&pane.renderer, pane_w, pane_h, scale);
            if size.cols != pane.cols || size.rows != pane.rows {
                admit_session_resize_cells(pane.session.as_ref(), size.cols, size.rows);
                pane.cols = size.cols;
                pane.rows = size.rows;
            }
        }
        Surface::Framebuffer(_) => {
            let pw = (pane_w * scale).round().max(1.0) as u32;
            let ph = (pane_h * scale).round().max(1.0) as u32;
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

/// Commit a session into the pane slot reserved by `reserve_split_slot`:
/// push `PaneState`, refresh the tab-strip pane-count badge, rebuild the
/// N-way pane-cells geometry, and update the UI's pane-layout/focus. Shared
/// by [`do_split`] and [`connect_in_split`] — both terminal (`TerminalGrid`)
/// and RDP (`Framebuffer`) sessions go through this same path; the
/// `size`/`renderer` args are meaningless dead weight for an RDP session
/// (mirrors how pane 0 carries an always-present renderer — see `tabs::push_tab`).
#[allow(clippy::too_many_arguments)]
fn commit_split_pane(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    layout: PaneLayout,
    incumbent_pane_idx: usize,
    new_pane_idx: usize,
    session: Box<dyn Session>,
    renderer: TerminalRenderer,
    size: TerminalSize,
    pane_w: f32,
    pane_h: f32,
    scale: f32,
    metadata: SplitPaneMetadata,
) {
    let terminal_padding = ui.global::<crate::Theme>().get_terminal_padding();
    {
        let mut st = state.borrow_mut();
        let active = st.active;
        if let Some(tab) = st.tabs.get_mut(active) {
            let (inc_w, inc_h) = match tab.pane(incumbent_pane_idx).map(|p| p.session.surface()) {
                Some(Surface::TerminalGrid(_)) => {
                    inset_terminal_dims(pane_w, pane_h, terminal_padding)
                }
                _ => (pane_w, pane_h),
            };
            settle_split_incumbent(tab, incumbent_pane_idx, inc_w, inc_h, scale);
            let (new_w, new_h) = match session.surface() {
                Surface::TerminalGrid(_) => inset_terminal_dims(pane_w, pane_h, terminal_padding),
                Surface::Framebuffer(_) => (pane_w, pane_h),
            };
            let pane = PaneState {
                endpoint_id: metadata.endpoint_id,
                session,
                renderer,
                last: None,
                snapshot_gen: 0,
                cached_terminal_image: None,
                cached_terminal_key: None,
                cols: size.cols,
                rows: size.rows,
                scale,
                surface_w: new_w,
                surface_h: new_h,
                sel: PaneSelectionState::default(),
                last_frame: None,
                rdp_w: 0,
                rdp_h: 0,
                last_rdp_resize_px: None,
                connect_info: metadata.connect_info,
                is_remote: metadata.is_remote,
                origin_connection_id: metadata.origin_connection_id,
                identity: metadata.identity,
                title: metadata.title,
                insecure_transport: metadata.insecure_transport,
                kind: metadata.kind,
                connect_started: std::time::Instant::now(),
            };
            // New pane ids are always appended (`PaneGroup::split` returns
            // `count - 1` after the split, i.e. the previous `count`),
            // so `tab.panes.len()` and `new_pane_idx` always agree.
            if tab.panes.len() == new_pane_idx {
                tab.panes.push(pane);
            }
            st.wake_redraw();
        }
    }

    // Update the tab-strip badge and effective colour for the newly focused pane.
    {
        let st = state.borrow();
        let active = st.active;
        if let Some(mut item) = tab_model.row_data(active) {
            item.pane_count = st
                .tabs
                .get(active)
                .map(|t| t.pane_group.count() as i32)
                .unwrap_or(1);
            if let Some(tab) = st.tabs.get(active) {
                item.color_label = tabs::tab_color_label(tab, &st.conn_tree);
            }
            tab_model.set_row_data(active, item);
        }
    }

    ui.set_pane_layout(layout_to_int(layout));
    ui.set_active_pane(new_pane_idx as i32);
    let insecure = {
        let st = state.borrow();
        st.tabs
            .get(st.active)
            .is_some_and(Tab::has_insecure_transport)
    };
    ui.set_session_insecure(insecure);
    rebuild_pane_cells(state);
    refresh_broadcast_label(state, ui);
    refresh_pane_move_targets(state, tab_model, ui);
    startup::persist_session_tabs(state);
    tabs::defer_focus_active_session(ui);
}

fn focused_pane_facts(st: &State) -> Option<FocusedPaneFacts> {
    let tab = st.tabs.get(st.active)?;
    if tab.is_empty {
        return None;
    }
    let pane = tab.focused_pane()?;
    let is_rdp = matches!(pane.session.surface(), Surface::Framebuffer(_))
        || pane.kind.eq_ignore_ascii_case("RDP")
        || matches!(pane.connect_info, Some(ConnectInfo::Rdp(_)));
    let origin_connection_id = pane.origin_connection_id;
    let is_remote = pane.is_remote;
    let saved_connection_kind = origin_connection_id
        .and_then(|id| st.conn_tree.conn_by_id(id.get()))
        .map(|conn| conn.kind);
    Some(FocusedPaneFacts {
        origin_connection_id,
        saved_connection_kind,
        is_remote,
        is_rdp,
    })
}

/// Split the active tab's focused pane along the automatically chosen axis
/// (`HSplit` when logical content width >= height, else `VSplit`, falling back
/// to the orthogonal axis if the primary axis hits the `160×96` extent floor).
///
/// Uses the unzoomed `PaneGroup` leaf rect even when the tab is zoomed, then
/// delegates to [`do_split`] to preserve `MAX_PANES`, Decision 2 host-affinity,
/// and `agent-mode` execute-scope checks.
pub(super) fn do_split_auto(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    enum AutoAxisOutcome {
        Split(PaneLayout),
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        TooSmall(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        Unavailable,
    }

    let metrics = split_pane_metrics(ui);
    let outcome = {
        let st = state.borrow();
        let (area_w, area_h) = st.effective_session_area();
        let limits = extent_limits(area_w, area_h, metrics);
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        match st.tabs.get(st.active) {
            None => AutoAxisOutcome::Unavailable,
            Some(tab) if tab.is_empty => AutoAxisOutcome::Unavailable,
            Some(tab) => match crate::pane_split::choose_auto_split_axis(
                &tab.pane_group,
                tab.pane_group.focused(),
                limits,
            ) {
                Ok(layout) => AutoAxisOutcome::Split(layout),
                Err(cm_core::pane::SplitCheck::AtLimit) => {
                    AutoAxisOutcome::AtLimit(toast_model, toast_next_id)
                }
                Err(cm_core::pane::SplitCheck::TooSmall) => {
                    AutoAxisOutcome::TooSmall(toast_model, toast_next_id)
                }
                Err(cm_core::pane::SplitCheck::InvalidTarget) => AutoAxisOutcome::Unavailable,
                Err(cm_core::pane::SplitCheck::Allowed) => AutoAxisOutcome::Unavailable,
            },
        }
    };

    match outcome {
        AutoAxisOutcome::Split(layout) => do_split(state, tab_model, ui, layout),
        AutoAxisOutcome::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
        }
        AutoAxisOutcome::TooSmall(toast_model, toast_next_id) => {
            push_pane_too_small_toast(&toast_model, &toast_next_id);
        }
        AutoAxisOutcome::Unavailable => {}
    }
}

/// Split the active tab's focused pane according to [`classify_split_action`]:
/// opens another session of the same saved Local/SSH/Telnet connection, a local
/// shell for unsaved local panes, or the split-mode command palette picker for
/// RDP, quick-connect remote, or deleted-profile panes.
pub(super) fn do_split(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    layout: PaneLayout,
) {
    enum SplitCheck {
        Unavailable,
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        Ready(SplitDecision),
    }

    let check = {
        let st = state.borrow();
        match st.tabs.get(st.active) {
            None => SplitCheck::Unavailable,
            Some(tab) if tab.is_empty => SplitCheck::Unavailable,
            Some(tab) if tab.pane_group.count() >= cm_session::MAX_PANES => {
                SplitCheck::AtLimit(st.io.toast_model.clone(), st.io.toast_next_id.clone())
            }
            Some(_) => match focused_pane_facts(&st) {
                Some(facts) => SplitCheck::Ready(classify_split_action(facts)),
                None => SplitCheck::Unavailable,
            },
        }
    };

    match check {
        SplitCheck::Unavailable => {}
        SplitCheck::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
        }
        SplitCheck::Ready(SplitDecision::LocalShell) => {
            do_local_split(state, tab_model, ui, layout, None, None);
        }
        SplitCheck::Ready(SplitDecision::SameConnection(conn_id)) => {
            connect_in_split_from_state(state, tab_model, ui, conn_id.get(), layout);
        }
        SplitCheck::Ready(SplitDecision::Picker(reason)) => {
            palette::open_split_picker(state, ui, layout, reason);
        }
    }
}

pub(super) fn connect_in_split_from_state(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    conn_id: i64,
    layout: PaneLayout,
) {
    let (hk_pending, kbd_pending, cert_pending, secrets, toast_model, toast_next_id) = {
        let st = state.borrow();
        (
            st.hk_pending.clone(),
            st.kbd_pending.clone(),
            st.cert_pending.clone(),
            st.io.secrets.clone(),
            st.io.toast_model.clone(),
            st.io.toast_next_id.clone(),
        )
    };
    let weak = ui.as_weak();
    connect_in_split(
        state,
        tab_model,
        ui,
        &weak,
        &hk_pending,
        &kbd_pending,
        &cert_pending,
        &secrets,
        &toast_model,
        &toast_next_id,
        conn_id,
        layout,
    );
}

pub(super) fn do_local_split(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    layout: PaneLayout,
    saved_name: Option<&str>,
    saved_origin: Option<cm_core::ConnectionId>,
) {
    do_local_split_at(
        state,
        tab_model,
        ui,
        None,
        layout,
        Side::After,
        saved_name,
        saved_origin,
    );
}

#[allow(clippy::too_many_arguments)]
fn do_local_split_at(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    target_pane: Option<usize>,
    layout: PaneLayout,
    side: Side,
    saved_name: Option<&str>,
    saved_origin: Option<cm_core::ConnectionId>,
) {
    let Some(slot) = reserve_split_slot_at(state, ui, target_pane, layout, side) else {
        return;
    };

    // Spawn a new local terminal for the extra pane (half the width for H-split).
    // follow the live app theme rather than hardcoding dark.
    let renderer = TerminalRenderer::with_font_system(
        slot.fonts,
        &slot.font_family,
        slot.font_size_px,
        slot.scale,
        util::terminal_theme_for(ui),
    );
    let metrics = split_pane_metrics(ui);
    let (pane_w, pane_h) = split_pane_dims(
        layout,
        slot.surface_w,
        slot.surface_h,
        slot.incumbent_has_chrome,
        metrics.chrome_height,
        metrics.gutter,
    );
    let (term_w, term_h) = inset_terminal_dims(pane_w, pane_h, metrics.terminal_padding);
    let size = if pane_w > 0.0 && pane_h > 0.0 {
        util::grid_for(&renderer, term_w, term_h, slot.scale)
    } else {
        INITIAL_SIZE
    };

    let Some(endpoint_id) = state.borrow_mut().allocate_endpoint_id() else {
        tracing::error!("session endpoint ID space exhausted");
        rollback_split_slot(state, slot.prev_focused);
        return;
    };
    let provider = state.borrow().session_provider.clone();
    let options = cm_core::TerminalOptions {
        max_scrollback: state.borrow().scrollback_limit,
    };
    let session = match provider.spawn_local(&slot.local_settings, size, options) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("split pane spawn failed: {e}");
            rollback_split_slot(state, slot.prev_focused);
            return;
        }
    };

    commit_split_pane(
        state,
        tab_model,
        ui,
        layout,
        slot.incumbent_pane_idx,
        slot.new_pane_idx,
        session,
        renderer,
        size,
        pane_w,
        pane_h,
        slot.scale,
        SplitPaneMetadata {
            endpoint_id,
            connect_info: None,
            is_remote: false,
            origin_connection_id: saved_origin,
            identity: saved_name.unwrap_or("local shell").to_owned(),
            title: saved_name.unwrap_or("Local shell").to_owned(),
            insecure_transport: false,
            kind: String::new(),
        },
    );
}

/// /: "Connect in split" — open a stored connection's session
/// directly into the active tab's next pane slot, reusing the same
/// N-way-pane machinery `do_split` already has (see
/// `reserve_split_slot`/`commit_split_pane` above).
///
/// - **Local** profiles are identical to a plain split (always a local
///   shell), so they delegate straight to [`do_split`].
/// - **SSH** profiles resolve credentials via the same path
///   `launch_saved_connection` uses (`sessions::resolve_ssh_auth`) and spawn
///   a real `SshTerminalSession` into the pane slot.
/// - **RDP** profiles (lifts the deferral) resolve credentials
///   via `sessions::resolve_rdp_auth` and spawn a real `RdpSession` into the
///   pane slot — `PaneState` carries the `last_frame`/`rdp_w`/
///   `rdp_h` fields a `Surface::Framebuffer` session needs, so any pane can
///   host an RDP or terminal session uniformly.
///   A resolution or connect failure surfaces as a toast and leaves the tab
///   at its previous pane count (no half-open pane).
#[allow(clippy::too_many_arguments)]
pub(super) fn connect_in_split(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    weak: &slint::Weak<AppWindow>,
    hk_pending: &HkQueue,
    kbd_pending: &KbdQueue,
    cert_pending: &CertQueue,
    secrets: &Arc<dyn cm_core::CredentialStore>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    conn_id: i64,
    layout: PaneLayout,
) {
    connect_in_split_at(
        state,
        tab_model,
        ui,
        weak,
        hk_pending,
        kbd_pending,
        cert_pending,
        secrets,
        toast_model,
        toast_next_id,
        conn_id,
        None,
        layout,
        Side::After,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn connect_in_split_at(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    weak: &slint::Weak<AppWindow>,
    hk_pending: &HkQueue,
    kbd_pending: &KbdQueue,
    cert_pending: &CertQueue,
    secrets: &Arc<dyn cm_core::CredentialStore>,
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    conn_id: i64,
    target_pane: Option<usize>,
    layout: PaneLayout,
    side: Side,
) {
    let conn = {
        let st = state.borrow();
        st.conn_tree.conn_by_id(conn_id).cloned()
    };
    let Some(conn) = conn else { return };

    match &conn.settings {
        cm_core::ConnectionSettings::Local(_) => {
            do_local_split_at(
                state,
                tab_model,
                ui,
                target_pane,
                layout,
                side,
                Some(&conn.name),
                Some(conn.id),
            );
        }
        cm_core::ConnectionSettings::Telnet(settings) => {
            let Some(slot) = reserve_split_slot_at(state, ui, target_pane, layout, side) else {
                return;
            };
            let renderer = TerminalRenderer::with_font_system(
                slot.fonts,
                &slot.font_family,
                slot.font_size_px,
                slot.scale,
                util::terminal_theme_for(ui),
            );
            let metrics = split_pane_metrics(ui);
            let (pane_w, pane_h) = split_pane_dims(
                layout,
                slot.surface_w,
                slot.surface_h,
                slot.incumbent_has_chrome,
                metrics.chrome_height,
                metrics.gutter,
            );
            let (term_w, term_h) = inset_terminal_dims(pane_w, pane_h, metrics.terminal_padding);
            let size = if pane_w > 0.0 && pane_h > 0.0 {
                util::grid_for(&renderer, term_w, term_h, slot.scale)
            } else {
                INITIAL_SIZE
            };

            if sessions::agent_mode_execute_blocked(&state.borrow().agent_mode) {
                tracing::warn!(
                    conn = %conn.name,
                    "agent mode: Telnet connect-in-split blocked while automation is active without execute scope"
                );
                rollback_split_slot(state, slot.prev_focused);
                push_toast(
                    toast_model,
                    toast_next_id,
                    format!("{}: agent mode: execute scope not granted", conn.name),
                );
                return;
            }

            let Some(endpoint_id) = state.borrow_mut().allocate_endpoint_id() else {
                tracing::error!("session endpoint ID space exhausted");
                rollback_split_slot(state, slot.prev_focused);
                return;
            };
            let provider = state.borrow().session_provider.clone();
            let options = cm_core::TerminalOptions {
                max_scrollback: state.borrow().scrollback_limit,
            };
            let session = match provider.connect_telnet(
                settings,
                cm_core::SessionNetworkTarget::NativeResolution,
                size,
                options,
            ) {
                Ok(session) => session,
                Err(e) => {
                    tracing::warn!("connect-in-split Telnet connect failed: {e}");
                    rollback_split_slot(state, slot.prev_focused);
                    push_toast(toast_model, toast_next_id, format!("{}: {e}", conn.name));
                    return;
                }
            };
            commit_split_pane(
                state,
                tab_model,
                ui,
                layout,
                slot.incumbent_pane_idx,
                slot.new_pane_idx,
                session,
                renderer,
                size,
                pane_w,
                pane_h,
                slot.scale,
                SplitPaneMetadata {
                    endpoint_id,
                    connect_info: Some(ConnectInfo::Telnet(settings.clone())),
                    is_remote: true,
                    origin_connection_id: Some(conn.id),
                    identity: conn.name.clone(),
                    title: conn.name.clone(),
                    insecure_transport: true,
                    kind: "TELNET".to_owned(),
                },
            );
        }
        cm_core::ConnectionSettings::Ssh(s) => {
            let resolved = {
                let st = state.borrow();
                sessions::resolve_ssh_auth_with_handler(
                    &conn,
                    st.conn_tree.groups(),
                    s,
                    secrets.as_ref(),
                    st.keys_panel.credentials(),
                    Some(Arc::new(sessions::UiKbdInteractiveHandler {
                        weak_ui: weak.clone(),
                        pending: kbd_pending.clone(),
                    })),
                )
            };
            let auth = match resolved {
                Ok(a) => a,
                Err(e) => {
                    push_toast(toast_model, toast_next_id, format!("{}: {e}", conn.name));
                    return;
                }
            };
            // BUG-cred-username-auth: the settings actually used to
            // connect/log carry the *effective* username (credential's own
            // username wins over the inline field when a credential is
            // assigned) - see `sessions::effective_ssh_settings`.
            let effective_settings = {
                let st = state.borrow();
                sessions::effective_ssh_settings(
                    &conn,
                    st.conn_tree.groups(),
                    s,
                    st.keys_panel.credentials(),
                )
            };
            {
                let st = state.borrow();
                sessions::log_ssh_launch_auth(
                    &conn,
                    st.conn_tree.groups(),
                    &effective_settings,
                    st.keys_panel.credentials(),
                );
            }

            let Some(slot) = reserve_split_slot_at(state, ui, target_pane, layout, side) else {
                return;
            };

            // follow the live app theme rather than hardcoding dark.
            let renderer = TerminalRenderer::with_font_system(
                slot.fonts,
                &slot.font_family,
                slot.font_size_px,
                slot.scale,
                util::terminal_theme_for(ui),
            );
            let metrics = split_pane_metrics(ui);
            let (pane_w, pane_h) = split_pane_dims(
                layout,
                slot.surface_w,
                slot.surface_h,
                slot.incumbent_has_chrome,
                metrics.chrome_height,
                metrics.gutter,
            );
            let (term_w, term_h) = inset_terminal_dims(pane_w, pane_h, metrics.terminal_padding);
            let size = if pane_w > 0.0 && pane_h > 0.0 {
                util::grid_for(&renderer, term_w, term_h, slot.scale)
            } else {
                INITIAL_SIZE
            };

            let verifier = sessions::ssh_host_key_verifier(state, weak, hk_pending);

            // "Connect in split" establishes a
            // live session with stored credentials exactly like a fresh
            // launch, so it's an execute-scope action too - see
            // `sessions::open_ssh_tab`'s identical comment for the gate's
            // rationale/timing proof. The split slot is already reserved at
            // this point, so a block must roll it back like any other
            // failure below.
            if sessions::agent_mode_execute_blocked(&state.borrow().agent_mode) {
                tracing::warn!(
                    conn = %conn.name,
                    "agent mode: connect-in-split blocked while automation is active without execute scope"
                );
                rollback_split_slot(state, slot.prev_focused);
                push_toast(
                    toast_model,
                    toast_next_id,
                    format!("{}: agent mode: execute scope not granted", conn.name),
                );
                return;
            }

            let Some(endpoint_id) = state.borrow_mut().allocate_endpoint_id() else {
                tracing::error!("session endpoint ID space exhausted");
                rollback_split_slot(state, slot.prev_focused);
                return;
            };
            let provider = state.borrow().session_provider.clone();
            let options = cm_core::TerminalOptions {
                max_scrollback: state.borrow().scrollback_limit,
            };
            let session = match provider.connect_ssh(
                &effective_settings,
                cm_core::SessionNetworkTarget::NativeResolution,
                auth,
                verifier,
                size,
                options,
            ) {
                Ok(sess) => sess,
                Err(e) => {
                    tracing::warn!("connect-in-split SSH connect failed: {e}");
                    rollback_split_slot(state, slot.prev_focused);
                    push_toast(toast_model, toast_next_id, format!("{}: {e}", conn.name));
                    return;
                }
            };

            commit_split_pane(
                state,
                tab_model,
                ui,
                layout,
                slot.incumbent_pane_idx,
                slot.new_pane_idx,
                session,
                renderer,
                size,
                pane_w,
                pane_h,
                slot.scale,
                SplitPaneMetadata {
                    endpoint_id,
                    connect_info: Some(ConnectInfo::Ssh(SshConnectInfo {
                        settings: effective_settings.clone(),
                        // Connect-in-split only accepts saved profiles. Keep
                        // the id so reconnect re-resolves auth; never retain
                        // the resolved `auth` value used above.
                        auth_source: SshAuthSource::Credential(conn.id),
                    })),
                    is_remote: true,
                    origin_connection_id: Some(conn.id),
                    identity: conn.name.clone(),
                    title: conn.name.clone(),
                    insecure_transport: false,
                    kind: "SSH".to_owned(),
                },
            );
        }
        cm_core::ConnectionSettings::Rdp(s) => {
            let resolved = {
                let st = state.borrow();
                sessions::resolve_rdp_auth(
                    &conn,
                    st.conn_tree.groups(),
                    s,
                    secrets.as_ref(),
                    st.keys_panel.credentials(),
                )
            };
            let auth = match resolved {
                Ok(a) => a,
                Err(e) => {
                    push_toast(toast_model, toast_next_id, format!("{}: {e}", conn.name));
                    return;
                }
            };
            {
                let st = state.borrow();
                sessions::log_rdp_launch_auth(
                    &conn,
                    st.conn_tree.groups(),
                    s,
                    st.keys_panel.credentials(),
                );
            }

            let Some(slot) = reserve_split_slot_at(state, ui, target_pane, layout, side) else {
                return;
            };

            // Dead weight for an RDP pane (no glyph rendering happens), kept
            // because `PaneState` carries one uniformly across all panes.
            let renderer = TerminalRenderer::with_font_system(
                slot.fonts,
                &slot.font_family,
                slot.font_size_px,
                slot.scale,
                util::terminal_theme_for(ui),
            );
            let metrics = split_pane_metrics(ui);
            let (pane_w, pane_h) = split_pane_dims(
                layout,
                slot.surface_w,
                slot.surface_h,
                slot.incumbent_has_chrome,
                metrics.chrome_height,
                metrics.gutter,
            );

            // Connect-into-a-split-pane
            // bypassed `open_rdp_tab`/`apply_pane_resolution` entirely, so it
            // still negotiated whatever resolution the saved profile
            // carried - stretched to fill under the old `image-fit: fill`,
            // but *letterboxed at the wrong resolution* now that RdpSurface
            // uses `contain`. Apply the same pane-size-wins override here,
            // using the split slot's own pixel size (mirrors the
            // `(w * scale).round.max(1.0)` formula `apply_settled_resize`
            // already uses at tabs.rs for the primary-pane/resize path).
            let mut s = s.clone();
            let (width, height) = sessions::pane_resolution_override(
                Some((
                    (pane_w * slot.scale).round().max(1.0) as u32,
                    (pane_h * slot.scale).round().max(1.0) as u32,
                )),
                (s.width, s.height),
            );
            s.width = width;
            s.height = height;

            let verifier = sessions::rdp_certificate_verifier(state, weak, cert_pending);

            // See the SSH arm's identical
            // comment, above.
            if sessions::agent_mode_execute_blocked(&state.borrow().agent_mode) {
                tracing::warn!(
                    conn = %conn.name,
                    "agent mode: connect-in-split blocked while automation is active without execute scope"
                );
                rollback_split_slot(state, slot.prev_focused);
                push_toast(
                    toast_model,
                    toast_next_id,
                    format!("{}: agent mode: execute scope not granted", conn.name),
                );
                return;
            }

            let provider = state.borrow().session_provider.clone();
            let endpoint_id = state.borrow_mut().allocate_endpoint_id();
            let Some(endpoint_id) = endpoint_or_rollback(endpoint_id, || {
                rollback_split_slot(state, slot.prev_focused)
            }) else {
                tracing::error!("session endpoint ID space exhausted");
                return;
            };
            let session = match provider.connect_rdp(
                &s,
                cm_core::SessionNetworkTarget::NativeResolution,
                auth,
                verifier,
                endpoint_id,
            ) {
                Ok(sess) => sess,
                Err(e) => {
                    tracing::warn!("connect-in-split RDP connect failed: {e}");
                    rollback_split_slot(state, slot.prev_focused);
                    push_toast(toast_model, toast_next_id, format!("{}: {e}", conn.name));
                    return;
                }
            };

            commit_split_pane(
                state,
                tab_model,
                ui,
                layout,
                slot.incumbent_pane_idx,
                slot.new_pane_idx,
                session,
                renderer,
                INITIAL_SIZE,
                pane_w,
                pane_h,
                slot.scale,
                SplitPaneMetadata {
                    endpoint_id,
                    connect_info: Some(ConnectInfo::Rdp(RdpConnectInfo {
                        settings: s.clone(),
                        // As with SSH above, only the profile id persists;
                        // the resolved password moved into `connect_rdp`.
                        auth_source: RdpAuthSource::Credential(conn.id),
                    })),
                    is_remote: true,
                    origin_connection_id: Some(conn.id),
                    identity: conn.name.clone(),
                    title: conn.name.clone(),
                    insecure_transport: false,
                    kind: "RDP".to_owned(),
                },
            );
        }
    }
}

/// Push a toast (same shape the background-disconnect toast in `sessions.rs`
/// uses) for a `connect_in_split` failure that must surface *somewhere* —
/// there is no per-pane error overlay (that's Tab-primary-pane-only today).
fn push_toast(
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    message: String,
) {
    push_toast_with_kind(toast_model, toast_next_id, message, 3);
}

pub(super) fn push_toast_with_kind(
    toast_model: &Rc<VecModel<ToastEntry>>,
    toast_next_id: &Rc<RefCell<i32>>,
    message: String,
    kind: i32,
) {
    let id = {
        let mut n = toast_next_id.borrow_mut();
        let id = *n;
        *n += 1;
        id
    };
    toast_model.push(ToastEntry {
        id,
        message: SharedString::from(message),
        kind,
    });
}

/// Close a specific pane (by id) in the active tab (any pane, including pane 0).
///
/// If `detach` is `true`, the closed pane's session is moved to the detached
/// list (kept running), dropping its `ConnectInfo` with the removed `PaneState`.
/// If `false`, the session is shut down immediately.
///
/// #2: generalized from "always the focused pane" to an explicit
/// `pane_id` - a per-pane disconnect affordance (or a future context menu)
/// can target ANY pane, not necessarily the one the user happens to be
/// typing into. Retargets `PaneGroup`'s own focus to `pane_id` first (its
/// only removal primitive is `close_focused` — see `cm_session::pane`),
/// then removes the matching `PaneState` at `focused_id`.
pub(super) fn do_close_pane(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    pane_id: usize,
    detach: bool,
) {
    let metrics = split_pane_metrics(ui);
    let (closed_session, search_closed, closed_label, new_layout, new_focused, tab_label) = {
        let mut st = state.borrow_mut();
        let active = st.active;
        let geom = st.viewport_geometry();
        let Some(tab) = st.tabs.get(active) else {
            return;
        };
        if tab.pane_group.count() <= 1 || pane_id >= tab.pane_group.count() {
            return; // nothing to close (caller should use close_tab, or out-of-range id)
        }
        debug_assert_eq!(tab.panes.len(), tab.pane_group.count());
        let closing_endpoint = tab.pane(pane_id).map(|pane| pane.endpoint_id);
        if let Some(endpoint) = closing_endpoint {
            sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
        }
        let Some(tab) = st.tabs.get_mut(active) else {
            return;
        };
        let was_zoomed = tab.zoomed_pane.is_some();
        tab.zoomed_pane = None;
        let was_focused = tab.pane_group.focused();
        tab.pane_group.set_focused(pane_id);
        let closed_id = tab.pane_group.focused();
        debug_assert_eq!(closed_id, pane_id);
        let fallback_label = tab_model
            .row_data(active)
            .map(|t| t.title.to_string())
            .unwrap_or_else(|| format!("tab {}", tab.num));

        // Closing any pane (including pane 0) removes it directly from
        // `Tab::panes` in lockstep with `PaneGroup::close_focused`, which
        // renumbers surviving leaf ids above `closed_id` down by one.
        let Some(removed) = tab.remove_pane(closed_id) else {
            tab.pane_group.set_focused(was_focused);
            return;
        };
        tab.is_empty = false;

        let closed = tab.pane_group.close_focused();
        debug_assert_eq!(closed, Some(closed_id));
        if closed_id != was_focused {
            let next_focus = if was_focused > closed_id {
                was_focused - 1
            } else {
                was_focused
            };
            tab.pane_group.set_focused(next_focus);
            tab.last_focused_pane = next_focus;
        } else {
            for pane in tab.panes_iter_mut() {
                pane.sel.clear();
            }
            tab.last_focused_pane = tab.pane_group.focused();
        }
        let new_layout = tab.pane_group.layout();
        let new_focused = tab.pane_group.focused();
        let tab_label = tab.effective_title();
        let closed_label = if !removed.pane.title.is_empty() {
            format!("{} [pane {}]", removed.pane.title, closed_id + 1)
        } else {
            format!("{fallback_label} [pane {}]", closed_id + 1)
        };
        remap_pane_set_after_removal(&mut st.bc_draft, closed_id);
        if was_zoomed
            && let Some(tab) = st.tabs.get_mut(active)
            && tab.pane_group.count() > 1
        {
            settle_tab_pane_sizes(tab, geom, metrics);
        }
        tabs::restore_single_pane_surface_size(&mut st, active);
        (
            Some(removed.pane),
            removed.search_closed,
            closed_label,
            new_layout,
            new_focused,
            tab_label,
        )
    };
    let retired_frame = closed_session
        .as_ref()
        .and_then(|pane| pane.last_frame.clone());

    if let Some(ep) = closed_session {
        let mut st = state.borrow_mut();
        if detach
            && !matches!(
                ep.session.status(),
                SessionStatus::Exited(_) | SessionStatus::Failed(_) | SessionStatus::ResourceLimit
            )
        {
            st.detached.push(DetachedEntry {
                endpoint_id: ep.endpoint_id,
                session: ep.session,
                label: closed_label,
                is_remote: ep.is_remote,
                insecure_transport: ep.insecure_transport,
                kind: ep.kind,
                origin_connection_id: ep.origin_connection_id,
            });
            ui.set_detached_count(st.detached.len() as i32);
        } else {
            ep.session.shutdown();
        }
    }

    // Update tab strip badge.
    {
        let st = state.borrow();
        let active = st.active;
        if let Some(mut item) = tab_model.row_data(active) {
            item.pane_count = st
                .tabs
                .get(active)
                .map(|t| t.pane_group.count() as i32)
                .unwrap_or(1);
            item.title = SharedString::from(tab_label.as_str());
            if let Some(tab) = st.tabs.get(active) {
                let primary = tab.primary_pane();
                item.can_duplicate = primary.origin_connection_id.is_some() || !primary.is_remote;
                item.is_home = tab.is_empty;
                item.color_label = tabs::tab_color_label(tab, &st.conn_tree);
            }
            tab_model.set_row_data(active, item);
        }
    }

    ui.set_pane_layout(layout_to_int(new_layout));
    ui.set_active_pane(new_focused as i32);
    {
        let st = state.borrow();
        if let Some(tab) = st.tabs.get(st.active) {
            let primary = tab.primary_pane();
            ui.set_session_identity(SharedString::from(primary.identity.as_str()));
            ui.set_connecting_kind(SharedString::from(primary.kind.as_str()));
            ui.set_session_insecure(tab.has_insecure_transport());
        }
    }
    if search_closed && ui.get_terminal_search_open() {
        ui.set_terminal_search_open(false);
        search::refresh_search_ui_from(ui, &state.borrow());
    }
    refresh_broadcast_label(state, ui);
    if ui.get_broadcast_target_open() {
        refresh_broadcast_menu_models_for_state(&state.borrow());
    }
    // Re-render and structurally rebuild the active tab's pane model once
    // (also synchronizes `pane-layout`, `active-pane`, and `pane-zoomed`).
    let mut st = state.borrow_mut();
    sessions::render_active_structural(&mut st, ui);
    st.wake_if_live();
    refresh_pane_move_targets_for_state(&st, tab_model, ui);
    sessions::resync_open_session_actions(&st, ui);
    drop(st);
    // The pane model and root image have now been replaced or cleared.
    drop(retired_frame);
    startup::persist_session_tabs(state);
    tabs::defer_focus_active_session(ui);
}

/// Reattach a previously detached session to a new tab.
///
/// The detached entry is consumed — the session is moved from `State::detached`
/// back into the tab list. A new `TerminalRenderer` is created for the session
/// since the old one was discarded when the tab was closed.
pub(super) fn reattach_session(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    entry: DetachedEntry,
) {
    let DetachedEntry {
        endpoint_id,
        session,
        label,
        is_remote,
        insecure_transport,
        kind,
        origin_connection_id,
    } = entry;
    // Use a transient renderer; the session will re-render on first tick.
    let (scale, fonts, font_family, font_size_px) = {
        let st = state.borrow();
        (
            st.scale,
            st.fonts.clone(),
            st.font_family.clone(),
            st.font_size_px,
        )
    };
    // follow the live app theme rather than hardcoding dark.
    let renderer = TerminalRenderer::with_font_system(
        fonts,
        &font_family,
        font_size_px,
        scale,
        util::terminal_theme_for(ui),
    );
    let status_dot = super::session_status_dot(&session.status());
    let initial_status: &'static str = status_dot;
    {
        let mut st = state.borrow_mut();
        let used: Vec<u32> = st.tabs.iter().map(|t| t.num).collect();
        let num = tabs::lowest_free_number(&used);
        let (surface_w, surface_h) = (st.surface_w, st.surface_h);
        st.tabs.push(Tab {
            panes: vec![PaneState {
                endpoint_id,
                session,
                renderer,
                last: None,
                snapshot_gen: 0,
                cached_terminal_image: None,
                cached_terminal_key: None,
                cols: INITIAL_SIZE.cols,
                rows: INITIAL_SIZE.rows,
                scale,
                surface_w,
                surface_h,
                sel: PaneSelectionState::default(),
                last_frame: None,
                rdp_w: 0,
                rdp_h: 0,
                last_rdp_resize_px: None,
                connect_info: None,
                is_remote,
                origin_connection_id,
                // #3: reattach has no live "connecting" moment of its own
                // (a detached session is only ever Connected/Disconnected, never
                // Connecting - see `disposition`), so `kind` never actually
                // renders; `identity` mirrors what's pushed to
                // `set_session_identity` just below.
                identity: label.clone(),
                title: format!("[r] {label}"),
                insecure_transport,
                kind: kind.clone(),
                // I2: same reasoning as `kind` above - reattach never sees
                // a `connecting -> connected` transition, so this is never
                // actually read; `Instant::now` is just a harmless default.
                connect_started: std::time::Instant::now(),
            }],
            pane_group: PaneGroup::single(),
            num,
            is_empty: false,
            custom_title: None,
            last_focused_pane: 0,
            broadcast_target: BroadcastTarget::default(),
            broadcast_saved_groups: Vec::new(),
            search: super::search::SearchState::default(),
            needs_resize: false,
            zoomed_pane: None,
        });
        st.active = st.tabs.len() - 1;
        st.drop_overlay = DropOverlayCache::default();
        let active = st.active;
        let tab_title = st.tabs[active].effective_title();
        let color_label = tabs::tab_color_label(&st.tabs[active], &st.conn_tree);
        st.wake_redraw();
        drop(st);

        tab_model.push(TabItem {
            title: SharedString::from(tab_title),
            id: num as i32,
            status: SharedString::from(initial_status),
            image: slint::Image::default(),
            pane_count: 1,
            // A reattached detached session is always a real connection -
            // never the Home tab.
            is_home: false,
            can_duplicate: origin_connection_id.is_some() || !is_remote,
            move_targets: ModelRc::default(),
            color_label,
        });
        ui.invoke_dismiss_settings_page();
        ui.set_active_tab(active as i32);
        ui.set_tab_scroll_reveal_rev(ui.get_tab_scroll_reveal_rev().wrapping_add(1));
        ui.set_pane_layout(0);
        ui.set_active_pane(0);
        ui.set_pane_zoomed(false);
        ui.set_session_status(SharedString::from(initial_status));
        ui.set_session_identity(SharedString::from(label.as_str()));
        ui.set_connecting_kind(SharedString::from(kind));
        ui.set_overlay_connecting(false);
        ui.set_overlay_error(false);
        ui.set_launchpad_open(false);
        ui.set_rdp_active(false);
        ui.set_session_insecure(insecure_transport);
        startup::persist_session_tabs(state);
    }
    rebuild_pane_cells(state);
    refresh_broadcast_label(state, ui);
    refresh_pane_move_targets(state, tab_model, ui);
    // Update the detached count.
    let count = state.borrow().detached.len();
    ui.set_detached_count(count as i32);
    tabs::defer_focus_active_session(ui);
}

// ── P14.6: Join, separate, and reattach-into-split operations ─────────────────

/// Compute and settle every pane's logical surface dimensions in `tab` from
/// the unsplit session area (`area_w`, `area_h`) and `PaneGroup::rects()`,
/// sending at most one resize per pane whose dimensions or scale changed.
pub(super) fn settle_tab_pane_sizes(
    tab: &mut Tab,
    geom: ViewportGeometry,
    metrics: SplitPaneMetrics,
) {
    if tab.is_empty {
        tab.needs_resize = false;
        return;
    }
    if geom.area_w <= 0.0 || geom.area_h <= 0.0 {
        tab.needs_resize = true;
        return;
    }
    tab.needs_resize = false;
    if tab.pane_group.count() <= 1 {
        let primary = tab.primary_pane_mut();
        let (w, h) = match primary.session.surface() {
            Surface::Framebuffer(_) => (geom.area_w, geom.area_h),
            Surface::TerminalGrid(_) => (geom.term_w, geom.term_h),
        };
        if w <= 0.0 || h <= 0.0 {
            tab.needs_resize = true;
            return;
        }
        if (primary.surface_w - w).abs() > 0.5
            || (primary.surface_h - h).abs() > 0.5
            || (primary.scale - geom.scale).abs() > f32::EPSILON
        {
            primary.surface_w = w;
            primary.surface_h = h;
            primary.cached_terminal_key = None;
            tabs::resize_pane_settled(primary, w, h, geom.scale, geom.font_size_px);
        }
        return;
    }
    for rect in effective_pane_rects(tab) {
        let (content_w, content_h) = split_pane_rect_dims(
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
                inset_terminal_dims(content_w, content_h, metrics.terminal_padding)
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
            tabs::resize_pane_settled(pane, pane_w, pane_h, geom.scale, geom.font_size_px);
        }
    }
}

fn close_tab_search(tab: &mut Tab) -> bool {
    if !tab.search.is_open() {
        return false;
    }
    let target = tab.search.target_pane();
    if let Some((search, pane)) = tab.search_and_pane_mut(target) {
        search.close(pane.session.as_ref());
    }
    true
}

fn reset_tab_broadcast_state(tab: &mut Tab) {
    tab.broadcast_target = BroadcastTarget::Visible;
    tab.broadcast_saved_groups.clear();
}

/// Turn off active broadcast with a toast whenever panes move or a detached
/// session reattaches into a split so a moved pane can never silently receive
/// broadcast input.
fn disarm_broadcast_for_pane_move(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    if !ui.get_broadcast_active() {
        return;
    }
    set_broadcast_active(state, ui, false);
    let (toast_model, toast_next_id) = {
        let st = state.borrow();
        (st.io.toast_model.clone(), st.io.toast_next_id.clone())
    };
    push_toast_with_kind(
        &toast_model,
        &toast_next_id,
        "Broadcast turned off because panes changed.".to_owned(),
        2, // warning
    );
}

pub(super) fn build_tab_item(tab: &Tab, conn_tree: &crate::tree::ConnectionTree) -> TabItem {
    let primary = tab.primary_pane();
    let title = tab.effective_title();
    let status = if tab.is_empty {
        ""
    } else {
        super::session_status_dot(&primary.session.status())
    };
    TabItem {
        title: SharedString::from(title),
        id: tab.num as i32,
        status: SharedString::from(status),
        image: slint::Image::default(),
        pane_count: tab.pane_group.count() as i32,
        is_home: tab.is_empty,
        can_duplicate: !tab.is_empty
            && (primary.origin_connection_id.is_some() || !primary.is_remote),
        move_targets: ModelRc::default(),
        color_label: tabs::tab_color_label(tab, conn_tree),
    }
}

pub(super) fn refresh_has_move_target_tabs(st: &State, ui: &AppWindow) {
    let has_target = st.tabs.iter().enumerate().any(|(idx, tab)| {
        idx != st.active && !tab.is_empty && tab.pane_group.count() < cm_session::MAX_PANES
    });
    ui.set_has_move_target_tabs(has_target);
}

/// Synchronize each single-pane session tab's `"Move into split"` submenu
/// targets (`TabItem.move_targets`) and `AppWindow.has_move_target_tabs`.
/// Skips `set_row_data` for rows whose target list is unchanged so steady-state
/// ticks never churn `Tab` instances.
pub(super) fn refresh_pane_move_targets(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    let st = state.borrow();
    refresh_pane_move_targets_for_state(&st, tab_model, ui);
}

pub(super) fn refresh_pane_move_targets_for_state(
    st: &State,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
) {
    refresh_has_move_target_tabs(st, ui);
    let titles: Vec<String> = (0..st.tabs.len())
        .map(|i| {
            tab_model
                .row_data(i)
                .map(|row| row.title.to_string())
                .unwrap_or_else(|| st.tabs[i].effective_title())
        })
        .collect();

    for (src_idx, src_tab) in st.tabs.iter().enumerate() {
        let Some(mut row) = tab_model.row_data(src_idx) else {
            continue;
        };
        let desired: Vec<crate::generated_ui::PaneMoveTarget> =
            if !src_tab.is_empty && src_tab.pane_group.count() == 1 {
                let mut targets = Vec::new();
                for (dst_idx, dst_tab) in st.tabs.iter().enumerate() {
                    if dst_idx == src_idx
                        || dst_tab.is_empty
                        || dst_tab.pane_group.count() >= cm_session::MAX_PANES
                    {
                        continue;
                    }
                    let title = &titles[dst_idx];
                    let tab_id = dst_tab.num as i32;
                    targets.push(crate::generated_ui::PaneMoveTarget {
                        tab_id,
                        label: SharedString::from(format!("Right of {title}")),
                        is_vertical: false,
                    });
                    targets.push(crate::generated_ui::PaneMoveTarget {
                        tab_id,
                        label: SharedString::from(format!("Below {title}")),
                        is_vertical: true,
                    });
                }
                targets
            } else {
                Vec::new()
            };

        let unchanged = row.move_targets.row_count() == desired.len()
            && desired.iter().enumerate().all(|(idx, want)| {
                row.move_targets.row_data(idx).is_some_and(|have| {
                    have.tab_id == want.tab_id
                        && have.is_vertical == want.is_vertical
                        && have.label == want.label
                })
            });
        if !unchanged {
            row.move_targets = if desired.is_empty() {
                ModelRc::default()
            } else {
                ModelRc::from(Rc::new(VecModel::from(desired)))
            };
            tab_model.set_row_data(src_idx, row);
        }
    }
    if ui.get_tab_list_open() {
        crate::overlay_search::refresh_tab_list(ui);
    }
}

fn sync_tab_model_row(
    tab: &Tab,
    conn_tree: &crate::tree::ConnectionTree,
    tab_model: &Rc<VecModel<TabItem>>,
    idx: usize,
) {
    if let Some(mut item) = tab_model.row_data(idx) {
        let primary = tab.primary_pane();
        item.title = SharedString::from(tab.effective_title());
        item.id = tab.num as i32;
        item.status = SharedString::from(if tab.is_empty {
            ""
        } else {
            super::session_status_dot(&primary.session.status())
        });
        item.pane_count = tab.pane_group.count() as i32;
        item.is_home = tab.is_empty;
        item.can_duplicate =
            !tab.is_empty && (primary.origin_connection_id.is_some() || !primary.is_remote);
        item.color_label = tabs::tab_color_label(tab, conn_tree);
        tab_model.set_row_data(idx, item);
    }
}

fn finalize_pane_move_ui(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    close_search_ui: bool,
) {
    let (active, pane_layout, active_pane) = {
        let st = state.borrow();
        let Some(tab) = st.tabs.get(st.active) else {
            return;
        };
        (st.active, tab.pane_group.layout(), tab.pane_group.focused())
    };
    // Update tab/pane selection properties before re-borrowing `State` for
    // structural rendering so any synchronous Slint observer cannot conflict.
    ui.invoke_dismiss_settings_page();
    ui.set_active_tab(active as i32);
    ui.set_pane_layout(layout_to_int(pane_layout));
    ui.set_active_pane(active_pane as i32);

    {
        let mut st = state.borrow_mut();
        if let Some(tab) = st.tabs.get(active) {
            let status = tab.primary_pane().session.status();
            overlays::update_overlays_from_status(ui, tab, &status);
            let primary = tab.primary_pane();
            ui.set_session_identity(SharedString::from(primary.identity.as_str()));
            ui.set_connecting_kind(SharedString::from(primary.kind.as_str()));
            ui.set_session_insecure(tab.has_insecure_transport());
        }
        let active_search_open = st.tabs.get(active).is_some_and(|tab| tab.search.is_open());
        if ui.get_terminal_search_open() && (close_search_ui || !active_search_open) {
            ui.set_terminal_search_open(false);
            search::refresh_search_ui_from(ui, &st);
        }
        st.scroll_rev = st.scroll_rev.wrapping_add(1);
        sessions::render_active_structural(&mut st, ui);
        ui.set_term_scroll_rev(st.scroll_rev as i32);
        st.wake_redraw();
    }

    refresh_broadcast_label(state, ui);
    if ui.get_broadcast_target_open() {
        ui.set_broadcast_target_open(false);
        refresh_broadcast_menu_models_for_state(&state.borrow());
    }
    refresh_pane_move_targets(state, tab_model, ui);
    startup::persist_session_tabs(state);
    tabs::defer_focus_active_session(ui);
}

/// Move pane `(src_tab, src_pane)` beside `(dst_tab, dst_pane)` in `layout` on
/// `side` without restarting or dropping the live session.
///
/// If the source tab had a single pane, the source tab is removed. Refuses
/// with a toast and changes nothing when either tab is Home, when source and
/// destination are the same pane, when `layout == PaneLayout::Single`, or when
/// a different destination tab is already at `cm_session::MAX_PANES`.
#[allow(clippy::too_many_arguments)]
pub(super) fn move_pane_to_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    src_tab: usize,
    src_pane: usize,
    dst_tab: usize,
    dst_pane: usize,
    layout: PaneLayout,
    side: Side,
) -> bool {
    enum MoveCheck {
        Proceed,
        OutOfRange,
        HomeRefused(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        SamePaneRefused(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        TooSmall(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
    }

    let metrics = split_pane_metrics(ui);
    let check = {
        let st = state.borrow();
        let (area_w, area_h) = st.effective_session_area();
        let limits = extent_limits(area_w, area_h, metrics);
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        match (st.tabs.get(src_tab), st.tabs.get(dst_tab)) {
            (None, _) | (_, None) => MoveCheck::OutOfRange,
            _ if layout == PaneLayout::Single => MoveCheck::OutOfRange,
            (Some(src), Some(dst)) if src.is_empty || dst.is_empty => {
                MoveCheck::HomeRefused(toast_model, toast_next_id)
            }
            (Some(src), Some(dst))
                if src_pane >= src.pane_group.count() || dst_pane >= dst.pane_group.count() =>
            {
                MoveCheck::OutOfRange
            }
            _ if src_tab == dst_tab && src_pane == dst_pane => {
                MoveCheck::SamePaneRefused(toast_model, toast_next_id)
            }
            (_, Some(dst))
                if src_tab != dst_tab && dst.pane_group.count() >= cm_session::MAX_PANES =>
            {
                MoveCheck::AtLimit(toast_model, toast_next_id)
            }
            (_, Some(dst)) if src_tab == dst_tab => {
                match crate::pane_split::check_intra_tab_resplit(
                    &dst.pane_group,
                    src_pane,
                    dst_pane,
                    layout,
                    side,
                    limits,
                ) {
                    cm_core::pane::SplitCheck::TooSmall => {
                        MoveCheck::TooSmall(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::AtLimit => {
                        MoveCheck::AtLimit(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::InvalidTarget => MoveCheck::OutOfRange,
                    cm_core::pane::SplitCheck::Allowed => MoveCheck::Proceed,
                }
            }
            (_, Some(dst)) => match dst
                .pane_group
                .check_split_at(dst_pane, layout, side, limits)
            {
                cm_core::pane::SplitCheck::TooSmall => {
                    MoveCheck::TooSmall(toast_model, toast_next_id)
                }
                cm_core::pane::SplitCheck::AtLimit => {
                    MoveCheck::AtLimit(toast_model, toast_next_id)
                }
                cm_core::pane::SplitCheck::InvalidTarget => MoveCheck::OutOfRange,
                cm_core::pane::SplitCheck::Allowed => MoveCheck::Proceed,
            },
        }
    };

    match check {
        MoveCheck::Proceed => {}
        MoveCheck::OutOfRange => return false,
        MoveCheck::HomeRefused(toast_model, toast_next_id) => {
            push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                "Cannot move panes to or from Home.".to_owned(),
                2,
            );
            return false;
        }
        MoveCheck::SamePaneRefused(toast_model, toast_next_id) => {
            push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                "Cannot move a pane beside itself.".to_owned(),
                2,
            );
            return false;
        }
        MoveCheck::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
            return false;
        }
        MoveCheck::TooSmall(toast_model, toast_next_id) => {
            push_pane_too_small_toast(&toast_model, &toast_next_id);
            return false;
        }
    }

    let intra_tab = src_tab == dst_tab;
    if !intra_tab {
        disarm_broadcast_for_pane_move(state, ui);
    }

    let (removed_src_tab, final_dst_tab, search_closed) = {
        let mut st = state.borrow_mut();
        let geom = st.viewport_geometry();
        if let Some(endpoint) = st
            .tabs
            .get(src_tab)
            .and_then(|t| t.pane(src_pane))
            .map(|p| p.endpoint_id)
        {
            sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
        }

        let prev_active = st.active;
        let mut search_closed = false;

        if intra_tab {
            // Intra-tab move (re-split beside a sibling pane): keep live
            // sessions, selections, scrollback, SearchState, broadcast target
            // membership (including Custom & saved groups), and C2 autobalance
            // intact while remapping dense pane ids in lockstep with PaneGroup.
            if prev_active != src_tab
                && let Some(tab) = st.tabs.get_mut(prev_active)
            {
                search_closed |= close_tab_search(tab);
                for pane in tab.panes_iter_mut() {
                    pane.sel.clear();
                }
            }
            let adjusted_dst = drag_drop::adjust_target_after_source_removal(src_pane, dst_pane);
            let new_pane_idx = {
                let tab = &mut st.tabs[src_tab];
                debug_assert_eq!(tab.panes.len(), tab.pane_group.count());
                tab.zoomed_pane = None;
                let closed = tab.pane_group.close(src_pane);
                debug_assert_eq!(closed, Some(src_pane));
                if closed.is_none() {
                    return false;
                }
                let moved_pane = tab.panes.remove(src_pane);
                let Some(new_pane_idx) = tab.pane_group.split_at(adjusted_dst, layout, side) else {
                    // Defensive rollback should never trigger after validation.
                    tab.panes.insert(src_pane, moved_pane);
                    return false;
                };
                tab.panes.push(moved_pane);
                debug_assert_eq!(tab.panes.len(), tab.pane_group.count());
                debug_assert_eq!(new_pane_idx, tab.panes.len() - 1);
                if let BroadcastTarget::Custom { panes, .. } = &mut tab.broadcast_target {
                    drag_drop::remap_pane_set_after_intra_tab_move(panes, src_pane, new_pane_idx);
                }
                for (_, panes) in &mut tab.broadcast_saved_groups {
                    drag_drop::remap_pane_set_after_intra_tab_move(panes, src_pane, new_pane_idx);
                }
                tab.search.on_pane_moved_intra_tab(src_pane, new_pane_idx);
                tab.last_focused_pane = new_pane_idx;
                settle_tab_pane_sizes(tab, geom, metrics);
                new_pane_idx
            };
            if prev_active == src_tab {
                drag_drop::remap_pane_set_after_intra_tab_move(
                    &mut st.bc_draft,
                    src_pane,
                    new_pane_idx,
                );
            } else {
                st.bc_draft.clear();
            }
            st.active = src_tab;
            st.last_active_tab = src_tab;
            (false, src_tab, search_closed)
        } else {
            if let Some(tab) = st.tabs.get_mut(prev_active) {
                search_closed |= close_tab_search(tab);
            }
            if src_tab != prev_active {
                search_closed |= close_tab_search(&mut st.tabs[src_tab]);
            }
            if dst_tab != prev_active {
                search_closed |= close_tab_search(&mut st.tabs[dst_tab]);
            }
            if prev_active != src_tab
                && prev_active != dst_tab
                && let Some(tab) = st.tabs.get_mut(prev_active)
            {
                for pane in tab.panes_iter_mut() {
                    pane.sel.clear();
                }
            }
            reset_tab_broadcast_state(&mut st.tabs[src_tab]);
            st.tabs[src_tab].zoomed_pane = None;
            reset_tab_broadcast_state(&mut st.tabs[dst_tab]);
            st.tabs[dst_tab].zoomed_pane = None;
            st.bc_draft.clear();

            let src_had_single = st.tabs[src_tab].pane_group.count() == 1;
            let (moved_pane, final_dst_tab) = if src_had_single {
                let mut removed = st.tabs.remove(src_tab);
                let Some(pane) = removed.panes.pop() else {
                    return false;
                };
                let final_dst = if src_tab < dst_tab {
                    dst_tab - 1
                } else {
                    dst_tab
                };
                (pane, final_dst)
            } else {
                let src = &mut st.tabs[src_tab];
                debug_assert_eq!(src.panes.len(), src.pane_group.count());
                let closed = src.pane_group.close(src_pane);
                debug_assert_eq!(closed, Some(src_pane));
                if closed.is_none() {
                    return false;
                }
                let pane = src.panes.remove(src_pane);
                for surviving in src.panes_iter_mut() {
                    surviving.sel.clear();
                }
                src.last_focused_pane = src.pane_group.focused();
                settle_tab_pane_sizes(src, geom, metrics);
                (pane, dst_tab)
            };

            let dst = &mut st.tabs[final_dst_tab];
            debug_assert_eq!(dst.panes.len(), dst.pane_group.count());
            for incumbent in dst.panes_iter_mut() {
                incumbent.sel.clear();
            }
            let Some(new_pane_idx) = dst.pane_group.split_at(dst_pane, layout, side) else {
                return false;
            };
            dst.panes.push(moved_pane);
            debug_assert_eq!(dst.panes.len(), dst.pane_group.count());
            debug_assert_eq!(new_pane_idx, dst.panes.len() - 1);
            dst.last_focused_pane = new_pane_idx;
            settle_tab_pane_sizes(dst, geom, metrics);
            st.active = final_dst_tab;
            st.last_active_tab = final_dst_tab;
            (src_had_single, final_dst_tab, search_closed)
        }
    };

    if removed_src_tab {
        tab_model.remove(src_tab);
    } else if src_tab != final_dst_tab {
        let st = state.borrow();
        sync_tab_model_row(&st.tabs[src_tab], &st.conn_tree, tab_model, src_tab);
    }
    {
        let st = state.borrow();
        sync_tab_model_row(
            &st.tabs[final_dst_tab],
            &st.conn_tree,
            tab_model,
            final_dst_tab,
        );
    }

    finalize_pane_move_ui(state, tab_model, ui, search_closed);
    true
}

/// Separate pane `(src_tab, src_pane)` into pane 0 of a new tab inserted right
/// after `src_tab` and selected. Refused (with a toast) for Home or a
/// single-pane tab.
pub(super) fn move_pane_to_new_tab(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    src_tab: usize,
    src_pane: usize,
) -> bool {
    enum SeparateCheck {
        Proceed,
        OutOfRange,
        HomeRefused(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        SinglePaneRefused(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
    }

    let check = {
        let st = state.borrow();
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        match st.tabs.get(src_tab) {
            None => SeparateCheck::OutOfRange,
            Some(tab) if tab.is_empty => SeparateCheck::HomeRefused(toast_model, toast_next_id),
            Some(tab) if tab.pane_group.count() <= 1 => {
                SeparateCheck::SinglePaneRefused(toast_model, toast_next_id)
            }
            Some(tab) if src_pane >= tab.pane_group.count() => SeparateCheck::OutOfRange,
            Some(_) => SeparateCheck::Proceed,
        }
    };

    match check {
        SeparateCheck::Proceed => {}
        SeparateCheck::OutOfRange => return false,
        SeparateCheck::HomeRefused(toast_model, toast_next_id) => {
            push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                "Cannot move panes to or from Home.".to_owned(),
                2,
            );
            return false;
        }
        SeparateCheck::SinglePaneRefused(toast_model, toast_next_id) => {
            push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                "This tab only has one pane.".to_owned(),
                2,
            );
            return false;
        }
    }

    disarm_broadcast_for_pane_move(state, ui);
    let metrics = split_pane_metrics(ui);

    let (new_tab_idx, search_closed) = {
        let mut st = state.borrow_mut();
        let geom = st.viewport_geometry();
        if let Some(endpoint) = st
            .tabs
            .get(src_tab)
            .and_then(|t| t.pane(src_pane))
            .map(|p| p.endpoint_id)
        {
            sessions::release_pointer_capture_for_endpoint(&mut st, endpoint);
        }

        let prev_active = st.active;
        let mut search_closed = false;
        if let Some(tab) = st.tabs.get_mut(prev_active) {
            search_closed |= close_tab_search(tab);
        }
        if src_tab != prev_active {
            search_closed |= close_tab_search(&mut st.tabs[src_tab]);
            if let Some(tab) = st.tabs.get_mut(prev_active) {
                for pane in tab.panes_iter_mut() {
                    pane.sel.clear();
                }
            }
        }
        reset_tab_broadcast_state(&mut st.tabs[src_tab]);
        st.tabs[src_tab].zoomed_pane = None;
        st.bc_draft.clear();

        let used: Vec<u32> = st.tabs.iter().map(|t| t.num).collect();
        let num = tabs::lowest_free_number(&used);

        let moved_pane = {
            let src = &mut st.tabs[src_tab];
            debug_assert_eq!(src.panes.len(), src.pane_group.count());
            let closed = src.pane_group.close(src_pane);
            debug_assert_eq!(closed, Some(src_pane));
            let pane = src.panes.remove(src_pane);
            for surviving in src.panes_iter_mut() {
                surviving.sel.clear();
            }
            src.last_focused_pane = src.pane_group.focused();
            settle_tab_pane_sizes(src, geom, metrics);
            pane
        };

        let mut new_tab = Tab {
            panes: vec![moved_pane],
            pane_group: PaneGroup::single(),
            num,
            is_empty: false,
            custom_title: None,
            last_focused_pane: 0,
            broadcast_target: BroadcastTarget::default(),
            broadcast_saved_groups: Vec::new(),
            search: super::search::SearchState::default(),
            needs_resize: false,
            zoomed_pane: None,
        };
        settle_tab_pane_sizes(&mut new_tab, geom, metrics);
        let new_tab_idx = src_tab + 1;
        st.tabs.insert(new_tab_idx, new_tab);
        st.active = new_tab_idx;
        st.last_active_tab = new_tab_idx;
        (new_tab_idx, search_closed)
    };

    {
        let st = state.borrow();
        sync_tab_model_row(&st.tabs[src_tab], &st.conn_tree, tab_model, src_tab);
        tab_model.insert(
            new_tab_idx,
            build_tab_item(&st.tabs[new_tab_idx], &st.conn_tree),
        );
    }

    finalize_pane_move_ui(state, tab_model, ui, search_closed);
    true
}

/// Reattach a previously detached session (`detached_idx`) directly into a
/// split pane slot beside `(dst_tab, dst_pane)` in `layout` on `side`.
///
/// Refuses (with a toast) when `dst_tab` is Home or already at
/// `cm_session::MAX_PANES`.
#[allow(clippy::too_many_arguments)]
pub(super) fn reattach_into_split(
    state: &Rc<RefCell<State>>,
    tab_model: &Rc<VecModel<TabItem>>,
    ui: &AppWindow,
    detached_idx: usize,
    dst_tab: usize,
    dst_pane: usize,
    layout: PaneLayout,
    side: Side,
) -> bool {
    enum ReattachCheck {
        Proceed,
        OutOfRange,
        HomeRefused(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        AtLimit(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
        TooSmall(Rc<VecModel<ToastEntry>>, Rc<RefCell<i32>>),
    }

    let metrics = split_pane_metrics(ui);
    let check = {
        let st = state.borrow();
        let (area_w, area_h) = st.effective_session_area();
        let limits = extent_limits(area_w, area_h, metrics);
        let toast_model = st.io.toast_model.clone();
        let toast_next_id = st.io.toast_next_id.clone();
        if detached_idx >= st.detached.len() || layout == PaneLayout::Single {
            ReattachCheck::OutOfRange
        } else {
            match st.tabs.get(dst_tab) {
                None => ReattachCheck::OutOfRange,
                Some(tab) if tab.is_empty => ReattachCheck::HomeRefused(toast_model, toast_next_id),
                Some(tab) if dst_pane >= tab.pane_group.count() => ReattachCheck::OutOfRange,
                Some(tab) => match tab
                    .pane_group
                    .check_split_at(dst_pane, layout, side, limits)
                {
                    cm_core::pane::SplitCheck::AtLimit => {
                        ReattachCheck::AtLimit(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::TooSmall => {
                        ReattachCheck::TooSmall(toast_model, toast_next_id)
                    }
                    cm_core::pane::SplitCheck::InvalidTarget => ReattachCheck::OutOfRange,
                    cm_core::pane::SplitCheck::Allowed => ReattachCheck::Proceed,
                },
            }
        }
    };

    match check {
        ReattachCheck::Proceed => {}
        ReattachCheck::OutOfRange => return false,
        ReattachCheck::HomeRefused(toast_model, toast_next_id) => {
            push_toast_with_kind(
                &toast_model,
                &toast_next_id,
                "Cannot reattach a session into Home.".to_owned(),
                2,
            );
            return false;
        }
        ReattachCheck::AtLimit(toast_model, toast_next_id) => {
            push_pane_limit_toast(&toast_model, &toast_next_id);
            return false;
        }
        ReattachCheck::TooSmall(toast_model, toast_next_id) => {
            push_pane_too_small_toast(&toast_model, &toast_next_id);
            return false;
        }
    }

    disarm_broadcast_for_pane_move(state, ui);

    let (scale, fonts, font_family, font_size_px) = {
        let st = state.borrow();
        (
            st.scale,
            st.fonts.clone(),
            st.font_family.clone(),
            st.font_size_px,
        )
    };
    let renderer = TerminalRenderer::with_font_system(
        fonts,
        &font_family,
        font_size_px,
        scale,
        util::terminal_theme_for(ui),
    );

    let (search_closed, detached_remaining) = {
        let mut st = state.borrow_mut();
        let geom = st.viewport_geometry();
        let entry = st.detached.remove(detached_idx);
        let DetachedEntry {
            endpoint_id,
            session,
            label,
            is_remote,
            insecure_transport,
            kind,
            origin_connection_id,
        } = entry;

        let prev_active = st.active;
        let mut search_closed = false;
        if let Some(tab) = st.tabs.get_mut(prev_active) {
            search_closed |= close_tab_search(tab);
        }
        if dst_tab != prev_active {
            search_closed |= close_tab_search(&mut st.tabs[dst_tab]);
            if let Some(tab) = st.tabs.get_mut(prev_active) {
                for pane in tab.panes_iter_mut() {
                    pane.sel.clear();
                }
            }
        }
        reset_tab_broadcast_state(&mut st.tabs[dst_tab]);
        st.tabs[dst_tab].zoomed_pane = None;
        st.bc_draft.clear();

        let dst = &mut st.tabs[dst_tab];
        debug_assert_eq!(dst.panes.len(), dst.pane_group.count());
        for incumbent in dst.panes_iter_mut() {
            incumbent.sel.clear();
        }
        let new_pane_idx = dst
            .pane_group
            .split_at(dst_pane, layout, side)
            .expect("validated destination below MAX_PANES");
        dst.panes.push(PaneState {
            endpoint_id,
            session,
            renderer,
            last: None,
            snapshot_gen: 0,
            cached_terminal_image: None,
            cached_terminal_key: None,
            cols: INITIAL_SIZE.cols,
            rows: INITIAL_SIZE.rows,
            scale,
            surface_w: 0.0,
            surface_h: 0.0,
            sel: PaneSelectionState::default(),
            last_frame: None,
            rdp_w: 0,
            rdp_h: 0,
            last_rdp_resize_px: None,
            connect_info: None,
            is_remote,
            origin_connection_id,
            identity: label.clone(),
            title: format!("[r] {label}"),
            insecure_transport,
            kind,
            connect_started: std::time::Instant::now(),
        });
        debug_assert_eq!(dst.panes.len(), dst.pane_group.count());
        debug_assert_eq!(new_pane_idx, dst.panes.len() - 1);
        dst.last_focused_pane = new_pane_idx;
        settle_tab_pane_sizes(dst, geom, metrics);
        st.active = dst_tab;
        st.last_active_tab = dst_tab;
        (search_closed, st.detached.len())
    };

    {
        let st = state.borrow();
        sync_tab_model_row(&st.tabs[dst_tab], &st.conn_tree, tab_model, dst_tab);
    }
    ui.set_detached_count(detached_remaining as i32);
    finalize_pane_move_ui(state, tab_model, ui, search_closed);
    true
}

// ── P14.14 Slice (a): Tab dock into split & intra-tab pane-chrome drag ────────

/// Cached scalar state of the session-area drop-zone overlay.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct DropOverlayCache {
    pub(super) active: bool,
    pub(super) visible: bool,
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) w: f32,
    pub(super) h: f32,
    pub(super) hint: String,
}

fn resolve_drop_area_dims(area_w: f32, area_h: f32, st: &State) -> (f32, f32) {
    let w = if area_w.is_finite() && area_w > 0.0 {
        area_w
    } else {
        st.surface_w
    };
    let h = if area_h.is_finite() && area_h > 0.0 {
        area_h
    } else {
        st.surface_h
    };
    (w, h)
}

fn apply_drop_overlay_ui(ui: &AppWindow, next: &DropOverlayCache) {
    if ui.get_drop_drag_active() != next.active {
        ui.set_drop_drag_active(next.active);
    }
    if ui.get_drop_zone_visible() != next.visible {
        ui.set_drop_zone_visible(next.visible);
    }
    if next.visible {
        if (ui.get_drop_zone_x() - next.x).abs() > 0.25 {
            ui.set_drop_zone_x(next.x);
        }
        if (ui.get_drop_zone_y() - next.y).abs() > 0.25 {
            ui.set_drop_zone_y(next.y);
        }
        if (ui.get_drop_zone_w() - next.w).abs() > 0.25 {
            ui.set_drop_zone_w(next.w);
        }
        if (ui.get_drop_zone_h() - next.h).abs() > 0.25 {
            ui.set_drop_zone_h(next.h);
        }
    }
    if ui.get_drag_status_hint().as_str() != next.hint.as_str() {
        ui.set_drag_status_hint(SharedString::from(next.hint.as_str()));
    }
}

fn drop_overlay_ui_matches(ui: &AppWindow, next: &DropOverlayCache) -> bool {
    ui.get_drop_drag_active() == next.active
        && ui.get_drop_zone_visible() == next.visible
        && ui.get_drag_status_hint().as_str() == next.hint.as_str()
        && (!next.visible
            || ((ui.get_drop_zone_x() - next.x).abs() <= 0.25
                && (ui.get_drop_zone_y() - next.y).abs() <= 0.25
                && (ui.get_drop_zone_w() - next.w).abs() <= 0.25
                && (ui.get_drop_zone_h() - next.h).abs() <= 0.25))
}

pub(super) fn clear_drop_overlay(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    let cleared = DropOverlayCache::default();
    if let Ok(mut st) = state.try_borrow_mut() {
        st.drop_overlay = cleared.clone();
    }
    apply_drop_overlay_ui(ui, &cleared);
}

fn evaluate_tab_dock_hit(
    st: &State,
    src_tab: usize,
    pointer_x: f32,
    pointer_y: f32,
    area_w: f32,
    area_h: f32,
    metrics: SplitPaneMetrics,
) -> (
    DropOverlayCache,
    Option<(usize, usize, drag_drop::DropZone)>,
) {
    let split_gutter = metrics.gutter;
    let active_tab = st.active;
    let (Some(src), Some(dst)) = (st.tabs.get(src_tab), st.tabs.get(active_tab)) else {
        return (DropOverlayCache::default(), None);
    };
    match drag_drop::check_tab_dock_eligibility(
        src_tab,
        src.is_empty,
        src.pane_group.count(),
        active_tab,
        dst.is_empty,
        dst.pane_group.count(),
    ) {
        drag_drop::TabDockEligibility::Ineligible(hint) => (
            DropOverlayCache {
                active: !src.is_empty,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: hint.into_owned(),
            },
            None,
        ),
        drag_drop::TabDockEligibility::Eligible => {
            let (w, h) = resolve_drop_area_dims(area_w, area_h, st);
            let gutter = if dst.pane_group.count() > 1 {
                split_gutter
            } else {
                0.0
            };
            let rects = drag_drop::scaled_pane_rects(&effective_pane_rects(dst), w, h, gutter);
            let hit = drag_drop::hit_test_drop_zone(
                drag_drop::HitMode::EdgeOnly,
                pointer_x,
                pointer_y,
                &rects,
                None,
            );
            if let Some((target_pane, zone)) = hit
                && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
            {
                if let Some((layout, side)) = zone.to_split() {
                    let limits = extent_limits(w, h, metrics);
                    if !dst
                        .pane_group
                        .can_split_at_within(target_pane, layout, side, limits)
                    {
                        return (
                            DropOverlayCache {
                                active: true,
                                visible: false,
                                x: 0.0,
                                y: 0.0,
                                w: 0.0,
                                h: 0.0,
                                hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                            },
                            None,
                        );
                    }
                }
                let (rx, ry, rw, rh) = drag_drop::drop_zone_preview_rect(pane_rect, zone);
                (
                    DropOverlayCache {
                        active: true,
                        visible: true,
                        x: rx,
                        y: ry,
                        w: rw,
                        h: rh,
                        hint: String::new(),
                    },
                    Some((active_tab, target_pane, zone)),
                )
            } else {
                (
                    DropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: String::new(),
                    },
                    None,
                )
            }
        }
    }
}

fn evaluate_pane_drag_hit(
    st: &State,
    source_pane: usize,
    pointer_x: f32,
    pointer_y: f32,
    area_w: f32,
    area_h: f32,
    metrics: SplitPaneMetrics,
) -> (
    DropOverlayCache,
    Option<(usize, usize, drag_drop::DropZone)>,
) {
    let split_gutter = metrics.gutter;
    let active_tab = st.active;
    let Some(tab) = st.tabs.get(active_tab) else {
        return (DropOverlayCache::default(), None);
    };
    if tab.is_empty
        || tab.pane_group.count() <= 1
        || tab.zoomed_pane.is_some()
        || source_pane >= tab.pane_group.count()
    {
        return (DropOverlayCache::default(), None);
    }
    let (w, h) = resolve_drop_area_dims(area_w, area_h, st);
    let rects = drag_drop::scaled_pane_rects(&effective_pane_rects(tab), w, h, split_gutter);
    let hit = drag_drop::hit_test_drop_zone(
        drag_drop::HitMode::CenterAndEdges,
        pointer_x,
        pointer_y,
        &rects,
        Some(source_pane),
    );
    if let Some((target_pane, zone)) = hit
        && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
    {
        if let Some((layout, side)) = zone.to_split() {
            let limits = extent_limits(w, h, metrics);
            if !matches!(
                crate::pane_split::check_intra_tab_resplit(
                    &tab.pane_group,
                    source_pane,
                    target_pane,
                    layout,
                    side,
                    limits,
                ),
                cm_core::pane::SplitCheck::Allowed
            ) {
                return (
                    DropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                    },
                    None,
                );
            }
        }
        let (rx, ry, rw, rh) = drag_drop::drop_zone_preview_rect(pane_rect, zone);
        (
            DropOverlayCache {
                active: true,
                visible: true,
                x: rx,
                y: ry,
                w: rw,
                h: rh,
                hint: String::new(),
            },
            Some((active_tab, target_pane, zone)),
        )
    } else {
        (
            DropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: String::new(),
            },
            None,
        )
    }
}

fn wire_tab_dock_drag(ctx: &Ctx) {
    ctx.ui.on_tab_dock_move({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |tab_idx, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_drop_overlay(&state, &ui);
                return;
            }
            let Ok(src_tab) = usize::try_from(tab_idx) else {
                clear_drop_overlay(&state, &ui);
                return;
            };
            let metrics = split_pane_metrics(&ui);
            let next = {
                let mut st = state.borrow_mut();
                let (next, _) = evaluate_tab_dock_hit(
                    &st, src_tab, pointer_x, pointer_y, area_w, area_h, metrics,
                );
                if st.drop_overlay == next && drop_overlay_ui_matches(&ui, &next) {
                    None
                } else {
                    st.drop_overlay = next.clone();
                    Some(next)
                }
            };
            if let Some(next) = next {
                apply_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ctx.ui.on_tab_dock_drop({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |tab_idx, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_drop_overlay(&state, &ui);
                return;
            }
            let metrics = split_pane_metrics(&ui);
            let drop_plan = {
                let mut st = state.borrow_mut();
                st.drop_overlay = DropOverlayCache::default();
                usize::try_from(tab_idx).ok().and_then(|src_tab| {
                    let (_, hit) = evaluate_tab_dock_hit(
                        &st, src_tab, pointer_x, pointer_y, area_w, area_h, metrics,
                    );
                    hit.and_then(|(active_tab, target_pane, zone)| {
                        zone.to_split()
                            .map(|(layout, side)| (src_tab, active_tab, target_pane, layout, side))
                    })
                })
            };
            apply_drop_overlay_ui(&ui, &DropOverlayCache::default());
            if let Some((src_tab, active_tab, target_pane, layout, side)) = drop_plan {
                move_pane_to_tab(
                    &state,
                    &tab_model,
                    &ui,
                    src_tab,
                    0,
                    active_tab,
                    target_pane,
                    layout,
                    side,
                );
            }
        }
    });

    ctx.ui.on_tab_dock_cancel({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                clear_drop_overlay(&state, &ui);
            }
        }
    });
}

fn wire_pane_chrome_drag(ctx: &Ctx) {
    ctx.ui.on_pane_drag_move({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |source_pane, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(source_pane) = usize::try_from(source_pane) else {
                clear_drop_overlay(&state, &ui);
                return;
            };
            let metrics = split_pane_metrics(&ui);
            let next = {
                let mut st = state.borrow_mut();
                let (next, _) = evaluate_pane_drag_hit(
                    &st,
                    source_pane,
                    pointer_x,
                    pointer_y,
                    area_w,
                    area_h,
                    metrics,
                );
                if st.drop_overlay == next && drop_overlay_ui_matches(&ui, &next) {
                    None
                } else {
                    st.drop_overlay = next.clone();
                    Some(next)
                }
            };
            if let Some(next) = next {
                apply_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ctx.ui.on_pane_drag_drop({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        move |source_pane, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            let metrics = split_pane_metrics(&ui);
            let drop_plan = {
                let mut st = state.borrow_mut();
                st.drop_overlay = DropOverlayCache::default();
                usize::try_from(source_pane).ok().and_then(|source_pane| {
                    let (_, hit) = evaluate_pane_drag_hit(
                        &st,
                        source_pane,
                        pointer_x,
                        pointer_y,
                        area_w,
                        area_h,
                        metrics,
                    );
                    hit.map(|(active_tab, target_pane, zone)| {
                        (active_tab, source_pane, target_pane, zone)
                    })
                })
            };
            apply_drop_overlay_ui(&ui, &DropOverlayCache::default());
            if let Some((active_tab, source_pane, target_pane, zone)) = drop_plan {
                match zone.to_split() {
                    None => {
                        swap_panes_in_active_tab(&state, &ui, source_pane, target_pane);
                    }
                    Some((layout, side)) => {
                        move_pane_to_tab(
                            &state,
                            &tab_model,
                            &ui,
                            active_tab,
                            source_pane,
                            active_tab,
                            target_pane,
                            layout,
                            side,
                        );
                    }
                }
            }
        }
    });

    ctx.ui.on_pane_drag_cancel({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                clear_drop_overlay(&state, &ui);
            }
        }
    });
}

fn evaluate_tree_session_hit(
    st: &State,
    pointer_x: f32,
    pointer_y: f32,
    area_w: f32,
    area_h: f32,
    metrics: SplitPaneMetrics,
) -> (
    DropOverlayCache,
    Option<(usize, usize, drag_drop::DropZone)>,
) {
    let split_gutter = metrics.gutter;
    let active_tab = st.active;
    let Some(dst) = st.tabs.get(active_tab) else {
        return (DropOverlayCache::default(), None);
    };
    let execute_blocked = sessions::agent_mode_execute_blocked(&st.agent_mode);
    match drag_drop::check_tree_session_drop_eligibility(
        dst.is_empty,
        dst.pane_group.count(),
        execute_blocked,
    ) {
        drag_drop::TabDockEligibility::Ineligible(hint) => (
            DropOverlayCache {
                active: true,
                visible: false,
                x: 0.0,
                y: 0.0,
                w: 0.0,
                h: 0.0,
                hint: hint.into_owned(),
            },
            None,
        ),
        drag_drop::TabDockEligibility::Eligible => {
            let (w, h) = resolve_drop_area_dims(area_w, area_h, st);
            let gutter = if dst.pane_group.count() > 1 {
                split_gutter
            } else {
                0.0
            };
            let rects = drag_drop::scaled_pane_rects(&effective_pane_rects(dst), w, h, gutter);
            let hit = drag_drop::hit_test_drop_zone(
                drag_drop::HitMode::EdgeOnly,
                pointer_x,
                pointer_y,
                &rects,
                None,
            );
            if let Some((target_pane, zone)) = hit
                && let Some(pane_rect) = rects.iter().find(|r| r.id == target_pane)
            {
                if let Some((layout, side)) = zone.to_split() {
                    let limits = extent_limits(w, h, metrics);
                    if !dst
                        .pane_group
                        .can_split_at_within(target_pane, layout, side, limits)
                    {
                        return (
                            DropOverlayCache {
                                active: true,
                                visible: false,
                                x: 0.0,
                                y: 0.0,
                                w: 0.0,
                                h: 0.0,
                                hint: crate::pane_split::PANE_TOO_SMALL_TOAST.to_owned(),
                            },
                            None,
                        );
                    }
                }
                let (rx, ry, rw, rh) = drag_drop::drop_zone_preview_rect(pane_rect, zone);
                (
                    DropOverlayCache {
                        active: true,
                        visible: true,
                        x: rx,
                        y: ry,
                        w: rw,
                        h: rh,
                        hint: String::new(),
                    },
                    Some((active_tab, target_pane, zone)),
                )
            } else {
                (
                    DropOverlayCache {
                        active: true,
                        visible: false,
                        x: 0.0,
                        y: 0.0,
                        w: 0.0,
                        h: 0.0,
                        hint: String::new(),
                    },
                    None,
                )
            }
        }
    }
}

fn wire_tree_session_drag(ctx: &Ctx) {
    ctx.ui.on_tree_session_drag_move({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |conn_id_str, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_drop_overlay(&state, &ui);
                return;
            }
            let Ok(conn_id) = crate::domain_ui_id::parse_connection_id(conn_id_str.as_str()) else {
                clear_drop_overlay(&state, &ui);
                return;
            };
            let metrics = split_pane_metrics(&ui);
            let next = {
                let mut st = state.borrow_mut();
                if st.conn_tree.conn_by_id(conn_id.get()).is_none() {
                    let cleared = DropOverlayCache::default();
                    st.drop_overlay = cleared.clone();
                    Some(cleared)
                } else {
                    let (next, _) = evaluate_tree_session_hit(
                        &st, pointer_x, pointer_y, area_w, area_h, metrics,
                    );
                    if st.drop_overlay == next && drop_overlay_ui_matches(&ui, &next) {
                        None
                    } else {
                        st.drop_overlay = next.clone();
                        Some(next)
                    }
                }
            };
            if let Some(next) = next {
                apply_drop_overlay_ui(&ui, &next);
            }
        }
    });

    ctx.ui.on_tree_session_drag_drop({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let hk_pending = ctx.hk_pending.clone();
        let kbd_pending = ctx.kbd_pending.clone();
        let cert_pending = ctx.cert_pending.clone();
        let secrets = ctx.secrets.clone();
        let toast_model = ctx.toast_model.clone();
        let toast_next_id = ctx.toast_next_id.clone();
        let weak = ctx.ui.as_weak();
        move |conn_id_str, pointer_x, pointer_y, area_w, area_h| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_settings_page_open() {
                clear_drop_overlay(&state, &ui);
                return;
            }
            let metrics = split_pane_metrics(&ui);
            enum DropOutcome {
                None,
                ExecuteBlocked(String),
                Split {
                    conn_id: i64,
                    target_pane: usize,
                    layout: PaneLayout,
                    side: Side,
                },
            }
            let outcome = {
                let mut st = state.borrow_mut();
                st.drop_overlay = DropOverlayCache::default();
                if let Ok(conn_id) = crate::domain_ui_id::parse_connection_id(conn_id_str.as_str())
                    && let Some(conn) = st.conn_tree.conn_by_id(conn_id.get())
                {
                    let conn_name = conn.name.clone();
                    if sessions::agent_mode_execute_blocked(&st.agent_mode) {
                        DropOutcome::ExecuteBlocked(conn_name)
                    } else {
                        let (_, hit) = evaluate_tree_session_hit(
                            &st,
                            pointer_x,
                            pointer_y,
                            area_w,
                            area_h,
                            metrics,
                        );
                        match hit.and_then(|(_, target_pane, zone)| {
                            zone.to_split().map(|(layout, side)| DropOutcome::Split {
                                conn_id: conn_id.get(),
                                target_pane,
                                layout,
                                side,
                            })
                        }) {
                            Some(split) => split,
                            None => DropOutcome::None,
                        }
                    }
                } else {
                    DropOutcome::None
                }
            };
            apply_drop_overlay_ui(&ui, &DropOverlayCache::default());
            match outcome {
                DropOutcome::None => {}
                DropOutcome::ExecuteBlocked(conn_name) => {
                    tracing::warn!(
                        conn = %conn_name,
                        "agent mode: tree-to-session split drop blocked while automation is active without execute scope"
                    );
                    push_toast(
                        &toast_model,
                        &toast_next_id,
                        format!("{conn_name}: agent mode: execute scope not granted"),
                    );
                }
                DropOutcome::Split {
                    conn_id,
                    target_pane,
                    layout,
                    side,
                } => {
                    connect_in_split_at(
                        &state,
                        &tab_model,
                        &ui,
                        &weak,
                        &hk_pending,
                        &kbd_pending,
                        &cert_pending,
                        &secrets,
                        &toast_model,
                        &toast_next_id,
                        conn_id,
                        Some(target_pane),
                        layout,
                        side,
                    );
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal_renderer::TerminalTheme;
    use cm_core::terminal::GridSnapshot;

    /// A `Session` that records every `send_input` call — the "mock sink"
    /// the API contract asks broadcast-targeting tests to assert against.
    struct RecordingSession {
        surface: Surface,
        status: SessionStatus,
        cancellation: cm_core::SessionCancelHandle,
        sent: Arc<Mutex<Vec<SessionInput>>>,
        resized: Arc<Mutex<Vec<TerminalSize>>>,
        resized_pixels: Arc<Mutex<Vec<(u32, u32)>>>,
    }

    type PixelResizeSink = Arc<Mutex<Vec<(u32, u32)>>>;

    type RecordingSessionParts = (
        RecordingSession,
        Arc<Mutex<Vec<SessionInput>>>,
        Arc<Mutex<Vec<TerminalSize>>>,
    );

    impl RecordingSession {
        fn new() -> (Self, Arc<Mutex<Vec<SessionInput>>>) {
            let (session, sent, _resized) = Self::new_with_resize_sink();
            (session, sent)
        }

        fn new_with_status(status: SessionStatus) -> (Self, Arc<Mutex<Vec<SessionInput>>>) {
            let (mut session, sent) = Self::new();
            session.status = status;
            (session, sent)
        }

        fn new_with_resize_sink() -> RecordingSessionParts {
            let (_tx, rx) = cm_core::latest::latest_channel::<cm_core::StagedArc<GridSnapshot>>();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let resized = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    surface: Surface::TerminalGrid(rx),
                    status: SessionStatus::Connected,
                    cancellation: cm_core::SessionCancelHandle::new(|| {}),
                    sent: sent.clone(),
                    resized: resized.clone(),
                    resized_pixels: Arc::new(Mutex::new(Vec::new())),
                },
                sent,
                resized,
            )
        }

        /// A `Surface::Framebuffer`-backed session — the RDP pane shape
        /// used to verify `build_pane_cells` produces a correct
        /// `is_rdp` cell without needing a reachable RDP host (see the
        /// RDP-in-pane behavior without a reachable host.
        fn new_rdp() -> Self {
            Self::new_rdp_with_pixel_sink().0
        }

        fn new_rdp_with_sink() -> (Self, Arc<Mutex<Vec<SessionInput>>>) {
            let (session, _resized) = Self::new_rdp_with_pixel_sink();
            let sent = session.sent.clone();
            (session, sent)
        }

        fn new_rdp_with_pixel_sink() -> (Self, PixelResizeSink) {
            let (_tx, rx) =
                cm_core::latest::latest_channel::<cm_core::StagedArc<cm_session::FrameUpdate>>();
            let resized_pixels = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    surface: Surface::Framebuffer(rx),
                    status: SessionStatus::Connected,
                    cancellation: cm_core::SessionCancelHandle::new(|| {}),
                    sent: Arc::new(Mutex::new(Vec::new())),
                    resized: Arc::new(Mutex::new(Vec::new())),
                    resized_pixels: resized_pixels.clone(),
                },
                resized_pixels,
            )
        }
    }

    impl Session for RecordingSession {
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
        fn try_admit(&self, command: cm_core::SessionCommand) -> cm_core::AdmissionResult {
            match command {
                cm_core::SessionCommand::Input(input) => {
                    if matches!(self.surface, Surface::Framebuffer(_))
                        && !matches!(input, SessionInput::Rdp(_) | SessionInput::RdpClipboard(_))
                    {
                        return cm_core::AdmissionResult::Unsupported {
                            command: cm_core::SessionCommandKind::Input,
                            session: cm_core::SessionKind::Rdp,
                        };
                    }
                    self.sent.lock().unwrap().push(input);
                }
                cm_core::SessionCommand::ResizeCells { cols, rows } => self
                    .resized
                    .lock()
                    .unwrap()
                    .push(TerminalSize { cols, rows }),
                cm_core::SessionCommand::ResizePixels { width, height } => {
                    self.resized_pixels.lock().unwrap().push((width, height));
                }
                // Surface refresh is a transport-side lifecycle command;
                // this recording UI fake has no surface producer to refresh.
                cm_core::SessionCommand::RefreshSurface => {}
            }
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

    /// Build a `count`-pane tab, each pane backed by its own `RecordingSession`.
    /// Returns the tab plus each pane's sent-input sink in pane-id order.
    fn test_tab(count: usize) -> (Tab, Vec<Arc<Mutex<Vec<SessionInput>>>>) {
        assert!(count >= 1);
        let fonts = TerminalFontSystem::shared();
        let mk_renderer = || {
            TerminalRenderer::with_font_system(
                fonts.clone(),
                cm_core::DEFAULT_TERMINAL_FONT_FAMILY,
                15.0,
                1.0,
                TerminalTheme::dark(),
            )
        };

        let mut pane_group = PaneGroup::single();
        let mut panes = Vec::with_capacity(count);
        let mut sinks = Vec::with_capacity(count);
        for idx in 0..count {
            if idx > 0 {
                pane_group
                    .split(PaneLayout::HSplit)
                    .expect("test pane count must stay under MAX_PANES");
            }
            let (session, sink) = RecordingSession::new();
            sinks.push(sink);
            panes.push(PaneState {
                endpoint_id: cm_core::SessionEndpointId(idx as u64 + 1),
                session: Box::new(session),
                renderer: mk_renderer(),
                last: None,
                snapshot_gen: 0,
                cached_terminal_image: None,
                cached_terminal_key: None,
                cols: 80,
                rows: 24,
                scale: 1.0,
                surface_w: 400.0,
                surface_h: 300.0,
                sel: PaneSelectionState::default(),
                last_frame: None,
                rdp_w: 0,
                rdp_h: 0,
                last_rdp_resize_px: None,
                connect_info: None,
                is_remote: false,
                origin_connection_id: None,
                identity: String::new(),
                title: "Local shell".to_owned(),
                insecure_transport: false,
                kind: String::new(),
                connect_started: std::time::Instant::now(),
            });
        }

        let tab = Tab {
            panes,
            pane_group,
            num: 1,
            is_empty: false,
            custom_title: None,
            last_focused_pane: 0,
            broadcast_target: BroadcastTarget::default(),
            broadcast_saved_groups: Vec::new(),
            search: super::search::SearchState::default(),
            needs_resize: false,
            zoomed_pane: None,
        };
        (tab, sinks)
    }

    #[test]
    fn broadcast_visible_targets_all_panes() {
        let (tab, sinks) = test_tab(3);
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"x".to_vec())]);
        for (id, sink) in sinks.iter().enumerate() {
            assert_eq!(
                sink.lock().unwrap().len(),
                1,
                "Visible must reach pane {id}"
            );
        }
    }

    #[test]
    fn broadcast_custom_targets_only_selected_panes() {
        let (mut tab, sinks) = test_tab(3);
        // Target panes 0 and 2 only - pane 1 must NOT receive the input.
        tab.broadcast_target = BroadcastTarget::Custom {
            name: None,
            panes: BTreeSet::from([0, 2]),
        };
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"x".to_vec())]);
        assert_eq!(sinks[0].lock().unwrap().len(), 1, "pane 0 is targeted");
        assert_eq!(sinks[1].lock().unwrap().len(), 0, "pane 1 is NOT targeted");
        assert_eq!(sinks[2].lock().unwrap().len(), 1, "pane 2 is targeted");
    }

    #[test]
    fn broadcast_custom_drops_stale_pane_ids() {
        // A saved custom selection referencing a pane id that no longer
        // exists (e.g. closed since saving) must never panic and must never
        // "spill over" onto an unrelated pane.
        let (mut tab, sinks) = test_tab(2);
        tab.broadcast_target = BroadcastTarget::Custom {
            name: None,
            panes: BTreeSet::from([0, 5]), // 5 doesn't exist (count == 2)
        };
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"x".to_vec())]);
        assert_eq!(sinks[0].lock().unwrap().len(), 1);
        assert_eq!(sinks[1].lock().unwrap().len(), 0);
    }

    #[test]
    fn resolve_broadcast_recipients_matches_fan_out_and_pane_cells_across_modes() {
        // 1. All panes (mixed live terminals + RDP pane + dead terminal panes):
        //    `resolve_broadcast_recipients`, `broadcast_fan_out`, and
        //    `build_pane_cells` must agree 100%, excluding RDP and non-active
        //    panes alike (and never attempting unsupported terminal input on RDP).
        let (mut tab, mut sinks) = test_tab(4);
        let (rdp_session, rdp_sink) = RecordingSession::new_rdp_with_sink();
        assert!(
            matches!(
                rdp_session.try_admit(cm_core::SessionCommand::Input(SessionInput::Paste(
                    b"probe".to_vec()
                ))),
                cm_core::AdmissionResult::Unsupported { .. }
            ),
            "RecordingSession RDP double must reject non-RDP input like real RDP sessions"
        );
        tab.pane_mut(2).unwrap().session = Box::new(rdp_session);
        tab.pane_mut(2).unwrap().kind = "RDP".to_owned();
        sinks[2] = rdp_sink;

        let (dead_session, dead_sink) =
            RecordingSession::new_with_status(SessionStatus::Disconnected);
        tab.pane_mut(3).unwrap().session = Box::new(dead_session);
        sinks[3] = dead_sink;

        // Broadcast off -> empty set, all cells unmarked.
        assert!(resolve_broadcast_recipients(&tab, false).is_empty());
        let off_cells = build_pane_cells(&mut tab, 0, false, &[], &[]);
        assert_eq!(off_cells.len(), 4);
        assert!(
            off_cells.iter().all(|c| !c.receives_broadcast),
            "broadcast off must leave every PaneCell unmarked"
        );

        // "all panes" -> only live terminal panes {0, 1} receive input & marks;
        // RDP pane 2 and Disconnected pane 3 are excluded identically.
        let visible_recipients = resolve_broadcast_recipients(&tab, true);
        assert_eq!(visible_recipients, BTreeSet::from([0, 1]));
        let visible_cells = build_pane_cells(&mut tab, 0, true, &[], &[]);
        let visible_marked: BTreeSet<usize> = visible_cells
            .iter()
            .filter(|c| c.receives_broadcast)
            .map(|c| c.pane as usize)
            .collect();
        assert_eq!(visible_marked, visible_recipients);
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"all".to_vec())]);
        let visible_delivered: BTreeSet<usize> = sinks
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.lock().unwrap().is_empty())
            .map(|(id, _)| id)
            .collect();
        assert_eq!(visible_delivered, visible_recipients);

        // 2. Custom selection including RDP (2), Disconnected (3), and stale (9).
        for s in &sinks {
            s.lock().unwrap().clear();
        }
        tab.broadcast_target = BroadcastTarget::Custom {
            name: None,
            panes: BTreeSet::from([0, 2, 3, 9]),
        };
        let custom_recipients = resolve_broadcast_recipients(&tab, true);
        assert_eq!(custom_recipients, BTreeSet::from([0]));
        let custom_cells = build_pane_cells(&mut tab, 0, true, &[], &[]);
        let custom_marked: BTreeSet<usize> = custom_cells
            .iter()
            .filter(|c| c.receives_broadcast)
            .map(|c| c.pane as usize)
            .collect();
        assert_eq!(custom_marked, custom_recipients);
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"custom".to_vec())]);
        let custom_delivered: BTreeSet<usize> = sinks
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.lock().unwrap().is_empty())
            .map(|(id, _)| id)
            .collect();
        assert_eq!(custom_delivered, custom_recipients);

        // 3. Connecting terminal pane IS eligible; Exited, Failed, and
        //    ResourceLimit panes are all excluded.
        for (status, expected) in [
            (SessionStatus::Connecting, true),
            (SessionStatus::Connected, true),
            (SessionStatus::Disconnected, false),
            (
                SessionStatus::Exited(cm_core::ExitStatus {
                    success: true,
                    code: 0,
                }),
                false,
            ),
            (SessionStatus::Failed("err".to_owned()), false),
            (SessionStatus::ResourceLimit, false),
        ] {
            let (session, sink) = RecordingSession::new_with_status(status.clone());
            tab.pane_mut(3).unwrap().session = Box::new(session);
            sinks[3] = sink;
            tab.broadcast_target = BroadcastTarget::Visible;
            assert_eq!(
                resolve_broadcast_recipients(&tab, true).contains(&3),
                expected,
                "pane_can_receive_broadcast mismatch for status {status:?}"
            );
        }

        // 4. Saved group.
        for s in &sinks {
            s.lock().unwrap().clear();
        }
        tab.broadcast_target = BroadcastTarget::Custom {
            name: Some("web-tier".to_owned()),
            panes: BTreeSet::from([1]),
        };
        let group_recipients = resolve_broadcast_recipients(&tab, true);
        assert_eq!(group_recipients, BTreeSet::from([1]));
        let group_cells = build_pane_cells(&mut tab, 0, true, &[], &[]);
        let group_marked: BTreeSet<usize> = group_cells
            .iter()
            .filter(|c| c.receives_broadcast)
            .map(|c| c.pane as usize)
            .collect();
        assert_eq!(group_marked, group_recipients);
        broadcast_fan_out(&tab, &[SessionInput::Paste(b"grp".to_vec())]);
        let group_delivered: BTreeSet<usize> = sinks
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.lock().unwrap().is_empty())
            .map(|(id, _)| id)
            .collect();
        assert_eq!(group_delivered, group_recipients);

        // Broadcast off with saved group still returns empty set.
        assert!(resolve_broadcast_recipients(&tab, false).is_empty());
        assert!(
            build_pane_cells(&mut tab, 0, false, &[], &[])
                .iter()
                .all(|c| !c.receives_broadcast)
        );
    }

    #[test]
    fn rdp_in_pane_shape_produces_an_is_rdp_cell() {
        // an extra pane whose session surface is `Framebuffer` (RDP)
        // must render as an `is_rdp` pane-cell carrying its own decoded
        // frame — the shape lift that makes RDP-in-a-split possible at all.
        // This is verifiable without a reachable RDP host.
        let (mut tab, _sinks) = test_tab(2);
        let rdp_session = RecordingSession::new_rdp();
        let source = cm_core::StagedArc::new(
            cm_session::FrameUpdate {
                width: 4,
                height: 4,
                rgba: vec![0; 4 * 4 * 4],
            },
            cm_core::StreamStagingBudget::with_limit(4 * 4 * 4)
                .try_reserve(4 * 4 * 4)
                .unwrap()
                .commit(),
        );
        let mut rdp_frame = super::super::PresentedRdpFrame::new_lazy(source);
        let expected_frame_size = rdp_frame.ensure_image().size();
        let rdp_pane = tab.pane_mut(1).unwrap();
        rdp_pane.session = Box::new(rdp_session);
        rdp_pane.last_frame = Some(rdp_frame);
        rdp_pane.rdp_w = 4;
        rdp_pane.rdp_h = 4;

        let cells = build_pane_cells(&mut tab, 0, false, &[], &[]);
        assert_eq!(cells.len(), 2);
        let primary = cells.iter().find(|c| c.pane == 0).unwrap();
        assert!(!primary.is_rdp, "primary pane is still a plain terminal");
        let rdp_cell = cells.iter().find(|c| c.pane == 1).unwrap();
        assert!(
            rdp_cell.is_rdp,
            "extra pane with a Framebuffer surface must report is_rdp"
        );
        assert_eq!(rdp_cell.frame.size(), expected_frame_size);
    }

    #[test]
    fn first_horizontal_split_settles_content_target_below_chrome() {
        let (mut tab, _sinks) = test_tab(1);
        let (primary, _sent, resized) = RecordingSession::new_with_resize_sink();
        tab.primary_pane_mut().session = Box::new(primary);

        let scale: f32 = 1.5;
        let full_surface: (f32, f32) = (1200.0, 800.0);
        let old_target = (
            (full_surface.0 * scale).round() as u32,
            (full_surface.1 * scale).round() as u32,
        );
        let (pane_w, pane_h) = split_pane_dims(
            PaneLayout::HSplit,
            full_surface.0,
            full_surface.1,
            false,
            28.0,
            4.0,
        );

        // This is the synchronous operation performed by commit_split_pane;
        // no Slint pane-resized callback is involved in the regression.
        settle_split_incumbent(&mut tab, 0, pane_w, pane_h, scale);

        let primary = tab.primary_pane();
        let committed_target = primary.target_px().expect("settled primary target");
        assert_eq!(old_target, (1800, 1200));
        assert_eq!(committed_target, (891, 1146));
        assert_ne!(committed_target, old_target);
        assert_eq!((primary.surface_w, primary.surface_h), (594.0, 764.0));

        let resize_calls = resized.lock().unwrap();
        assert_eq!(
            resize_calls.as_slice(),
            &[TerminalSize {
                cols: primary.cols,
                rows: primary.rows,
            }]
        );
    }

    #[test]
    fn first_vertical_split_targets_half_outer_height_below_each_chrome() {
        let (pane_w, pane_h) = split_pane_dims(PaneLayout::VSplit, 1200.0, 800.0, false, 28.0, 4.0);
        assert_eq!((pane_w, pane_h), (1192.0, 366.0));

        let scale = 1.5;
        let target = (
            (pane_w * scale).round() as u32,
            (pane_h * scale).round() as u32,
        );
        assert_eq!(target, (1788, 549));
    }

    #[test]
    fn nested_vertical_split_reconstructs_outer_height_before_halving() {
        // A pane with 594x764 of content sits inside a 598x796 fractional grid
        // cell (4px gutter + 28px chrome): reconstruct that cell, split it,
        // then subtract 4px gutter and 28px chrome in each child.
        let (pane_w, pane_h) = split_pane_dims(PaneLayout::VSplit, 594.0, 764.0, true, 28.0, 4.0);
        assert_eq!((pane_w, pane_h), (594.0, 366.0));

        let scale = 1.5;
        let target = (
            (pane_w * scale).round() as u32,
            (pane_h * scale).round() as u32,
        );
        assert_eq!(target, (891, 549));
    }

    #[test]
    fn saved_split_name_survives_promotion_to_primary() {
        let (mut tab, _sinks) = test_tab(2);
        tab.pane_mut(0).unwrap().identity = "Original tab".to_owned();
        tab.pane_mut(1).unwrap().identity = "Saved lab console".to_owned();
        tab.pane_mut(1).unwrap().title = "Saved lab console".to_owned();

        let closed = tab.remove_pane(0).expect("remove pane 0");
        assert_eq!(closed.pane.identity, "Original tab");

        assert_eq!(tab.primary_pane().identity, "Saved lab console");
        assert_eq!(tab.primary_pane().title, "Saved lab console");
    }

    #[test]
    fn broadcast_target_label_reflects_selection() {
        let (mut tab, _sinks) = test_tab(4);
        assert_eq!(
            tab.broadcast_target.label(tab.pane_group.count()),
            "all panes"
        );
        tab.broadcast_target = BroadcastTarget::Custom {
            name: None,
            panes: BTreeSet::from([0, 1]),
        };
        assert_eq!(
            tab.broadcast_target.label(tab.pane_group.count()),
            "2 of 4 panes"
        );
        tab.broadcast_target = BroadcastTarget::Custom {
            name: Some("prod".to_string()),
            panes: BTreeSet::from([0]),
        };
        assert_eq!(
            tab.broadcast_target.label(tab.pane_group.count()),
            "group: prod"
        );
    }

    // Connect-in-split RDP resolution.
    // `connect_in_split`'s Rdp arm bypasses `open_rdp_tab`, so it has to
    // apply `sessions::pane_resolution_override` itself using the split
    // slot's own `(pane_w, pane_h, scale)` - this proves the exact
    // `(logical * scale).round.max(1.0)` conversion used there produces
    // the same physical-pixel override as the primary-pane path
    // (`apply_settled_resize`, tabs.rs) would for the same inputs.
    #[test]
    fn connect_in_split_pane_size_to_px_matches_primary_pane_formula() {
        // A split slot's fractional logical size at a HiDPI 1.5x scale.
        let (pane_w, pane_h, scale): (f32, f32, f32) = (639.5, 359.7, 1.5);
        let (width, height) = sessions::pane_resolution_override(
            Some((
                (pane_w * scale).round().max(1.0) as u32,
                (pane_h * scale).round().max(1.0) as u32,
            )),
            (1280, 720), // stand-in for the saved profile's stored resolution
        );
        // 639.5 * 1.5 = 959.25 -> rounds to 959; 359.7 * 1.5 = 539.55 -> 540.
        assert_eq!((width, height), (959, 540));
    }

    #[test]
    fn connect_in_split_pane_size_wins_over_a_tiny_slot_via_the_clamp() {
        // A degenerate (not-yet-laid-out) split slot must still clamp to
        // the same [200, 8192] floor `pane_resolution_override` enforces
        // for the primary-pane path - never a literally-zero desktop.
        let (pane_w, pane_h, scale): (f32, f32, f32) = (0.0, 0.0, 1.0);
        let (width, height) = sessions::pane_resolution_override(
            Some((
                (pane_w * scale).round().max(1.0) as u32,
                (pane_h * scale).round().max(1.0) as u32,
            )),
            (1280, 720),
        );
        assert_eq!((width, height), (200, 200));
    }

    #[test]
    fn rdp_split_endpoint_exhaustion_rolls_back_the_reserved_slot() {
        let mut rolled_back = false;
        let endpoint = endpoint_or_rollback(None, || rolled_back = true);

        assert_eq!(endpoint, None);
        assert!(
            rolled_back,
            "allocation failure must release the already-reserved split slot"
        );
    }

    #[test]
    fn broadcast_custom_and_saved_groups_remap_on_pane_removal() {
        // Case 1: [0, 1, 2] with Custom {0, 1} (pane 2 excluded).
        // Closing pane 1 must remap target & saved group to {0} and NEVER
        // route keystrokes to shifted pane 2 (now dense index 1).
        let (mut tab, sinks) = test_tab(3);
        tab.broadcast_target = BroadcastTarget::Custom {
            name: None,
            panes: BTreeSet::from([0, 1]),
        };
        tab.broadcast_saved_groups
            .push(("pair".into(), BTreeSet::from([0, 1])));

        assert!(tab.remove_pane(1).is_some());
        tab.pane_group.set_focused(1);
        assert_eq!(tab.pane_group.close_focused(), Some(1));

        assert_eq!(
            tab.broadcast_target,
            BroadcastTarget::Custom {
                name: None,
                panes: BTreeSet::from([0]),
            }
        );
        assert_eq!(tab.broadcast_saved_groups[0].1, BTreeSet::from([0]));

        broadcast_fan_out(&tab, &[SessionInput::Paste(b"hello".to_vec())]);
        assert_eq!(sinks[0].lock().unwrap().len(), 1, "pane 0 must receive");
        assert_eq!(
            sinks[1].lock().unwrap().len(),
            0,
            "removed pane 1 must not receive"
        );
        assert_eq!(
            sinks[2].lock().unwrap().len(),
            0,
            "excluded pane 2 shifted to index 1 must NEVER receive broadcast"
        );

        // Case 2: [0, 1, 2] with Custom {1, 2}.
        // Closing pane 0 must remap target & saved group to {0, 1}.
        let (mut tab2, sinks2) = test_tab(3);
        tab2.broadcast_target = BroadcastTarget::Custom {
            name: Some("right".into()),
            panes: BTreeSet::from([1, 2]),
        };
        tab2.broadcast_saved_groups
            .push(("right".into(), BTreeSet::from([1, 2])));

        assert!(tab2.remove_pane(0).is_some());
        tab2.pane_group.set_focused(0);
        assert_eq!(tab2.pane_group.close_focused(), Some(0));

        assert_eq!(
            tab2.broadcast_target,
            BroadcastTarget::Custom {
                name: Some("right".into()),
                panes: BTreeSet::from([0, 1]),
            }
        );
        assert_eq!(tab2.broadcast_saved_groups[0].1, BTreeSet::from([0, 1]));

        broadcast_fan_out(&tab2, &[SessionInput::Paste(b"world".to_vec())]);
        assert_eq!(sinks2[0].lock().unwrap().len(), 0);
        assert_eq!(
            sinks2[1].lock().unwrap().len(),
            1,
            "original pane 1 (now index 0) must receive"
        );
        assert_eq!(
            sinks2[2].lock().unwrap().len(),
            1,
            "original pane 2 (now index 1) must receive"
        );
    }

    struct StubConfigStore;
    impl cm_core::AppConfigStore for StubConfigStore {
        fn get_value(&self, _key: &str) -> Result<Option<String>, cm_core::AppConfigError> {
            Ok(None)
        }
        fn set_value(&self, _key: &str, _value: &str) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
        fn set_values(&self, _values: &[(&str, &str)]) -> Result<(), cm_core::AppConfigError> {
            Ok(())
        }
        fn document_text(&self) -> Result<String, cm_core::AppConfigError> {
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
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Ok(Box::new(RecordingSession::new().0))
        }
        fn connect_ssh(
            &self,
            _settings: &cm_core::SshSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::ssh::SshAuthInput,
            _verifier: Arc<dyn cm_core::ssh::HostKeyVerifier>,
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Ok(Box::new(RecordingSession::new().0))
        }
        fn connect_rdp(
            &self,
            _settings: &cm_core::RdpSettings,
            _target: cm_core::SessionNetworkTarget,
            _auth: cm_core::rdp::RdpAuthInput,
            _verifier: Arc<dyn cm_core::rdp::CertVerifier>,
            _endpoint_id: cm_core::SessionEndpointId,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Ok(Box::new(RecordingSession::new_rdp()))
        }
        fn connect_telnet(
            &self,
            _settings: &cm_core::TelnetSettings,
            _target: cm_core::SessionNetworkTarget,
            _size: TerminalSize,
            _options: cm_core::TerminalOptions,
        ) -> Result<Box<dyn Session>, cm_core::SessionSetupError> {
            Ok(Box::new(RecordingSession::new().0))
        }
    }

    fn unit_controller_ctx() -> (AppWindow, Ctx, Rc<super::RedrawScheduler>) {
        i_slint_backend_testing::init_no_event_loop();
        let db = Arc::new(cm_storage::SqliteRepository::open_in_memory().expect("in-memory db"));
        super::super::build_for_test(crate::AppConfig {
            repo: db.clone(),
            import_repo: db.clone(),
            config_store: Arc::new(StubConfigStore),
            preloaded_settings: None,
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
        })
    }

    #[test]
    fn do_close_pane_out_of_range_is_safe_noop() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        ui.invoke_split_pane_h();
        {
            let st = ctx.state.borrow();
            let tab = &st.tabs[st.active];
            assert_eq!(tab.pane_group.count(), 2);
            assert_eq!(tab.pane_group.focused(), 1);
            assert_eq!(st.detached.len(), 0);
        }

        // Calling do_close_pane directly with out-of-range ids (both close and
        // detach modes) must be a no-op and leave focused pane 1 intact.
        do_close_pane(&ctx.state, &ctx.tab_model, &ui, 2, false);
        do_close_pane(&ctx.state, &ctx.tab_model, &ui, 99, true);

        let st = ctx.state.borrow();
        let tab = &st.tabs[st.active];
        assert_eq!(tab.pane_group.count(), 2);
        assert_eq!(tab.panes.len(), 2);
        assert_eq!(tab.pane_group.focused(), 1);
        assert_eq!(st.detached.len(), 0);
    }

    #[test]
    fn do_close_pane_two_to_one_restores_primary_surface_and_resizes_session() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        {
            let mut st = ctx.state.borrow_mut();
            st.surface_w = 1200.0;
            st.surface_h = 800.0;
            st.scale = 1.5;
        }
        ui.invoke_split_pane_h();

        // Replace pane 1 with a recording terminal session shrunk to half-split dims,
        // and verify closing pane 0 promotes pane 1 and restores its surface_w/h + grid.
        let (term_session, _sent, term_resizes) = RecordingSession::new_with_resize_sink();
        {
            let mut st = ctx.state.borrow_mut();
            let active = st.active;
            let pane1 = st.tabs[active].pane_mut(1).expect("pane 1");
            pane1.session = Box::new(term_session);
            pane1.surface_w = 560.0;
            pane1.surface_h = 740.0;
            pane1.cols = 60;
            pane1.rows = 30;
        }

        do_close_pane(&ctx.state, &ctx.tab_model, &ui, 0, false);

        {
            let st = ctx.state.borrow();
            let tab = &st.tabs[st.active];
            assert_eq!(tab.pane_group.count(), 1);
            let primary = tab.primary_pane();
            assert_eq!((primary.surface_w, primary.surface_h), (1200.0, 800.0));
            let expected_grid = util::grid_for(&primary.renderer, 1200.0, 800.0, 1.5);
            assert_eq!(
                (primary.cols, primary.rows),
                (expected_grid.cols, expected_grid.rows)
            );
            assert_eq!(
                term_resizes.lock().unwrap().last().copied(),
                Some(expected_grid)
            );
        }

        // Now split again with an RDP framebuffer session in pane 0, shrink it,
        // close pane 1, and verify RDP pixel dimensions restore to (1800, 1200).
        ui.invoke_split_pane_h();
        let (rdp_session, pixel_resizes) = RecordingSession::new_rdp_with_pixel_sink();
        {
            let mut st = ctx.state.borrow_mut();
            let active = st.active;
            let pane0 = st.tabs[active].pane_mut(0).expect("pane 0");
            pane0.session = Box::new(rdp_session);
            pane0.surface_w = 560.0;
            pane0.surface_h = 740.0;
        }

        do_close_pane(&ctx.state, &ctx.tab_model, &ui, 1, false);

        let st = ctx.state.borrow();
        let tab = &st.tabs[st.active];
        assert_eq!(tab.pane_group.count(), 1);
        let primary = tab.primary_pane();
        assert_eq!((primary.surface_w, primary.surface_h), (1200.0, 800.0));
        assert_eq!(
            pixel_resizes.lock().unwrap().last().copied(),
            Some((1800, 1200))
        );
    }

    #[test]
    fn move_pane_to_tab_joins_single_pane_tabs_preserving_metadata_and_removes_source() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        {
            let mut st = ctx.state.borrow_mut();
            st.surface_w = 1200.0;
            st.surface_h = 800.0;
            st.scale = 1.0;
        }
        tabs::open_local_tab(&ctx.state, &ctx.tab_model, &ui);
        assert_eq!(ctx.state.borrow().tabs.len(), 2);

        let origin_id = cm_core::ConnectionId::new(77);
        let started_at = std::time::Instant::now() - std::time::Duration::from_secs(42);
        let (src_endpoint, src_resizes, dst_resizes) = {
            let (s0, _sent0, r0) = RecordingSession::new_with_resize_sink();
            let (s1, _sent1, r1) = RecordingSession::new_with_resize_sink();
            let mut st = ctx.state.borrow_mut();
            st.tabs[0].primary_pane_mut().session = Box::new(s0);
            st.tabs[0].primary_pane_mut().title = "alpha".to_owned();
            st.tabs[0].primary_pane_mut().surface_w = 1200.0;
            st.tabs[0].primary_pane_mut().surface_h = 800.0;

            let p1 = st.tabs[1].primary_pane_mut();
            p1.session = Box::new(s1);
            p1.title = "beta-telnet".to_owned();
            p1.identity = "beta.example:23".to_owned();
            p1.kind = "TELNET".to_owned();
            p1.is_remote = true;
            p1.insecure_transport = true;
            p1.origin_connection_id = Some(origin_id);
            p1.connect_info = Some(ConnectInfo::Telnet(cm_core::TelnetSettings {
                host: "beta.example".to_owned(),
                port: 23,
            }));
            p1.connect_started = started_at;
            p1.surface_w = 1200.0;
            p1.surface_h = 800.0;
            let now = std::time::Instant::now();
            p1.sel.on_pointer(1, 1, (1, 2), None, now);
            p1.sel.on_pointer(1, 3, (1, 8), None, now);
            p1.sel.on_pointer(1, 2, (1, 8), None, now);
            assert!(p1.sel.selection().is_some());
            (p1.endpoint_id, r1, r0)
        };

        assert!(move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            1,
            0,
            0,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));

        let st = ctx.state.borrow();
        assert_eq!(st.tabs.len(), 1, "emptied source tab must be removed");
        assert_eq!(ctx.tab_model.row_count(), 1);
        assert_eq!(st.active, 0);
        assert_eq!(st.last_active_tab, 0);
        let tab = &st.tabs[0];
        assert_eq!(tab.pane_group.count(), 2);
        assert_eq!(tab.panes.len(), 2);
        assert_eq!(tab.pane_group.focused(), 1);
        assert_eq!(tab.last_focused_pane, 1);
        assert_eq!(ui.get_active_tab(), 0);
        assert_eq!(ui.get_active_pane(), 1);
        assert_eq!(ctx.tab_model.row_data(0).unwrap().pane_count, 2);
        assert!(ui.get_session_insecure());

        let moved = tab.pane(1).expect("moved pane at dense id 1");
        assert_eq!(moved.endpoint_id, src_endpoint);
        assert_eq!(moved.title, "beta-telnet");
        assert_eq!(moved.identity, "beta.example:23");
        assert_eq!(moved.kind, "TELNET");
        assert!(moved.is_remote);
        assert!(moved.insecure_transport);
        assert_eq!(moved.origin_connection_id, Some(origin_id));
        assert!(matches!(moved.connect_info, Some(ConnectInfo::Telnet(_))));
        assert_eq!(moved.connect_started, started_at);
        assert_eq!(
            moved.sel.selection().copied(),
            Some(crate::terminal_renderer::Selection::new(
                crate::terminal_renderer::SelectionPoint { row: 1, col: 2 },
                crate::terminal_renderer::SelectionPoint { row: 1, col: 8 },
            ))
        );
        // Both incumbent and moved panes receive exactly one settled resize.
        assert_eq!(dst_resizes.lock().unwrap().len(), 1);
        assert_eq!(src_resizes.lock().unwrap().len(), 1);
    }

    #[test]
    fn move_pane_to_new_tab_separates_pane_inserts_after_source_and_restores_sizes() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        {
            let mut st = ctx.state.borrow_mut();
            st.surface_w = 1200.0;
            st.surface_h = 800.0;
            st.scale = 1.0;
        }
        // Create [tab 0 (2 panes), tab 1 (single pane)] so we prove insertion
        // lands right after source (at index 1, before old tab 1).
        ui.invoke_split_pane_h();
        tabs::open_local_tab(&ctx.state, &ctx.tab_model, &ui);
        tabs::select_tab(&ctx.state, &ui, 0);

        let (rdp_session, rdp_resizes) = RecordingSession::new_rdp_with_pixel_sink();
        let (term_session, _sent, term_resizes) = RecordingSession::new_with_resize_sink();
        let moved_endpoint = {
            let mut st = ctx.state.borrow_mut();
            st.tabs[0].pane_mut(0).unwrap().session = Box::new(term_session);
            st.tabs[0].pane_mut(0).unwrap().title = "left-term".to_owned();
            st.tabs[0].pane_mut(0).unwrap().surface_w = 594.0;
            st.tabs[0].pane_mut(0).unwrap().surface_h = 764.0;

            let p1 = st.tabs[0].pane_mut(1).unwrap();
            p1.session = Box::new(rdp_session);
            p1.title = "win-rdp".to_owned();
            p1.kind = "RDP".to_owned();
            p1.is_remote = true;
            p1.surface_w = 594.0;
            p1.surface_h = 764.0;
            p1.last_rdp_resize_px = Some((594, 764));
            let ep = p1.endpoint_id;

            st.tabs[0].broadcast_target = BroadcastTarget::Custom {
                name: Some("grp".to_owned()),
                panes: BTreeSet::from([0, 1]),
            };
            st.tabs[0]
                .broadcast_saved_groups
                .push(("grp".to_owned(), BTreeSet::from([0, 1])));
            ep
        };

        // Turn broadcast on to verify move disarms it with a toast.
        ui.set_broadcast_active(true);

        assert!(move_pane_to_new_tab(&ctx.state, &ctx.tab_model, &ui, 0, 1));

        assert!(!ui.get_broadcast_active(), "broadcast must be turned off");
        assert_eq!(ctx.toast_model.row_count(), 1);
        assert!(
            ctx.toast_model
                .row_data(0)
                .unwrap()
                .message
                .contains("Broadcast turned off")
        );

        let st = ctx.state.borrow();
        assert_eq!(st.tabs.len(), 3);
        assert_eq!(ctx.tab_model.row_count(), 3);
        assert_eq!(st.active, 1, "new tab must be inserted right after source");
        assert_eq!(ui.get_active_tab(), 1);
        assert_eq!(ui.get_active_pane(), 0);
        assert!(ui.get_rdp_active());

        // Source tab collapsed 2->1 and reset broadcast state.
        assert_eq!(st.tabs[0].pane_group.count(), 1);
        assert_eq!(st.tabs[0].panes.len(), 1);
        assert_eq!(st.tabs[0].broadcast_target, BroadcastTarget::Visible);
        assert!(st.tabs[0].broadcast_saved_groups.is_empty());
        assert_eq!(
            (
                st.tabs[0].primary_pane().surface_w,
                st.tabs[0].primary_pane().surface_h
            ),
            (1200.0, 800.0)
        );
        assert_eq!(term_resizes.lock().unwrap().len(), 1);

        // New tab at index 1 owns the moved RDP pane with exactly one resize to full size.
        let new_tab = &st.tabs[1];
        assert_eq!(new_tab.pane_group.count(), 1);
        assert_eq!(new_tab.primary_pane().endpoint_id, moved_endpoint);
        assert_eq!(new_tab.primary_pane().title, "win-rdp");
        assert_eq!(ctx.tab_model.row_data(1).unwrap().title.as_str(), "win-rdp");
        assert_eq!(rdp_resizes.lock().unwrap().as_slice(), &[(1200, 800)]);
    }

    #[test]
    fn reattach_into_split_inserts_detached_session_and_settles_sizes() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        {
            let mut st = ctx.state.borrow_mut();
            st.surface_w = 1200.0;
            st.surface_h = 800.0;
            st.scale = 1.0;
        }
        // Detach a split pane so st.detached holds one live session.
        ui.invoke_split_pane_h();
        let detached_endpoint = {
            let st = ctx.state.borrow();
            st.tabs[0].pane(1).unwrap().endpoint_id
        };
        do_close_pane(&ctx.state, &ctx.tab_model, &ui, 1, true);
        assert_eq!(ctx.state.borrow().detached.len(), 1);
        assert_eq!(ctx.state.borrow().tabs[0].pane_group.count(), 1);

        assert!(reattach_into_split(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            0,
            0,
            PaneLayout::VSplit,
            Side::After,
        ));

        let st = ctx.state.borrow();
        assert!(st.detached.is_empty());
        assert_eq!(ui.get_detached_count(), 0);
        assert_eq!(st.tabs[0].pane_group.count(), 2);
        assert_eq!(st.tabs[0].panes.len(), 2);
        assert_eq!(st.tabs[0].pane_group.focused(), 1);
        assert_eq!(st.tabs[0].pane(1).unwrap().endpoint_id, detached_endpoint);
        assert_eq!(ctx.tab_model.row_data(0).unwrap().pane_count, 2);
        assert_eq!(ui.get_pane_layout(), layout_to_int(PaneLayout::VSplit));
    }

    #[test]
    fn move_and_reattach_refuse_home_limit_same_pane_and_single_pane_with_toasts() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        // Close the default tab so tab 0 becomes Home, then open two session tabs.
        tabs::close_tab(&ctx.state, &ctx.tab_model, &ui, 0);
        assert!(ctx.state.borrow().tabs[0].is_empty, "tab 0 is Home");
        tabs::open_local_tab(&ctx.state, &ctx.tab_model, &ui); // tab 1
        tabs::open_local_tab(&ctx.state, &ctx.tab_model, &ui); // tab 2

        // 1) Refusal for Home as source or destination.
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            0,
            1,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            1,
            0,
            0,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(ctx.toast_model.row_count(), 2);

        // 2) Refusal for same pane.
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            1,
            0,
            1,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(ctx.toast_model.row_count(), 3);

        // 3) Refusal for single-pane move_pane_to_new_tab and Home move_pane_to_new_tab.
        assert!(!move_pane_to_new_tab(&ctx.state, &ctx.tab_model, &ui, 1, 0));
        assert!(!move_pane_to_new_tab(&ctx.state, &ctx.tab_model, &ui, 0, 0));
        assert_eq!(ctx.toast_model.row_count(), 5);

        // 4) Fill tab 1 to MAX_PANES and verify move_pane_to_tab & reattach_into_split refuse.
        tabs::select_tab(&ctx.state, &ui, 1);
        for _ in 1..cm_session::MAX_PANES {
            ui.invoke_split_pane_h();
        }
        assert_eq!(
            ctx.state.borrow().tabs[1].pane_group.count(),
            cm_session::MAX_PANES
        );
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            2,
            0,
            1,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(ctx.state.borrow().tabs.len(), 3, "nothing changed at limit");
        assert_eq!(ctx.toast_model.row_count(), 6);

        // Seed a detached entry and verify Home and MAX_PANES refusals.
        {
            let mut st = ctx.state.borrow_mut();
            let ep = st.allocate_endpoint_id().unwrap();
            st.detached.push(DetachedEntry {
                endpoint_id: ep,
                session: Box::new(RecordingSession::new().0),
                label: "bg-shell".to_owned(),
                is_remote: false,
                insecure_transport: false,
                kind: String::new(),
                origin_connection_id: None,
            });
        }
        assert!(!reattach_into_split(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            0,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert!(!reattach_into_split(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            1,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(
            ctx.state.borrow().detached.len(),
            1,
            "refused reattach must not consume the detached entry"
        );
        assert_eq!(ctx.toast_model.row_count(), 8);
    }

    #[test]
    fn rdp_resize_cache_only_records_accepted_submissions_and_deduplicates_retries() {
        use std::collections::VecDeque;

        struct ScriptedRdpSession {
            surface: Surface,
            cancellation: cm_core::SessionCancelHandle,
            outcomes: Mutex<VecDeque<AdmissionResult>>,
            attempts: Arc<Mutex<Vec<(u32, u32)>>>,
            accepted: Arc<Mutex<Vec<(u32, u32)>>>,
        }

        impl ScriptedRdpSession {
            fn new(outcomes: Vec<AdmissionResult>) -> (Self, PixelResizeSink, PixelResizeSink) {
                let (_tx, rx) = cm_core::latest::latest_channel::<
                    cm_core::StagedArc<cm_session::FrameUpdate>,
                >();
                let attempts = Arc::new(Mutex::new(Vec::new()));
                let accepted = Arc::new(Mutex::new(Vec::new()));
                (
                    Self {
                        surface: Surface::Framebuffer(rx),
                        cancellation: cm_core::SessionCancelHandle::new(|| {}),
                        outcomes: Mutex::new(VecDeque::from(outcomes)),
                        attempts: attempts.clone(),
                        accepted: accepted.clone(),
                    },
                    attempts,
                    accepted,
                )
            }
        }

        impl Session for ScriptedRdpSession {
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
                SessionStatus::Connected
            }
            fn shutdown(&self) {}
            fn try_admit(&self, command: cm_core::SessionCommand) -> AdmissionResult {
                let res = self
                    .outcomes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(AdmissionResult::Accepted { sequence: 99 });
                if let cm_core::SessionCommand::ResizePixels { width, height } = command {
                    self.attempts.lock().unwrap().push((width, height));
                    if matches!(res, AdmissionResult::Accepted { .. }) {
                        self.accepted.lock().unwrap().push((width, height));
                    }
                }
                res
            }
            fn search_terminal(
                &self,
                operation: cm_core::TerminalSearchOperation,
                reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
            ) {
                let _ = reply
                    .send(operation.rejection_reply(cm_core::TerminalSearchOutcome::NotTerminal));
            }
            fn request_terminal_buffer_export(
                &self,
                reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
            ) {
                let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
            }
        }

        let (_ui, ctx, _redraw) = unit_controller_ctx();

        // 1) tabs::resize_pane_settled: Unavailable + Full must NOT cache
        //    last_rdp_resize_px; retry with Accepted caches and deduplicates.
        let (s1, attempts1, accepted1) = ScriptedRdpSession::new(vec![
            AdmissionResult::Unavailable {
                command: cm_core::SessionCommandKind::ResizePixels,
                session: cm_core::SessionKind::Rdp,
            },
            AdmissionResult::Full,
            AdmissionResult::Accepted { sequence: 1 },
            AdmissionResult::Accepted { sequence: 2 },
        ]);
        {
            let mut st = ctx.state.borrow_mut();
            let pane = st.tabs[0].primary_pane_mut();
            pane.session = Box::new(s1);
            pane.last_rdp_resize_px = None;

            tabs::resize_pane_settled(pane, 800.0, 600.0, 1.0, 13.0);
            assert_eq!(pane.last_rdp_resize_px, None);
            assert!(accepted1.lock().unwrap().is_empty());

            tabs::resize_pane_settled(pane, 800.0, 600.0, 1.0, 13.0);
            assert_eq!(pane.last_rdp_resize_px, None);
            assert!(accepted1.lock().unwrap().is_empty());

            tabs::resize_pane_settled(pane, 800.0, 600.0, 1.0, 13.0);
            assert_eq!(pane.last_rdp_resize_px, Some((800, 600)));
            assert_eq!(accepted1.lock().unwrap().as_slice(), &[(800, 600)]);

            // Subsequent identical (pw, ph) must be deduplicated without calling try_admit.
            tabs::resize_pane_settled(pane, 800.0, 600.0, 1.0, 13.0);
            assert_eq!(attempts1.lock().unwrap().len(), 3);
            assert_eq!(accepted1.lock().unwrap().as_slice(), &[(800, 600)]);
        }

        // 2) panes::settle_split_incumbent: same contract.
        let (s2, attempts2, accepted2) = ScriptedRdpSession::new(vec![
            AdmissionResult::Unavailable {
                command: cm_core::SessionCommandKind::ResizePixels,
                session: cm_core::SessionKind::Rdp,
            },
            AdmissionResult::Accepted { sequence: 1 },
            AdmissionResult::Accepted { sequence: 2 },
        ]);
        {
            let mut st = ctx.state.borrow_mut();
            let tab = &mut st.tabs[0];
            tab.primary_pane_mut().session = Box::new(s2);
            tab.primary_pane_mut().last_rdp_resize_px = None;

            settle_split_incumbent(tab, 0, 640.0, 480.0, 1.0);
            assert_eq!(tab.primary_pane().last_rdp_resize_px, None);
            assert!(accepted2.lock().unwrap().is_empty());

            settle_split_incumbent(tab, 0, 640.0, 480.0, 1.0);
            assert_eq!(tab.primary_pane().last_rdp_resize_px, Some((640, 480)));
            assert_eq!(accepted2.lock().unwrap().as_slice(), &[(640, 480)]);

            settle_split_incumbent(tab, 0, 640.0, 480.0, 1.0);
            assert_eq!(attempts2.lock().unwrap().len(), 2);
            assert_eq!(accepted2.lock().unwrap().as_slice(), &[(640, 480)]);
        }
    }

    #[test]
    fn keyboard_resize_target_selects_adjacent_divider_and_clamps() {
        use crate::pane_split::KEY_RESIZE_STEP;
        // Single pane has no dividers.
        let single = PaneGroup::single();
        for dir in [
            FocusDir::Left,
            FocusDir::Right,
            FocusDir::Up,
            FocusDir::Down,
        ] {
            assert_eq!(keyboard_resize_target(&single, dir), None);
        }

        // 2-pane H-split: Left/Right move split 0 by +/- KEY_RESIZE_STEP; Up/Down no-op.
        let mut h2 = PaneGroup::single();
        h2.split(PaneLayout::HSplit).unwrap(); // 0 | 1, focus 1
        assert_eq!(keyboard_resize_target(&h2, FocusDir::Up), None);
        assert_eq!(keyboard_resize_target(&h2, FocusDir::Down), None);
        let (split, r_left) = keyboard_resize_target(&h2, FocusDir::Left).unwrap();
        assert_eq!(split, 0);
        assert!((r_left - (0.5 - KEY_RESIZE_STEP)).abs() < 1e-4);
        let (split, r_right) = keyboard_resize_target(&h2, FocusDir::Right).unwrap();
        assert_eq!(split, 0);
        assert!((r_right - (0.5 + KEY_RESIZE_STEP)).abs() < 1e-4);

        // Clamp at MIN_SPLIT_RATIO / MAX_SPLIT_RATIO returns None once saturated.
        assert!(h2.resize_split(0, cm_session::MIN_SPLIT_RATIO));
        assert_eq!(keyboard_resize_target(&h2, FocusDir::Left), None);
        assert!(keyboard_resize_target(&h2, FocusDir::Right).is_some());
        assert!(h2.resize_split(0, cm_session::MAX_SPLIT_RATIO));
        assert_eq!(keyboard_resize_target(&h2, FocusDir::Right), None);
        assert!(keyboard_resize_target(&h2, FocusDir::Left).is_some());

        // 3-pane mixed split: H-split (0 | {1 / 2}):
        // - Pane 0 only has vertical divider 0 (Up/Down None).
        // - Pane 1 (top-right) has vertical divider 0 (Left/Right) AND horizontal divider 1 (Up/Down).
        // - Pane 2 (bottom-right) has vertical divider 0 (Left/Right) AND horizontal divider 1 (Up/Down).
        let mut mixed = PaneGroup::single();
        mixed.split(PaneLayout::HSplit).unwrap(); // 0 | 1
        mixed.split(PaneLayout::VSplit).unwrap(); // 0 | (1 / 2), focus 2
        mixed.set_focused(0);
        assert_eq!(
            keyboard_resize_target(&mixed, FocusDir::Right).unwrap().0,
            0
        );
        assert_eq!(keyboard_resize_target(&mixed, FocusDir::Down), None);
        mixed.set_focused(1);
        assert_eq!(keyboard_resize_target(&mixed, FocusDir::Left).unwrap().0, 0);
        assert_eq!(keyboard_resize_target(&mixed, FocusDir::Down).unwrap().0, 1);
        mixed.set_focused(2);
        assert_eq!(keyboard_resize_target(&mixed, FocusDir::Left).unwrap().0, 0);
        assert_eq!(keyboard_resize_target(&mixed, FocusDir::Up).unwrap().0, 1);

        // 3-pane H-split [0 | 1 | 2]: middle pane 1 prefers its trailing divider (right edge).
        let mut h3 = PaneGroup::single();
        h3.split(PaneLayout::HSplit).unwrap(); // 0 | 1
        h3.split(PaneLayout::HSplit).unwrap(); // 0 | 1 | 2
        let divs = h3.dividers();
        assert_eq!(divs.len(), 2);
        h3.set_focused(1);
        let middle_right = keyboard_resize_target(&h3, FocusDir::Right).unwrap().0;
        let middle_left = keyboard_resize_target(&h3, FocusDir::Left).unwrap().0;
        assert_eq!(
            middle_right, middle_left,
            "middle pane's Left and Right must both move its trailing divider so grow and shrink are reversible"
        );
        assert_eq!(middle_right, 1);
        h3.set_focused(0);
        assert_eq!(keyboard_resize_target(&h3, FocusDir::Right).unwrap().0, 0);
    }

    #[test]
    fn intra_tab_resplit_preserves_sessions_selections_broadcast_search_and_autobalance() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        {
            let mut st = ctx.state.borrow_mut();
            st.surface_w = 1200.0;
            st.surface_h = 800.0;
            st.scale = 1.0;
        }
        // Build a 3-pane horizontal split: [0=A | 1=B | 2=C].
        ui.invoke_split_pane_h();
        ui.invoke_split_pane_h();
        assert_eq!(ctx.state.borrow().tabs[0].pane_group.count(), 3);

        let (s_a, sent_a) = RecordingSession::new();
        let (s_b, sent_b) = RecordingSession::new();
        let (s_c, sent_c) = RecordingSession::new();
        let (ep_a, ep_b, ep_c) = {
            let mut st = ctx.state.borrow_mut();
            let tab = &mut st.tabs[0];
            tab.pane_mut(0).unwrap().session = Box::new(s_a);
            tab.pane_mut(0).unwrap().title = "pane-A".to_owned();
            tab.pane_mut(1).unwrap().session = Box::new(s_b);
            tab.pane_mut(1).unwrap().title = "pane-B".to_owned();
            tab.pane_mut(2).unwrap().session = Box::new(s_c);
            tab.pane_mut(2).unwrap().title = "pane-C".to_owned();

            // Seed a selection on pane 0 (A) and pane 2 (C).
            let now = std::time::Instant::now();
            tab.pane_mut(0)
                .unwrap()
                .sel
                .on_pointer(1, 1, (0, 1), None, now);
            tab.pane_mut(0)
                .unwrap()
                .sel
                .on_pointer(1, 3, (0, 5), None, now);
            tab.pane_mut(0)
                .unwrap()
                .sel
                .on_pointer(1, 2, (0, 5), None, now);
            tab.pane_mut(2)
                .unwrap()
                .sel
                .on_pointer(1, 1, (2, 0), None, now);
            tab.pane_mut(2)
                .unwrap()
                .sel
                .on_pointer(1, 3, (2, 4), None, now);
            tab.pane_mut(2)
                .unwrap()
                .sel
                .on_pointer(1, 2, (2, 4), None, now);

            // Seed scrollback snapshot on pane 0 (A).
            let snap_a = cm_core::StagedArc::new(
                GridSnapshot {
                    owner_content_revision: cm_core::TerminalContentRevision::new(
                        std::num::NonZeroU64::new(1).unwrap(),
                    ),
                    size: cm_core::TerminalSize { rows: 24, cols: 80 },
                    cells: Vec::new(),
                    cursor: cm_core::CursorState {
                        row: 0,
                        col: 0,
                        visible: false,
                        shape: cm_core::CursorShape::Block,
                    },
                    scrollback_len: 42,
                    scroll_offset: 0,
                    mouse_tracking: false,
                },
                cm_core::StreamStagingBudget::with_limit(64)
                    .try_reserve(64)
                    .unwrap()
                    .commit(),
            );
            tab.pane_mut(0).unwrap().set_last_snapshot(snap_a);

            // Open search targeting pane 0 (A).
            let ep_a = tab.pane(0).unwrap().endpoint_id;
            let ep_b = tab.pane(1).unwrap().endpoint_id;
            let ep_c = tab.pane(2).unwrap().endpoint_id;
            let snap_clone = tab.pane(0).unwrap().last.clone().unwrap();
            let (search, pane0) = tab.search_and_pane_mut(0).unwrap();
            search.open(0, ep_a, pane0.session.as_ref(), &snap_clone);

            // Arm broadcast targeting {0 (A), 2 (C)} plus saved group "AC".
            tab.broadcast_target = BroadcastTarget::Custom {
                name: Some("AC".to_owned()),
                panes: BTreeSet::from([0, 2]),
            };
            tab.broadcast_saved_groups
                .push(("AC".to_owned(), BTreeSet::from([0, 2])));
            st.bc_draft = BTreeSet::from([0, 2]);
            (ep_a, ep_b, ep_c)
        };
        ui.set_broadcast_active(true);

        // 1) source < target: move pane 0 (A) to Right of pane 2 (C) -> [B | C | A].
        assert!(move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            0,
            0,
            2,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert!(
            ui.get_broadcast_active(),
            "intra-tab re-split must keep broadcast armed"
        );
        {
            let st = ctx.state.borrow();
            let tab = &st.tabs[0];
            assert_eq!(tab.pane_group.count(), 3);
            assert_eq!(tab.pane(0).unwrap().endpoint_id, ep_b);
            assert_eq!(tab.pane(1).unwrap().endpoint_id, ep_c);
            assert_eq!(tab.pane(2).unwrap().endpoint_id, ep_a);
            assert_eq!(tab.pane_group.focused(), 2);
            assert_eq!(tab.last_focused_pane, 2);

            // Selections & scrollback survived intact on moved pane A (now id 2) and C (now id 1).
            assert!(tab.pane(2).unwrap().sel.selection().is_some());
            assert!(tab.pane(1).unwrap().sel.selection().is_some());
            assert_eq!(
                tab.pane(2).unwrap().last.as_deref().unwrap().scrollback_len,
                42
            );

            // Search target followed pane A from 0 -> 2.
            assert!(tab.search.is_open());
            assert_eq!(tab.search.target_pane(), 2);
            assert!(tab.search.targets_endpoint(ep_a));

            // Broadcast custom target, saved groups, and draft remapped {0, 2} -> {1, 2} (C and A).
            assert_eq!(
                tab.broadcast_target,
                BroadcastTarget::Custom {
                    name: Some("AC".to_owned()),
                    panes: BTreeSet::from([1, 2]),
                }
            );
            assert_eq!(tab.broadcast_saved_groups[0].1, BTreeSet::from([1, 2]));
            assert_eq!(st.bc_draft, BTreeSet::from([1, 2]));

            // C2 autobalance: three horizontal panes get ~1/3 width each.
            let rects = tab.pane_group.rects();
            for rect in &rects {
                assert!(
                    (rect.w - (1.0 / 3.0)).abs() < 0.02,
                    "C2 autobalance expected ~1/3 width, got {:?}",
                    rects
                );
            }

            // Broadcast fan-out still hits A and C only (never B).
            broadcast_fan_out(tab, &[SessionInput::Paste(b"hi".to_vec())]);
        }
        assert_eq!(sent_a.lock().unwrap().len(), 1);
        assert_eq!(sent_b.lock().unwrap().len(), 0);
        assert_eq!(sent_c.lock().unwrap().len(), 1);

        // 2) source > target: move pane 2 (A) to Top of pane 0 (B) -> A stacked above B, C on right.
        assert!(move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            2,
            0,
            0,
            PaneLayout::VSplit,
            Side::Before,
        ));
        {
            let st = ctx.state.borrow();
            let tab = &st.tabs[0];
            assert_eq!(tab.pane_group.count(), 3);
            assert_eq!(tab.pane(0).unwrap().endpoint_id, ep_b);
            assert_eq!(tab.pane(1).unwrap().endpoint_id, ep_c);
            assert_eq!(tab.pane(2).unwrap().endpoint_id, ep_a);
            assert_eq!(tab.pane_group.focused(), 2);
            assert_eq!(tab.search.target_pane(), 2);
            assert_eq!(
                tab.broadcast_target,
                BroadcastTarget::Custom {
                    name: Some("AC".to_owned()),
                    panes: BTreeSet::from([1, 2]),
                }
            );
            let rects = tab.pane_group.rects();
            let rect_b = rects.iter().find(|r| r.pane == 0).unwrap();
            let rect_a = rects.iter().find(|r| r.pane == 2).unwrap();
            assert!(
                rect_a.y < rect_b.y && (rect_a.x - rect_b.x).abs() < 1e-4,
                "pane A must be stacked directly above pane B (a={rect_a:?}, b={rect_b:?})"
            );
        }
    }

    #[test]
    fn floor_guard_refuses_move_reattach_zoomed_split_and_drag_preview() {
        let (ui, ctx, _redraw) = unit_controller_ctx();
        let metrics = split_pane_metrics(&ui);
        let toast_count = || ctx.toast_model.row_count();
        let last_toast = || ctx.toast_model.row_data(toast_count() - 1).unwrap();

        // Build Tab 0 (2 HSplit panes) + Tab 1 (single pane) inside a wide area first.
        {
            let mut st = ctx.state.borrow_mut();
            st.session_area_w = 1200.0;
            st.session_area_h = 800.0;
            st.surface_w = 1188.0;
            st.surface_h = 788.0;
            st.scale = 1.0;
        }
        ui.invoke_split_pane_h();
        ui.invoke_new_tab();
        ui.invoke_select_tab(0);
        assert_eq!(ctx.state.borrow().tabs[0].pane_group.count(), 2);
        assert_eq!(ctx.state.borrow().tabs[1].pane_group.count(), 1);

        // Shrink container to 400x400: 3 equal HSplit panes need 496px (> 400),
        // and 2 equal HSplit panes fit (2 * 164 + 4 = 332 <= 400), whereas
        // 300x400 refuses even a 2-pane HSplit!
        {
            let mut st = ctx.state.borrow_mut();
            st.session_area_w = 400.0;
            st.session_area_h = 400.0;
            st.surface_w = 388.0;
            st.surface_h = 388.0;
        }

        // 1) Cross-tab move_pane_to_tab (Tab 1 -> Tab 0 HSplit = 3 panes in 400px) refused.
        let before = toast_count();
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            1,
            0,
            0,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(ctx.state.borrow().tabs.len(), 2);
        assert_eq!(ctx.state.borrow().tabs[0].pane_group.count(), 2);
        assert_eq!(ctx.state.borrow().tabs[1].pane_group.count(), 1);

        // 2) reattach_into_split into Tab 0 (HSplit = 3 panes in 400px) refused without consuming detached.
        {
            let mut st = ctx.state.borrow_mut();
            let ep = st.allocate_endpoint_id().unwrap();
            st.detached.push(DetachedEntry {
                endpoint_id: ep,
                session: Box::new(RecordingSession::new().0),
                label: "detached-1".to_owned(),
                is_remote: false,
                insecure_transport: false,
                kind: String::new(),
                origin_connection_id: None,
            });
        }
        let before = toast_count();
        assert!(!reattach_into_split(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            0,
            0,
            PaneLayout::HSplit,
            Side::After,
        ));
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(ctx.state.borrow().detached.len(), 1);
        assert_eq!(ctx.state.borrow().tabs[0].pane_group.count(), 2);

        // 3) Zoomed tab refuses sub-floor split in BOTH reserve_split_slot_at and open_split_picker
        //    without clearing zoomed_pane.
        ctx.state.borrow_mut().tabs[0].zoomed_pane = Some(0);
        let before = toast_count();
        assert!(
            reserve_split_slot_at(&ctx.state, &ui, None, PaneLayout::HSplit, Side::After).is_none()
        );
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(
            ctx.state.borrow().tabs[0].zoomed_pane,
            Some(0),
            "refused split must leave zoomed_pane intact"
        );

        let before = toast_count();
        palette::open_split_picker(
            &ctx.state,
            &ui,
            PaneLayout::HSplit,
            SplitPickerReason::Explicit,
        );
        assert!(!ui.get_palette_open());
        assert_eq!(toast_count(), before + 1);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        assert_eq!(ctx.state.borrow().tabs[0].zoomed_pane, Some(0));
        ctx.state.borrow_mut().tabs[0].zoomed_pane = None;

        // 4) Drag hover previews reject sub-floor edge zones (tab dock & tree-to-session)
        //    with PANE_TOO_SMALL_TOAST hint.
        {
            let st = ctx.state.borrow();
            let (dock_ov, dock_hit) =
                evaluate_tab_dock_hit(&st, 1, 10.0, 200.0, 400.0, 400.0, metrics);
            assert!(dock_hit.is_none());
            assert!(!dock_ov.visible);
            assert_eq!(dock_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);

            let (tree_ov, tree_hit) =
                evaluate_tree_session_hit(&st, 10.0, 200.0, 400.0, 400.0, metrics);
            assert!(tree_hit.is_none());
            assert!(!tree_ov.visible);
            assert_eq!(tree_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);
        }

        // 5) Intra-tab move_pane_to_tab & evaluate_pane_drag_hit refuse sub-floor edge re-split
        //    while keeping Center swap allowed.
        {
            let mut st = ctx.state.borrow_mut();
            st.session_area_w = 300.0;
            st.session_area_h = 400.0;
            st.surface_w = 288.0;
            st.surface_h = 388.0;
        }
        let before = toast_count();
        assert!(!move_pane_to_tab(
            &ctx.state,
            &ctx.tab_model,
            &ui,
            0,
            1,
            0,
            0,
            PaneLayout::HSplit,
            Side::Before,
        ));
        assert_eq!(toast_count(), before + 1);
        assert_eq!(last_toast().kind, 2);
        assert_eq!(
            last_toast().message.as_str(),
            crate::pane_split::PANE_TOO_SMALL_TOAST
        );
        {
            let st = ctx.state.borrow();
            let (edge_ov, edge_hit) =
                evaluate_pane_drag_hit(&st, 1, 6.0, 200.0, 300.0, 400.0, metrics);
            assert!(edge_hit.is_none());
            assert!(!edge_ov.visible);
            assert_eq!(edge_ov.hint, crate::pane_split::PANE_TOO_SMALL_TOAST);

            let (center_ov, center_hit) =
                evaluate_pane_drag_hit(&st, 1, 75.0, 200.0, 300.0, 400.0, metrics);
            assert!(center_ov.visible, "Center swap must remain allowed");
            assert_eq!(center_hit, Some((0, 0, drag_drop::DropZone::Center)));
        }
    }
}
