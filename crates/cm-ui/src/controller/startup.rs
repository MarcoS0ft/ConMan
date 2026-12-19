//! "Restore last session": persisting the open-tab set (including recursive
//! split trees, ratios, focus, and per-pane connection origins) under
//! `"session.tabs.v2"` (never secrets, never live shell state, never unsaved
//! remote quick-connects) and reopening it on the next launch that has the
//! setting enabled.
//!
//! Persistence is write-through (called from every tab-list, active-index,
//! split, close, resize, equalize, swap, move, separate, and focus mutation)
//! rather than tied to a single "on exit" hook — the app has several distinct
//! quit paths (window close, closing the last tab, the QA-harness `quit`
//! command, `CONMAN_AUTOQUIT_MS`), and a write-through snapshot is also robust
//! against an ungraceful exit (crash, `kill -9`).

use std::cell::RefCell;
use std::rc::Rc;

use cm_core::{AppStateService, SessionTabSnapshotV2, TabLayoutSnapshot};

use super::*;

/// Recomputes and saves the current tab set as a V2 split-aware snapshot.
pub(super) fn persist_session_tabs(state: &Rc<RefCell<State>>) {
    let st = state.borrow();
    persist_session_tabs_for_state(&st);
}

/// Same as [`persist_session_tabs`] when the caller already holds `&State`.
pub(super) fn persist_session_tabs_for_state(st: &State) {
    let mut tabs: Vec<TabLayoutSnapshot> = Vec::new();
    let mut active = 0usize;
    for (idx, tab) in st.tabs.iter().enumerate() {
        if let Some(snap) = layouts::tab_to_layout_snapshot(tab) {
            if idx == st.active {
                active = tabs.len();
            }
            tabs.push(snap);
        }
    }
    let snapshot = SessionTabSnapshotV2 { tabs, active };
    let svc = AppStateService::new(st.app_state.as_ref());
    if let Err(e) = svc.save_session_tabs_v2(&snapshot) {
        tracing::warn!("save session-tab v2 snapshot: {e}");
    }
}

/// Reopens the tabs recorded in `snap` (called once, right after `ctx` is
/// built, when `run` decided restore is enabled and there is something to
/// restore).
///
/// Deleted connections are pruned so their surviving siblings take the space;
/// tabs with zero surviving leaves are skipped. Failed connects leave sibling
/// panes intact with the existing failure presentation. Every session passes
/// through the agent-mode execute-scope gate (refusal emits at most one toast
/// and opens zero panes). If nothing ended up restorable at all, falls back to
/// the empty/Launchpad home tab rather than leaving the window with zero tabs.
pub(super) fn restore_session_tabs(ctx: &Ctx, snap: SessionTabSnapshotV2) {
    let sanitized = snap.sanitize();
    let weak = ctx.ui.as_weak();
    let mut open_ctx = layouts::LayoutOpenContext::new("Restore last session");
    let mut restored_active: Option<usize> = None;

    for (idx, tab_snap) in sanitized.tabs.iter().enumerate() {
        match layouts::open_tab_layout_snapshot(
            &ctx.state,
            &ctx.tab_model,
            &ctx.ui,
            &weak,
            &ctx.hk_pending,
            &ctx.kbd_pending,
            &ctx.cert_pending,
            &ctx.secrets,
            &ctx.toast_model,
            &ctx.toast_next_id,
            tab_snap,
            &mut open_ctx,
            false,
            false,
        ) {
            layouts::OpenTabOutcome::Opened(tab_idx) => {
                if idx == sanitized.active {
                    restored_active = Some(tab_idx);
                }
            }
            layouts::OpenTabOutcome::NoValidLeaves => {
                tracing::warn!(
                    tab_index = idx,
                    "restore last session: tab had no remaining valid connections, skipping"
                );
            }
            layouts::OpenTabOutcome::Blocked => {
                break;
            }
        }
    }

    if ctx.state.borrow().tabs.is_empty() {
        tabs::open_empty_tab(&ctx.state, &ctx.tab_model, &ctx.ui);
        return;
    }
    let len = ctx.state.borrow().tabs.len();
    let active = restored_active.unwrap_or_else(|| sanitized.active.min(len - 1));
    tabs::select_tab(&ctx.state, &ctx.ui, active as i32);
}
