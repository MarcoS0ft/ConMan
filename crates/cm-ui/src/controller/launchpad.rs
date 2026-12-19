//! Launchpad activation: real recents from the `recents` table, a time-of-day
//! greeting, search filtering, and recent activation.
//!
//! The "empty tab" concept (`Tab::is_empty`) that decides *when* the
//! Launchpad is shown lives in `tabs.rs` (tab lifecycle) and `overlays.rs`
//! (per-tab overlay state); this module owns its *content*.

use std::cell::RefCell;
use std::rc::Rc;

use cm_core::ConnectionId;
use slint::{ComponentHandle, Model, SharedString};

use crate::RecentItem;
use crate::domain_ui_id::parse_connection_id;
pub(super) use crate::launchpad_query::current_greeting;
#[cfg(test)]
use crate::launchpad_query::greeting_for_hour;
#[cfg(test)]
use crate::launchpad_query::relative_time_secs;
use crate::launchpad_query::{
    MAX_LAUNCHPAD_RESULTS as MAX_RESULTS, NEW_TAB_MAX_RECENTS, build_recent_items,
    parse_ssh_quick_query, prefill_quick_connect_ssh, recent_id_at, search_launchpad_connections,
};

use super::*;

pub(super) fn wire_launchpad(ctx: &Ctx) {
    wire_launchpad_edited(ctx);
    wire_launchpad_submitted(ctx);
    wire_open_recent(ctx);
    wire_open_new_tab_recent(ctx);
}

/// Recomputes a real greeting + the true "recents" list (empty query) and
/// pushes both into the UI. Called whenever an empty/Launchpad tab becomes
/// what the user is looking at (opened, or re-selected).
pub(super) fn refresh_recents(state: &Rc<RefCell<State>>, ui: &AppWindow) {
    ui.set_launchpad_greeting(SharedString::from(current_greeting()));
    ui.set_launchpad_selected(-1);
    let st = state.borrow();
    let items = recent_items(&st, MAX_RESULTS);
    st.launchpad_recents_model.set_vec(items);
    refresh_new_tab_recents(&st);
    layouts::refresh_saved_layouts_for_state(&st);
}

/// Refreshes the top-5 recent saved connections exposed in the "+" button's
/// right-click menu, resolved against the live connection tree.
pub(super) fn refresh_new_tab_recents(st: &State) {
    let items = recent_items(st, NEW_TAB_MAX_RECENTS);
    st.new_tab_recents_model.set_vec(items);
}

fn wire_launchpad_edited(ctx: &Ctx) {
    ctx.ui.on_launchpad_edited({
        let state = ctx.state.clone();
        let weak = ctx.ui.as_weak();
        move |q| {
            if let Some(ui) = weak.upgrade() {
                ui.set_launchpad_selected(-1);
            }
            let st = state.borrow();
            let items = search_or_recent(&st, q.as_str());
            st.launchpad_recents_model.set_vec(items);
        }
    });
}

fn wire_launchpad_submitted(ctx: &Ctx) {
    ctx.ui.on_launchpad_submitted({
        let weak = ctx.ui.as_weak();
        move |q| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(target) = parse_ssh_quick_query(q.as_str()) {
                prefill_quick_connect_ssh(&ui, &target);
            }
        }
    });
}

fn wire_open_recent(ctx: &Ctx) {
    ctx.ui.on_open_recent({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        let hk_pending = ctx.hk_pending.clone();
        let kbd_pending = ctx.kbd_pending.clone();
        let cert_pending = ctx.cert_pending.clone();
        let secrets = ctx.secrets.clone();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            // `idx` is the position in whatever list is currently displayed
            // (recents, or the live search-filtered list) - resolve the row
            // to its *displayed* id (`RecentItem.id`, the real connection
            // id), never `idx` itself.
            let conn_id = {
                let st = state.borrow();
                let items: Vec<RecentItem> = (0..st.launchpad_recents_model.row_count())
                    .filter_map(|i| st.launchpad_recents_model.row_data(i))
                    .collect();
                recent_id_at(&items, idx)
            };
            let Some(conn_id) = conn_id else { return };
            let conn = {
                let st = state.borrow();
                st.conn_tree.conn_by_id(conn_id.get()).cloned()
            };
            let Some(conn) = conn else { return };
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
    });
}

fn wire_open_new_tab_recent(ctx: &Ctx) {
    ctx.ui.on_open_new_tab_recent({
        let state = ctx.state.clone();
        let tab_model = ctx.tab_model.clone();
        let weak = ctx.ui.as_weak();
        let hk_pending = ctx.hk_pending.clone();
        let kbd_pending = ctx.kbd_pending.clone();
        let cert_pending = ctx.cert_pending.clone();
        let secrets = ctx.secrets.clone();
        move |id| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(conn_id) = parse_connection_id(id.as_str()) else {
                return;
            };
            let conn = {
                let st = state.borrow();
                st.conn_tree.conn_by_id(conn_id.get()).cloned()
            };
            let Some(conn) = conn else { return };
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
    });
}

// Recents / search content

fn search_or_recent(st: &State, query: &str) -> Vec<RecentItem> {
    let q = query.trim();
    if q.is_empty() {
        recent_items(st, MAX_RESULTS)
    } else {
        search_launchpad_connections(st.conn_tree.connections(), q, MAX_RESULTS, |id| {
            status_for(st, id)
        })
    }
}

/// The true "recents" list: the `recents` table, most-recently-opened first,
/// each row's `meta` a relative-time string ("2m ago").
fn recent_items(st: &State, limit: usize) -> Vec<RecentItem> {
    let rows = match st.io.repo.list_recents(limit) {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("list_recents: {e}");
            Vec::new()
        }
    };
    let now = crate::tree::now_secs();
    build_recent_items(&rows, st.conn_tree.connections(), now, limit, |id| {
        status_for(st, id)
    })
}

/// The status dot for a connection's Launchpad row: reflects a currently-open
/// tab launched from it, if any, else "disconnected" (not currently open).
fn status_for(st: &State, conn_id: ConnectionId) -> &'static str {
    let tab = st
        .tabs
        .iter()
        .find(|t| t.primary_pane().origin_connection_id == Some(conn_id));
    match tab {
        Some(tab) => super::session_status_dot(&tab.primary_pane().session.status()),
        None => "disconnected",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_time_buckets() {
        assert_eq!(relative_time_secs(100, 100), "just now");
        assert_eq!(relative_time_secs(160, 100), "1m ago");
        assert_eq!(relative_time_secs(100 + 3 * 3600, 100), "3h ago");
        assert_eq!(relative_time_secs(100 + 2 * 86400, 100), "2d ago");
        // Defensive: a future-looking `opened_at` (clock skew) never panics
        // or goes negative.
        assert_eq!(relative_time_secs(100, 500), "just now");
    }

    fn item(id: i64) -> RecentItem {
        RecentItem {
            id: SharedString::from(id.to_string()),
            name: SharedString::from("x"),
            meta: SharedString::from(""),
            kind: SharedString::from("SSH"),
            status: SharedString::from("disconnected"),
        }
    }

    #[test]
    fn recent_id_at_resolves_by_position_not_id() {
        let items = vec![item(42), item(7), item(99)];
        assert_eq!(
            recent_id_at(&items, 0),
            Some(cm_core::ConnectionId::new(42))
        );
        assert_eq!(recent_id_at(&items, 1), Some(cm_core::ConnectionId::new(7)));
        assert_eq!(
            recent_id_at(&items, 2),
            Some(cm_core::ConnectionId::new(99))
        );
    }

    #[test]
    fn recent_id_at_preserves_signed_i64_and_rejects_malformed_row_identity() {
        let items = vec![item(i64::MAX), item(i64::MIN), item(4_294_967_297)];
        assert_eq!(
            recent_id_at(&items, 0),
            Some(cm_core::ConnectionId::new(i64::MAX))
        );
        assert_eq!(
            recent_id_at(&items, 1),
            Some(cm_core::ConnectionId::new(i64::MIN))
        );
        assert_eq!(
            recent_id_at(&items, 2),
            Some(cm_core::ConnectionId::new(4_294_967_297))
        );
        let malformed = vec![RecentItem {
            id: SharedString::from("01"),
            ..item(1)
        }];
        assert_eq!(recent_id_at(&malformed, 0), None);
        let wrong_sentinel = vec![RecentItem {
            id: SharedString::from("0"),
            ..item(1)
        }];
        assert_eq!(recent_id_at(&wrong_sentinel, 0), None);
    }

    #[test]
    fn recent_id_at_out_of_range_is_none() {
        let items = vec![item(42)];
        assert_eq!(recent_id_at(&items, 1), None);
        assert_eq!(recent_id_at(&items, -1), None);
        assert_eq!(recent_id_at(&[], 0), None);
    }

    #[test]
    fn greeting_for_hour_covers_the_day() {
        assert_eq!(greeting_for_hour(0), "Welcome back.");
        assert_eq!(greeting_for_hour(8), "Good morning.");
        assert_eq!(greeting_for_hour(14), "Good afternoon.");
        assert_eq!(greeting_for_hour(20), "Good evening.");
        assert_eq!(greeting_for_hour(23), "Welcome back.");
    }
}
