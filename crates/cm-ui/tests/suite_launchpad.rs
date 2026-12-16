//! Launchpad coverage for the Linux J1 / Windows W10 journey: the sessionless
//! Home tab renders the Launchpad without spawning a phantom local shell. The
//! regular `harness()` always uses `first_launch: true`, which never reaches
//! the Launchpad. This suite uses `support::harness_with(false)` to reach the
//! `open_empty_tab` branch deterministically (an in-memory repo with no
//! session-tab snapshot to restore).

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::rc::Rc;

use i_slint_backend_testing::{ElementHandle, ElementRoot};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use support::{
    find_by_id, find_by_id_opt, find_descendant_by_label, find_singleton, harness_with, nth_by_id,
    pump_ticks,
};

#[test]
fn launchpad_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    home_tab_shows_launchpad_without_spawning_local_shell();
    home_shows_the_branded_wordmark();
    recent_empty_and_no_match_states();
    launchpad_scrolls_at_compact_height();
    new_tab_button_opens_a_live_shell_not_launchpad();
    empty_tab_is_titled_home_not_shell_n();
    home_hides_terminal_session_actions_and_blocks_search();
    redraw_timer_hibernates_on_home_steps_down_at_idle_and_wakes_immediately();
}

fn home_shows_the_branded_wordmark() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());
    find_by_id(&h.ui, "Launchpad::launchpad-wordmark");
}

/// P14.2 Item 5: when recents and query are both empty, hide the RECENT header
/// and show the EmptyState ("No recent connections" / "Connections you open
/// will appear here."). When a query yields no matches, show "No matches".
fn recent_empty_and_no_match_states() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());
    assert_eq!(h.ui.get_launchpad_recents().row_count(), 0);
    assert!(h.ui.get_launchpad_query().is_empty());

    assert!(
        find_by_id_opt(&h.ui, "Launchpad::recent-header").is_none(),
        "RECENT header must be hidden when recents and query are empty"
    );
    let empty = find_by_id(&h.ui, "Launchpad::launchpad-empty-state");
    find_descendant_by_label(&empty, "No recent connections");
    find_descendant_by_label(&empty, "Connections you open will appear here.");
    assert!(find_by_id_opt(&h.ui, "Launchpad::launchpad-no-matches").is_none());

    // Type a query with no matching connections.
    find_descendant_by_label(&h.ui.root_element(), "Search or connect")
        .set_accessible_value("nonexistent-host");
    pump_ticks(1);
    assert_eq!(h.ui.get_launchpad_recents().row_count(), 0);
    assert!(find_by_id_opt(&h.ui, "Launchpad::launchpad-empty-state").is_none());
    let no_matches = find_by_id(&h.ui, "Launchpad::launchpad-no-matches");
    find_descendant_by_label(&no_matches, "No matches");

    // Clear query and populate recents: RECENT header returns and both empty
    // states disappear.
    find_descendant_by_label(&h.ui.root_element(), "Search or connect").set_accessible_value("");
    h.ui.set_launchpad_recents(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::RecentItem {
            id: "1".into(),
            name: "prod-web".into(),
            meta: "just now".into(),
            kind: "SSH".into(),
            status: "disconnected".into(),
        },
    ]))));
    pump_ticks(1);
    assert_eq!(
        find_by_id(&h.ui, "Launchpad::recent-header")
            .accessible_label()
            .as_deref(),
        Some("RECENT")
    );
    assert!(find_by_id_opt(&h.ui, "Launchpad::launchpad-empty-state").is_none());
    assert!(find_by_id_opt(&h.ui, "Launchpad::launchpad-no-matches").is_none());
}

/// J1/W10 + C4: a non-first-launch start with nothing to restore lands on the
/// sessionless Launchpad Home tab (`is_empty: true`) with zero local shell
/// spawns, `launchpad_open: true`, no connecting/error overlays, `"Home"`
/// status pill without a StatusDot, empty Home tab accessible-value, and no
/// `"running shell"` / `"active connection"` close-confirmation modal.
fn home_tab_shows_launchpad_without_spawning_local_shell() {
    let (h, _repo, provider) = harness_with(false);
    pump_ticks(2);

    assert_eq!(
        provider.local_spawn_count(),
        0,
        "sessionless Home must spawn zero local shells on startup"
    );
    assert!(
        h.ui.get_launchpad_open(),
        "a clean, non-first-launch start with nothing to restore must open on the Launchpad"
    );
    assert!(
        !h.ui.get_overlay_connecting(),
        "Home must not show the connecting overlay"
    );
    assert!(
        !h.ui.get_overlay_error(),
        "Home must not show the error overlay"
    );
    assert!(
        !h.ui.get_launchpad_greeting().is_empty(),
        "Launchpad must render a real (non-empty) greeting"
    );

    // P14.2 Item 4: Home must not present itself as a connected session.
    // The status pill shows "Home" with no status dot, and the Home tab's
    // accessible-value is empty.
    let pill = find_singleton(&h.ui, "StatusPill");
    assert_eq!(
        pill.accessible_label().as_deref(),
        Some("Home"),
        "Home status pill must read \"Home\", not \"Connected · Home\""
    );
    assert!(
        pill.query_descendants()
            .match_type_name("StatusDot")
            .find_first()
            .is_none(),
        "Home status pill must not render a StatusDot"
    );
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 0)
            .accessible_value()
            .as_deref(),
        Some(""),
        "Home tab accessible-value must be empty"
    );

    // Opening a second tab spawns exactly one local shell; closing Home uses
    // only the dedicated Home confirmation (never a "running shell" or
    // "active connection" warning) and leaves the live shell intact.
    h.ui.invoke_new_tab();
    pump_ticks(1);
    assert_eq!(provider.local_spawn_count(), 1);
    h.ui.invoke_close_tab(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close Home tab?");
    let msg = h.ui.get_close_confirm_message().to_ascii_lowercase();
    assert!(
        !msg.contains("running shell") && !msg.contains("connection"),
        "Home close must never warn about a running shell or active connection: {msg:?}"
    );
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(provider.local_spawn_count(), 1);
}

fn launchpad_scrolls_at_compact_height() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.window()
        .set_size(slint::LogicalSize::new(720.0, 420.0));
    let rows = (0..10)
        .map(|idx| cm_ui::RecentItem {
            id: idx.to_string().into(),
            name: SharedString::from(format!("Recent {idx}")),
            meta: SharedString::from("just now"),
            kind: SharedString::from("SSH"),
            status: SharedString::from("disconnected"),
        })
        .collect::<Vec<_>>();
    h.ui.set_launchpad_recents(ModelRc::from(Rc::new(VecModel::from(rows))));
    pump_ticks(1);

    let scroll = find_by_id(&h.ui, "Launchpad::launchpad-scroll");
    let first_row = ElementHandle::find_by_element_id(&h.ui, "Launchpad::recent-item-row")
        .next()
        .expect("a recent row must be visible before scrolling");
    let initial_y = first_row.absolute_position().y;
    scroll.scroll(0.0, -10_000.0);
    pump_ticks(1);
    assert!(
        first_row.absolute_position().y < initial_y,
        "the compact Launchpad must scroll its content vertically"
    );
}

/// The "empty-vs-real distinction" (W10's `34-launchpad-new-tab.png`):
/// the `+`-button new-tab action opens a live local shell tab, never another
/// Launchpad -- the Launchpad only ever fronts the *first*, already-empty
/// slot, not every subsequently-opened tab.
fn new_tab_button_opens_a_live_shell_not_launchpad() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open(), "starts on the Launchpad tab");

    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        !h.ui.get_launchpad_open(),
        "the new tab opened by the + button must be a live shell, not another Launchpad"
    );
    let pill = find_singleton(&h.ui, "StatusPill");
    assert!(
        pill.accessible_label()
            .as_deref()
            .is_some_and(|label| label.starts_with("Connected · ")),
        "a real shell tab must restore the Connected status pill, got {:?}",
        pill.accessible_label()
    );
    assert!(
        pill.query_descendants()
            .match_type_name("StatusDot")
            .find_first()
            .is_some(),
        "a real shell tab must render a StatusDot in the status pill"
    );
}

/// BUG-home-tab-shell-title: the Launchpad-fronted empty/home tab is not a
/// shell the user asked to open, so its tab-strip label must read "Home",
/// never fall through to the "shell N" numbering real local-terminal tabs
/// use (`tabs.rs::spawn_local_tab`). A subsequently-opened *real* local-shell
/// tab must still get that "shell N" label untouched.
fn empty_tab_is_titled_home_not_shell_n() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open(), "starts on the Launchpad tab");

    let home_title =
        h.ui.get_tabs()
            .row_data(0)
            .expect("home tab row")
            .title
            .to_string();
    assert_eq!(
        home_title, "Home",
        "the Launchpad-fronted empty tab must be titled 'Home', not a 'shell N' label"
    );

    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    pump_ticks(1);
    let real_shell_title =
        h.ui.get_tabs()
            .row_data(1)
            .expect("real shell tab row")
            .title
            .to_string();
    assert!(
        real_shell_title.starts_with("shell "),
        "a real local-shell tab opened afterwards must keep its 'shell N' label, got {real_shell_title:?}"
    );
}

/// Sessionless Home must never pose as a live Terminal pane:
/// (a) opening Ctrl+K exposes zero `SESSION` actions (`Copy Visible Screen`,
///     `Copy All Scrollback`, `Paste`, `Find`);
/// (b) invoking `session_find` on Home leaves `terminal_search_open == false`.
fn home_hides_terminal_session_actions_and_blocks_search() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open(), "starts on the Launchpad tab");

    h.ui.invoke_open_palette();
    pump_ticks(1);
    let actions = h.ui.get_palette_actions();
    let session_labels: Vec<String> = (0..actions.row_count())
        .filter_map(|idx| actions.row_data(idx))
        .filter(|action| action.category.as_str() == "SESSION")
        .map(|action| action.label.to_string())
        .collect();
    assert!(
        session_labels.is_empty(),
        "Home palette must expose zero SESSION actions, got {session_labels:?}"
    );
    for forbidden in [
        "Copy Visible Screen",
        "Copy All Scrollback",
        "Paste",
        "Find",
    ] {
        let present = (0..actions.row_count()).any(|idx| {
            actions
                .row_data(idx)
                .is_some_and(|action| action.label.as_str() == forbidden)
        });
        assert!(
            !present,
            "Home palette must not expose terminal action {forbidden:?}"
        );
    }
    h.ui.set_palette_open(false);

    h.ui.invoke_session_find();
    pump_ticks(1);
    assert!(
        !h.ui.get_terminal_search_open(),
        "invoking session_find on sessionless Home must leave terminal_search_open == false"
    );
}

/// P14.15b Item 6: verify all three `RedrawScheduler` states and transitions:
/// - `Hibernated` (`running == false`, 0 wakeups/sec) on sessionless Home and
///   after all sessions close or reach a terminal disconnected state.
/// - `Active` (`16 ms`) on opening/reconnecting a session, while `Connecting`,
///   on key input, and immediately upon unsolicited output arriving.
/// - `IdleWatch` (`120 ms`) after > 32 quiet ticks with a live connected session.
fn redraw_timer_hibernates_on_home_steps_down_at_idle_and_wakes_immediately() {
    let (h, _repo, provider) = harness_with(false);
    // 1. Sessionless Home starts Hibernated (0 wakeups/sec).
    assert!(
        !h.redraw_running(),
        "sessionless Home must hibernate the redraw timer immediately"
    );
    assert_eq!(h.redraw_interval_ms(), None);

    // Benign window resize on sessionless Home must keep the timer hibernated.
    h.ui.invoke_surface_resized(1000.0, 700.0);
    pump_ticks(2);
    assert!(
        !h.redraw_running(),
        "resizing sessionless Home must not wake the redraw timer"
    );

    // 2. Opening a live local shell wakes immediately at 16 ms.
    h.ui.invoke_new_tab();
    assert!(
        h.redraw_running(),
        "opening a live tab must wake the redraw timer immediately"
    );
    assert_eq!(h.redraw_interval_ms(), Some(16));

    // Stays at 16 ms throughout the initial cooldown window (< 32 ticks).
    pump_ticks(20);
    assert_eq!(
        h.redraw_interval_ms(),
        Some(16),
        "live session must remain at 16 ms during IDLE_COOLDOWN_TICKS"
    );

    // After > 32 consecutive quiet ticks, steps down to IDLE_POLL_INTERVAL (120 ms).
    pump_ticks(20);
    assert!(h.redraw_running());
    assert_eq!(
        h.redraw_interval_ms(),
        Some(120),
        "quiet live session must step down to 120 ms IdleWatch after > 32 ticks"
    );

    // 3. Key input snaps immediately back to 16 ms Active.
    h.ui.invoke_key_input("a".into(), 0, 0);
    assert_eq!(
        h.redraw_interval_ms(),
        Some(16),
        "user key input must snap IdleWatch back to 16 ms immediately"
    );

    // 4. Step back down to IdleWatch, then publish unsolicited terminal output:
    //    the very next 120 ms poll drains it and promotes immediately back to 16 ms.
    pump_ticks(35);
    assert_eq!(h.redraw_interval_ms(), Some(120));
    let snapshot = cm_core::GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size: cm_core::TerminalSize { rows: 24, cols: 80 },
        cells: vec![cm_core::Cell::default(); 24 * 80],
        cursor: cm_core::CursorState {
            row: 0,
            col: 0,
            visible: true,
            shape: cm_core::CursorShape::Block,
        },
        scrollback_len: 0,
        scroll_offset: 0,
        mouse_tracking: false,
    };
    provider.publish_terminal_grid(0, snapshot);
    // 8 * 16 ms = 128 ms >= 120 ms IDLE_POLL_INTERVAL -> fires one IdleWatch tick.
    pump_ticks(8);
    assert_eq!(
        h.redraw_interval_ms(),
        Some(16),
        "unsolicited terminal output must promote IdleWatch back to 16 ms immediately"
    );

    // 5. Closing the sole live tab (leaving only sessionless Home) hibernates again.
    h.ui.invoke_close_tab(1);
    if h.ui.get_close_confirm_open() {
        h.ui.invoke_close_confirm_accept();
    }
    pump_ticks(3);
    assert!(
        !h.redraw_running(),
        "closing all live sessions back to Home must hibernate the redraw timer"
    );
    assert_eq!(h.redraw_interval_ms(), None);

    // 6. A Connecting remote session stays Active past 32 ticks, then hibernates
    //    once it reaches terminal Disconnected state, and wakes on Reconnect.
    let status_cell =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connecting));
    provider.script_next_remote(status_cell.clone());
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0); // SSH
    h.ui.set_qc_host("idle-ssh.example".into());
    h.ui.set_qc_username("alice".into());
    h.ui.set_qc_secret("pw".into());
    h.ui.invoke_qc_connect();
    assert_eq!(h.redraw_interval_ms(), Some(16));

    // Even after 40 ticks, a Connecting session must stay Active at 16 ms.
    pump_ticks(40);
    assert_eq!(
        h.redraw_interval_ms(),
        Some(16),
        "Connecting session must stay at 16 ms Active"
    );

    // Transition remote session to terminal Disconnected: after status-dot/overlay
    // update tick + 1 quiet tick, timer hibernates to 0 wakeups/sec.
    *status_cell.lock().expect("status lock") = cm_core::SessionStatus::Disconnected;
    pump_ticks(3);
    assert!(
        !h.redraw_running(),
        "when all non-Home sessions are Disconnected, timer must hibernate"
    );

    // Reconnecting wakes immediately to 16 ms Active.
    let reconnect_cell =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connecting));
    provider.script_next_remote(reconnect_cell);
    h.ui.invoke_reconnect();
    assert!(h.redraw_running());
    assert_eq!(
        h.redraw_interval_ms(),
        Some(16),
        "reconnecting from Hibernated must wake immediately to 16 ms"
    );
}
