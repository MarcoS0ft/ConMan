//! Shell chrome: command palette open/filter/dispatch, tab
//! open/select/close, sidebar collapse, the status pill tracking live session
//! status, and the tab-strip/sidebar geometry (first-tab left
//! inset, the nav/tab-strip divider) as logical-pixel assertions.
//!
//! One process, one `#[test]`, scenarios run sequentially, each against its
//! own fresh [`support::harness`].

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cm_core::{
    AppConfigStore, AppStateRepository, AppStateService, Connection, ConnectionId, ConnectionKind,
    ConnectionRepository, ConnectionSettings, CredentialSource, SessionStatus, SessionTabEntry,
    SessionTabSnapshot, SettingKey, SettingsService, TelnetSettings,
};
use cm_storage::SqliteRepository;
use i_slint_backend_testing::{ElementHandle, ElementRoot};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model, ModelRc, VecModel};

use support::{
    find_by_id, find_by_id_opt, find_descendant_by_label, find_descendant_by_label_opt,
    find_singleton, harness, harness_with, nth_by_id, pump_ticks,
};

#[test]
fn shell_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    palette_open_filter_dispatch();
    tabs_open_select_close_via_elements();
    home_close_uses_home_specific_confirmation();
    home_only_does_not_trigger_active_connection_quit_warning();
    close_confirmation_cancel_and_dont_ask();
    close_confirmation_wording_distinguishes_shells_and_remote_panes();
    close_confirmation_owns_terminal_keyboard();
    native_window_close_requests_confirmation();
    closing_remote_tab_terminates_instead_of_detaching();
    sidebar_collapse_toggles();
    status_pill_tracks_session_status();
    first_tab_inset_and_divider_present();
    overflowing_tabs_keep_active_and_new_tab_reachable();
    tab_navigation_tracks_measured_overflow();
    credential_rows_fit_default_and_minimum_sidebar_widths();
    split_pane_chrome_never_overlays_session_content();
    home_tab_is_flagged_is_home_and_a_new_local_tab_is_not();
    tab_duplicate_is_available_for_a_saved_connection_but_not_for_quick_connect();
    tab_disconnect_keeps_the_tab_open_and_tab_reconnect_dials_again();
    telnet_quick_connect_reconnect_and_insecure_tab_state();
    telnet_saved_launch_dispatches_provider();
    telnet_session_restore_dispatches_provider();
    telnet_reconnect_respects_execute_gate();
    tab_accessible_value_tracks_status_and_pane_count();
    activity_bar_accessible_checked_tracks_active_panel_and_sidebar();
    tab_strip_split_buttons_gating_and_max_panes_toast();
    tab_strip_shrinks_at_3_8_and_20_tabs_and_keeps_badge_and_close_visible();
    tab_strip_overflow_scrolls_by_chevrons_and_wheel_without_switching();
    tab_strip_all_tabs_popup_and_palette_select_duplicate_titles_by_index();
    all_tabs_search_filter_keyboard_and_bounds();
    all_tabs_live_exit_refresh_close_confirm_and_direct_close_focus();
    tab_strip_new_tab_button_gating_and_context_menu_actions();
}

fn home_only_does_not_trigger_active_connection_quit_warning() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    assert!(
        !h.ui.get_close_confirm_open(),
        "Home's implementation shell is not an active user connection"
    );
}

fn home_close_uses_home_specific_confirmation() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.invoke_new_tab();
    assert_eq!(tab_count(&h.ui), 2);

    h.ui.invoke_close_tab(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close Home tab?");
    assert_eq!(h.ui.get_close_confirm_action_label().as_str(), "Close Home");
    assert!(
        !h.ui
            .get_close_confirm_message()
            .to_ascii_lowercase()
            .contains("connection"),
        "Home must not be described as an active connection"
    );
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "CloseConfirmationDialog::close-confirm-dont-ask")
            .next()
            .is_none(),
        "Home close is a distinct decision and must not disable active-connection warnings"
    );

    h.ui.invoke_close_confirm_accept();
    assert_eq!(tab_count(&h.ui), 1);
    assert!(
        !h.ui.get_tabs().row_data(0).expect("remaining tab").is_home,
        "closing Home must preserve the connection tab"
    );
}

fn tab_count(ui: &cm_ui::AppWindow) -> usize {
    ElementHandle::find_by_element_id(ui, "AppWindow::tab-item").count()
}

// ── Command palette (open command palette / run an action) ─────────

/// Opens the palette via its real status-bar affordance, filters to a single
/// unambiguous action via `set_accessible_value` on the search input, and
/// dispatches it via `invoke_accessible_default_action` on the one remaining
/// result row -- the two semantic actions in the contract.
fn palette_open_filter_dispatch() {
    let (h, _repo, _provider) = harness();
    let tabs_before = tab_count(&h.ui);

    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    assert!(h.ui.get_palette_open(), "palette did not open");

    let input = find_by_id(&h.ui, "CommandPalette::input");
    input.set_accessible_value("new local tab");
    assert_eq!(
        h.ui.get_palette_query().as_str(),
        "new local tab",
        "set_accessible_value on the palette input must reach palette-query \
         (round-trips through the real `edited` callback, not a direct property poke)"
    );

    let palette = find_singleton(&h.ui, "CommandPalette");
    let row = find_descendant_by_label(&palette, "New local tab");
    row.invoke_accessible_default_action();

    assert!(
        !h.ui.get_palette_open(),
        "dispatching an action must close the palette"
    );
    assert_eq!(
        tab_count(&h.ui),
        tabs_before + 1,
        "\"New local tab\" must have opened a new tab"
    );
}

// ── Tabs (open/select/close via real tab elements) ──────────────────────────

fn tabs_open_select_close_via_elements() {
    let (h, _repo, _provider) = harness();
    assert_eq!(
        tab_count(&h.ui),
        1,
        "harness() starts with exactly one local-shell tab"
    );

    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    assert_eq!(tab_count(&h.ui), 2);

    // Select tab 0, then tab 1, via each tab's own default action.
    nth_by_id(&h.ui, "AppWindow::tab-item", 0).invoke_accessible_default_action();
    assert_eq!(h.ui.get_active_tab(), 0, "clicking tab 0 must select it");

    let tab1 = nth_by_id(&h.ui, "AppWindow::tab-item", 1);
    tab1.invoke_accessible_default_action();
    assert_eq!(h.ui.get_active_tab(), 1, "clicking tab 1 must select it");

    // Close tab 1 via its own close button (scoped to that tab instance --
    // `Tab::close-tab-btn` is one shared id across every tab, see
    // `support::find_descendant_by_label`'s doc for why scoping matters).
    let close_btn = tab1
        .query_descendants()
        .match_id("Tab::close-tab-btn")
        .find_first()
        .expect("close button not found on tab 1");
    close_btn.invoke_accessible_default_action();
    assert!(
        h.ui.get_close_confirm_open(),
        "closing a connected local tab must ask for confirmation"
    );
    h.ui.invoke_close_confirm_accept();

    assert_eq!(
        tab_count(&h.ui),
        1,
        "closing tab 1 must leave exactly one tab"
    );
}

fn closing_remote_tab_terminates_instead_of_detaching() {
    let (h, _repo, provider) = harness();
    let cell = connect_ssh_via_quick_connect(&h, &provider, "close-me");
    *cell.lock().expect("status lock poisoned") = SessionStatus::Connected;
    h.ui.invoke_split_pane_h();
    assert!(
        h.ui.get_palette_open(),
        "splitting a quick-connect SSH pane opens the split picker"
    );
    h.ui.invoke_palette_activated(0); // Local shell
    let remote_idx = h.ui.get_active_tab() as usize;
    let shutdowns_before = provider.shutdown_count();

    h.ui.invoke_close_tab(remote_idx as i32);

    assert!(
        h.ui.get_close_confirm_open(),
        "an active remote tab must not close without confirmation"
    );
    assert_eq!(
        provider.shutdown_count(),
        shutdowns_before,
        "opening the confirmation must not terminate a session"
    );
    h.ui.invoke_close_confirm_accept();

    assert_eq!(
        provider.shutdown_count(),
        shutdowns_before + 2,
        "closing a tab must terminate both its connected remote session and its split session"
    );
    assert_eq!(
        h.ui.get_detached_count(),
        0,
        "closing a tab must not implicitly detach its session"
    );
}

fn close_confirmation_cancel_and_dont_ask() {
    let (h, _repo, _provider) = harness();

    // The same callback Ctrl+Shift+W and the palette's Close pane use. In an
    // unsplit tab, closing its only pane is a tab-close intent.
    h.ui.invoke_close_pane();
    assert!(h.ui.get_close_confirm_open());
    let dialog = find_singleton(&h.ui, "CloseConfirmationDialog");
    find_descendant_by_label(&dialog, "Don't ask again for this kind of close");
    find_descendant_by_label(&dialog, "Cancel");
    find_descendant_by_label(&dialog, "Close tab");

    h.ui.set_close_confirm_dont_ask(true);
    h.ui.invoke_close_confirm_cancel();
    assert!(!h.ui.get_close_confirm_open());
    assert!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load settings after cancel")
            .confirm_close_active_tab,
        "Cancel must not persist Don't ask again"
    );

    h.ui.invoke_close_tab(0);
    h.ui.set_close_confirm_dont_ask(true);
    h.ui.invoke_close_confirm_accept();
    assert!(
        !h.ui.get_settings_confirm_close_active_tab(),
        "the live Settings value must follow a confirmed Don't ask again"
    );
    assert!(
        !SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load settings after confirm")
            .confirm_close_active_tab,
        "Confirm must persist Don't ask again"
    );

    // Home is not an active connection. Its distinct confirmation remains
    // enabled and cannot alter the active-connection preference.
    h.ui.invoke_close_tab(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close Home tab?");
    h.ui.invoke_close_confirm_cancel();
}

/// P14.2 Item 7: close confirmations name the target pane, distinguish local
/// shells from remote connections, and keep mixed tabs on connection wording.
fn close_confirmation_wording_distinguishes_shells_and_remote_panes() {
    let (h, _repo, provider) = harness();

    // 1. Single local-shell tab close.
    h.ui.invoke_close_tab(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "\"shell 1\" has 1 running shell. Closing the tab will terminate it."
    );
    h.ui.invoke_close_confirm_cancel();

    // 2. All-local multi-pane tab close & individual local pane close.
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    h.ui.invoke_close_tab(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "\"shell 1\" has 2 running shells. Closing the tab will terminate them."
    );
    h.ui.invoke_close_confirm_cancel();

    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close this pane?");
    assert_eq!(h.ui.get_close_confirm_action_label().as_str(), "Close pane");
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "The shell in \"shell 1\" will be terminated."
    );
    h.ui.invoke_close_confirm_cancel();

    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close this pane?");
    assert_eq!(h.ui.get_close_confirm_action_label().as_str(), "Close pane");
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "The shell in \"Local shell\" will be terminated."
    );
    h.ui.invoke_close_confirm_cancel();

    // 3. Mixed remote + local tab keeps active-connection wording, and closing
    // the remote pane names it with disconnect wording.
    let cell = connect_ssh_via_quick_connect(&h, &provider, "prod-ssh");
    *cell.lock().expect("status lock poisoned") = SessionStatus::Connected;
    h.ui.invoke_split_pane_h();
    assert!(
        h.ui.get_palette_open(),
        "splitting a quick-connect SSH pane opens the split picker"
    );
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(1);
    let remote_idx = h.ui.get_active_tab();
    let remote_label =
        h.ui.get_tabs()
            .row_data(remote_idx as usize)
            .expect("remote tab row")
            .title
            .to_string();

    h.ui.invoke_close_tab(remote_idx);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        format!(
            "\"{remote_label}\" has 2 active connections. Closing the tab will disconnect them."
        )
    );
    h.ui.invoke_close_confirm_cancel();

    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close this pane?");
    assert_eq!(h.ui.get_close_confirm_action_label().as_str(), "Close pane");
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        format!("\"{remote_label}\" will be disconnected.")
    );
    h.ui.invoke_close_confirm_cancel();
}

fn native_window_close_requests_confirmation() {
    let (h, _repo, _provider) = harness();
    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    assert!(
        h.ui.get_close_confirm_open(),
        "the native window close entry point must keep the window and ask"
    );
    assert_eq!(h.ui.get_close_confirm_action_label().as_str(), "Quit");
    h.ui.set_close_confirm_dont_ask(true);
    h.ui.invoke_close_confirm_cancel();
    assert!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load settings after quit cancel")
            .confirm_quit_active_connections,
        "cancelling native close must not alter the preference"
    );

    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    h.ui.set_close_confirm_dont_ask(true);
    h.ui.invoke_close_confirm_accept();
    assert!(
        !SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load settings after quit confirm")
            .confirm_quit_active_connections,
        "confirmed Don't ask again must persist for native window close"
    );

    // Some native backends issue a second close request while hiding. The
    // confirmed-quit guard must not reopen the dialog.
    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    assert!(!h.ui.get_close_confirm_open());
}

fn close_confirmation_owns_terminal_keyboard() {
    let (h, _repo, provider) = harness();
    let terminal = find_by_id(&h.ui, "TerminalSurface::ta");
    let origin = terminal.absolute_position();
    let size = terminal.size();
    let position = LogicalPosition::new(origin.x + size.width / 2.0, origin.y + size.height / 2.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });

    h.ui.invoke_close_tab(0);
    let before = provider.terminal_key_input_count();

    // Automation/introspection can invoke the controller callback without a
    // physical Slint event; that boundary must be guarded too.
    h.ui.invoke_key_input("q".into(), 0, 0);
    assert_eq!(provider.terminal_key_input_count(), before);

    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "x".into() });
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(provider.terminal_key_input_count(), before);

    // Modal traversal is explicit because its top-level capture owns every
    // key before the focused terminal can see it. Cancel is the safe initial
    // target, then Tab cycles Confirm -> checkbox -> Cancel.
    assert_eq!(h.ui.get_close_confirm_focus_index(), 1);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    assert_eq!(h.ui.get_close_confirm_focus_index(), 2);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    assert_eq!(h.ui.get_close_confirm_focus_index(), 0);

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Space.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Space.into(),
    });
    assert!(h.ui.get_close_confirm_dont_ask());
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Space.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Space.into(),
    });
    assert!(!h.ui.get_close_confirm_dont_ask());

    // Shift+Tab wraps backward to Confirm and owns both modifiers.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    assert_eq!(h.ui.get_close_confirm_focus_index(), 2);
    assert_eq!(provider.terminal_key_input_count(), before);

    // The shell-level Ctrl+K capture must also yield to the modal.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "k".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "k".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    assert!(!h.ui.get_palette_open());
    assert_eq!(provider.terminal_key_input_count(), before);

    // Return activates the focused Cancel button, but its release remains
    // modal-owned after the callback closes the dialog.
    h.ui.set_close_confirm_focus_index(1);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_open());
    assert!(h.ui.get_close_confirm_key_guard_active());
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_key_guard_active());
    assert_eq!(provider.terminal_key_input_count(), before);

    // Reopen for the Escape contract.
    h.ui.invoke_close_tab(0);

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_close_confirm_open());
    assert!(
        h.ui.get_close_confirm_key_guard_active(),
        "Escape key-up must remain owned after its key-down cancels the modal"
    );
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_close_confirm_key_guard_active());
    assert_eq!(provider.terminal_key_input_count(), before);

    // Prove the same focused terminal route resumes after the modal closes.
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
    assert!(provider.terminal_key_input_count() > before);

    // Confirm is independently keyboard-activatable and still owns its
    // release after the destructive callback replaces the last tab.
    let shutdowns_before = provider.shutdown_count();
    h.ui.invoke_close_tab(0);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    assert_eq!(h.ui.get_close_confirm_focus_index(), 2);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_open());
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_key_guard_active());
    assert_eq!(provider.shutdown_count(), shutdowns_before + 1);
}

// ── Sidebar collapse ─────────────────────────────────────────────────────────

fn sidebar_collapse_toggles() {
    let (h, _repo, _provider) = harness();
    assert!(!h.ui.get_sidebar_collapsed(), "sidebar starts expanded");
    let expanded_first_tab_x = nth_by_id(&h.ui, "AppWindow::tab-item", 0)
        .absolute_position()
        .x;

    find_by_id(&h.ui, "AppWindow::sidebar-toggle-btn").invoke_accessible_default_action();
    assert!(
        h.ui.get_sidebar_collapsed(),
        "toggle must collapse the sidebar"
    );
    let collapsed_first_tab_x = nth_by_id(&h.ui, "AppWindow::tab-item", 0)
        .absolute_position()
        .x;
    assert!(
        collapsed_first_tab_x < expanded_first_tab_x,
        "collapsing the sidebar must move the tab strip left \
         (expanded x={expanded_first_tab_x}, collapsed x={collapsed_first_tab_x})"
    );

    find_by_id(&h.ui, "AppWindow::sidebar-toggle-btn").invoke_accessible_default_action();
    assert!(
        !h.ui.get_sidebar_collapsed(),
        "toggle must re-expand the sidebar"
    );
}

// ── Status pill (label tracks live status, not a hardcoded one) ─

fn status_pill_tracks_session_status() {
    let (h, _repo, _provider) = harness();
    // harness() starts with one Connected local-shell tab -- the redraw timer
    // needs one tick to poll `session.status()` and update the overlay/pill.
    support::pump_ticks(1);
    let pill = find_singleton(&h.ui, "StatusPill");
    let label = pill
        .accessible_label()
        .expect("StatusPill must have an accessible-label");
    assert!(
        label.starts_with("Connected"),
        "status pill must read Connected for a live local shell, got {label:?}"
    );
    assert_eq!(h.ui.get_session_status().as_str(), "connected");
}

// ── Geometry (first-tab left inset, nav/tab-strip divider) ────

/// The nav column (activity bar + optional side panel) must end strictly
/// before the first tab begins -- proving both a non-zero left inset AND
/// that something (the hairline divider) occupies the gap between them.
/// This checks the defect class where the tab is flush
/// to the window corner, no divider"): a regression back to that state would
/// make `first_tab_x` collapse to `activity_bar_right`.
fn first_tab_inset_and_divider_present() {
    let (h, _repo, _provider) = harness();
    let activity_bar_btn = find_by_id(&h.ui, "AppWindow::connections-panel-btn");
    let activity_bar_right = activity_bar_btn.absolute_position().x + activity_bar_btn.size().width;
    let first_tab_x = nth_by_id(&h.ui, "AppWindow::tab-item", 0)
        .absolute_position()
        .x;

    assert!(
        first_tab_x > activity_bar_right,
        "first tab (x={first_tab_x}) must start strictly after the activity bar \
         (right edge={activity_bar_right}) -- a zero-gap regression means the \
         divider/inset is gone"
    );

    // Still true with the side panel collapsed (removing a whole column must
    // not collapse the gap back to zero -- the divider survives either way).
    find_by_id(&h.ui, "AppWindow::sidebar-toggle-btn").invoke_accessible_default_action();
    let first_tab_x_collapsed = nth_by_id(&h.ui, "AppWindow::tab-item", 0)
        .absolute_position()
        .x;
    assert!(
        first_tab_x_collapsed > activity_bar_right,
        "first tab must still start after the activity bar with the sidebar collapsed"
    );

    // Tab strip, session area, and status bar must tile cleanly without drift,
    // and `tab-strip` must come AFTER `session-area` in paint order so downward
    // `tooltip-below: true` pills paint over `session-area`.
    let tab_strip = find_by_id(&h.ui, "AppWindow::tab-strip");
    let session_area = find_by_id(&h.ui, "AppWindow::session-area");
    let window_h = h.ui.root_element().size().height;
    let status_h = h.ui.global::<cm_ui::Theme>().get_status_bar_height();
    assert!((tab_strip.absolute_position().y - 0.0).abs() < 0.5);
    assert!((tab_strip.size().height - 40.0).abs() < 0.5);
    assert!((session_area.absolute_position().y - 40.0).abs() < 0.5);
    assert!(
        (session_area.size().height - (window_h - 40.0 - status_h)).abs() < 0.5,
        "session-area height ({}) must match window ({window_h}) - 40 - status ({status_h})",
        session_area.size().height
    );
    let mut seen_session_area = false;
    let mut tab_strip_after_session_area = false;
    for elem in h.ui.root_element().query_descendants().find_all() {
        match elem.id().as_deref() {
            Some("AppWindow::session-area") => seen_session_area = true,
            Some("AppWindow::tab-strip") => {
                tab_strip_after_session_area = seen_session_area;
                break;
            }
            _ => {}
        }
    }
    assert!(
        tab_strip_after_session_area,
        "tab-strip must be declared after session-area so downward tooltips paint on top"
    );
}

/// The tab viewport may overflow, but the selected tab is
/// automatically revealed and the New Tab affordance is pinned outside the
/// scrolling region.  This uses the real button repeatedly at the observed
/// 900 px boundary rather than constructing a synthetic tab model.
fn overflowing_tabs_keep_active_and_new_tab_reachable() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    for _ in 0..8 {
        find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    }
    pump_ticks(1);

    let viewport = find_by_id(&h.ui, "AppWindow::tabs-viewport");
    let active_index = h.ui.get_active_tab() as usize;
    let active = nth_by_id(&h.ui, "AppWindow::tab-item", active_index);
    assert_horizontally_contained(&active, &viewport, "active overflow tab");

    let new_tab = find_by_id(&h.ui, "AppWindow::new-tab-btn");
    let window = h.ui.root_element();
    assert_horizontally_contained(&new_tab, &window, "pinned New Tab action");
    assert_horizontally_contained(
        &find_by_id(&h.ui, "AppWindow::tab-list-btn"),
        &window,
        "pinned All tabs action",
    );

    // Overflow chevrons scroll the viewport without changing the active tab,
    // and disable at the strip boundaries.
    let scroll_left = find_by_id(&h.ui, "AppWindow::tab-scroll-left-btn");
    let scroll_right = find_by_id(&h.ui, "AppWindow::tab-scroll-right-btn");
    assert_eq!(
        scroll_left.accessible_label().as_deref(),
        Some("Scroll tabs left")
    );
    assert_eq!(
        scroll_right.accessible_label().as_deref(),
        Some("Scroll tabs right")
    );
    assert_eq!(scroll_left.accessible_enabled(), Some(true));
    assert_eq!(scroll_right.accessible_enabled(), Some(false));

    let scroll_before = h.ui.get_tab_scroll();
    scroll_left.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_tab() as usize,
        active_index,
        "scrolling tabs left must never change active-tab"
    );
    assert!(
        h.ui.get_tab_scroll() < scroll_before,
        "scrolling tabs left must decrease tab-scroll"
    );
    assert_eq!(scroll_right.accessible_enabled(), Some(true));

    // Selecting a new tab while scrolled away brings the newly active tab
    // fully into view without an outer-window resize.
    let before = h.ui.get_tabs().row_count();
    new_tab.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), before + 1);
    let newest = nth_by_id(&h.ui, "AppWindow::tab-item", h.ui.get_active_tab() as usize);
    assert_horizontally_contained(&newest, &viewport, "newly active overflow tab");
}

/// The navigation affordances are governed by actual available strip width,
/// not an arbitrary tab count. Tabs shrink toward `Theme.tab-min-width` before
/// overflowing: 3 tabs fit beside a minimum sidebar at 900 px, then overflow
/// when the same sidebar is widened to its supported 480 px maximum.
fn tab_navigation_tracks_measured_overflow() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.set_sidebar_width(180);
    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert!(
        find_by_id_opt(&h.ui, "AppWindow::tab-scroll-left-btn").is_none()
            && find_by_id_opt(&h.ui, "AppWindow::tab-scroll-right-btn").is_none()
            && find_by_id_opt(&h.ui, "AppWindow::tab-list-btn").is_none(),
        "tab navigation must stay absent while all three tabs fit"
    );
    let viewport = find_by_id(&h.ui, "AppWindow::tabs-viewport");
    let active = nth_by_id(&h.ui, "AppWindow::tab-item", 2);
    assert_horizontally_contained(&active, &viewport, "fitting active tab");

    h.ui.set_sidebar_width(480);
    pump_ticks(1);
    let scroll_left = find_by_id(&h.ui, "AppWindow::tab-scroll-left-btn");
    let scroll_right = find_by_id(&h.ui, "AppWindow::tab-scroll-right-btn");
    let narrow_viewport = find_by_id(&h.ui, "AppWindow::tabs-viewport");
    let narrow_active = nth_by_id(&h.ui, "AppWindow::tab-item", 2);
    assert_horizontally_contained(
        &narrow_active,
        &narrow_viewport,
        "active tab after measured overflow",
    );
    assert_horizontally_contained(
        &find_by_id(&h.ui, "AppWindow::new-tab-btn"),
        &h.ui.root_element(),
        "pinned New Tab under measured overflow",
    );

    let scroll_max = h.ui.get_tab_scroll();
    assert!(scroll_max > 0.0);
    scroll_left.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 2);
    assert!(h.ui.get_tab_scroll() < scroll_max);

    scroll_right.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 2);
    assert!(
        (h.ui.get_tab_scroll() - scroll_max).abs() < 0.5,
        "scrolling right must return toward the trailing boundary"
    );
}

/// Credentials: long user data must yield to row actions and
/// panel bounds.  Check both the normal 252 px panel and its supported 180 px
/// minimum with the same intentionally oversized synthetic values.
fn credential_rows_fit_default_and_minimum_sidebar_widths() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    find_by_id(&h.ui, "AppWindow::keys-panel-btn").invoke_accessible_default_action();
    h.ui.set_credentials(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::CredRow {
            id: "".into(),
            label: "A deliberately long synthetic credential label for geometry".into(),
            kind: "SSH Key+PP".into(),
            username: "synthetic-user-with-a-deliberately-long-name".into(),
            is_folder: false,
            expanded: false,
            selected: false,
            depth: 0,
            used_by_label: "Used by 99 connections".into(),
            can_move_up: false,
            can_move_down: false,
        },
    ]))));

    for sidebar_width in [252, 180] {
        h.ui.set_sidebar_width(sidebar_width);
        pump_ticks(1);

        let panel = find_by_id(&h.ui, "AppWindow::credentials-panel");
        let heading = find_by_id(&h.ui, "AppWindow::credentials-heading");
        assert_eq!(
            heading.accessible_label().as_deref(),
            Some("CREDENTIALS"),
            "credential panel must expose its user-facing name"
        );

        let row = nth_by_id(&h.ui, "AppWindow::cred-row", 0);
        let name = find_by_id(&h.ui, "CredTreeRow::cred-name");
        let username = find_by_id(&h.ui, "CredTreeRow::cred-username");
        assert_horizontally_contained(&row, &panel, "credential row");
        assert_horizontally_contained(&name, &row, "elided credential name");
        assert_horizontally_contained(&username, &row, "elided credential username");

        let row_position = row.absolute_position();
        h.ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(
                row_position.x + 20.0,
                row_position.y + row.size().height / 2.0,
            ),
        });
        pump_ticks(1);
        let edit = find_descendant_by_label(&row, "Edit");
        let delete = find_descendant_by_label(&row, "Delete");
        assert_horizontally_contained(&edit, &row, "credential Edit action");
        assert_horizontally_contained(&delete, &row, "credential Delete action");
        assert_horizontally_contained(&name, &row, "credential name beside actions");
        assert_horizontally_contained(&username, &row, "credential username beside actions");

        for id in [
            "AppWindow::new-folder-btn",
            "AppWindow::new-credential-btn",
            "AppWindow::cred-filter-field",
        ] {
            assert_horizontally_contained(&find_by_id(&h.ui, id), &panel, id);
        }
    }
}

/// Each split reserves a real chrome row above its content. At
/// the 900 px window and minimum sidebar width, both terminal surfaces must
/// begin below that row and the disconnect action must fit entirely within
/// it, so neither painting nor hit-testing can overlap session pixels.
fn split_pane_chrome_never_overlays_session_content() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.set_sidebar_width(180);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);

    let panes: Vec<_> = ElementHandle::find_by_element_type_name(&h.ui, "PaneSlot").collect();
    assert_eq!(
        panes.len(),
        2,
        "a horizontal split must expose two PaneSlots"
    );
    for (index, pane) in panes.iter().enumerate() {
        let content = pane
            .query_descendants()
            .match_id("PaneSlot::pane-content")
            .find_first()
            .unwrap_or_else(|| panic!("pane {index} has no reserved content area"));
        let chrome = pane
            .query_descendants()
            .match_id("PaneSlot::pane-chrome")
            .find_first()
            .unwrap_or_else(|| panic!("pane {index} has no action chrome"));
        let disconnect = find_descendant_by_label(pane, "Disconnect this pane");

        let chrome_bottom = chrome.absolute_position().y + chrome.size().height;
        let content_top = content.absolute_position().y;
        assert!(
            content_top >= chrome_bottom,
            "pane {index} content starts at {content_top}, above chrome bottom {chrome_bottom}"
        );
        assert_horizontally_contained(&disconnect, &chrome, "pane disconnect action");
        let action_bottom = disconnect.absolute_position().y + disconnect.size().height;
        assert!(
            action_bottom <= chrome_bottom,
            "pane {index} disconnect action extends into session content"
        );
    }
}

fn assert_horizontally_contained(inner: &ElementHandle, outer: &ElementHandle, description: &str) {
    let inner_left = inner.absolute_position().x;
    let inner_right = inner_left + inner.size().width;
    let outer_left = outer.absolute_position().x;
    let outer_right = outer_left + outer.size().width;
    const EPSILON: f32 = 0.5;
    assert!(
        inner_left + EPSILON >= outer_left && inner_right <= outer_right + EPSILON,
        "{description} bounds {inner_left}..{inner_right} escape container {outer_left}..{outer_right}"
    );
}

fn tab_accessible_value_tracks_status_and_pane_count() {
    let (h, _repo, provider) = harness();
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 0)
            .accessible_value()
            .as_deref(),
        Some("connected")
    );

    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 0)
            .accessible_value()
            .as_deref(),
        Some("connected · 3 panes")
    );

    let status = connect_ssh_via_quick_connect(&h, &provider, "status-parity-host");
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 1)
            .accessible_value()
            .as_deref(),
        Some("connecting")
    );
    *status.lock().expect("status lock poisoned") =
        SessionStatus::Failed("expected parity failure".into());
    assert!(support::pump_until(50, || {
        nth_by_id(&h.ui, "AppWindow::tab-item", 1)
            .accessible_value()
            .as_deref()
            == Some("error")
    }));
}

fn activity_bar_accessible_checked_tracks_active_panel_and_sidebar() {
    let (h, _repo, _provider) = harness();
    let checked = |id: &str| {
        find_by_id(&h.ui, id)
            .accessible_checked()
            .unwrap_or_else(|| panic!("{id} must expose accessible-checked"))
    };

    assert!(checked("AppWindow::connections-panel-btn"));
    assert!(!checked("AppWindow::keys-panel-btn"));
    assert!(!checked("AppWindow::settings-panel-btn"));

    find_by_id(&h.ui, "AppWindow::keys-panel-btn").invoke_accessible_default_action();
    assert!(!checked("AppWindow::connections-panel-btn"));
    assert!(checked("AppWindow::keys-panel-btn"));
    assert!(!checked("AppWindow::settings-panel-btn"));

    find_by_id(&h.ui, "AppWindow::settings-panel-btn").invoke_accessible_default_action();
    assert!(
        checked("AppWindow::keys-panel-btn"),
        "opening Settings overlay must preserve the active Credentials side panel"
    );
    assert!(checked("AppWindow::settings-panel-btn"));
    assert!(h.ui.get_settings_page_open());

    let toggle = find_by_id(&h.ui, "AppWindow::sidebar-toggle-btn");
    assert!(!checked("AppWindow::sidebar-toggle-btn"));
    assert_eq!(
        toggle.accessible_label().as_deref(),
        Some("Hide side panel")
    );

    toggle.invoke_accessible_default_action();
    assert!(h.ui.get_sidebar_collapsed());
    assert!(
        !checked("AppWindow::sidebar-toggle-btn"),
        "sidebar toggle is an action and must never expose the selected/active state"
    );
    assert_eq!(
        toggle.accessible_label().as_deref(),
        Some("Show side panel")
    );
    assert!(!checked("AppWindow::connections-panel-btn"));
    assert!(!checked("AppWindow::keys-panel-btn"));
    assert!(
        checked("AppWindow::settings-panel-btn"),
        "Settings overlay remains active even when the side panel is collapsed"
    );

    // Toggling the Settings button again closes the overlay.
    find_by_id(&h.ui, "AppWindow::settings-panel-btn").invoke_accessible_default_action();
    assert!(!h.ui.get_settings_page_open());
    assert!(!checked("AppWindow::settings-panel-btn"));

    // Clicking a panel button while collapsed expands the sidebar to that panel.
    find_by_id(&h.ui, "AppWindow::keys-panel-btn").invoke_accessible_default_action();
    assert!(!h.ui.get_sidebar_collapsed());
    assert!(checked("AppWindow::keys-panel-btn"));
    assert!(!checked("AppWindow::sidebar-toggle-btn"));
    assert_eq!(
        toggle.accessible_label().as_deref(),
        Some("Hide side panel")
    );
}

// ── Tab context menu / Home pill (element-reachable pieces) ─────────
//
// The right-click menu itself (opening it, the real gesture) is out of this
// harness's reach the same way Bug A's hover-icon click was -- Slint's
// `ContextMenuArea`/`Menu`/`MenuItem` aren't queryable `ElementHandle`s the
// way an ordinary `Rectangle`/`TouchArea` is (no existing suite anywhere
// touches one). What IS reachable and is exactly what needs proving: the
// `TabItem` fields the menu's `if` guards key off (`is-home`/`can-duplicate`)
// compute correctly, and each new callback (`tab-reconnect`/`tab-disconnect`/
// `tab-duplicate`, whatever real UI element ends up invoking them) does the
// right thing -- driven directly via their auto-generated `invoke_*` methods,
// the same "drive the semantic action directly" pattern this whole suite
// file already uses for the palette/quick-connect.

/// Mirrors `suite_overlays.rs`'s identical helper (kept local here rather
/// than shared -- each suite binary is its own process/compilation
/// unit, some duplication across them is the accepted cost, see this file's
/// module doc and `support`'s).
fn connect_ssh_via_quick_connect(
    h: &cm_ui::TestHarness,
    provider: &Arc<support::MockSessionProvider>,
    host: &str,
) -> Arc<Mutex<SessionStatus>> {
    let cell = Arc::new(Mutex::new(SessionStatus::Connecting));
    provider.script_next_remote(cell.clone());

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0); // SSH
    h.ui.set_qc_host(host.into());
    h.ui.set_qc_username("ops".into());
    h.ui.set_qc_auth_method(1); // Password
    h.ui.set_qc_secret("mock-password".into());
    find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn").invoke_accessible_default_action();

    cell
}

/// The Home/Launchpad-fronted tab (`harness_with(false)`, mirrors
/// `suite_launchpad.rs`'s own way of reaching it) must be flagged
/// `is-home: true` -- and only it; a plain new local-shell tab opened
/// alongside it must NOT be.
fn home_tab_is_flagged_is_home_and_a_new_local_tab_is_not() {
    let (h, _repo, _provider) = harness_with(false);
    assert_eq!(tab_count(&h.ui), 1, "seed: the empty/Home tab only");
    assert!(
        h.ui.get_tabs().row_data(0).expect("home tab row").is_home,
        "the Launchpad-fronted Home tab must be flagged is-home"
    );
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 0)
            .accessible_value()
            .as_deref(),
        Some(""),
        "Home tab accessible-value must be empty"
    );
    let pill = find_singleton(&h.ui, "StatusPill");
    assert_eq!(pill.accessible_label().as_deref(), Some("Home"));
    assert!(
        pill.query_descendants()
            .match_type_name("StatusDot")
            .find_first()
            .is_none(),
        "Home status pill must hide StatusDot"
    );

    find_by_id(&h.ui, "AppWindow::new-tab-btn").invoke_accessible_default_action();
    assert_eq!(tab_count(&h.ui), 2);
    assert!(
        !h.ui.get_tabs().row_data(1).expect("new tab row").is_home,
        "a plain new local-shell tab must NOT be flagged is-home"
    );
    assert_eq!(
        nth_by_id(&h.ui, "AppWindow::tab-item", 1)
            .accessible_value()
            .as_deref(),
        Some("connected")
    );
}

/// `TabItem::can_duplicate` (the "Duplicate" menu item's `if` guard) must be
/// true for a tree-launched saved connection (has an `origin_connection_id`
/// to relaunch), true for a plain local shell (duplicate = a new shell, no
/// origin needed), and false for a quick-connect-originated remote tab (no
/// stored settings to safely relaunch -- the spec's explicit "omit the item
/// rather than launch nothing" rule).
fn tab_duplicate_is_available_for_a_saved_connection_but_not_for_quick_connect() {
    let (h, repo, provider) = harness();

    // Local shell (harness()'s own seed tab) -- no origin, not remote.
    assert!(
        h.ui.get_tabs()
            .row_data(0)
            .expect("seed tab row")
            .can_duplicate,
        "a plain local shell must be duplicable (relaunch = a new shell)"
    );

    // A tree-launched saved SSH connection -- has an origin_connection_id.
    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Dup Target".into();
        form.host = "mock-dup-host".into();
        form.auth_method = 2; // Agent -- no stored credential needed to resolve.
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    let saved = repo.list_connections().expect("list_connections");
    let row_idx = saved
        .iter()
        .position(|c| c.name == "Dup Target")
        .expect("connection was saved");
    h.ui.invoke_row_activated(row_idx as i32);
    pump_ticks(1);
    let saved_tab_idx = tab_count(&h.ui) - 1;
    assert!(
        h.ui.get_tabs()
            .row_data(saved_tab_idx)
            .expect("saved-connection tab row")
            .can_duplicate,
        "a tree-launched saved connection must be duplicable (has an origin_connection_id)"
    );

    // Quick-connect -- no origin_connection_id, and it IS remote.
    let _cell = connect_ssh_via_quick_connect(&h, &provider, "mock-qc-host");
    let qc_tab_idx = tab_count(&h.ui) - 1;
    assert!(
        !h.ui
            .get_tabs()
            .row_data(qc_tab_idx)
            .expect("quick-connect tab row")
            .can_duplicate,
        "a quick-connect-originated remote tab must NOT be duplicable -- no stored \
         settings to safely relaunch"
    );
}

/// "Disconnect" tears the session down but keeps the tab open in the same
/// Failed/error-overlay state a spontaneous disconnect already leaves a tab
/// in -- then "Reconnect" from that same tab dials the provider again.
/// Drives both new callbacks directly via their `invoke_*` methods (the real
/// gesture, opening the context menu and clicking an item, is separately
/// verified
/// territory -- see this section's header comment).
fn tab_disconnect_keeps_the_tab_open_and_tab_reconnect_dials_again() {
    let (h, _repo, provider) = harness();
    let _cell = connect_ssh_via_quick_connect(&h, &provider, "mock-host");
    let idx = h.ui.get_active_tab();
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "seed: the quick-connect dialed the provider exactly once"
    );
    let tabs_before = tab_count(&h.ui);

    h.ui.invoke_tab_disconnect(idx);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);

    assert_eq!(
        tab_count(&h.ui),
        tabs_before,
        "Disconnect must keep the tab open, not close it"
    );
    assert!(
        h.ui.get_overlay_error(),
        "Disconnect must drop the tab into the error/reconnect-available overlay"
    );
    assert!(
        h.ui.get_error_reason().contains("Disconnected"),
        "the overlay must surface the disconnect's own reason, got {:?}",
        h.ui.get_error_reason()
    );
    assert_eq!(
        h.ui.get_tabs()
            .row_data(idx as usize)
            .expect("tab row")
            .status
            .as_str(),
        "error",
        "the tab strip's own status dot must reflect the disconnect"
    );

    h.ui.invoke_tab_reconnect(idx);
    pump_ticks(1);

    assert_eq!(
        provider.ssh_connect_count(),
        2,
        "Reconnect (from the same tab Disconnect left in place) must dial the \
         provider again"
    );
    assert!(
        h.ui.get_overlay_connecting(),
        "Reconnect must show the connecting overlay again"
    );
    assert!(!h.ui.get_overlay_error(), "the error overlay must clear");
}

fn telnet_quick_connect_reconnect_and_insecure_tab_state() {
    let (h, _repo, provider) = harness();
    h.ui.set_frame(slint::Image::from_rgba8(slint::SharedPixelBuffer::<
        slint::Rgba8Pixel,
    >::new(2, 2)));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(2);
    h.ui.set_qc_host("mock-telnet-host".into());
    h.ui.set_qc_port("2323".into());
    h.ui.set_qc_username("must-be-cleared".into());
    h.ui.set_qc_secret("must-be-cleared".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);

    assert_eq!(provider.telnet_connect_count(), 1);
    assert_eq!(
        h.ui.get_session_identity().as_str(),
        "mock-telnet-host:2323"
    );
    assert_eq!(h.ui.get_connecting_kind().as_str(), "TELNET");
    assert!(h.ui.get_session_insecure());
    let cleared_size = h.ui.get_frame().size();
    assert_eq!(
        (cleared_size.width, cleared_size.height),
        (0, 0),
        "fresh Telnet launch must clear the shared terminal frame"
    );
    assert_eq!(h.ui.get_qc_username().as_str(), "");
    assert_eq!(h.ui.get_qc_secret().as_str(), "");
    // Element-level theme contract: protocol/security presentation remains
    // present in both palettes (no pixel/screenshot machinery needed).
    for dark_mode in [false, true] {
        h.ui.set_dark_mode(dark_mode);
        pump_ticks(1);
        find_by_id(&h.ui, "AppWindow::insecure-transport-label");
        assert_eq!(h.ui.get_connecting_kind().as_str(), "TELNET");
        assert!(h.ui.get_session_insecure());
    }
    let telnet_idx = h.ui.get_active_tab();
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        "TELNET mock-telnet-host"
    );

    h.ui.invoke_tab_disconnect(telnet_idx);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    h.ui.invoke_tab_reconnect(telnet_idx);
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 2);
    assert!(
        h.ui.get_session_insecure(),
        "reconnect must preserve INSECURE"
    );

    nth_by_id(&h.ui, "AppWindow::tab-item", 0).invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        !h.ui.get_session_insecure(),
        "local tab must clear INSECURE"
    );
    assert_eq!(h.ui.get_connecting_kind().as_str(), "");

    nth_by_id(&h.ui, "AppWindow::tab-item", telnet_idx as usize).invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        h.ui.get_session_insecure(),
        "switching back must restore INSECURE"
    );

    let shutdowns_before_close = provider.shutdown_count();
    h.ui.invoke_close_tab(telnet_idx);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    assert_eq!(
        provider.shutdown_count(),
        shutdowns_before_close + 1,
        "closing the Telnet tab must terminate its session"
    );
    assert_eq!(h.ui.get_detached_count(), 0);

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(2);
    h.ui.set_qc_host("mock-telnet-host".into());
    h.ui.set_qc_port("2323".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(
        provider.telnet_connect_count(),
        3,
        "the same Telnet endpoint must be connectable again after closing its tab"
    );
}

fn telnet_saved_launch_dispatches_provider() {
    let (h, repo, provider) = harness();
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Saved Telnet".into();
    form.kind = 2;
    form.host = "saved-telnet".into();
    form.port = "23".into();
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();

    let saved = repo.list_connections().expect("list connections");
    let idx = saved.iter().position(|c| c.name == "Saved Telnet").unwrap();
    h.ui.invoke_row_activated(idx as i32);
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);
    assert!(h.ui.get_session_insecure());
    assert_eq!(h.ui.get_connecting_kind().as_str(), "TELNET");
}

fn telnet_session_restore_dispatches_provider() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("open repo"));
    let repo: Arc<dyn ConnectionRepository> = sqlite.clone();
    let app_state: Arc<dyn AppStateRepository> = sqlite.clone();
    let config_store: Arc<dyn AppConfigStore> = Arc::new(support::MemoryConfigStore::default());
    let conn = Connection::new(
        ConnectionId::UNSAVED,
        None,
        "Restored Telnet".to_owned(),
        ConnectionKind::Telnet,
        ConnectionSettings::Telnet(TelnetSettings {
            host: "restored-telnet".to_owned(),
            port: 23,
        }),
        Some(CredentialSource::Prompt),
        0,
        1,
        1,
    )
    .expect("valid Telnet connection");
    let id = repo.upsert_connection(&conn).expect("save connection");
    SettingsService::new(config_store.as_ref())
        .set(SettingKey::Startup, "restore")
        .expect("save startup setting");
    AppStateService::new(app_state.as_ref())
        .save_session_tabs(&SessionTabSnapshot {
            tabs: vec![SessionTabEntry::Connection(id)],
            active: 0,
        })
        .expect("save session snapshot");

    let provider = support::MockSessionProvider::new(support::test_terminal_staging_budget());
    let h = cm_ui::build_for_test(cm_ui::AppConfig {
        repo,
        import_repo: sqlite,
        config_store,
        preloaded_settings: None,
        config_path: std::path::PathBuf::from("conman.ini"),
        app_state,
        build_identity: cm_ui::BuildIdentity::default(),
        secrets: Arc::new(support::NullCredentialStore),
        session_provider: provider.clone(),
        secure_clipboard_root: None,
        activation_rx: None,
        first_launch: false,
        agent_mode: None,
        update: None,
    });
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);
    assert_eq!(h.ui.get_session_identity().as_str(), "Restored Telnet");
    assert!(h.ui.get_session_insecure());
}

fn telnet_reconnect_respects_execute_gate() {
    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count = agent_mode.mcp_interaction_count.clone();
    let (h, _repo, provider) = support::harness_with_agent_mode(true, Some(agent_mode));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(2);
    h.ui.set_qc_host("gated-telnet".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);

    interaction_count.store(1, std::sync::atomic::Ordering::SeqCst);
    let idx = h.ui.get_active_tab();
    h.ui.invoke_tab_reconnect(idx);
    pump_ticks(1);
    assert_eq!(
        provider.telnet_connect_count(),
        1,
        "blocked Telnet reconnect must not dial the provider"
    );
    assert!(
        h.ui.get_error_reason()
            .contains("execute scope not granted")
    );

    let blocked_mode = support::agent_mode_fixture(1, true, true, false);
    let (blocked, _repo, blocked_provider) =
        support::harness_with_agent_mode(true, Some(blocked_mode));
    blocked.ui.invoke_quick_connect();
    blocked.ui.set_qc_kind(2);
    blocked.ui.set_qc_host("blocked-launch".into());
    blocked.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(
        blocked_provider.telnet_connect_count(),
        0,
        "blocked Telnet launch must not dial the provider"
    );
    assert!(
        blocked
            .ui
            .get_error_reason()
            .contains("execute scope not granted")
    );
}

fn tab_strip_split_buttons_gating_and_max_panes_toast() {
    // Browser/unwired default: capability flags start false and split buttons are absent.
    let raw_ui = cm_ui::AppWindow::new().expect("AppWindow::new");
    assert!(!raw_ui.get_pane_split_available());
    assert!(!raw_ui.get_pane_detach_available());
    assert!(!raw_ui.get_pane_broadcast_available());
    assert!(find_by_id_opt(&raw_ui, "AppWindow::split-right-btn").is_none());
    assert!(find_by_id_opt(&raw_ui, "AppWindow::split-down-btn").is_none());

    // On Home tab, native split buttons exist but are disabled.
    let (home_h, _repo, _provider) = harness_with(false);
    let home_right = find_by_id(&home_h.ui, "AppWindow::split-right-btn");
    let home_down = find_by_id(&home_h.ui, "AppWindow::split-down-btn");
    assert_eq!(
        home_right.accessible_label().as_deref(),
        Some("Split right")
    );
    assert_eq!(home_down.accessible_label().as_deref(), Some("Split down"));
    assert_eq!(
        home_right.accessible_enabled(),
        Some(false),
        "Split right must be disabled on Home"
    );
    assert_eq!(
        home_down.accessible_enabled(),
        Some(false),
        "Split down must be disabled on Home"
    );

    // On a session tab, Split right / Split down are enabled and grow panes 1 -> 2 -> 3.
    let (h, _repo, _provider) = harness();
    assert_eq!(h.ui.get_max_panes() as usize, cm_session::MAX_PANES);
    let split_right = find_by_id(&h.ui, "AppWindow::split-right-btn");
    let split_down = find_by_id(&h.ui, "AppWindow::split-down-btn");
    assert_eq!(split_right.accessible_enabled(), Some(true));
    assert_eq!(split_down.accessible_enabled(), Some(true));

    split_right.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(0).expect("tab 0").pane_count,
        2,
        "Split right must grow pane count to 2"
    );

    split_down.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(0).expect("tab 0").pane_count,
        3,
        "Split down must grow pane count to 3"
    );

    // Grow to MAX_PANES by splitting each existing pane once (avoids 2^-k sliver
    // decay under the 160x96 split-pane content floor); tab-strip split buttons
    // become disabled at MAX_PANES.
    for pane in 0..3 {
        h.ui.invoke_pane_focused(pane);
        split_right.invoke_accessible_default_action();
        pump_ticks(1);
    }
    assert_eq!(
        h.ui.get_tabs().row_data(0).expect("tab 0").pane_count as usize,
        cm_session::MAX_PANES
    );
    assert_eq!(
        split_right.accessible_enabled(),
        Some(false),
        "Split right must be disabled at MAX_PANES"
    );
    assert_eq!(
        split_down.accessible_enabled(),
        Some(false),
        "Split down must be disabled at MAX_PANES"
    );

    // Hitting the limit through the command palette emits the single limit toast.
    let toasts_before = h.ui.get_toasts().row_count();
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("split right");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(&palette, "Split right — Side-by-side panes")
        .invoke_accessible_default_action();
    pump_ticks(1);

    let toasts = h.ui.get_toasts();
    assert_eq!(
        toasts.row_count(),
        toasts_before + 1,
        "hitting MAX_PANES via palette must emit exactly one toast"
    );
    let expected_msg = format!(
        "This tab already has the maximum of {} panes.",
        cm_session::MAX_PANES
    );
    assert_eq!(
        toasts
            .row_data(toasts.row_count() - 1)
            .expect("limit toast")
            .message
            .as_str(),
        expected_msg.as_str()
    );
}

fn tab_strip_shrinks_at_3_8_and_20_tabs_and_keeps_badge_and_close_visible() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    // Collapse sidebar so 3 tabs are full 180px, 8 tabs shrink strictly
    // between 112px and 180px without overflowing, and 20 tabs clamp to 112px
    // and overflow.
    h.ui.set_sidebar_collapsed(true);
    pump_ticks(1);

    // 3 tabs -> full 180px, no overflow.
    while h.ui.get_tabs().row_count() < 3 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);
    let w3 = nth_by_id(&h.ui, "AppWindow::tab-item", 0).size().width;
    assert!(
        (w3 - 180.0).abs() < 0.5,
        "3 tabs at 1280px must render at tab-max-width (180px), got {w3}"
    );
    assert!(
        find_by_id_opt(&h.ui, "AppWindow::tab-scroll-left-btn").is_none()
            && find_by_id_opt(&h.ui, "AppWindow::tab-list-btn").is_none(),
        "3 tabs must not overflow"
    );

    // 8 tabs -> shrunk strictly between 112px and 180px, still no overflow.
    while h.ui.get_tabs().row_count() < 8 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);
    let w8 = nth_by_id(&h.ui, "AppWindow::tab-item", 0).size().width;
    assert!(
        w8 > 112.0 && w8 < 180.0,
        "8 tabs with collapsed sidebar must shrink between 112px and 180px, got {w8}"
    );
    assert!(
        find_by_id_opt(&h.ui, "AppWindow::tab-scroll-left-btn").is_none(),
        "8 shrunk tabs fitting above 112px must not overflow yet"
    );

    // Also verify default sidebar (252px) clamps 8 tabs at 112px and overflows
    // (active tab 7 stays visible while tab 0 scrolls off-screen).
    h.ui.set_sidebar_collapsed(false);
    pump_ticks(1);
    let w8_with_sidebar = nth_by_id(&h.ui, "AppWindow::tab-item", 7).size().width;
    assert!(
        (w8_with_sidebar - 112.0).abs() < 0.5,
        "8 tabs with default 252px sidebar must clamp at 112px, got {w8_with_sidebar}"
    );
    assert!(
        find_by_id_opt(&h.ui, "AppWindow::tab-scroll-left-btn").is_some(),
        "8 tabs with 252px sidebar must activate overflow"
    );

    // 20 tabs -> clamped to 112px, overflowing; split active tab so the
    // pane-count badge and close button are both present and verified inside 112px.
    while h.ui.get_tabs().row_count() < 20 {
        h.ui.invoke_new_tab();
    }
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    let active_idx = h.ui.get_active_tab() as usize;
    let active_tab = nth_by_id(&h.ui, "AppWindow::tab-item", active_idx);
    let w20 = active_tab.size().width;
    assert!(
        (w20 - 112.0).abs() < 0.5,
        "20 tabs must clamp to tab-min-width (112px), got {w20}"
    );
    assert!(find_by_id_opt(&h.ui, "AppWindow::tab-scroll-left-btn").is_some());
    assert!(find_by_id_opt(&h.ui, "AppWindow::tab-scroll-right-btn").is_some());
    assert!(find_by_id_opt(&h.ui, "AppWindow::tab-list-btn").is_some());

    let badge = active_tab
        .query_descendants()
        .match_id("Tab::pane-count-badge")
        .find_first()
        .expect("pane-count badge must exist at 112px");
    let close_btn = active_tab
        .query_descendants()
        .match_id("Tab::close-tab-btn")
        .find_first()
        .expect("close button must exist at 112px");
    assert!(
        badge.size().width > 10.0,
        "pane-count badge must stay visible"
    );
    assert!(
        (close_btn.size().width - 16.0).abs() < 0.5,
        "close button must keep its 16px width at 112px"
    );
    assert_horizontally_contained(&badge, &active_tab, "pane-count badge at 112px");
    assert_horizontally_contained(&close_btn, &active_tab, "close button at 112px");
}

fn tab_strip_overflow_scrolls_by_chevrons_and_wheel_without_switching() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    while h.ui.get_tabs().row_count() < 16 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);

    let active_before = h.ui.get_active_tab();
    assert_eq!(active_before, 15);
    let scroll_left = find_by_id(&h.ui, "AppWindow::tab-scroll-left-btn");
    let scroll_right = find_by_id(&h.ui, "AppWindow::tab-scroll-right-btn");
    assert_eq!(
        scroll_left.accessible_label().as_deref(),
        Some("Scroll tabs left")
    );
    assert_eq!(
        scroll_right.accessible_label().as_deref(),
        Some("Scroll tabs right")
    );
    assert_eq!(scroll_left.accessible_enabled(), Some(true));
    assert_eq!(scroll_right.accessible_enabled(), Some(false));

    // Scroll all the way left using the left chevron; active-tab never changes.
    let mut prev_scroll = h.ui.get_tab_scroll();
    while h.ui.get_tab_scroll() > 0.5 {
        scroll_left.invoke_accessible_default_action();
        pump_ticks(1);
        assert_eq!(h.ui.get_active_tab(), active_before);
        assert!(h.ui.get_tab_scroll() < prev_scroll);
        prev_scroll = h.ui.get_tab_scroll();
    }
    assert_eq!(scroll_left.accessible_enabled(), Some(false));
    assert_eq!(scroll_right.accessible_enabled(), Some(true));

    // Wheel-down over an actual visible tab scrolls right without changing active-tab.
    let visible_tab0 = nth_by_id(&h.ui, "AppWindow::tab-item", 0);
    let tab0_center = LogicalPosition::new(
        visible_tab0.absolute_position().x + visible_tab0.size().width / 2.0,
        visible_tab0.absolute_position().y + visible_tab0.size().height / 2.0,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_center,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerScrolled {
        position: tab0_center,
        delta_x: 0.0,
        delta_y: -120.0,
    });
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_tab(),
        active_before,
        "wheel scroll over strip must never change active-tab"
    );
    assert!(
        h.ui.get_tab_scroll() > 0.0,
        "vertical mouse wheel over tab strip must scroll horizontally"
    );

    // Selecting an off-screen tab (tab 0 via Ctrl+1, then tab 15 via request_tab_select)
    // scrolls each fully into view.
    let viewport = find_by_id(&h.ui, "AppWindow::tabs-viewport");
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert_horizontally_contained(
        &nth_by_id(&h.ui, "AppWindow::tab-item", 0),
        &viewport,
        "tab 0 revealed after selection",
    );

    // Re-selecting an already-active off-screen tab after scrolling away also reveals it.
    let after_right_scroll = {
        scroll_right.invoke_accessible_default_action();
        scroll_right.invoke_accessible_default_action();
        pump_ticks(1);
        h.ui.get_tab_scroll()
    };
    assert!(after_right_scroll > 0.0);
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_horizontally_contained(
        &nth_by_id(&h.ui, "AppWindow::tab-item", 0),
        &viewport,
        "already-active off-screen tab 0 revealed on re-select",
    );

    // Select far-right off-screen tab 15 and confirm it is revealed.
    h.ui.invoke_request_tab_select(15);
    pump_ticks(1);
    assert_horizontally_contained(
        &nth_by_id(&h.ui, "AppWindow::tab-item", 15),
        &viewport,
        "off-screen tab 15 revealed after selection",
    );
}

fn tab_strip_all_tabs_popup_and_palette_select_duplicate_titles_by_index() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    while h.ui.get_tabs().row_count() < 10 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);

    // Rename two distinct tabs (index 1 and index 9) to the exact same title.
    h.ui.invoke_open_tab_rename(1);
    h.ui.invoke_commit_tab_rename("dup-cluster".into());
    h.ui.invoke_open_tab_rename(9);
    h.ui.invoke_commit_tab_rename("dup-cluster".into());
    pump_ticks(1);

    let all_tabs_btn = find_by_id(&h.ui, "AppWindow::tab-list-btn");
    assert_eq!(all_tabs_btn.accessible_label().as_deref(), Some("All tabs"));
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_tab_list_open());

    let rows: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "TabListMenu::tab-list-row").collect();
    assert_eq!(
        rows.len(),
        h.ui.get_tabs().row_count(),
        "All tabs popup must render one row per tab"
    );

    // Selecting row 1 picks tab 1 and brings it into view.
    rows[1].invoke_accessible_default_action();
    pump_ticks(1);
    assert!(!h.ui.get_tab_list_open());
    assert_eq!(h.ui.get_active_tab(), 1);
    let viewport = find_by_id(&h.ui, "AppWindow::tabs-viewport");
    assert_horizontally_contained(
        &nth_by_id(&h.ui, "AppWindow::tab-item", 1),
        &viewport,
        "tab 1 selected from All tabs popup",
    );

    // Reopen All tabs and select row 9 (identical title) -> must pick index 9!
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(1);
    let rows2: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "TabListMenu::tab-list-row").collect();
    rows2[9].invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 9);
    assert_horizontally_contained(
        &nth_by_id(&h.ui, "AppWindow::tab-item", 9),
        &viewport,
        "tab 9 selected from All tabs popup with duplicate title",
    );

    // Escape closes All tabs popup.
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_tab_list_open());
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    pump_ticks(1);
    assert!(!h.ui.get_tab_list_open());

    // Ctrl+K PalettePayload::SelectTab(usize) selects distinct duplicate-titled tabs by index.
    h.ui.invoke_open_palette();
    h.ui.invoke_palette_edited("dup-cluster".into());
    pump_ticks(1);
    let actions = h.ui.get_palette_actions();
    let switch_indices: Vec<usize> = (0..actions.row_count())
        .filter(|&i| {
            actions
                .row_data(i)
                .is_some_and(|a| a.label.as_str() == "Switch to: dup-cluster")
        })
        .collect();
    assert_eq!(
        switch_indices.len(),
        2,
        "palette must list both duplicate-titled tabs"
    );
    h.ui.invoke_palette_activated(switch_indices[0] as i32);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 1);

    h.ui.invoke_open_palette();
    h.ui.invoke_palette_edited("dup-cluster".into());
    pump_ticks(1);
    let actions2 = h.ui.get_palette_actions();
    let switch_indices2: Vec<usize> = (0..actions2.row_count())
        .filter(|&i| {
            actions2
                .row_data(i)
                .is_some_and(|a| a.label.as_str() == "Switch to: dup-cluster")
        })
        .collect();
    h.ui.invoke_palette_activated(switch_indices2[1] as i32);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 9);

    // Grow to 20 tabs and verify the popup caps its height and scrolls to reach the tail.
    while h.ui.get_tabs().row_count() < 20 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);
    find_by_id(&h.ui, "AppWindow::tab-list-btn").invoke_accessible_default_action();
    pump_ticks(1);
    let menu = find_by_id(&h.ui, "AppWindow::tab-list-menu");
    assert!(
        menu.size().height <= 360.5,
        "All tabs popup height must be capped for long lists, got {}",
        menu.size().height
    );
}

fn tab_strip_new_tab_button_gating_and_context_menu_actions() {
    // 1) Browser / unwired default: new-tab-available starts false and "+" is absent.
    let raw_ui = cm_ui::AppWindow::new().expect("AppWindow::new");
    assert!(!raw_ui.get_new_tab_available());
    assert!(
        find_by_id_opt(&raw_ui, "AppWindow::new-tab-btn").is_none(),
        "'+' button must not be instantiated when new-tab-available is false"
    );

    // 2) Native controller enables new-tab-available, updates tooltip, exposes
    // top-5 recents in recency order, scopes saved-connection palette, opens/focuses
    // Home at index 0, and preserves the agent-mode execute-scope gate.
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("open repo"));
    let repo: Arc<dyn ConnectionRepository> = sqlite.clone();
    let app_state: Arc<dyn AppStateRepository> = sqlite.clone();
    let config_store: Arc<dyn AppConfigStore> = Arc::new(support::MemoryConfigStore::default());
    for i in 1..=6 {
        let conn = Connection::new(
            ConnectionId::UNSAVED,
            None,
            format!("Recent Telnet {i}"),
            ConnectionKind::Telnet,
            ConnectionSettings::Telnet(TelnetSettings {
                host: format!("host-{i}.example.invalid"),
                port: 23,
            }),
            Some(CredentialSource::Prompt),
            i,
            1,
            1,
        )
        .expect("valid Telnet connection");
        let id = repo.upsert_connection(&conn).expect("save connection");
        repo.record_recent(id, 1000 + i).expect("record recent");
    }

    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count2 = agent_mode.mcp_interaction_count.clone();
    let provider2 = support::MockSessionProvider::new(support::test_terminal_staging_budget());
    let h = cm_ui::build_for_test(cm_ui::AppConfig {
        repo,
        import_repo: sqlite,
        config_store,
        preloaded_settings: None,
        config_path: std::path::PathBuf::from("conman.ini"),
        app_state,
        build_identity: cm_ui::BuildIdentity::default(),
        secrets: Arc::new(support::NullCredentialStore),
        session_provider: provider2.clone(),
        secure_clipboard_root: None,
        activation_rx: None,
        first_launch: true,
        agent_mode: Some(agent_mode),
        update: None,
    });
    pump_ticks(1);

    assert!(h.ui.get_new_tab_available());
    let new_tab_btn = find_by_id(&h.ui, "AppWindow::new-tab-btn");
    assert_eq!(
        new_tab_btn.accessible_label().as_deref(),
        Some("New tab (right-click for more)")
    );

    // Top-5 recents only (most recent first: #6..#2).
    let recents = h.ui.get_new_tab_recents();
    assert_eq!(recents.row_count(), 5, "+ menu must cap recents at top 5");
    assert_eq!(
        recents.row_data(0).unwrap().name.as_str(),
        "Recent Telnet 6"
    );
    assert_eq!(
        recents.row_data(4).unwrap().name.as_str(),
        "Recent Telnet 2"
    );

    // "Open saved connection…" opens Command Palette scoped strictly to CONNECTIONS.
    h.ui.invoke_open_saved_connection_palette();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    let pal_actions = h.ui.get_palette_actions();
    assert_eq!(pal_actions.row_count(), 6);
    for i in 0..pal_actions.row_count() {
        assert_eq!(
            pal_actions.row_data(i).unwrap().category.as_str(),
            "CONNECTIONS",
            "saved-connection palette mode must show only CONNECTIONS entries"
        );
    }
    h.ui.invoke_palette_edited("host-3".into());
    pump_ticks(1);
    assert_eq!(h.ui.get_palette_actions().row_count(), 1);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .label
            .as_str(),
        "Connect: Recent Telnet 3"
    );
    h.ui.invoke_close_palette();
    pump_ticks(1);

    // "Home" inserts pinned Home at index 0 when absent, and focuses it without duplicating.
    assert!(!h.ui.get_tabs().row_data(0).unwrap().is_home);
    h.ui.invoke_open_home_tab();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert!(h.ui.get_tabs().row_data(0).unwrap().is_home);
    let count_with_home = h.ui.get_tabs().row_count();
    h.ui.invoke_request_tab_select(1);
    h.ui.invoke_open_home_tab();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(
        h.ui.get_tabs().row_count(),
        count_with_home,
        "opening Home when it already exists must focus it rather than duplicating"
    );

    // Launching a top-5 recent works when allowed and respects agent-mode execute gate!
    let top_recent_id = h.ui.get_new_tab_recents().row_data(0).unwrap().id;
    let telnet_before = provider2.telnet_connect_count();
    h.ui.invoke_open_new_tab_recent(top_recent_id.clone());
    pump_ticks(1);
    assert_eq!(provider2.telnet_connect_count(), telnet_before + 1);

    // Activate agent-mode MCP interaction without execute scope -> blocked!
    interaction_count2.store(1, std::sync::atomic::Ordering::SeqCst);
    let telnet_before_blocked = provider2.telnet_connect_count();
    h.ui.invoke_open_new_tab_recent(top_recent_id);
    pump_ticks(1);
    assert_eq!(
        provider2.telnet_connect_count(),
        telnet_before_blocked,
        "launching recent from + menu must respect agent-mode execute-scope gate"
    );
    assert!(
        h.ui.get_error_reason()
            .contains("execute scope not granted")
    );
}

fn all_tabs_search_filter_keyboard_and_bounds() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    provider.publish_terminal_grid(0, terminal_snapshot_shell());
    while h.ui.get_tabs().row_count() < 12 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);

    // Rename distinct indices (1 and 9) to the same title so we prove selection
    // uses the ORIGINAL tab index, never the filtered index.
    h.ui.invoke_open_tab_rename(1);
    h.ui.invoke_commit_tab_rename("dup-cluster".into());
    h.ui.invoke_open_tab_rename(9);
    h.ui.invoke_commit_tab_rename("dup-cluster".into());
    h.ui.invoke_open_tab_rename(11);
    h.ui.invoke_commit_tab_rename("prod-db-edge".into());
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);

    let all_tabs_btn = find_by_id(&h.ui, "AppWindow::tab-list-btn");
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_tab_list_open());
    assert!(
        h.ui.get_editable_focus_active(),
        "opening All tabs must focus its search LineEdit and activate EditableFocus"
    );
    assert_eq!(h.ui.get_tab_list_entries().row_count(), 12);

    // Type "dup" -> 2 matching rows (original indices 1 and 9); Down + Enter selects tab 9.
    for ch in "dup".chars() {
        let s: slint::SharedString = ch.to_string().into();
        h.ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        h.ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
    }
    pump_ticks(1);
    let entries = h.ui.get_tab_list_entries();
    assert_eq!(entries.row_count(), 2);
    assert_eq!(entries.row_data(0).unwrap().tab_idx, 1);
    assert_eq!(entries.row_data(1).unwrap().tab_idx, 9);
    assert_eq!(h.ui.get_tab_list_selected(), 0);

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::DownArrow.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::DownArrow.into(),
    });
    assert_eq!(h.ui.get_tab_list_selected(), 1);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    pump_ticks(2);
    assert!(!h.ui.get_tab_list_open());
    assert!(!h.ui.get_editable_focus_active());
    assert_eq!(
        h.ui.get_active_tab(),
        9,
        "Down+Enter on filtered All tabs must select original tab index 9"
    );

    // Reopen -> query is cleared; filter to 0 matches -> shows empty state and Enter is safe no-op.
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(2);
    assert_eq!(h.ui.get_tab_list_query().as_str(), "");
    assert_eq!(h.ui.get_tab_list_entries().row_count(), 12);
    for ch in "zzz-no-tab".chars() {
        let s: slint::SharedString = ch.to_string().into();
        h.ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        h.ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
    }
    pump_ticks(1);
    assert_eq!(h.ui.get_tab_list_entries().row_count(), 0);
    let menu = find_by_id(&h.ui, "AppWindow::tab-list-menu");
    assert!(
        find_descendant_by_label_opt(&menu, "No matching tabs").is_some(),
        "empty filter must show 'No matching tabs'"
    );
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    pump_ticks(1);
    assert!(
        h.ui.get_tab_list_open(),
        "Enter with 0 matching tabs must be a safe no-op"
    );

    // Escape closes and clears EditableFocus cleanly.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    pump_ticks(2);
    assert!(!h.ui.get_tab_list_open());
    assert!(!h.ui.get_editable_focus_active());

    // Compact 520x400 bounding-box containment check for All tabs popup & search input.
    h.ui.set_sidebar_collapsed(true);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    find_by_id(&h.ui, "AppWindow::tab-list-btn").invoke_accessible_default_action();
    pump_ticks(1);
    let menu = find_by_id(&h.ui, "AppWindow::tab-list-menu");
    let pos = menu.absolute_position();
    let size = menu.size();
    let viewport = h.ui.root_element().size();
    assert!(
        pos.x >= -0.5
            && pos.y >= 40.0 - 0.5
            && pos.x + size.width <= viewport.width + 0.5
            && pos.y + size.height <= viewport.height + 0.5,
        "All tabs popup must stay inside 520x400 viewport below tab strip: pos={pos:?}, size={size:?}, viewport={viewport:?}"
    );
    let search_input = find_by_id(&h.ui, "TabListMenu::tab-list-search-input");
    let ip = search_input.absolute_position();
    let isz = search_input.size();
    assert!(
        ip.x >= pos.x - 0.5
            && ip.y >= pos.y - 0.5
            && ip.x + isz.width <= pos.x + size.width + 0.5
            && ip.y + isz.height <= pos.y + size.height + 0.5,
        "All tabs search input must fit inside menu bounds"
    );
}

fn terminal_snapshot_shell() -> cm_core::GridSnapshot {
    cm_core::GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size: cm_core::TerminalSize { rows: 1, cols: 1 },
        cells: vec![cm_core::Cell::default()],
        cursor: cm_core::CursorState {
            row: 0,
            col: 0,
            visible: false,
            shape: cm_core::CursorShape::Block,
        },
        scrollback_len: 0,
        scroll_offset: 0,
        mouse_tracking: false,
    }
}

fn all_tabs_live_exit_refresh_close_confirm_and_direct_close_focus() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    provider.publish_terminal_grid(0, terminal_snapshot_shell());

    // Script tab 1 (earlier index) so we can exit it asynchronously while All tabs is open.
    let exiting_status = Arc::new(Mutex::new(SessionStatus::Connected));
    provider.script_next_local(exiting_status.clone());
    while h.ui.get_tabs().row_count() < 12 {
        h.ui.invoke_new_tab();
    }
    pump_ticks(1);

    h.ui.invoke_open_tab_rename(1);
    h.ui.invoke_commit_tab_rename("cluster-alpha".into());
    h.ui.invoke_open_tab_rename(5);
    h.ui.invoke_commit_tab_rename("cluster-target".into());
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);

    // 1. Live background tab exit at idx < target while All tabs is open & filtered:
    //    ghost row disappears and Enter selects the surviving tab ("cluster-target").
    let all_tabs_btn = find_by_id(&h.ui, "AppWindow::tab-list-btn");
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_tab_list_open());
    for ch in "cluster".chars() {
        let s: slint::SharedString = ch.to_string().into();
        h.ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        h.ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
    }
    pump_ticks(1);
    let before = h.ui.get_tab_list_entries();
    assert_eq!(before.row_count(), 2);
    assert_eq!(before.row_data(0).unwrap().title.as_str(), "cluster-alpha");
    assert_eq!(before.row_data(1).unwrap().title.as_str(), "cluster-target");
    assert_eq!(before.row_data(1).unwrap().tab_idx, 5);

    *exiting_status.lock().unwrap() = SessionStatus::Exited(cm_core::ExitStatus {
        success: true,
        code: 0,
    });
    pump_ticks(3);

    let after = h.ui.get_tab_list_entries();
    assert_eq!(
        after.row_count(),
        1,
        "exited background tab must disappear immediately from filtered All tabs"
    );
    assert_eq!(after.row_data(0).unwrap().title.as_str(), "cluster-target");
    assert_eq!(after.row_data(0).unwrap().tab_idx, 4);

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    pump_ticks(2);
    assert!(!h.ui.get_tab_list_open());
    assert_eq!(h.ui.get_active_tab(), 4);
    assert_eq!(
        h.ui.get_tabs().row_data(4).unwrap().title.as_str(),
        "cluster-target",
        "Enter after earlier tab exit must select the surviving target tab"
    );

    // 2. Direct set_tab_list_open(false) while search has focus must NOT strand EditableFocus.
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_editable_focus_active());
    h.ui.set_tab_list_open(false);
    pump_ticks(1);
    assert!(
        !h.ui.get_editable_focus_active(),
        "direct set_tab_list_open(false) must release EditableFocus"
    );

    // 3. CloseRequested while TabListMenu has search focus dismisses popup cleanly
    //    and routes Escape to CloseConfirmationDialog without stealing focus.
    all_tabs_btn.invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_tab_list_open());
    assert!(h.ui.get_editable_focus_active());
    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    pump_ticks(2);
    assert!(
        !h.ui.get_tab_list_open(),
        "blocking modal must dismiss TabListMenu"
    );
    assert!(h.ui.get_close_confirm_open());
    assert!(!h.ui.get_editable_focus_active());

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    pump_ticks(2);
    assert!(
        !h.ui.get_close_confirm_open(),
        "Escape must dismiss CloseConfirmationDialog cleanly"
    );
}
