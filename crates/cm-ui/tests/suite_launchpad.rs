//! Launchpad coverage for the Linux J1 / Windows W10 journey: the sessionless
//! Home tab renders the Launchpad without spawning a phantom local shell. The
//! regular `harness()` always uses `first_launch: true`, which never reaches
//! the Launchpad. This suite uses `support::harness_with(false)` to reach the
//! `open_empty_tab` branch deterministically (an in-memory repo with no
//! session-tab snapshot to restore).

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::ops::ControlFlow;
use std::rc::Rc;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model, ModelRc, SharedString, VecModel};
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
    action_row_visibility_gating_and_callbacks();
    ssh_query_enter_prefills_quick_connect_and_cursor_opens_saved_result();
    home_shortcut_reference_matches_shared_table_and_palette();
    browser_shortcuts_two_col_and_settings_rows_respect_capabilities();
    home_header_wraps_within_compact_sidebar_viewport();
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

fn find_descendant_by_label_opt(root: &ElementHandle, label: &str) -> Option<ElementHandle> {
    let expected = label.to_owned();
    root.query_descendants()
        .match_predicate(move |e| e.accessible_label().as_deref() == Some(expected.as_str()))
        .find_first()
}

fn click_element_center(ui: &cm_ui::AppWindow, elem: &ElementHandle) {
    let pos = elem.absolute_position();
    let size = elem.size();
    let center = LogicalPosition::new(pos.x + size.width / 2.0, pos.y + size.height / 2.0);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: center });
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: center,
        button: PointerEventButton::Left,
    });
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: center,
        button: PointerEventButton::Left,
    });
}

fn dispatch_key_pair(ui: &cm_ui::AppWindow, key: Key) {
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
}

fn action_row_visibility_gating_and_callbacks() {
    let (h, _repo, provider) = harness_with(false);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());

    let launchpad = find_singleton(&h.ui, "Launchpad");
    for label in [
        "Local shell",
        "Quick connect\u{2026}",
        "New connection\u{2026}",
        "Import\u{2026}",
    ] {
        let btn = find_descendant_by_label(&launchpad, label);
        assert_eq!(
            btn.accessible_role(),
            Some(AccessibleRole::Button),
            "Launchpad action {label:?} must expose button role"
        );
    }

    // Every interactive element on the open Launchpad must carry a non-empty label.
    let mut unlabeled = Vec::new();
    launchpad.visit_descendants(|elem: ElementHandle| {
        if matches!(
            elem.accessible_role(),
            Some(AccessibleRole::Button | AccessibleRole::ListItem)
        ) && elem.accessible_label().is_none_or(|l| l.is_empty())
        {
            unlabeled.push(format!(
                "id={:?} role={:?}",
                elem.id(),
                elem.accessible_role()
            ));
        }
        ControlFlow::<()>::Continue(())
    });
    assert!(
        unlabeled.is_empty(),
        "open Launchpad has unlabeled interactive elements: {unlabeled:?}"
    );

    // Gating: hiding local terminal hides "Local shell" without affecting others.
    h.ui.set_local_terminal_available(false);
    pump_ticks(1);
    let launchpad = find_singleton(&h.ui, "Launchpad");
    assert!(find_descendant_by_label_opt(&launchpad, "Local shell").is_none());
    assert!(find_descendant_by_label_opt(&launchpad, "Quick connect\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&launchpad, "New connection\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&launchpad, "Import\u{2026}").is_some());
    h.ui.set_local_terminal_available(true);

    // Gating: read-only workspace hides both "New connection…" and "Import…".
    h.ui.set_workspace_writable(false);
    pump_ticks(1);
    let launchpad = find_singleton(&h.ui, "Launchpad");
    assert!(find_descendant_by_label_opt(&launchpad, "Local shell").is_some());
    assert!(find_descendant_by_label_opt(&launchpad, "Quick connect\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&launchpad, "New connection\u{2026}").is_none());
    assert!(find_descendant_by_label_opt(&launchpad, "Import\u{2026}").is_none());
    h.ui.set_workspace_writable(true);
    pump_ticks(1);

    // Compact width wraps into compact action rows while preserving all buttons.
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    let launchpad = find_singleton(&h.ui, "Launchpad");
    for label in [
        "Local shell",
        "Quick connect\u{2026}",
        "New connection\u{2026}",
        "Import\u{2026}",
    ] {
        find_descendant_by_label(&launchpad, label);
    }

    // Activating "Quick connect…" opens the Quick Connect dialog.
    assert!(!h.ui.get_quick_connect_open());
    find_descendant_by_label(&launchpad, "Quick connect\u{2026}")
        .invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_quick_connect_open());
    h.ui.set_quick_connect_open(false);

    // Activating "New connection…" opens the profile editor modal.
    assert!(!h.ui.get_profile_editor_open());
    find_descendant_by_label(&launchpad, "New connection\u{2026}")
        .invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_profile_editor_open());
    h.ui.set_profile_editor_open(false);

    // Activating "Local shell" opens a live local shell tab and leaves Launchpad.
    assert_eq!(provider.local_spawn_count(), 0);
    find_descendant_by_label(&launchpad, "Local shell").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(provider.local_spawn_count(), 1);
    assert!(!h.ui.get_launchpad_open());
}

fn ssh_query_enter_prefills_quick_connect_and_cursor_opens_saved_result() {
    let (h, _repo, provider) = harness_with(false);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());

    // Seed one saved SSH connection so we can test saved-result cursor priority vs SSH prefill.
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "prod-web".into();
    form.kind = 0; // SSH
    form.host = "prod-web.example".into();
    form.port = "22".into();
    form.username = "ops".into();
    form.auth_method = 2; // Agent
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();
    pump_ticks(1);

    let search = find_descendant_by_label(&h.ui.root_element(), "Search or connect");
    click_element_center(&h.ui, &search);

    // 1. Plain non-matching query + Enter stays filtering and never opens Quick Connect.
    search.set_accessible_value("nonexistent-host");
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(!h.ui.get_quick_connect_open());
    assert_eq!(provider.ssh_connect_count(), 0);

    // 2. Ad-hoc `ssh user@host:port` query + Enter prefills Quick Connect (SSH) without connecting.
    h.ui.set_qc_kind(1); // Start from RDP to prove port 3389 / kind switching doesn't clobber.
    h.ui.set_qc_port("3389".into());
    h.ui.set_qc_secret("stale-secret".into());
    search.set_accessible_value("ssh ops@10.42.0.5:3389");
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(
        h.ui.get_quick_connect_open(),
        "Enter on ssh user@host:port must open Quick Connect"
    );
    assert_eq!(h.ui.get_qc_kind(), 0, "Quick Connect kind must be SSH");
    assert_eq!(h.ui.get_qc_host().as_str(), "10.42.0.5");
    assert_eq!(h.ui.get_qc_port().as_str(), "3389");
    assert_eq!(h.ui.get_qc_username().as_str(), "ops");
    assert!(
        h.ui.get_qc_secret().is_empty(),
        "stale Quick Connect secret must be cleared on SSH prefill"
    );
    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "Launchpad SSH query must NEVER connect directly before auth is chosen"
    );
    h.ui.set_quick_connect_open(false);

    // 3. `user@host` (with no cursor on a saved result) prefills Quick Connect even when
    //    a saved connection matches as a substring; moving the cursor with DownArrow
    //    and pressing Enter opens that saved connection instead.
    click_element_center(&h.ui, &search);
    search.set_accessible_value("ops@prod-web.example");
    pump_ticks(1);
    assert_eq!(h.ui.get_launchpad_recents().row_count(), 1);
    assert_eq!(h.ui.get_launchpad_selected(), -1);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(h.ui.get_quick_connect_open());
    assert_eq!(h.ui.get_qc_host().as_str(), "prod-web.example");
    assert_eq!(h.ui.get_qc_port().as_str(), "22");
    assert_eq!(h.ui.get_qc_username().as_str(), "ops");
    assert_eq!(provider.ssh_connect_count(), 0);
    h.ui.set_quick_connect_open(false);

    // Now move keyboard cursor onto the matching saved connection and press Enter.
    click_element_center(&h.ui, &search);
    dispatch_key_pair(&h.ui, Key::DownArrow);
    pump_ticks(1);
    assert_eq!(h.ui.get_launchpad_selected(), 0);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(
        !h.ui.get_quick_connect_open(),
        "Enter with cursor on a saved result must open it, not Quick Connect"
    );
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "Enter with cursor on saved SSH result must launch that saved connection"
    );
}

fn home_shortcut_reference_matches_shared_table_and_palette() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());

    let expected = cm_ui::shortcuts::home_shortcut_items();
    let model = h.ui.get_launchpad_shortcuts();
    assert_eq!(model.row_count(), expected.len());
    for (idx, exp) in expected.iter().enumerate() {
        let got = model.row_data(idx).expect("shortcut row");
        assert_eq!(got.label, exp.label);
        assert_eq!(got.shortcut, exp.shortcut);
    }

    assert_eq!(
        find_by_id(&h.ui, "Launchpad::shortcuts-header")
            .accessible_label()
            .as_deref(),
        Some("SHORTCUTS")
    );
    find_by_id(&h.ui, "Launchpad::shortcuts-two-col");

    // Compact width switches smoothly to single-column shortcut list,
    // reachable by scrolling vertically at 520x400.
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    find_by_id(&h.ui, "Launchpad::launchpad-scroll").scroll(0.0, -10_000.0);
    pump_ticks(1);
    find_by_id(&h.ui, "Launchpad::shortcuts-one-col");

    // Verify palette exposes the newly filled shortcuts from the same Rust table.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    let actions = h.ui.get_palette_actions();
    let palette_shortcut = |label: &str| -> String {
        (0..actions.row_count())
            .filter_map(|i| actions.row_data(i))
            .find(|a| a.label.as_str() == label)
            .unwrap_or_else(|| panic!("missing palette action {label:?}"))
            .shortcut
            .to_string()
    };
    assert_eq!(
        palette_shortcut("New local tab"),
        cm_ui::shortcuts::shortcut_keys(cm_ui::shortcuts::ShortcutId::NewTab)
    );
    assert_eq!(
        palette_shortcut("Toggle sidebar"),
        cm_ui::shortcuts::shortcut_keys(cm_ui::shortcuts::ShortcutId::ToggleSidePanel)
    );
    assert_eq!(
        palette_shortcut("Open Settings"),
        cm_ui::shortcuts::shortcut_keys(cm_ui::shortcuts::ShortcutId::OpenSettings)
    );
}

fn browser_shortcuts_two_col_and_settings_rows_respect_capabilities() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));

    let browser_items = cm_ui::shortcuts::home_shortcut_items_for_capabilities(false, false);
    assert_eq!(browser_items.len(), 10);
    h.ui.set_launchpad_shortcuts(ModelRc::from(Rc::new(VecModel::from(browser_items))));
    pump_ticks(1);

    let left_count =
        ElementHandle::find_by_element_id(&h.ui, "Launchpad::shortcut-row-left").count();
    let right_count =
        ElementHandle::find_by_element_id(&h.ui, "Launchpad::shortcut-row-right").count();
    assert_eq!(
        left_count, 5,
        "10 browser shortcuts must render 5 left rows"
    );
    assert_eq!(
        right_count, 5,
        "10 browser shortcuts must render 5 right rows with no empty slot"
    );

    // SettingsPanel gates detach/broadcast rows on the same capability flags.
    h.ui.set_pane_detach_available(false);
    h.ui.set_pane_broadcast_available(false);
    h.ui.set_settings_page_open(true);
    pump_ticks(1);
    find_by_id(&h.ui, "SettingsPanel::settings-scroll").scroll(0.0, -10_000.0);
    pump_ticks(1);
    // Confirm the shortcuts section itself is actually scrolled into view.
    find_by_id(&h.ui, "SettingsPanel::global-ctrl-k-shortcut");
    assert!(
        find_by_id_opt(&h.ui, "SettingsPanel::settings-detach-shortcut").is_none(),
        "Settings must hide Detach shortcut when pane-detach-available is false"
    );
    assert!(
        find_by_id_opt(&h.ui, "SettingsPanel::settings-broadcast-shortcut").is_none(),
        "Settings must hide Broadcast shortcut when pane-broadcast-available is false"
    );

    h.ui.set_pane_detach_available(true);
    h.ui.set_pane_broadcast_available(true);
    pump_ticks(1);
    find_by_id(&h.ui, "SettingsPanel::settings-scroll").scroll(0.0, -10_000.0);
    pump_ticks(1);
    find_by_id(&h.ui, "SettingsPanel::settings-detach-shortcut");
    find_by_id(&h.ui, "SettingsPanel::settings-broadcast-shortcut");
    h.ui.set_settings_page_open(false);
}

fn home_header_wraps_within_compact_sidebar_viewport() {
    let (h, _repo, _provider) = harness_with(false);
    h.ui.set_sidebar_collapsed(false);
    h.ui.set_sidebar_width(260);
    h.ui.set_launchpad_greeting("Good afternoon.".into());
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open());

    let scroll = find_by_id(&h.ui, "Launchpad::launchpad-scroll");
    let scroll_right = scroll.absolute_position().x + scroll.size().width;
    let greeting = find_by_id(&h.ui, "Launchpad::launchpad-greeting");
    let subtitle = find_by_id(&h.ui, "Launchpad::launchpad-subtitle");
    let search = find_by_id(&h.ui, "Launchpad::search-keyboard");

    assert!(
        greeting.absolute_position().x + greeting.size().width <= scroll_right + 0.5,
        "greeting must fit within compact 520x400 viewport with 260px sidebar: right={} > scroll_right={scroll_right}",
        greeting.absolute_position().x + greeting.size().width
    );
    assert!(
        subtitle.absolute_position().x + subtitle.size().width <= scroll_right + 0.5,
        "subtitle must wrap within compact 520x400 viewport with 260px sidebar: right={} > scroll_right={scroll_right}",
        subtitle.absolute_position().x + subtitle.size().width
    );
    assert!(
        subtitle.size().height > 20.0,
        "subtitle must wrap onto multiple lines at ~210px Home width, got height={}",
        subtitle.size().height
    );
    assert!(
        subtitle.absolute_position().y + subtitle.size().height
            <= search.absolute_position().y + 0.5,
        "wrapped subtitle must not overlap search input below it"
    );
    assert!(
        greeting.absolute_position().y + greeting.size().height
            <= subtitle.absolute_position().y + 0.5,
        "greeting must not overlap subtitle below it"
    );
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

    // Also verify scrolling at 520x400 with compact action rows + shortcut reference.
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    let scroll = find_by_id(&h.ui, "Launchpad::launchpad-scroll");
    scroll.scroll(0.0, 10_000.0);
    pump_ticks(1);
    let first_row = ElementHandle::find_by_element_id(&h.ui, "Launchpad::recent-item-row")
        .next()
        .expect("a recent row must be present at 520x400");
    let top_y = first_row.absolute_position().y;
    scroll.scroll(0.0, -10_000.0);
    pump_ticks(1);
    assert!(
        first_row.absolute_position().y < top_y,
        "the 520x400 Launchpad must scroll its content vertically"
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
