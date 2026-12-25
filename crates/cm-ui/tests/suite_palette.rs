//! Command-palette geometry at the real Slint boundary.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::ElementHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model};

use support::{find_by_id, harness, nth_by_id, pump_ticks};

#[test]
fn command_palette_keeps_groups_and_selection_visible() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    groups_and_selection_stay_visible();
    split_keywords_multi_token_and_duplicate_tab_payload_dispatch();
    split_picker_dispatches_duplicate_named_connections_by_id();
    connections_group_filters_by_name_group_host_and_dispatches_by_id();
    palette_connect_in_split_respects_agent_mode_execute_gate();
    palette_escape_and_enter_close_swallow_matching_keyup_over_rdp();
    palette_inline_live_controls_toggle_step_clamp_persist_and_rdp_safe();
    palette_compact_520x400_contains_inline_controls_within_viewport();
    palette_native_escape_and_scrim_after_live_edit_restore_session_focus();
    palette_disabled_stepper_pointer_click_does_not_leak_to_row();
    browser_palette_closed_respects_editable_focus_and_reopened_palette();
    palette_toggle_pills_are_uniform_compact_and_aligned();
}

fn groups_and_selection_stay_visible() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    assert!(h.ui.get_palette_open(), "palette did not open");
    pump_ticks(1);

    // The original defect placed PANELS at the bottom edge while its first
    // action was below the clip. Only headings whose first action is fully
    // visible may exist in the resting tree.
    let initial_headings = visible_group_headings(&h.ui);
    assert_eq!(
        initial_headings,
        vec!["ACTIONS"],
        "a group heading must not render without its first actionable row"
    );

    // Down-arrow through the focused palette's real Slint key boundary until
    // the first PANELS action is selected. The ScrollView must bring the
    // action and its heading into view without a synthetic property poke.
    for _ in 0..7 {
        dispatch_key_pair(&h.ui, Key::DownArrow);
    }
    pump_ticks(1);
    assert_eq!(h.ui.get_palette_selected(), 7);
    assert_fully_inside_results(&h.ui, 7);
    assert!(
        visible_group_headings(&h.ui).contains(&"PANELS"),
        "PANELS heading must appear when Focus Connections is fully visible"
    );

    let action_count = h.ui.get_palette_actions().row_count();
    for _ in 8..action_count {
        dispatch_key_pair(&h.ui, Key::DownArrow);
    }
    pump_ticks(1);
    assert_eq!(h.ui.get_palette_selected(), action_count as i32 - 1);
    assert_fully_inside_results(&h.ui, action_count - 1);

    // Every open is a fresh interaction: query/model/selection/scroll/focus
    // reset together rather than retaining the hidden component's state.
    dispatch_text(&h.ui, "open settings");
    assert_eq!(h.ui.get_palette_query().as_str(), "open settings");
    dispatch_key_pair(&h.ui, Key::Escape);
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    assert_eq!(h.ui.get_palette_query().as_str(), "");
    assert_eq!(h.ui.get_palette_actions().row_count(), action_count);
    let results = find_by_id(&h.ui, "CommandPalette::results");
    results.scroll(0.0, -10_000.0);
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Escape);
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_palette_selected(), 0);
    assert_fully_inside_results(&h.ui, 0);

    // Typing after the second reopen proves focus was reacquired, not merely
    // that the externally-visible properties happened to be reset.
    dispatch_text(&h.ui, "n");
    assert_eq!(h.ui.get_palette_query().as_str(), "n");

    // The full-window Modal scrim still owns pointer dismissal outside the
    // centered card after keyboard ownership moved into CommandPalette.
    let outside = LogicalPosition::new(2.0, 2.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: outside });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: outside,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: outside,
        button: PointerEventButton::Left,
    });
    assert!(!h.ui.get_palette_open(), "outside click must still dismiss");
}

fn split_keywords_multi_token_and_duplicate_tab_payload_dispatch() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    let labels_for = |query: &str| -> Vec<String> {
        h.ui.invoke_open_palette();
        find_by_id(&h.ui, "CommandPalette::input").set_accessible_value(query);
        let actions = h.ui.get_palette_actions();
        let out: Vec<String> = (0..actions.row_count())
            .filter_map(|i| actions.row_data(i).map(|a| a.label.to_string()))
            .collect();
        h.ui.set_palette_open(false);
        out
    };

    assert_eq!(
        labels_for("split"),
        vec![
            "Split right",
            "Split down",
            "Split right with\u{2026}",
            "Split down with\u{2026}",
            "Split pane",
        ]
    );
    for query in ["auto", "smart", "axis", "split pane"] {
        assert!(
            labels_for(query).iter().any(|l| l == "Split pane"),
            "query {query:?} must include Split pane"
        );
    }
    assert_eq!(labels_for("horizontal"), vec!["Split right"]);
    assert_eq!(labels_for("vertical"), vec!["Split down"]);
    assert_eq!(labels_for("split horiz"), vec!["Split right"]);
    assert_eq!(labels_for("pane detach"), vec!["Detach session"]);
    assert_eq!(labels_for("duplicate"), vec!["Split right", "Split down"]);
    assert_eq!(labels_for("clone"), vec!["Split right", "Split down"]);
    assert_eq!(labels_for("same host"), vec!["Split right", "Split down"]);

    // Two tabs sharing the exact same title must dispatch unambiguously by
    // index via `PalettePayload::SelectTab`.
    h.ui.invoke_new_tab();
    pump_ticks(1);
    let tabs = h.ui.get_tabs();
    assert_eq!(tabs.row_count(), 2);
    for idx in 0..2 {
        let mut row = tabs.row_data(idx).expect("tab row");
        row.title = "duplicate-shell".into();
        tabs.set_row_data(idx, row);
    }
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 0);

    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("duplicate-shell");
    let actions = h.ui.get_palette_actions();
    assert_eq!(actions.row_count(), 3);
    assert_eq!(
        actions.row_data(0).expect("row 0").label.as_str(),
        "Switch to: duplicate-shell"
    );
    assert_eq!(
        actions.row_data(1).expect("row 1").label.as_str(),
        "Switch to: duplicate-shell"
    );
    assert_eq!(
        actions.row_data(2).expect("row 2").label.as_str(),
        "Join tab: duplicate-shell"
    );
    // Activate the SECOND duplicate entry -> must switch to tab 1, not tab 0!
    nth_by_id(&h.ui, "CommandPalette::action-row", 1).invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_tab(),
        1,
        "PalettePayload::SelectTab must select the second identically titled tab"
    );

    // Join tab from palette dispatches by stable tab id even when titles collide.
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("join tab duplicate-shell");
    let join_actions = h.ui.get_palette_actions();
    assert_eq!(join_actions.row_count(), 1);
    assert_eq!(
        join_actions.row_data(0).expect("join row").label.as_str(),
        "Join tab: duplicate-shell"
    );
    nth_by_id(&h.ui, "CommandPalette::action-row", 0).invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 2);
}

fn split_picker_dispatches_duplicate_named_connections_by_id() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    // Seed two connections with the EXACT same display name ("shared-host"):
    // first is SSH, second is Telnet.
    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "shared-host".into();
    ssh_form.kind = 0; // SSH
    ssh_form.host = "ssh-one.example".into();
    ssh_form.username = "ops".into();
    ssh_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();

    h.ui.invoke_new_connection("".into());
    let mut telnet_form = h.ui.get_profile_form();
    telnet_form.name = "shared-host".into();
    telnet_form.kind = 2; // Telnet
    telnet_form.host = "telnet-two.example".into();
    telnet_form.port = "23".into();
    h.ui.set_profile_form(telnet_form);
    h.ui.invoke_profile_save();

    // Open "Split right with…" via the command palette itself to also prove
    // immediate reopen from inside the palette keeps focus on the input.
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("split right with");
    nth_by_id(&h.ui, "CommandPalette::action-row", 0).invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Open in split\u{2026}"
    );

    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("shared-host");
    let actions = h.ui.get_palette_actions();
    assert_eq!(actions.row_count(), 2);
    assert_eq!(actions.row_data(0).unwrap().label.as_str(), "shared-host");
    assert_eq!(actions.row_data(0).unwrap().kind.as_str(), "SSH");
    assert_eq!(actions.row_data(1).unwrap().label.as_str(), "shared-host");
    assert_eq!(actions.row_data(1).unwrap().kind.as_str(), "TELNET");

    // Activate row 1 (second duplicate-named connection) -> MUST dial Telnet,
    // NEVER the first same-named SSH profile.
    nth_by_id(&h.ui, "CommandPalette::action-row", 1).invoke_accessible_default_action();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        provider.telnet_connect_count(),
        1,
        "split-mode row 1 must dispatch Telnet by ConnectionId"
    );
    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "split-mode row 1 must not dispatch the first same-named SSH connection"
    );
}

fn connections_group_filters_by_name_group_host_and_dispatches_by_id() {
    let (h, repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    // Create two groups ("Prod" and "Staging") via the real group-save callback.
    h.ui.invoke_new_group("".into());
    let mut prod_group = h.ui.get_group_form();
    prod_group.name = "Prod".into();
    h.ui.set_group_form(prod_group);
    h.ui.invoke_group_save();

    h.ui.invoke_new_group("".into());
    let mut staging_group = h.ui.get_group_form();
    staging_group.name = "Staging".into();
    h.ui.set_group_form(staging_group);
    h.ui.invoke_group_save();

    let groups = repo.list_groups().expect("list groups");
    let prod_id = groups
        .iter()
        .find(|g| g.name == "Prod")
        .expect("Prod group")
        .id
        .get()
        .to_string();
    let staging_id = groups
        .iter()
        .find(|g| g.name == "Staging")
        .expect("Staging group")
        .id
        .get()
        .to_string();

    // Seed two connections with the same name "api-01" (SSH in Prod, Telnet in Staging)
    // plus a distinct "db-01" in Staging.
    h.ui.invoke_new_connection(prod_id.into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "api-01".into();
    ssh_form.kind = 0; // SSH
    ssh_form.host = "10.42.0.10".into();
    ssh_form.username = "ops".into();
    ssh_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();

    h.ui.invoke_new_connection(staging_id.clone().into());
    let mut telnet_form = h.ui.get_profile_form();
    telnet_form.name = "api-01".into();
    telnet_form.kind = 2; // Telnet
    telnet_form.host = "10.99.0.20".into();
    telnet_form.port = "23".into();
    h.ui.set_profile_form(telnet_form);
    h.ui.invoke_profile_save();

    h.ui.invoke_new_connection(staging_id.into());
    let mut db_form = h.ui.get_profile_form();
    db_form.name = "db-01".into();
    db_form.kind = 0; // SSH
    db_form.host = "10.50.0.5".into();
    db_form.username = "dba".into();
    db_form.auth_method = 2; // Agent
    h.ui.set_profile_form(db_form);
    h.ui.invoke_profile_save();

    // 1. Multi-token group + host query narrows to the exact Prod SSH connection
    //    (both "Connect: api-01" and "Connect in split: api-01").
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("prod 10.42.0.10");
    let prod_matches = h.ui.get_palette_actions();
    assert_eq!(prod_matches.row_count(), 2);
    let prod_row = prod_matches.row_data(0).expect("prod match");
    assert_eq!(prod_row.category.as_str(), "CONNECTIONS");
    assert_eq!(prod_row.label.as_str(), "Connect: api-01");
    assert_eq!(prod_row.kind.as_str(), "SSH");
    let prod_split_row = prod_matches.row_data(1).expect("prod split match");
    assert_eq!(prod_split_row.category.as_str(), "CONNECTIONS");
    assert_eq!(prod_split_row.label.as_str(), "Connect in split: api-01");
    assert_eq!(prod_split_row.kind.as_str(), "SSH");

    // 2. Multi-token group + host query for Staging db-01.
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("staging 10.50.0.5");
    let db_matches = h.ui.get_palette_actions();
    assert_eq!(db_matches.row_count(), 2);
    assert_eq!(
        db_matches.row_data(0).expect("db match").label.as_str(),
        "Connect: db-01"
    );
    assert_eq!(
        db_matches
            .row_data(1)
            .expect("db split match")
            .label
            .as_str(),
        "Connect in split: db-01"
    );

    // 3. Name query "api-01" surfaces both duplicate-named entries (Connect and
    //    Connect in split); activating row 1 dispatches Telnet by ConnectionId.
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("api-01");
    let dup_matches = h.ui.get_palette_actions();
    assert_eq!(dup_matches.row_count(), 4);
    assert_eq!(
        dup_matches.row_data(0).unwrap().label.as_str(),
        "Connect: api-01"
    );
    assert_eq!(dup_matches.row_data(0).unwrap().kind.as_str(), "SSH");
    assert_eq!(
        dup_matches.row_data(1).unwrap().label.as_str(),
        "Connect: api-01"
    );
    assert_eq!(dup_matches.row_data(1).unwrap().kind.as_str(), "TELNET");
    assert_eq!(
        dup_matches.row_data(2).unwrap().label.as_str(),
        "Connect in split: api-01"
    );
    assert_eq!(dup_matches.row_data(2).unwrap().kind.as_str(), "SSH");
    assert_eq!(
        dup_matches.row_data(3).unwrap().label.as_str(),
        "Connect in split: api-01"
    );
    assert_eq!(dup_matches.row_data(3).unwrap().kind.as_str(), "TELNET");

    nth_by_id(&h.ui, "CommandPalette::action-row", 1).invoke_accessible_default_action();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        provider.telnet_connect_count(),
        1,
        "CONNECTIONS row 1 must launch the Telnet connection by id"
    );
    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "CONNECTIONS row 1 must not launch the first same-named SSH connection"
    );

    // 4. Activating "Connect in split: api-01" (SSH, index 0 of filtered query)
    //    opens SSH into a split pane of the active tab via PalettePayload::ConnectInSplitSaved.
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("connect in split api-01");
    let split_matches = h.ui.get_palette_actions();
    assert_eq!(split_matches.row_count(), 2);
    nth_by_id(&h.ui, "CommandPalette::action-row", 0).invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);
    let active = h.ui.get_active_tab() as usize;
    assert_eq!(h.ui.get_tabs().row_data(active).unwrap().pane_count, 2);
}

fn palette_connect_in_split_respects_agent_mode_execute_gate() {
    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count = agent_mode.mcp_interaction_count.clone();
    let (h, _repo, provider) = support::harness_with_agent_mode(true, Some(agent_mode));

    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "Gated Split".into();
    ssh_form.host = "gated.example".into();
    ssh_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();

    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("connect in split gated");
    let actions = h.ui.get_palette_actions();
    assert_eq!(actions.row_count(), 1);
    assert_eq!(
        actions.row_data(0).unwrap().label.as_str(),
        "Connect in split: Gated Split"
    );

    interaction_count.store(1, std::sync::atomic::Ordering::SeqCst);
    nth_by_id(&h.ui, "CommandPalette::action-row", 0).invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "palette Connect in split must not dial provider without execute scope"
    );
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 1);
    let toasts = h.ui.get_toasts();
    assert_eq!(toasts.row_count(), 1);
    assert!(
        toasts
            .row_data(0)
            .unwrap()
            .message
            .contains("execute scope not granted")
    );
}

fn palette_escape_and_enter_close_swallow_matching_keyup_over_rdp() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.set_launchpad_open(false);
    h.ui.set_rdp_active(true);

    let leaked_key_downs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(String, i32)>::new()));
    let leaked_key_ups = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(String, i32)>::new()));
    {
        let downs = leaked_key_downs.clone();
        h.ui.on_rdp_key_down(move |text, special, _mods| {
            downs.borrow_mut().push((text.to_string(), special));
        });
    }
    {
        let leaked = leaked_key_ups.clone();
        h.ui.on_rdp_key_up(move |text, special, _mods| {
            leaked.borrow_mut().push((text.to_string(), special));
        });
    }

    // Open palette and dismiss with Escape: matching KeyReleased(Escape) must be swallowed.
    h.ui.invoke_open_palette();
    assert!(h.ui.get_palette_open());
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(!h.ui.get_palette_open());
    assert!(
        leaked_key_ups.borrow().is_empty(),
        "Escape close must not leak KeyUp to RdpSurface: {:?}",
        leaked_key_ups.borrow()
    );

    // Open palette and activate an item with Return: matching KeyReleased(Return) must be swallowed.
    h.ui.invoke_open_palette();
    assert!(h.ui.get_palette_open());
    pump_ticks(1);
    dispatch_text(&h.ui, "toggle sidebar");
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(!h.ui.get_palette_open());
    assert!(
        leaked_key_ups.borrow().is_empty(),
        "Return activation must not leak KeyUp to RdpSurface: {:?}",
        leaked_key_ups.borrow()
    );

    // Unpaired KeyPressed(Return) closes the palette without a matching KeyReleased
    // (e.g., OS focus loss to a native file dialog). The next Return press+release
    // on RdpSurface must clear the latch on key-pressed and deliver BOTH KeyDown and KeyUp.
    h.ui.invoke_open_palette();
    assert!(h.ui.get_palette_open());
    pump_ticks(1);
    dispatch_text(&h.ui, "toggle sidebar");
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_palette_open());
    leaked_key_downs.borrow_mut().clear();
    leaked_key_ups.borrow_mut().clear();

    // Restore focus to RdpSurface and send a full Return press+release.
    h.ui.invoke_focus_active_session();
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Return);
    assert_eq!(
        leaked_key_downs.borrow().len(),
        1,
        "subsequent Return on RdpSurface must deliver KeyDown: {:?}",
        leaked_key_downs.borrow()
    );
    assert_eq!(
        leaked_key_ups.borrow().len(),
        1,
        "subsequent Return on RdpSurface must also deliver KeyUp without swallowing: {:?}",
        leaked_key_ups.borrow()
    );
}

fn palette_inline_live_controls_toggle_step_clamp_persist_and_rdp_safe() {
    use cm_core::{
        Density, MAX_FONT_SIZE, MIN_FONT_SIZE, SettingsService, TerminalTheme, ThemeMode,
    };

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));

    // 1. Typing "font", "density", "copy", "scrollbar", "theme" surfaces live inline controls
    //    with their current values alongside existing SETTINGS deep-links.
    h.ui.invoke_open_palette();
    pump_ticks(1);

    let search = |query: &str| {
        find_by_id(&h.ui, "CommandPalette::input").set_accessible_value(query);
        pump_ticks(1);
    };

    search("font");
    let font_actions = h.ui.get_palette_actions();
    let font_row = font_actions.row_data(0).expect("Font size row");
    assert_eq!(font_row.category.as_str(), "QUICK SETTINGS");
    assert_eq!(font_row.label.as_str(), "Font size");
    assert_eq!(font_row.control_kind, 3);
    assert_eq!(font_row.control_value.as_str(), "14 pt");
    assert!(font_row.can_decrement && font_row.can_increment);
    assert!(
        (0..font_actions.row_count()).any(|i| {
            font_actions
                .row_data(i)
                .is_some_and(|a| a.label.as_str() == "Settings: Terminal")
        }),
        "existing Settings: Terminal deep-link must stay searchable alongside Font size"
    );

    // 2. Plain Left/Right with a non-empty query ("font") MUST NOT step Font size
    //    (preserves caret movement inside the search box); Alt+Right / Alt+Left DOES step!
    dispatch_key_pair(&h.ui, Key::RightArrow);
    assert_eq!(h.ui.get_settings_font_size(), 14);
    assert!(h.ui.get_palette_open());

    dispatch_alt_key_pair(&h.ui, Key::RightArrow);
    assert!(h.ui.get_palette_open(), "Alt+Right must keep palette open");
    assert_eq!(h.ui.get_settings_font_size(), 15);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .expect("updated font row")
            .control_value
            .as_str(),
        "15 pt"
    );
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load font")
            .font_size,
        15
    );

    dispatch_alt_key_pair(&h.ui, Key::LeftArrow);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_font_size(), 14);

    // Clicking '+' / '−' accessible chip buttons steps live without closing, and Enter steps +1.
    find_by_id(&h.ui, "CommandPalette::palette-step-inc").invoke_accessible_default_action();
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_font_size(), 15);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .control_value
            .as_str(),
        "15 pt"
    );
    find_by_id(&h.ui, "CommandPalette::palette-step-dec").invoke_accessible_default_action();
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_font_size(), 14);

    // Clamping at MIN_FONT_SIZE and MAX_FONT_SIZE.
    h.ui.set_settings_font_size(MIN_FONT_SIZE);
    search("font");
    let at_min = h.ui.get_palette_actions().row_data(0).unwrap();
    assert_eq!(at_min.control_value.as_str(), format!("{MIN_FONT_SIZE} pt"));
    assert!(!at_min.can_decrement);
    assert!(at_min.can_increment);
    dispatch_alt_key_pair(&h.ui, Key::LeftArrow);
    assert_eq!(h.ui.get_settings_font_size(), MIN_FONT_SIZE);
    assert!(h.ui.get_palette_open());

    h.ui.set_settings_font_size(MAX_FONT_SIZE);
    search("font");
    let at_max = h.ui.get_palette_actions().row_data(0).unwrap();
    assert_eq!(at_max.control_value.as_str(), format!("{MAX_FONT_SIZE} pt"));
    assert!(at_max.can_decrement);
    assert!(!at_max.can_increment);
    dispatch_key_pair(&h.ui, Key::Return);
    assert_eq!(h.ui.get_settings_font_size(), MAX_FONT_SIZE);
    assert!(h.ui.get_palette_open());

    // Restore sensible default font size.
    h.ui.set_settings_font_size(14);

    // 3. Density cycle ("Compact" <-> "Cosy") updates live Theme.density and persists.
    search("density");
    let density_row = h.ui.get_palette_actions().row_data(0).expect("Density row");
    assert_eq!(density_row.label.as_str(), "Density");
    assert_eq!(density_row.control_kind, 2);
    assert_eq!(density_row.control_value.as_str(), "Compact");
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(
        h.ui.get_palette_open(),
        "cycling Density must keep palette open"
    );
    assert_eq!(h.ui.get_density(), 1);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .control_value
            .as_str(),
        "Cosy"
    );
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load density")
            .density,
        Density::Cosy
    );

    // 4. Theme & Terminal theme cycle controls live recolor and persist without closing.
    search("theme");
    let theme_actions = h.ui.get_palette_actions();
    assert_eq!(
        theme_actions.row_data(0).unwrap().label.as_str(),
        "UI theme"
    );
    assert_eq!(
        theme_actions.row_data(1).unwrap().label.as_str(),
        "Terminal theme"
    );
    // UI theme cycles System -> Dark -> Light.
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_theme_mode(), 0);
    assert!(h.ui.get_dark_mode());
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .control_value
            .as_str(),
        "Dark"
    );
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_theme_mode(), 1);
    assert!(!h.ui.get_dark_mode(), "UI theme Light must recolor live");
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .control_value
            .as_str(),
        "Light"
    );
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load theme")
            .theme,
        ThemeMode::Light
    );

    // Select Terminal theme (row 1) and cycle Dark -> Light via Return; selection stays at 1.
    dispatch_key_pair(&h.ui, Key::DownArrow);
    assert_eq!(h.ui.get_palette_selected(), 1);
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_palette_selected(), 1);
    assert_eq!(h.ui.get_settings_terminal_theme(), 1);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(1)
            .unwrap()
            .control_value
            .as_str(),
        "Light"
    );
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load terminal theme")
            .terminal_theme,
        TerminalTheme::Light
    );

    // 5. Boolean toggle pills: scrollbar, copy shortcuts, copy on select,
    //    confirm close, confirm quit (native), auto-check updates (native).
    search("scrollbar");
    let sb_row = h.ui.get_palette_actions().row_data(0).unwrap();
    assert_eq!(sb_row.label.as_str(), "Always show scrollbar");
    assert_eq!(sb_row.control_kind, 1);
    let sb_before = sb_row.toggle_checked;
    find_by_id(&h.ui, "CommandPalette::palette-toggle-pill").invoke_accessible_default_action();
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_always_show_scrollbar(), !sb_before);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .toggle_checked,
        !sb_before
    );
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load scrollbar")
            .always_show_scrollbar,
        !sb_before
    );

    search("copy");
    let copy_actions = h.ui.get_palette_actions();
    assert_eq!(
        copy_actions.row_data(0).unwrap().label.as_str(),
        "Ctrl+C / Ctrl+V copy & paste"
    );
    assert_eq!(
        copy_actions.row_data(1).unwrap().label.as_str(),
        "Copy on select"
    );
    let plain_before = copy_actions.row_data(0).unwrap().toggle_checked;
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_plain_copy_paste(), !plain_before);
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load plain_copy_paste")
            .plain_copy_paste_shortcuts,
        !plain_before
    );

    dispatch_key_pair(&h.ui, Key::DownArrow);
    let cos_before =
        h.ui.get_palette_actions()
            .row_data(1)
            .unwrap()
            .toggle_checked;
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_copy_on_select(), !cos_before);
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load copy_on_select")
            .copy_on_select,
        !cos_before
    );

    // Native-only toggles: Confirm quitting & Auto-check for updates.
    search("confirm");
    let confirm_actions = h.ui.get_palette_actions();
    assert_eq!(
        confirm_actions.row_data(0).unwrap().label.as_str(),
        "Confirm closing active tab"
    );
    assert_eq!(
        confirm_actions.row_data(1).unwrap().label.as_str(),
        "Confirm quitting with active connections"
    );
    let close_before = confirm_actions.row_data(0).unwrap().toggle_checked;
    let quit_before = confirm_actions.row_data(1).unwrap().toggle_checked;
    dispatch_key_pair(&h.ui, Key::Return);
    assert_eq!(h.ui.get_settings_confirm_close_active_tab(), !close_before);
    dispatch_key_pair(&h.ui, Key::DownArrow);
    dispatch_key_pair(&h.ui, Key::Return);
    assert_eq!(
        h.ui.get_settings_confirm_quit_active_connections(),
        !quit_before
    );
    let loaded_confirm = SettingsService::new(h.config_store.as_ref())
        .load()
        .expect("load confirmations");
    assert_eq!(loaded_confirm.confirm_close_active_tab, !close_before);
    assert_eq!(loaded_confirm.confirm_quit_active_connections, !quit_before);

    search("auto-check");
    let upd_row = h.ui.get_palette_actions().row_data(0).unwrap();
    assert_eq!(upd_row.label.as_str(), "Auto-check for updates");
    let upd_before = upd_row.toggle_checked;
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_auto_check_updates(), !upd_before);
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load auto_check_updates")
            .auto_check_updates,
        !upd_before
    );

    // 6. When query is empty, Space toggles a selected toggle pill and Left/Right steps a cycle/stepper.
    search("");
    let all = h.ui.get_palette_actions();
    let sb_idx = (0..all.row_count())
        .find(|&i| {
            all.row_data(i)
                .is_some_and(|a| a.label.as_str() == "Always show scrollbar")
        })
        .expect("Always show scrollbar index");
    h.ui.set_palette_selected(sb_idx as i32);
    let sb_now = h.ui.get_settings_always_show_scrollbar();
    dispatch_key_pair(&h.ui, Key::Space);
    assert!(h.ui.get_palette_open());
    assert_eq!(h.ui.get_settings_always_show_scrollbar(), !sb_now);
    assert_eq!(
        h.ui.get_palette_query().as_str(),
        "",
        "Space on selected toggle with empty query must not insert a space into query"
    );

    let font_idx = (0..all.row_count())
        .find(|&i| {
            all.row_data(i)
                .is_some_and(|a| a.label.as_str() == "Font size")
        })
        .expect("Font size index");
    h.ui.set_palette_selected(font_idx as i32);
    dispatch_key_pair(&h.ui, Key::RightArrow);
    assert_eq!(h.ui.get_settings_font_size(), 15);
    dispatch_key_pair(&h.ui, Key::LeftArrow);
    assert_eq!(h.ui.get_settings_font_size(), 14);

    // 7. Over RDP: Return on inline toggle does not close or leak keys; Esc closes cleanly
    //    and swallows matching KeyUp without leaking to RdpSurface.
    h.ui.set_launchpad_open(false);
    h.ui.set_rdp_active(true);
    let leaked_downs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(String, i32)>::new()));
    let leaked_ups = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(String, i32)>::new()));
    {
        let downs = leaked_downs.clone();
        h.ui.on_rdp_key_down(move |text, special, _mods| {
            downs.borrow_mut().push((text.to_string(), special));
        });
    }
    {
        let ups = leaked_ups.clone();
        h.ui.on_rdp_key_up(move |text, special, _mods| {
            ups.borrow_mut().push((text.to_string(), special));
        });
    }
    search("scrollbar");
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(!h.ui.get_palette_open());
    assert!(
        leaked_downs.borrow().is_empty() && leaked_ups.borrow().is_empty(),
        "live toggle + Escape over RDP must not leak keys: downs={:?} ups={:?}",
        leaked_downs.borrow(),
        leaked_ups.borrow()
    );
}

fn palette_compact_520x400_contains_inline_controls_within_viewport() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);

    let assert_inside_520x400 = |elem: &ElementHandle, name: &str| {
        let pos = elem.absolute_position();
        let size = elem.size();
        assert!(
            size.width > 0.0 && size.height > 0.0,
            "{name} must have positive size at 520x400, got {size:?}"
        );
        assert!(
            pos.x >= -0.5
                && pos.y >= -0.5
                && pos.x + size.width <= 520.5
                && pos.y + size.height <= 400.5,
            "{name} overflows 520x400 viewport: pos=({}, {}), size=({}, {})",
            pos.x,
            pos.y,
            size.width,
            size.height
        );
    };

    h.ui.invoke_open_palette();
    pump_ticks(1);

    // Font size exposes dec/inc buttons + live footer; everything stays inside 520x400.
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("font");
    pump_ticks(1);
    assert_inside_520x400(
        &find_by_id(&h.ui, "AppWindow::command-palette-dialog"),
        "CommandPalette card (font)",
    );
    assert_inside_520x400(
        &find_by_id(&h.ui, "CommandPalette::palette-step-dec"),
        "palette-step-dec",
    );
    assert_inside_520x400(
        &find_by_id(&h.ui, "CommandPalette::palette-step-inc"),
        "palette-step-inc",
    );
    assert_inside_520x400(
        &find_by_id(&h.ui, "CommandPalette::palette-control-footer"),
        "palette-control-footer (font)",
    );

    // Scrollbar exposes toggle pill + live footer; everything stays inside 520x400.
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("scrollbar");
    pump_ticks(1);
    assert_inside_520x400(
        &find_by_id(&h.ui, "AppWindow::command-palette-dialog"),
        "CommandPalette card (scrollbar)",
    );
    assert_inside_520x400(
        &find_by_id(&h.ui, "CommandPalette::palette-toggle-pill"),
        "palette-toggle-pill",
    );
    assert_inside_520x400(
        &find_by_id(&h.ui, "CommandPalette::palette-control-footer"),
        "palette-control-footer (scrollbar)",
    );
}

fn palette_native_escape_and_scrim_after_live_edit_restore_session_focus() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.invoke_new_tab();
    pump_ticks(2);
    assert!(!h.ui.get_launchpad_open());

    // 1. Live toggle + Escape must restore keyboard focus to the active terminal session.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("scrollbar");
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(!h.ui.get_palette_open());
    pump_ticks(2);

    let keys_before = provider.terminal_key_input_count();
    dispatch_text(&h.ui, "z");
    assert_eq!(
        provider.terminal_key_input_count(),
        keys_before + 1,
        "Escape after live palette edit must restore focus to the active session"
    );

    // 2. Live toggle + scrim click outside must also restore keyboard focus to the session.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("scrollbar");
    dispatch_key_pair(&h.ui, Key::Return);
    assert!(h.ui.get_palette_open());
    let outside = LogicalPosition::new(2.0, 2.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: outside });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: outside,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: outside,
        button: PointerEventButton::Left,
    });
    assert!(!h.ui.get_palette_open());
    pump_ticks(2);

    let keys_before_scrim = provider.terminal_key_input_count();
    dispatch_text(&h.ui, "q");
    assert_eq!(
        provider.terminal_key_input_count(),
        keys_before_scrim + 1,
        "scrim dismiss after live palette edit must restore focus to the active session"
    );

    // 3. Activating Find from Ctrl+K and dismissing Ctrl+K with Escape while Find is open
    //    must both keep TerminalSurface focused so typed characters route into terminal-search-query.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("find");
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(2);
    assert!(h.ui.get_terminal_search_open());
    dispatch_text(&h.ui, "abc");
    assert_eq!(
        h.ui.get_terminal_search_query().as_str(),
        "abc",
        "activating Find from Ctrl+K must restore TerminalSurface focus for SearchOverlay"
    );

    h.ui.invoke_open_palette();
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(2);
    assert!(!h.ui.get_palette_open());
    assert!(h.ui.get_terminal_search_open());
    dispatch_text(&h.ui, "d");
    assert_eq!(
        h.ui.get_terminal_search_query().as_str(),
        "abcd",
        "dismissing Ctrl+K with Escape while Find is open must route typed keys to terminal-search-query"
    );
}

fn palette_disabled_stepper_pointer_click_does_not_leak_to_row() {
    use cm_core::{MAX_FONT_SIZE, MIN_FONT_SIZE};

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    // At MIN_FONT_SIZE, clicking the disabled '−' button must be absorbed (NOT leak to row-touch +1).
    h.ui.set_settings_font_size(MIN_FONT_SIZE);
    h.ui.invoke_open_palette();
    pump_ticks(1);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("font");
    pump_ticks(1);
    let dec = find_by_id(&h.ui, "CommandPalette::palette-step-dec");
    let dec_center = LogicalPosition::new(
        dec.absolute_position().x + dec.size().width / 2.0,
        dec.absolute_position().y + dec.size().height / 2.0,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: dec_center,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: dec_center,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: dec_center,
        button: PointerEventButton::Left,
    });
    assert!(h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_settings_font_size(),
        MIN_FONT_SIZE,
        "pointer click on disabled '−' button must not fall through to row-touch and increment"
    );

    // At MAX_FONT_SIZE, clicking the disabled '+' button must also be a clean no-op.
    h.ui.set_settings_font_size(MAX_FONT_SIZE);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("font");
    pump_ticks(1);
    let inc = find_by_id(&h.ui, "CommandPalette::palette-step-inc");
    let inc_center = LogicalPosition::new(
        inc.absolute_position().x + inc.size().width / 2.0,
        inc.absolute_position().y + inc.size().height / 2.0,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: inc_center,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: inc_center,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: inc_center,
        button: PointerEventButton::Left,
    });
    assert!(h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_settings_font_size(),
        MAX_FONT_SIZE,
        "pointer click on disabled '+' button must remain clamped at MAX_FONT_SIZE"
    );
}

fn browser_palette_closed_respects_editable_focus_and_reopened_palette() {
    #[derive(Default)]
    struct TestApp(std::cell::RefCell<cm_core::application::ApplicationMailbox>);
    impl cm_core::application::Application for TestApp {
        fn submit(
            &self,
            command: cm_core::application::AppCommand,
        ) -> Result<cm_core::application::RequestId, cm_core::application::SubmitError> {
            let class = if matches!(command, cm_core::application::AppCommand::Bootstrap) {
                cm_core::application::ResultClass::Workspace
            } else {
                cm_core::application::ResultClass::Standard
            };
            let mut mailbox = self.0.borrow_mut();
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, class)?;
            Ok(id)
        }
        fn try_recv(&self) -> Option<cm_core::application::AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }
    #[derive(Default)]
    struct NoopTermObserver;
    impl cm_ui::TerminalPresentationObserver for NoopTermObserver {
        fn presented(
            &self,
            _: cm_core::application::SessionId,
            _: u64,
            _: &std::sync::Arc<cm_core::terminal::GridSnapshot>,
        ) {
        }
        fn retired(
            &self,
            _: cm_core::application::SessionId,
            _: u64,
            _: std::sync::Arc<cm_core::terminal::GridSnapshot>,
        ) {
        }
    }

    let app = std::rc::Rc::new(TestApp::default());
    let ui = cm_ui::AppWindow::new().expect("AppWindow");
    ui.window().set_size(slint::LogicalSize::new(900.0, 600.0));
    let _controller = cm_ui::attach_application_ui(
        &ui,
        cm_ui::CommonApplicationUiConfig {
            application: app,
            terminal_presentation_observer: std::rc::Rc::new(NoopTermObserver),
            rdp_presentation_observer: std::rc::Rc::new(cm_ui::NoopRdpPresentationObserver),
            rdp_geometry_observer: None,
            browser_clipboard: None,
            browser_import_export: None,
            native_local_terminal_available: false,
            stream_staging_budget: cm_core::StreamStagingBudget::browser(),
            build_identity: cm_ui::BuildIdentity::default(),
        },
    )
    .expect("attach");

    ui.set_launchpad_open(false);
    let focus_calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    {
        let calls = focus_calls.clone();
        ui.on_focus_active_session(move || {
            calls.set(calls.get() + 1);
        });
    }

    // 1. Real EditableFocus changing (clicking sidebar filter field) after
    // palette-closed suppresses session focus theft.
    ui.invoke_open_palette();
    ui.invoke_close_palette();
    find_by_id(&ui, "AppWindow::conn-filter-field").mock_single_click(PointerEventButton::Left);
    assert!(
        ui.get_editable_focus_active(),
        "clicking sidebar filter input must activate EditableFocus"
    );
    pump_ticks(2);
    assert_eq!(
        focus_calls.get(),
        0,
        "deferred focus must yield when an editable field gained focus"
    );

    // 2. Re-opening the palette before the timer fires suppresses session focus theft.
    ui.invoke_open_palette();
    ui.invoke_close_palette();
    ui.set_palette_open(true);
    pump_ticks(2);
    assert_eq!(
        focus_calls.get(),
        0,
        "deferred focus must yield when palette re-opened"
    );

    // 3. Normal palette close over an active session restores session focus.
    ui.invoke_close_palette();
    pump_ticks(2);
    assert_eq!(
        focus_calls.get(),
        1,
        "normal palette close must restore focus to the active session"
    );
}

fn dispatch_text(ui: &cm_ui::AppWindow, text: &str) {
    for character in text.chars() {
        let text = character.to_string();
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: text.clone().into(),
        });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    }
}

fn dispatch_key_pair(ui: &cm_ui::AppWindow, key: Key) {
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
}

fn dispatch_alt_key_pair(ui: &cm_ui::AppWindow, key: Key) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Alt.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Alt.into(),
    });
}

fn visible_group_headings(ui: &cm_ui::AppWindow) -> Vec<&str> {
    ElementHandle::find_by_element_id(ui, "CommandPalette::group-label")
        .filter_map(|element| match element.accessible_label()?.as_str() {
            "ACTIONS" => Some("ACTIONS"),
            "PANELS" => Some("PANELS"),
            "DATA" => Some("DATA"),
            "PANES" => Some("PANES"),
            "CONNECTIONS" => Some("CONNECTIONS"),
            "TABS" => Some("TABS"),
            "SESSIONS" => Some("SESSIONS"),
            _ => None,
        })
        .collect()
}

fn assert_fully_inside_results(ui: &cm_ui::AppWindow, action_index: usize) {
    let results = find_by_id(ui, "CommandPalette::results");
    let row = nth_by_id(ui, "CommandPalette::action-row", action_index);
    let viewport_top = results.absolute_position().y;
    let viewport_bottom = viewport_top + results.size().height;
    let row_top = row.absolute_position().y;
    let row_bottom = row_top + row.size().height;
    assert!(
        row_top >= viewport_top - 0.5 && row_bottom <= viewport_bottom + 0.5,
        "selected action {action_index} must be fully visible: row={row_top}..{row_bottom}, \
         results={viewport_top}..{viewport_bottom}"
    );
}

fn palette_toggle_pills_are_uniform_compact_and_aligned() {
    for (win_w, win_h) in [(1280.0_f32, 760.0_f32), (520.0, 400.0)] {
        let (h, _repo, _provider) = harness();
        h.ui.window()
            .set_size(slint::LogicalSize::new(win_w, win_h));
        h.ui.invoke_open_palette();
        pump_ticks(1);

        let input = find_by_id(&h.ui, "CommandPalette::input");
        // Filter to a query showing a stepper chip so we can compare right edges flush.
        input.set_accessible_value("font");
        pump_ticks(1);
        let inc = find_by_id(&h.ui, "CommandPalette::palette-step-inc");
        let stepper_right = inc.absolute_position().x + inc.size().width;

        let check_samples = |ui: &cm_ui::AppWindow, state_label: &str, stepper_right: f32| {
            let input = find_by_id(ui, "CommandPalette::input");
            let card = find_by_id(ui, "AppWindow::command-palette-dialog");
            let card_left = card.absolute_position().x;
            let card_right = card_left + card.size().width;

            let mut samples: Vec<(String, f32, f32, f32)> = Vec::new();
            for query in ["confirm", "copy"] {
                input.set_accessible_value(query);
                pump_ticks(1);
                let pills: Vec<_> =
                    ElementHandle::find_by_element_id(ui, "CommandPalette::palette-toggle-pill")
                        .collect();
                assert!(
                    pills.len() >= 2,
                    "expected at least 2 toggle pills for {query:?} ({state_label}) at {win_w}x{win_h}, got {}",
                    pills.len()
                );
                for pill in &pills {
                    let label = pill
                        .accessible_label()
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    let pos = pill.absolute_position();
                    let w = pill.size().width;
                    samples.push((label, pos.x, w, pos.x + w));
                }
            }

            assert!(
                samples.len() >= 4,
                "expected >= 4 toggle pill samples ({state_label}) at {win_w}x{win_h}, got {}",
                samples.len()
            );

            let (ref_label, ref_left, ref_w, ref_right) = samples[0].clone();
            for (label, left, w, right) in &samples {
                assert!(
                    (*w - 54.0).abs() <= 0.5,
                    "toggle pill {label:?} ({state_label}) at {win_w}x{win_h} must be exactly 54px wide, got {w:.2}px"
                );
                assert!(
                    (*w - ref_w).abs() <= 0.5,
                    "toggle pill {label:?} ({state_label}) width {w:.2}px differs from {ref_label:?} width {ref_w:.2}px at {win_w}x{win_h}"
                );
                assert!(
                    (*left - ref_left).abs() <= 0.5,
                    "toggle pill {label:?} ({state_label}) left edge {left:.2} differs from {ref_label:?} left edge {ref_left:.2} at {win_w}x{win_h}"
                );
                assert!(
                    (*right - ref_right).abs() <= 0.5,
                    "toggle pill {label:?} ({state_label}) right edge {right:.2} differs from {ref_label:?} right edge {ref_right:.2} at {win_w}x{win_h}"
                );
                assert!(
                    (*right - stepper_right).abs() <= 0.5,
                    "toggle pill {label:?} ({state_label}) right edge {right:.2} must align flush with stepper right edge {stepper_right:.2} at {win_w}x{win_h}"
                );
                assert!(
                    *left >= card_left - 0.5 && *right <= card_right + 0.5,
                    "toggle pill {label:?} ({state_label}) ({left:.2}..{right:.2}) overflows card ({card_left:.2}..{card_right:.2}) at {win_w}x{win_h}"
                );
            }
        };

        // Initial On/Off mix.
        check_samples(&h.ui, "initial", stepper_right);

        // Toggle every sampled pill so each switches On <-> Off, then re-verify exact 54px width.
        for query in ["confirm", "copy"] {
            input.set_accessible_value(query);
            pump_ticks(1);
            let before_checked: Vec<Option<bool>> =
                ElementHandle::find_by_element_id(&h.ui, "CommandPalette::palette-toggle-pill")
                    .map(|p| p.accessible_checked())
                    .collect();
            let count = before_checked.len();
            assert!(count >= 2);
            for i in 0..count {
                ElementHandle::find_by_element_id(&h.ui, "CommandPalette::palette-toggle-pill")
                    .nth(i)
                    .expect("toggle pill must exist")
                    .invoke_accessible_default_action();
                pump_ticks(1);
            }
            let after_checked: Vec<Option<bool>> =
                ElementHandle::find_by_element_id(&h.ui, "CommandPalette::palette-toggle-pill")
                    .map(|p| p.accessible_checked())
                    .collect();
            for (i, (b, a)) in before_checked.iter().zip(after_checked.iter()).enumerate() {
                assert_ne!(
                    b, a,
                    "toggle pill {i} for {query:?} must flip checked state at {win_w}x{win_h}"
                );
            }
        }
        check_samples(&h.ui, "toggled", stepper_right);
    }
}
