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
        ]
    );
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
    assert_eq!(actions.row_count(), 2);
    assert_eq!(
        actions.row_data(0).expect("row 0").label.as_str(),
        "Switch to: duplicate-shell"
    );
    assert_eq!(
        actions.row_data(1).expect("row 1").label.as_str(),
        "Switch to: duplicate-shell"
    );
    // Activate the SECOND duplicate entry -> must switch to tab 1, not tab 0!
    nth_by_id(&h.ui, "CommandPalette::action-row", 1).invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_tab(),
        1,
        "PalettePayload::SelectTab must select the second identically titled tab"
    );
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

fn visible_group_headings(ui: &cm_ui::AppWindow) -> Vec<&str> {
    ElementHandle::find_by_element_id(ui, "CommandPalette::group-label")
        .filter_map(|element| match element.accessible_label()?.as_str() {
            "ACTIONS" => Some("ACTIONS"),
            "PANELS" => Some("PANELS"),
            "DATA" => Some("DATA"),
            "PANES" => Some("PANES"),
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
