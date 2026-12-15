//! Real Slint key-boundary coverage for application shortcuts across focus owners.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::ElementRoot;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model};
use std::cell::Cell;
use std::rc::Rc;

use cm_core::RdpInputEvent;

use support::{find_by_id, find_descendant_by_label, harness, harness_with, pump_ticks};

#[test]
fn ctrl_k_is_global_across_settings_and_rdp_focus() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    let (settings, _repo, provider) = harness();

    // A Settings LineEdit used to retain focus behind the newly-opened
    // palette. Prove that real text and navigation now belong to the palette,
    // and that Escape dismisses on key-down without editing the field below.
    find_by_id(&settings.ui, "AppWindow::settings-panel-btn").invoke_accessible_default_action();
    find_by_id(&settings.ui, "SettingsPanel::settings-shell-path-field")
        .mock_single_click(PointerEventButton::Left);
    let shell_path_before = settings.ui.get_settings_shell_path();
    dispatch_ctrl_k(&settings.ui);
    assert_fresh_palette(&settings.ui, "Settings focus");
    dispatch_key_pair(&settings.ui, Key::DownArrow);
    assert_eq!(settings.ui.get_palette_selected(), 1);
    dispatch_key_pair(&settings.ui, Key::UpArrow);
    assert_eq!(settings.ui.get_palette_selected(), 0);
    dispatch_text(&settings.ui, "open settings");
    assert_eq!(settings.ui.get_palette_query().as_str(), "open settings");
    assert_eq!(settings.ui.get_settings_shell_path(), shell_path_before);
    dismiss_palette_with_escape(&settings.ui);

    // The same contract must hold when the terminal surface owned focus.
    // Return is captured by the palette and dispatches its selected action;
    // neither the query nor Return may become terminal input.
    find_by_id(&settings.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    dispatch_ctrl_k(&settings.ui);
    assert_fresh_palette(&settings.ui, "terminal focus");
    let terminal_input_before = provider.terminal_key_input_count();
    let tabs_before = settings.ui.get_tabs().row_count();
    dispatch_text(&settings.ui, "new local tab");
    dispatch_key_pair(&settings.ui, Key::Return);
    assert!(!settings.ui.get_palette_open());
    assert_eq!(settings.ui.get_tabs().row_count(), tabs_before + 1);
    assert_eq!(provider.terminal_key_input_count(), terminal_input_before);

    assert_shift_insert_is_mapped_to_the_terminal_paste_shortcut(&settings.ui);

    settings.ui.invoke_quick_connect();
    settings.ui.set_qc_kind(1);
    settings
        .ui
        .set_qc_host("rdp-shortcut.example.invalid".into());
    settings.ui.set_qc_username("synthetic-user".into());
    settings.ui.set_qc_secret("synthetic-password".into());
    settings.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);
    focus_rdp_without_advancing_session_timer(&settings.ui);

    assert_modifier_round_trip(
        &settings.ui,
        &provider,
        Key::Shift,
        0x2A,
        false,
        "left Shift",
    );
    assert_modifier_round_trip(
        &settings.ui,
        &provider,
        Key::ShiftR,
        0x36,
        false,
        "right Shift",
    );
    assert_modifier_round_trip(
        &settings.ui,
        &provider,
        Key::Control,
        0x1D,
        false,
        "left Ctrl",
    );

    settings
        .ui
        .window()
        .dispatch_event(WindowEvent::KeyPressed {
            text: Key::Control.into(),
        });
    assert!(
        provider.rdp_keyboard_events().iter().any(|event| matches!(
            event,
            RdpInputEvent::KeyDown {
                scancode: 0x1D,
                extended: false
            }
        )),
        "RDP must receive the synthetic Ctrl press"
    );
    focus_element_without_advancing_session_timer(
        &settings.ui,
        &find_by_id(&settings.ui, "SettingsPanel::settings-shell-path-field"),
    );
    assert!(
        provider.rdp_keyboard_events().iter().any(|event| matches!(
            event,
            RdpInputEvent::KeyUp {
                scancode: 0x1D,
                extended: false
            }
        )),
        "RDP focus-loss routing must release synthetic Ctrl"
    );

    focus_rdp_without_advancing_session_timer(&settings.ui);
    dispatch_ctrl_k(&settings.ui);
    let rdp_action_count = assert_fresh_palette(&settings.ui, "RDP focus");
    let before_palette_keys = provider.rdp_keyboard_events().len();
    dispatch_text(&settings.ui, "open settings");
    assert_eq!(settings.ui.get_palette_query().as_str(), "open settings");
    dispatch_key_pair(&settings.ui, Key::Return);
    assert!(!settings.ui.get_palette_open());
    assert_eq!(settings.ui.get_active_panel(), 2);
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        before_palette_keys,
        "palette text/Return must not leak to the RDP destination"
    );

    focus_rdp_without_advancing_session_timer(&settings.ui);
    dispatch_ctrl_k(&settings.ui);
    assert_eq!(
        assert_fresh_palette(&settings.ui, "reopened RDP focus"),
        rdp_action_count
    );
    dispatch_text(&settings.ui, "x");
    let before_escape = provider.rdp_keyboard_events().len();
    settings
        .ui
        .window()
        .dispatch_event(WindowEvent::KeyPressed {
            text: Key::Escape.into(),
        });
    assert!(
        !settings.ui.get_palette_open(),
        "Escape must dismiss the palette on key-down"
    );
    settings
        .ui
        .window()
        .dispatch_event(WindowEvent::KeyReleased {
            text: Key::Escape.into(),
        });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        before_escape,
        "neither phase of palette Escape may leak to RDP"
    );

    rdp_reserved_ctrl_shift_chords_split_without_forwarding_keys();
    home_reserved_ctrl_shift_chords_dispatch_globally();
}

/// P14.2 Item 8: dispatching the reserved Ctrl+Shift split chord through the
/// RDP key path with a scripted RDP pane focused grows the pane count and
/// forwards no key to the remote session; real modifier sequences release held
/// remote modifiers cleanly; and terminal-only Ctrl+Shift+C still passes
/// through to RDP.
fn rdp_reserved_ctrl_shift_chords_split_without_forwarding_keys() {
    let (h, _repo, provider) = harness();

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("rdp-ctrl-shift.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);
    focus_rdp_without_advancing_session_timer(&h.ui);

    let rdp_tab_idx = h.ui.get_active_tab() as usize;
    assert_eq!(h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count, 1);
    let rdp_events_before = provider.rdp_keyboard_events().len();

    // 1. Direct RDP key path for Ctrl+Shift+\ (MOD_CTRL=1 | MOD_SHIFT=4):
    // must grow pane count 1 -> 2 and forward zero keys to the RDP session.
    h.ui.invoke_rdp_key_down("\\".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("\\".into(), 0, 1 | 4);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        2,
        "Ctrl+Shift+\\ through RDP key path must split the pane"
    );
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_events_before,
        "consumed Ctrl+Shift+\\ must forward no key to the RDP session"
    );

    // 2. Focus the RDP pane (pane 0) again and send a real physical modifier +
    // key WindowEvent sequence for Ctrl+Shift+- (V-split): pane count grows
    // 2 -> 3, no '-'/'_' scancode (0x0C) leaks, and held Ctrl/Shift modifiers
    // are released cleanly via rdp-release-keys.
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    focus_rdp_without_advancing_session_timer(&h.ui);
    let before_physical = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "_".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "_".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);

    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        3,
        "Ctrl+Shift+- via WindowEvent on focused RDP pane must split the pane"
    );
    let physical_events = &provider.rdp_keyboard_events()[before_physical..];
    assert!(
        !physical_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x0C, .. }
                | RdpInputEvent::KeyUp { scancode: 0x0C, .. }
        )),
        "consumed '-'/'_' key must never reach RDP: {physical_events:?}"
    );
    assert!(
        physical_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyUp {
                scancode: 0x1D,
                extended: false
            }
        )) && physical_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyUp {
                scancode: 0x2A,
                extended: false
            }
        )),
        "held Ctrl and Shift must be released on RDP after a consumed chord: {physical_events:?}"
    );

    // 3. Text-editing chords (Ctrl+Shift+C) stay terminal-only and still reach RDP.
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    let before_copy = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_down("C".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("C".into(), 0, 1 | 4);
    let copy_events = &provider.rdp_keyboard_events()[before_copy..];
    assert!(
        copy_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown {
                scancode: 0x2E,
                extended: false
            }
        )),
        "Ctrl+Shift+C must remain terminal-only and still forward to RDP: {copy_events:?}"
    );
}

/// P14.2 Item 8: on Home (Launchpad focused, including its search LineEdit),
/// the window-level `global-shortcuts` scope dispatches the reserved
/// Ctrl+Shift layer cleanly without editing the search box.
fn home_reserved_ctrl_shift_chords_dispatch_globally() {
    let (h, _repo, _provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open(), "starts on Home / Launchpad");

    let search_input = find_descendant_by_label(&h.ui.root_element(), "Search or connect");
    focus_element_without_advancing_session_timer(&h.ui, &search_input);

    // Ctrl+Shift+E toggles the side panel from Home.
    let collapsed_before = h.ui.get_sidebar_collapsed();
    dispatch_ctrl_shift_text(&h.ui, "E");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_sidebar_collapsed(),
        !collapsed_before,
        "Ctrl+Shift+E must toggle sidebar while Home search input has focus"
    );
    assert_eq!(
        h.ui.get_launchpad_query().as_str(),
        "",
        "consumed Ctrl+Shift+E must not type into Launchpad search"
    );

    // Ctrl+Shift+B toggles broadcast from Home.
    assert!(!h.ui.get_broadcast_active());
    dispatch_ctrl_shift_text(&h.ui, "B");
    pump_ticks(1);
    assert!(
        h.ui.get_broadcast_active(),
        "Ctrl+Shift+B must toggle broadcast from Home"
    );
    dispatch_ctrl_shift_text(&h.ui, "B");
    pump_ticks(1);
    assert!(!h.ui.get_broadcast_active());

    // Ctrl+Shift+T opens a new local tab from Home.
    let tabs_before = h.ui.get_tabs().row_count();
    dispatch_ctrl_shift_text(&h.ui, "T");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_count(),
        tabs_before + 1,
        "Ctrl+Shift+T must open a new local tab from Home"
    );
}

fn dispatch_ctrl_shift_text(ui: &cm_ui::AppWindow, text: &str) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}

fn assert_fresh_palette(ui: &cm_ui::AppWindow, owner: &str) -> usize {
    assert!(ui.get_palette_open(), "Ctrl+K did not open from {owner}");
    assert_eq!(
        ui.get_palette_query().as_str(),
        "",
        "every open must clear the previous query ({owner})"
    );
    assert_eq!(
        ui.get_palette_selected(),
        0,
        "every open must select the first row ({owner})"
    );
    let count = ui.get_palette_actions().row_count();
    assert!(
        count > 1,
        "fresh palette model is unexpectedly empty ({owner})"
    );
    count
}

fn dismiss_palette_with_escape(ui: &cm_ui::AppWindow) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!ui.get_palette_open(), "Escape must dismiss on key-down");
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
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

fn assert_shift_insert_is_mapped_to_the_terminal_paste_shortcut(ui: &cm_ui::AppWindow) {
    find_by_id(ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let observed = Rc::new(Cell::new(None));
    ui.on_key_input({
        let observed = Rc::clone(&observed);
        move |_text, special, mods| observed.set(Some((special, mods)))
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Insert.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Insert.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    assert_eq!(
        observed.get(),
        Some((13, 4)),
        "the real TerminalSurface boundary must encode Insert as special key 13 with Shift"
    );
}

fn assert_modifier_round_trip(
    ui: &cm_ui::AppWindow,
    provider: &support::MockSessionProvider,
    key: Key,
    expected_scancode: u8,
    expected_extended: bool,
    label: &str,
) {
    let before = provider.rdp_keyboard_events().len();
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    let all_events = provider.rdp_keyboard_events();
    let events = &all_events[before..];

    assert_eq!(
        events.len(),
        2,
        "{label} must produce only its own RDP key-down/key-up pair: {events:?}"
    );
    assert!(
        matches!(
            events[0],
            RdpInputEvent::KeyDown { scancode, extended }
                if scancode == expected_scancode && extended == expected_extended
        ),
        "{label} produced the wrong key-down: {events:?}"
    );
    assert!(
        matches!(
            events[1],
            RdpInputEvent::KeyUp { scancode, extended }
                if scancode == expected_scancode && extended == expected_extended
        ),
        "{label} produced the wrong key-up: {events:?}"
    );
}

fn focus_rdp_without_advancing_session_timer(ui: &cm_ui::AppWindow) {
    let area = find_by_id(ui, "RdpSurface::rdp-ta");
    focus_element_without_advancing_session_timer(ui, &area);
}

fn focus_element_without_advancing_session_timer(
    ui: &cm_ui::AppWindow,
    area: &i_slint_backend_testing::ElementHandle,
) {
    let origin = area.absolute_position();
    let size = area.size();
    let position = LogicalPosition::new(origin.x + size.width / 2.0, origin.y + size.height / 2.0);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
}

fn dispatch_ctrl_k(ui: &cm_ui::AppWindow) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "k".into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "k".into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}
