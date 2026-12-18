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
    assert!(
        settings.ui.get_settings_page_open(),
        "Escape inside CommandPalette over Settings must keep Settings open"
    );
    // Close the Settings overlay before clicking the terminal surface beneath it.
    dispatch_key_pair(&settings.ui, Key::Escape);
    assert!(!settings.ui.get_settings_page_open());
    pump_ticks(1);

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
        &find_by_id(&settings.ui, "AppWindow::conn-filter-field"),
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
    assert!(settings.ui.get_settings_page_open());
    assert_eq!(settings.ui.get_active_panel(), 0);
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        before_palette_keys,
        "palette text/Return must not leak to the RDP destination"
    );

    // Dismiss Settings overlay before returning to RDP focus.
    dispatch_key_pair(&settings.ui, Key::Escape);
    assert!(!settings.ui.get_settings_page_open());
    pump_ticks(1);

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

/// P14.2 Item 8 + review fixes:
/// - Dispatching the reserved Ctrl+Shift split chords through the RDP key path
///   grows the pane count, forwards no key to RDP, releases held modifiers, and
///   transfers Slint FocusScope ownership so subsequent WindowEvent typing
///   reaches the newly focused pane without clicking.
/// - Releasing Shift before the main key (`'_'` -> `'-'`, `'B'` -> `'b'`) still
///   suppresses the matching key-up via physical PS/2 scancodes.
/// - `rdp_release_keys` clears suppression so subsequent Shift+key presses
///   deliver both KeyDown and KeyUp cleanly.
/// - `Ctrl+Shift+Arrows` between mixed RDP and Terminal panes transfers Slint
///   FocusScope ownership in both directions, and `Ctrl+Shift+D` returns focus
///   to the surviving pane.
/// - Terminal-only `Ctrl+Shift+C` still forwards to RDP.
fn rdp_reserved_ctrl_shift_chords_split_without_forwarding_keys() {
    let (h, _repo, provider) = harness();

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP (session_id = 1; startup local tab is 0)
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
    // on an RDP pane this opens the split picker without forwarding any key to
    // RDP; pressing Return picks "Local shell", grows pane count 1 -> 2, and
    // transfers Slint FocusScope ownership to the new terminal pane (session_id = 2).
    h.ui.invoke_rdp_key_down("\\".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("\\".into(), 0, 1 | 4);
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "Ctrl+Shift+\\ on an RDP pane must open the split picker"
    );
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Open in split\u{2026}"
    );
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        1,
        "opening the split picker must not change the pane count yet"
    );
    assert!(
        provider.rdp_keyboard_events()[rdp_events_before..]
            .iter()
            .all(|ev| matches!(ev, cm_core::RdpInputEvent::KeyUp { .. })),
        "consumed Ctrl+Shift+\\ must not press any key on the RDP session (only modifier release on focus loss)"
    );

    let rdp_before_picker_confirm = provider.rdp_keyboard_events().len();
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        2,
        "choosing Local shell from the split picker must grow pane count to 2"
    );
    assert_eq!(h.ui.get_active_pane(), 1);
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_picker_confirm,
        "split-picker confirmation must forward no key to the RDP session"
    );

    // Without clicking, WindowEvent typing must land in the new terminal pane (session 2).
    let rdp_before_split_type = provider.rdp_keyboard_events_for(1).len();
    let term_pane1_before = provider.terminal_key_events_for(2).len();
    dispatch_text(&h.ui, "q");
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        term_pane1_before + 1,
        "WindowEvent typing after Ctrl+Shift+\\ must reach the newly focused terminal pane"
    );
    assert_eq!(
        provider.rdp_keyboard_events_for(1).len(),
        rdp_before_split_type,
        "typing in the new split terminal pane must not reach RDP"
    );

    // 2. Ctrl+Shift+Left from the split terminal pane must transfer Slint
    // FocusScope ownership back to pane 0 (RDP, session 1).
    dispatch_ctrl_shift_key(&h.ui, Key::LeftArrow);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "Ctrl+Shift+Left must move focus back to the RDP pane"
    );
    let rdp_before_z = provider.rdp_keyboard_events_for(1).len();
    let term_before_z = provider.terminal_key_events_for(2).len();
    dispatch_text(&h.ui, "z");
    let rdp_z_events = &provider.rdp_keyboard_events_for(1)[rdp_before_z..];
    assert!(
        rdp_z_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown {
                scancode: 0x2C,
                extended: false
            }
        )) && rdp_z_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyUp {
                scancode: 0x2C,
                extended: false
            }
        )),
        "WindowEvent typing after Ctrl+Shift+Left must reach the RDP pane: {rdp_z_events:?}"
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        term_before_z,
        "typing after Ctrl+Shift+Left to RDP must not reach the terminal pane"
    );

    // 3. Ctrl+Shift+Right from the focused RDP pane must transfer Slint
    // FocusScope ownership back to pane 1 (Terminal, session 2) without leaking
    // RightArrow (0x4D) to RDP.
    let rdp_before_right = provider.rdp_keyboard_events_for(1).len();
    dispatch_ctrl_shift_key(&h.ui, Key::RightArrow);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "Ctrl+Shift+Right from RDP must move focus to the terminal pane"
    );
    let rdp_right_events = &provider.rdp_keyboard_events_for(1)[rdp_before_right..];
    assert!(
        !rdp_right_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x4D, .. }
                | RdpInputEvent::KeyUp { scancode: 0x4D, .. }
        )),
        "consumed Ctrl+Shift+Right must never leak RightArrow to RDP: {rdp_right_events:?}"
    );
    let term_before_m = provider.terminal_key_events_for(2).len();
    dispatch_text(&h.ui, "m");
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        term_before_m + 1,
        "WindowEvent typing after Ctrl+Shift+Right must reach the terminal pane"
    );

    // 4. Move back to RDP pane 0 via Ctrl+Shift+Left and verify Shift-first
    // release suppression on a real physical WindowEvent sequence for
    // Ctrl+Shift+- (pressed as '_', Shift released BEFORE '-' key-up):
    // pane count grows 2 -> 3 (spawning session 3), zero '-'/'_' scancode
    // (0x0C) leaks, held Ctrl/Shift are released, and WindowEvent typing
    // reaches the new pane (session 3).
    dispatch_ctrl_shift_key(&h.ui, Key::LeftArrow);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 0);
    let before_physical = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "_".into() });
    // Release Shift BEFORE the main key so key-released arrives unshifted ('-').
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "-".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);

    assert!(
        h.ui.get_palette_open(),
        "Ctrl+Shift+- via WindowEvent on focused RDP pane must open the split picker"
    );
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        2,
        "opening the split picker must not change the pane count yet"
    );
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        3,
        "choosing Local shell from the split picker must grow pane count to 3"
    );
    assert_eq!(h.ui.get_active_pane(), 2);
    let physical_events = &provider.rdp_keyboard_events()[before_physical..];
    assert!(
        !physical_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x0C, .. }
                | RdpInputEvent::KeyUp { scancode: 0x0C, .. }
        )),
        "consumed '-'/'_' key must never reach RDP even when Shift is released first: {physical_events:?}"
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
    let term_pane2_before = provider.terminal_key_events_for(3).len();
    dispatch_text(&h.ui, "v");
    assert_eq!(
        provider.terminal_key_events_for(3).len(),
        term_pane2_before + 1,
        "WindowEvent typing after Ctrl+Shift+- must reach the newly focused pane (session 3)"
    );

    // 5. Closing/detaching pane 2 via Ctrl+Shift+D must transfer Slint
    // FocusScope ownership to the surviving focused pane.
    dispatch_ctrl_shift_text(&h.ui, "D");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(rdp_tab_idx).unwrap().pane_count,
        2,
        "Ctrl+Shift+D must detach the focused split pane"
    );
    let surviving_pane = h.ui.get_active_pane();
    if surviving_pane == 0 {
        let before_surviving = provider.rdp_keyboard_events_for(1).len();
        dispatch_text(&h.ui, "k");
        assert!(
            provider.rdp_keyboard_events_for(1)[before_surviving..]
                .iter()
                .any(|ev| matches!(ev, RdpInputEvent::KeyDown { scancode: 0x25, .. })),
            "WindowEvent typing after do_close_pane must reach surviving RDP pane"
        );
    } else {
        let before_surviving = provider.terminal_key_events_for(2).len();
        dispatch_text(&h.ui, "k");
        assert_eq!(
            provider.terminal_key_events_for(2).len(),
            before_surviving + 1,
            "WindowEvent typing after do_close_pane must reach surviving terminal pane"
        );
        // Move focus back to RDP pane 0 for the remaining RDP key-suppression checks.
        dispatch_ctrl_shift_key(&h.ui, Key::LeftArrow);
        pump_ticks(1);
    }
    assert_eq!(h.ui.get_active_pane(), 0);

    // 6. Shift-released-before-key on direct RDP callbacks ('B' down -> 'b' up)
    // must suppress the unshifted KeyUp and leak nothing.
    let before_b_chord = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("b".into(), 0, 1);
    let b_chord_events = &provider.rdp_keyboard_events_for(1)[before_b_chord..];
    assert!(
        !b_chord_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x30, .. }
                | RdpInputEvent::KeyUp { scancode: 0x30, .. }
        )),
        "Shift-released-before-'b' key-up must stay suppressed: {b_chord_events:?}"
    );
    // Toggle broadcast back off cleanly.
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("B".into(), 0, 1 | 4);
    assert!(!h.ui.get_broadcast_active());

    // 7. Focus loss (`rdp_release_keys`) must clear pending suppression entries
    // itself (verified by an immediate KeyUp after release_keys AND a full
    // subsequent Shift+B KeyDown+KeyUp pair).
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 4);
    // Simulate focus loss before KeyUp arrives.
    h.ui.invoke_rdp_release_keys();
    let before_post_release_up = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_up("B".into(), 0, 4);
    assert!(
        provider.rdp_keyboard_events_for(1)[before_post_release_up..]
            .iter()
            .any(|ev| matches!(
                ev,
                RdpInputEvent::KeyUp {
                    scancode: 0x30,
                    extended: false
                }
            )),
        "rdp_release_keys itself must clear suppressed_rdp_shortcut_keys"
    );
    let before_normal_shift_b = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_down("B".into(), 0, 4);
    h.ui.invoke_rdp_key_up("B".into(), 0, 4);
    let normal_shift_b = &provider.rdp_keyboard_events_for(1)[before_normal_shift_b..];
    assert!(
        normal_shift_b.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown {
                scancode: 0x30,
                extended: false
            }
        )) && normal_shift_b.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyUp {
                scancode: 0x30,
                extended: false
            }
        )),
        "rdp_release_keys must clear suppression so subsequent Shift+B delivers both KeyDown and KeyUp: {normal_shift_b:?}"
    );
    // Clean up broadcast state.
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 4);
    h.ui.invoke_rdp_key_up("B".into(), 0, 1 | 4);

    // 8. Text-editing chords (Ctrl+Shift+C) stay terminal-only and still reach RDP.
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

/// P14.2 Item 8 + review fixes: on Home (Launchpad focused, including its
/// search LineEdit):
/// - `Ctrl+Shift+\`, `Ctrl+Shift+-`, and `Ctrl+Shift+D` are no-ops that leave
///   pane count at 1 and spawn no background shells.
/// - `Ctrl+Shift+Left`/`Right` are NOT consumed by `global-ctrl-shift-key`
///   (`returns false`), preserving word selection in `LineEdit`.
/// - `Ctrl+Shift+E`, `Ctrl+Shift+B`, and `Ctrl+Shift+T` dispatch cleanly, and
///   `Ctrl+Shift+T` transfers Slint FocusScope ownership so subsequent
///   `WindowEvent` typing reaches the newly opened local terminal tab.
fn home_reserved_ctrl_shift_chords_dispatch_globally() {
    let (h, _repo, provider) = harness_with(false);
    pump_ticks(1);
    assert!(h.ui.get_launchpad_open(), "starts on Home / Launchpad");

    let search_input = find_descendant_by_label(&h.ui.root_element(), "Search or connect");
    focus_element_without_advancing_session_timer(&h.ui, &search_input);

    // Finding #3(a): split and detach shortcuts on Home must be no-ops that
    // keep pane_count == 1 and spawn zero background shells.
    let spawns_before = provider.local_spawn_count();
    let home_tab_idx = h.ui.get_active_tab() as usize;
    assert_eq!(
        h.ui.get_tabs().row_data(home_tab_idx).unwrap().pane_count,
        1
    );

    dispatch_ctrl_shift_text(&h.ui, "|");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(home_tab_idx).unwrap().pane_count,
        1,
        "Ctrl+Shift+\\ on Home must not split the hidden shell"
    );
    assert_eq!(
        provider.local_spawn_count(),
        spawns_before,
        "Ctrl+Shift+\\ on Home must spawn no background shell"
    );

    dispatch_ctrl_shift_text(&h.ui, "_");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(home_tab_idx).unwrap().pane_count,
        1,
        "Ctrl+Shift+- on Home must not split the hidden shell"
    );
    assert_eq!(
        provider.local_spawn_count(),
        spawns_before,
        "Ctrl+Shift+- on Home must spawn no background shell"
    );

    dispatch_ctrl_shift_text(&h.ui, "D");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(home_tab_idx).unwrap().pane_count,
        1,
        "Ctrl+Shift+D on Home must leave pane count at 1"
    );
    assert_eq!(
        provider.local_spawn_count(),
        spawns_before,
        "Ctrl+Shift+D on Home must spawn no background shell"
    );
    assert_eq!(
        h.ui.get_detached_count(),
        0,
        "Ctrl+Shift+D on Home must not detach the hidden Home shell"
    );
    assert_eq!(
        h.ui.get_launchpad_query().as_str(),
        "",
        "no-op Ctrl+Shift+\\/- /D on Home must not type into Launchpad search"
    );

    // Finding #3(b): Ctrl+Shift+Left/Right on Home must NOT be consumed by
    // wire_global_ctrl_shift_key so LineEdit word selection continues to work.
    assert!(
        !h.ui.invoke_global_ctrl_shift_key("".into(), 7),
        "Ctrl+Shift+Left on Home must return false (unconsumed)"
    );
    assert!(
        !h.ui.invoke_global_ctrl_shift_key("".into(), 8),
        "Ctrl+Shift+Right on Home must return false (unconsumed)"
    );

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

    // Ctrl+Shift+T opens a new local tab from Home and transfers Slint
    // FocusScope ownership so WindowEvent typing immediately reaches it.
    let tabs_before = h.ui.get_tabs().row_count();
    dispatch_ctrl_shift_text(&h.ui, "T");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_count(),
        tabs_before + 1,
        "Ctrl+Shift+T must open a new local tab from Home"
    );
    assert!(
        !h.ui.get_launchpad_open(),
        "Ctrl+Shift+T must leave Launchpad and show the new terminal"
    );
    // Home is sessionless (0 local spawns), so the tab opened by Ctrl+Shift+T
    // is the first session allocated by `provider` (session_id 0).
    let new_tab_keys_before = provider.terminal_key_events_for(0).len();
    dispatch_text(&h.ui, "a");
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        new_tab_keys_before + 1,
        "WindowEvent typing after Ctrl+Shift+T from Home must reach the new terminal tab"
    );
}

fn dispatch_ctrl_shift_key(ui: &cm_ui::AppWindow, key: Key) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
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
