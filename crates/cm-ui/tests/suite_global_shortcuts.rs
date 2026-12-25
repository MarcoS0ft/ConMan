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
    configurable_shortcuts_rebind_projection_rdp_suppression_and_persistence();
    shortcut_recorder_validation_cancel_unbind_reset_and_latch_safety();
    rdp_capture_pair_invariant_after_palette_and_palette_recording();
    rdp_consumed_global_chords_release_held_modifiers();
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
    // wire_global_shortcuts so LineEdit word selection continues to work.
    assert!(
        !h.ui.invoke_global_shortcut_pressed("".into(), 7, 1 | 4),
        "Ctrl+Shift+Left on Home must return false (unconsumed)"
    );
    assert!(
        !h.ui.invoke_global_shortcut_pressed("".into(), 8, 1 | 4),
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

fn dispatch_ctrl_alt_text(ui: &cm_ui::AppWindow, text: &str) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Alt.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Alt.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}

/// P1.4b end-to-end test:
/// - Rebinding `Split right` in Settings via the inline recorder updates:
///   (1) `conman.ini` persistence, (2) Settings row + `any-shortcut-modified`,
///   (3) Home `launchpad-shortcuts`, (4) `Ctrl+K` badge & search,
///   (5) `SessionActionsMenu` shortcut hint, (6) hover tooltip description
///   (`accessible-description`, keeping `accessible-label` stable),
///   (7) live Terminal dispatch (new chord splits, old chord does not),
///   (8) dynamic RDP dispatch & key-up suppression with zero unmatched `KeyUp`
///   leak for rebound `SplitRight`, `OpenSettings` (`Ctrl+Shift+S` and
///   `F10` across the 1ms refocus timer), `BroadcastInput` (`Ctrl+Alt+B`),
///   and `TerminalOnly` `CopySelection` (`Ctrl+Alt+C` still reaching RDP).
/// - `Settings › Reload` applies external `conman.ini` edits live.
fn configurable_shortcuts_rebind_projection_rdp_suppression_and_persistence() {
    use cm_core::{AppConfigStore, ShortcutId};
    use cm_storage::SqliteRepository;
    use std::sync::Arc;

    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("in-memory sqlite"));
    let config_store = Arc::new(support::MemoryConfigStore::default());
    let provider =
        support::MockSessionProvider::new(cm_core::StreamStagingBudget::native_gateway());
    let h = support::harness_from_parts(sqlite, config_store.clone(), provider.clone(), true, None);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);

    assert!(h.ui.get_shortcuts_editable());
    assert!(!h.ui.get_any_shortcut_modified());
    assert_eq!(h.ui.get_shortcut_items().row_count(), ShortcutId::COUNT);

    // 1. Open Settings and rebind `Split right` (7) to `Ctrl+Shift+R`.
    h.ui.invoke_open_settings_page();
    pump_ticks(1);
    h.ui.invoke_start_shortcut_recording(ShortcutId::SplitRight.index() as i32);
    assert_eq!(
        h.ui.get_recording_shortcut_id(),
        ShortcutId::SplitRight.index() as i32
    );
    assert!(h.ui.get_recording_shortcut());
    // Live held-modifier preview updates as modifiers are pressed.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    assert_eq!(
        h.ui.get_shortcut_recording_preview().as_str(),
        "Ctrl+\u{2026}"
    );
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    assert_eq!(
        h.ui.get_shortcut_recording_preview().as_str(),
        "Ctrl+Shift+\u{2026}"
    );
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "R".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "R".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);

    assert!(!h.ui.get_recording_shortcut());
    assert!(h.ui.get_any_shortcut_modified());
    let split_row =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::SplitRight.index())
            .expect("split right row");
    assert_eq!(split_row.keys.as_str(), "Ctrl+Shift+R");
    assert!(split_row.is_modified);
    assert!(!split_row.is_unbound);
    assert_eq!(
        config_store
            .get_value("shortcut-split-right")
            .unwrap()
            .as_deref(),
        Some("Ctrl+Shift+R"),
        "rebound shortcut must persist into conman.ini"
    );

    // 2. Verify Home `launchpad-shortcuts` projection updated live.
    let home_shortcuts = h.ui.get_launchpad_shortcuts();
    let home_split = (0..home_shortcuts.row_count())
        .filter_map(|i| home_shortcuts.row_data(i))
        .find(|r| r.label.as_str() == "Split right")
        .expect("Split right must stay on Home");
    assert_eq!(home_split.shortcut.as_str(), "Ctrl+Shift+R");

    // 3. Verify hover tooltip shortcut description updated while label stayed exact.
    h.ui.invoke_close_settings_page();
    pump_ticks(1);
    let split_btn = find_by_id(&h.ui, "AppWindow::split-right-btn");
    assert_eq!(split_btn.accessible_label().as_deref(), Some("Split right"));
    assert_eq!(
        split_btn.accessible_description().as_deref(),
        Some("Ctrl+Shift+R")
    );

    // 4. Verify `SessionActionsMenu` shortcut hint updated live.
    h.ui.invoke_session_actions_refresh();
    let sa_entries = h.ui.get_session_actions_entries();
    let sa_split = (0..sa_entries.row_count())
        .filter_map(|i| sa_entries.row_data(i))
        .find(|e| e.label.as_str() == "Split right")
        .expect("Split right must exist in SessionActionsMenu");
    assert_eq!(sa_split.shortcut.as_str(), "Ctrl+Shift+R");

    // 5. Verify `Ctrl+K` Command Palette badge updated live & matches new chord.
    h.ui.invoke_open_palette();
    h.ui.invoke_palette_edited("ctrl+shift+r".into());
    pump_ticks(1);
    let pal_actions = h.ui.get_palette_actions();
    let pal_split = (0..pal_actions.row_count())
        .filter_map(|i| pal_actions.row_data(i))
        .find(|a| a.label.as_str() == "Split right")
        .expect("searching new chord in Ctrl+K must find Split right");
    assert_eq!(pal_split.shortcut.as_str(), "Ctrl+Shift+R");
    assert_eq!(pal_split.shortcut_id, ShortcutId::SplitRight.index() as i32);
    h.ui.invoke_close_palette();
    pump_ticks(1);

    // 6. Verify Terminal dispatch: old Ctrl+Shift+\ does NOT split, new Ctrl+Shift+R DOES.
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    pump_ticks(1);
    let active_tab = h.ui.get_active_tab() as usize;
    assert_eq!(h.ui.get_tabs().row_data(active_tab).unwrap().pane_count, 1);
    dispatch_ctrl_shift_text(&h.ui, "|");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(active_tab).unwrap().pane_count,
        1,
        "old default Ctrl+Shift+\\ must no longer split after rebinding SplitRight"
    );
    dispatch_ctrl_shift_text(&h.ui, "R");
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs().row_data(active_tab).unwrap().pane_count,
        2,
        "newly bound Ctrl+Shift+R must split the focused terminal pane"
    );

    // 7. Rebind OpenSettings -> Ctrl+Shift+S, BroadcastInput -> Ctrl+Alt+B,
    //    CopySelection -> Ctrl+Alt+C, then open an RDP tab and verify dynamic
    //    dispatch & zero unmatched KeyUp leaks across all chords.
    h.ui.invoke_open_settings_page();
    pump_ticks(1);
    h.ui.invoke_start_shortcut_recording(ShortcutId::OpenSettings.index() as i32);
    dispatch_ctrl_shift_text(&h.ui, "S");
    h.ui.invoke_start_shortcut_recording(ShortcutId::BroadcastInput.index() as i32);
    dispatch_ctrl_alt_text(&h.ui, "B");
    h.ui.invoke_start_shortcut_recording(ShortcutId::CopySelection.index() as i32);
    dispatch_ctrl_alt_text(&h.ui, "C");
    h.ui.invoke_close_settings_page();
    pump_ticks(1);

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("rdp-rebind.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    focus_rdp_without_advancing_session_timer(&h.ui);

    // 7a. Physical WindowEvent Ctrl+Shift+R on focused RDP with Shift released
    //     BEFORE unshifted 'r': opens split picker with ZERO 'R' (0x13) KeyDown/KeyUp!
    let before_rdp_split = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "R".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "r".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "rebound Ctrl+Shift+R on RDP must open split picker"
    );
    let rdp_split_evs = &provider.rdp_keyboard_events()[before_rdp_split..];
    assert!(
        !rdp_split_evs.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x13, .. }
                | RdpInputEvent::KeyUp { scancode: 0x13, .. }
        )),
        "rebound Ctrl+Shift+R must never leak R scancode (0x13) to RDP: {rdp_split_evs:?}"
    );
    dismiss_palette_with_escape(&h.ui);
    pump_ticks(2);

    // 7b. Rebound OpenSettings = Ctrl+Shift+S opens Settings, then closes Settings
    //     with Ctrl & Shift released BEFORE 's' AFTER the 1ms refocus timer -> ZERO RDP PDUs!
    dispatch_ctrl_shift_text(&h.ui, "S");
    assert!(
        h.ui.get_settings_page_open(),
        "rebound Ctrl+Shift+S must open Settings from RDP"
    );
    let before_settings_close = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "S".into() });
    assert!(!h.ui.get_settings_page_open());
    pump_ticks(2); // Focus returns to RdpSurface while keys are still held!
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "s".into() });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        before_settings_close,
        "closing Settings via rebound Ctrl+Shift+S after 1ms refocus must leak zero RDP KeyUp PDUs"
    );

    // 7c. Rebind OpenSettings -> F10 (bare function key) and verify zero F10 (0x44) leak!
    h.ui.invoke_open_settings_page();
    pump_ticks(1);
    h.ui.invoke_start_shortcut_recording(ShortcutId::OpenSettings.index() as i32);
    dispatch_key_pair(&h.ui, Key::F10);
    assert_eq!(
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::OpenSettings.index())
            .unwrap()
            .keys
            .as_str(),
        "F10"
    );
    let before_f10_close = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::F10.into(),
    });
    assert!(!h.ui.get_settings_page_open());
    pump_ticks(2); // Focus returns to RdpSurface before F10 lifts!
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::F10.into(),
    });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        before_f10_close,
        "closing Settings via rebound F10 after 1ms refocus must leak zero 0x44 KeyUp PDUs"
    );

    // 7d. Rebound BroadcastInput = Ctrl+Alt+B toggles broadcast on RDP with ZERO 'B' (0x30) leak!
    let before_bc = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 2);
    h.ui.invoke_rdp_key_up("b".into(), 0, 0);
    assert!(h.ui.get_broadcast_active());
    let bc_evs = &provider.rdp_keyboard_events()[before_bc..];
    assert!(
        !bc_evs.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x30, .. }
                | RdpInputEvent::KeyUp { scancode: 0x30, .. }
        )),
        "rebound Ctrl+Alt+B must never leak B scancode (0x30) to RDP: {bc_evs:?}"
    );
    h.ui.invoke_rdp_key_down("B".into(), 0, 1 | 2);
    h.ui.invoke_rdp_key_up("B".into(), 0, 1 | 2);
    assert!(!h.ui.get_broadcast_active());

    // 7e. Rebound TerminalOnly CopySelection = Ctrl+Alt+C MUST still reach RDP untouched!
    let before_copy_rdp = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_down("C".into(), 0, 1 | 2);
    h.ui.invoke_rdp_key_up("C".into(), 0, 1 | 2);
    let copy_rdp_evs = &provider.rdp_keyboard_events()[before_copy_rdp..];
    assert!(
        copy_rdp_evs
            .iter()
            .any(|ev| matches!(ev, RdpInputEvent::KeyDown { scancode: 0x2E, .. }))
            && copy_rdp_evs
                .iter()
                .any(|ev| matches!(ev, RdpInputEvent::KeyUp { scancode: 0x2E, .. })),
        "TerminalOnly CopySelection rebound to Ctrl+Alt+C must still forward to RDP: {copy_rdp_evs:?}"
    );

    // 8. External `conman.ini` edit + `Settings › Reload` applies live and updates search.
    config_store
        .set_value("shortcut-zoom-pane", "F11")
        .expect("write external shortcut-zoom-pane");
    h.ui.invoke_settings_reload_config();
    pump_ticks(1);
    let zoom_row =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::ZoomPane.index())
            .expect("zoom row");
    assert_eq!(zoom_row.keys.as_str(), "F11");
    h.ui.invoke_settings_search_edited("f11".into());
    let f11_filter = h.ui.get_settings_filter();
    assert!(f11_filter.sec_shortcuts);
    assert!(
        f11_filter.row_shortcuts_app,
        "searching 'f11' (ZoomPane) must keep App shortcuts header visible"
    );
    assert!(
        !f11_filter.row_shortcuts_global,
        "searching 'f11' must hide Global shortcuts header"
    );
    assert!(
        !f11_filter.row_shortcut_fixed_tabs,
        "searching 'f11' must hide the read-only Ctrl+1-9 row"
    );
    assert!(
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::ZoomPane.index())
            .unwrap()
            .visible
    );
    assert!(
        !h.ui
            .get_shortcut_items()
            .row_data(ShortcutId::SplitRight.index())
            .unwrap()
            .visible
    );
}

/// P1.4b recorder validation, cancellation, unbind, reset, Ctrl+K recorder,
/// and `EditableFocus` / modal latch safety.
fn shortcut_recorder_validation_cancel_unbind_reset_and_latch_safety() {
    use cm_core::{AppConfigStore, ShortcutId};
    use cm_storage::SqliteRepository;
    use std::sync::Arc;

    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("in-memory sqlite"));
    let config_store = Arc::new(support::MemoryConfigStore::default());
    let provider =
        support::MockSessionProvider::new(cm_core::StreamStagingBudget::native_gateway());
    let h = support::harness_from_parts(sqlite, config_store.clone(), provider.clone(), true, None);
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);

    // Open Settings — auto-focuses `settings-search-input` (`EditableFocus.active == true`).
    h.ui.invoke_open_settings_page();
    pump_ticks(2);
    assert!(
        h.ui.get_editable_focus_active(),
        "Settings search input must hold EditableFocus before starting recording"
    );

    // Start recording SplitRight -> must blur LineEdit so EditableFocus.active == false.
    let split_idx = ShortcutId::SplitRight.index() as i32;
    h.ui.invoke_start_shortcut_recording(split_idx);
    pump_ticks(1);
    assert_eq!(h.ui.get_recording_shortcut_id(), split_idx);
    assert!(
        !h.ui.get_editable_focus_active(),
        "starting shortcut recording must immediately release EditableFocus"
    );

    // 1. Conflict rejection: Ctrl+Shift+W is assigned to 'Close focused pane'.
    dispatch_ctrl_shift_text(&h.ui, "W");
    assert_eq!(
        h.ui.get_recording_shortcut_id(),
        split_idx,
        "conflict must keep recording armed"
    );
    let err =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::SplitRight.index())
            .unwrap()
            .error_text
            .to_string();
    assert_eq!(
        err, "Ctrl+Shift+W is already assigned to 'Close focused pane'",
        "conflict error wording must match spec"
    );

    // 2. Unsafe bare letter ('a') & Ctrl+C rejection stay armed and emit 0 terminal keys.
    let term_keys_before = provider.terminal_key_input_count();
    dispatch_text(&h.ui, "a");
    assert_eq!(h.ui.get_recording_shortcut_id(), split_idx);
    assert!(
        !h.ui
            .get_shortcut_items()
            .row_data(ShortcutId::SplitRight.index())
            .unwrap()
            .error_text
            .is_empty()
    );
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "c".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "c".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    assert_eq!(h.ui.get_recording_shortcut_id(), split_idx);
    assert_eq!(
        provider.terminal_key_input_count(),
        term_keys_before,
        "recording must suspend all terminal input"
    );

    // 3. Global shortcuts suspended while recording: Ctrl+K and Ctrl+, do NOT fire.
    dispatch_ctrl_k(&h.ui);
    assert!(
        !h.ui.get_palette_open(),
        "Ctrl+K must be suspended (treated as conflict) while recording"
    );
    assert!(h.ui.get_settings_page_open());
    assert_eq!(h.ui.get_recording_shortcut_id(), split_idx);

    // 4. Esc cancels recording cleanly, keeps Settings open, clears error, preserves binding.
    dispatch_key_pair(&h.ui, Key::Escape);
    assert_eq!(h.ui.get_recording_shortcut_id(), -1);
    assert!(!h.ui.get_recording_shortcut());
    assert!(
        h.ui.get_settings_page_open(),
        "Esc while recording must cancel recording without closing Settings"
    );
    let split_after_esc =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::SplitRight.index())
            .unwrap();
    assert_eq!(split_after_esc.keys.as_str(), "Ctrl+Shift+\\");
    assert_eq!(split_after_esc.error_text.as_str(), "");
    assert_eq!(
        config_store.get_value("shortcut-split-right").unwrap(),
        None
    );

    // 5. Essential unbind rejection on CommandPalette (Backspace) and OpenSettings (Delete).
    for (id, key, expected_label) in [
        (
            ShortcutId::CommandPalette,
            Key::Backspace,
            "Open command palette",
        ),
        (ShortcutId::OpenSettings, Key::Delete, "Open settings"),
    ] {
        h.ui.invoke_start_shortcut_recording(id.index() as i32);
        dispatch_key_pair(&h.ui, key);
        assert_eq!(
            h.ui.get_recording_shortcut_id(),
            id.index() as i32,
            "essential unbind attempt must keep recording armed"
        );
        let item = h.ui.get_shortcut_items().row_data(id.index()).unwrap();
        assert!(!item.is_unbound);
        assert!(
            item.error_text.as_str().contains(expected_label)
                && item.error_text.as_str().contains("essential"),
            "essential unbind error must name action: {:?}",
            item.error_text
        );
        dispatch_key_pair(&h.ui, Key::Escape);
    }

    // 6. Optional unbind via bare Backspace (SplitDown).
    h.ui.invoke_start_shortcut_recording(ShortcutId::SplitDown.index() as i32);
    dispatch_key_pair(&h.ui, Key::Backspace);
    assert!(!h.ui.get_recording_shortcut());
    let down_item =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::SplitDown.index())
            .unwrap();
    assert!(down_item.is_unbound);
    assert_eq!(down_item.keys.as_str(), "Unbound");
    assert!(down_item.is_modified);
    assert_eq!(
        config_store
            .get_value("shortcut-split-down")
            .unwrap()
            .as_deref(),
        Some("none")
    );
    let home = h.ui.get_launchpad_shortcuts();
    assert!(
        !(0..home.row_count())
            .filter_map(|i| home.row_data(i))
            .any(|r| r.label.as_str() == "Split down"),
        "unbound SplitDown must be omitted from Home launchpad-shortcuts"
    );

    // 7. Single-row Reset and Reset all.
    h.ui.invoke_start_shortcut_recording(ShortcutId::ZoomPane.index() as i32);
    dispatch_key_pair(&h.ui, Key::F11);
    assert!(h.ui.get_any_shortcut_modified());
    h.ui.invoke_reset_shortcut(ShortcutId::SplitDown.index() as i32);
    let down_reset =
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::SplitDown.index())
            .unwrap();
    assert!(!down_reset.is_unbound);
    assert!(!down_reset.is_modified);
    assert_eq!(down_reset.keys.as_str(), "Ctrl+Shift+-");
    assert!(
        h.ui.get_any_shortcut_modified(),
        "ZoomPane is still F11 so any_shortcut_modified stays true"
    );
    h.ui.invoke_reset_all_shortcuts();
    assert!(!h.ui.get_any_shortcut_modified());
    assert_eq!(
        h.ui.get_shortcut_items()
            .row_data(ShortcutId::ZoomPane.index())
            .unwrap()
            .keys
            .as_str(),
        "Ctrl+Shift+Enter"
    );
    assert_eq!(
        config_store
            .get_value("shortcut-zoom-pane")
            .unwrap()
            .as_deref(),
        Some("")
    );

    // 8. Auto-cancel safety on `blocking-modal-open` and closing Settings.
    h.ui.invoke_start_shortcut_recording(split_idx);
    pump_ticks(1);
    assert!(h.ui.get_recording_shortcut());
    h.ui.set_quick_connect_open(true);
    pump_ticks(1);
    assert!(
        !h.ui.get_recording_shortcut(),
        "blocking-modal-open must immediately cancel shortcut recording"
    );
    assert_eq!(h.ui.get_recording_shortcut_id(), -1);
    assert!(!h.ui.get_editable_focus_active());
    h.ui.set_quick_connect_open(false);
    pump_ticks(1);

    h.ui.invoke_start_shortcut_recording(split_idx);
    pump_ticks(1);
    assert!(h.ui.get_recording_shortcut());
    h.ui.set_settings_page_open(false);
    pump_ticks(1);
    assert!(
        !h.ui.get_recording_shortcut(),
        "closing Settings must immediately cancel shortcut recording"
    );
    assert_eq!(h.ui.get_recording_shortcut_id(), -1);
    assert!(!h.ui.get_editable_focus_active());

    // 9. `Ctrl+K` inline shortcut recorder: Esc cancels without closing palette;
    //    valid chord commits live in place without closing palette.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    h.ui.invoke_start_palette_shortcut_recording(split_idx);
    assert_eq!(h.ui.get_palette_recording_shortcut_id(), split_idx);
    assert!(h.ui.get_recording_shortcut());
    dispatch_key_pair(&h.ui, Key::Escape);
    assert_eq!(h.ui.get_palette_recording_shortcut_id(), -1);
    assert!(
        h.ui.get_palette_open(),
        "Esc while recording in Ctrl+K must not close CommandPalette"
    );

    h.ui.invoke_start_palette_shortcut_recording(split_idx);
    dispatch_key_pair(&h.ui, Key::F8);
    assert!(!h.ui.get_recording_shortcut());
    assert!(
        h.ui.get_palette_open(),
        "committing a shortcut inside Ctrl+K must keep CommandPalette open"
    );
    let pal_actions = h.ui.get_palette_actions();
    let pal_split = (0..pal_actions.row_count())
        .filter_map(|i| pal_actions.row_data(i))
        .find(|a| a.label.as_str() == "Split right")
        .expect("Split right row in open palette");
    assert_eq!(pal_split.shortcut.as_str(), "F8");
    assert_eq!(
        config_store
            .get_value("shortcut-split-right")
            .unwrap()
            .as_deref(),
        Some("F8")
    );
    h.ui.invoke_close_palette();
}

/// Audit Finding #1 regression:
/// - Opening `CommandPalette` via `Ctrl+K` from a focused RDP session, then
///   dismissing with `Esc` and letting the 1ms refocus timer restore RDP focus,
///   must NOT leave `'k'` or `Ctrl` armed in `GlobalShortcutReleaseLatch`:
///   subsequent `'k'` typing and `Key::Control` press/release on RDP must both
///   emit balanced `[KeyDown, KeyUp]` pairs (zero stuck keys/modifiers).
/// - Recording/cancelling a shortcut inside `CommandPalette` (which lives
///   outside `global-shortcuts`) must also leave zero stale latch entries when
///   focus returns to RDP.
fn rdp_capture_pair_invariant_after_palette_and_palette_recording() {
    use cm_core::ShortcutId;

    let (h, _repo, provider) = harness();

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP (session_id = 1)
    h.ui.set_qc_host("rdp-latch-pair.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    focus_rdp_without_advancing_session_timer(&h.ui);

    // 1. `Ctrl+K` -> `Esc` -> `pump_ticks(2)` (returns focus to RDP while
    //    `global_shortcut_latch` missed the `'k'` and `Ctrl` releases that
    //    fired while CommandPalette held focus).
    dispatch_ctrl_k(&h.ui);
    assert!(h.ui.get_palette_open());
    dismiss_palette_with_escape(&h.ui);
    pump_ticks(2);

    // Typing `'k'` on RDP must emit balanced `[KeyDown(0x25), KeyUp(0x25)]`.
    let before_k = provider.rdp_keyboard_events_for(1).len();
    dispatch_text(&h.ui, "k");
    let k_events = &provider.rdp_keyboard_events_for(1)[before_k..];
    assert!(
        matches!(
            k_events,
            [
                RdpInputEvent::KeyDown {
                    scancode: 0x25,
                    extended: false,
                },
                RdpInputEvent::KeyUp {
                    scancode: 0x25,
                    extended: false,
                },
            ]
        ),
        "typing 'k' on RDP after Ctrl+K -> Esc must emit balanced KeyDown+KeyUp: {k_events:?}"
    );

    // Pressing and releasing `Key::Control` on RDP must emit balanced
    // `[KeyDown(0x1D), KeyUp(0x1D)]`.
    assert_modifier_round_trip(&h.ui, &provider, Key::Control, 0x1D, false, "left Ctrl");

    // 2. Repeat after recording & cancelling a shortcut inside `CommandPalette`
    //    (`ShortcutRecorderTarget::Palette`), verifying `Escape` never gets
    //    left armed in `global_shortcut_latch`.
    dispatch_ctrl_k(&h.ui);
    assert!(h.ui.get_palette_open());
    h.ui.invoke_start_palette_shortcut_recording(ShortcutId::SplitRight.index() as i32);
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(h.ui.get_palette_open());
    dismiss_palette_with_escape(&h.ui);
    pump_ticks(2);

    let before_esc = provider.rdp_keyboard_events_for(1).len();
    dispatch_key_pair(&h.ui, Key::Escape);
    let esc_events = &provider.rdp_keyboard_events_for(1)[before_esc..];
    assert!(
        matches!(
            esc_events,
            [
                RdpInputEvent::KeyDown {
                    scancode: 0x01,
                    extended: false,
                },
                RdpInputEvent::KeyUp {
                    scancode: 0x01,
                    extended: false,
                },
            ]
        ),
        "Escape on RDP after Palette recording cancel must emit balanced KeyDown+KeyUp: {esc_events:?}"
    );
}

/// Audit Finding #2 regression:
/// Consumed global chords dispatched via real `WindowEvent`s while an RDP
/// session has focus (`Ctrl+9`, `Ctrl+Shift+Tab`, and `RDP-tab-1 -> Ctrl+Tab
/// -> RDP-tab-2`) must release every modifier `KeyDown` sent to the RDP
/// session before the chord is swallowed or switches tabs (zero stuck
/// modifiers and zero leaked main keys).
fn rdp_consumed_global_chords_release_held_modifiers() {
    let (h, _repo, provider) = harness();

    // Open two RDP tabs: session_id 1 (`RDP-tab-1`) and session_id 2 (`RDP-tab-2`).
    for host in ["rdp-tab-1.example.invalid", "rdp-tab-2.example.invalid"] {
        h.ui.invoke_quick_connect();
        h.ui.set_qc_kind(1); // RDP
        h.ui.set_qc_host(host.into());
        h.ui.set_qc_username("synthetic-user".into());
        h.ui.set_qc_secret("synthetic-password".into());
        h.ui.invoke_qc_connect();
        pump_ticks(1);
    }
    assert_eq!(provider.rdp_connect_count(), 2);

    let rdp1_tab = 1i32;
    let rdp2_tab = 2i32;
    h.ui.invoke_select_tab(rdp1_tab);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), rdp1_tab);
    focus_rdp_without_advancing_session_timer(&h.ui);

    // 1. `Ctrl+9` on focused `RDP-tab-1` (out-of-range tab index, stays on RDP-tab-1):
    //    must release held `Ctrl` (0x1D) and never forward `'9'` (0x0A).
    let before_ctrl_9 = provider.rdp_keyboard_events_for(1).len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "9".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "9".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);
    let ctrl_9_events = &provider.rdp_keyboard_events_for(1)[before_ctrl_9..];
    assert_balanced_rdp_modifiers(ctrl_9_events, "Ctrl+9 on RDP-tab-1");
    assert!(
        !ctrl_9_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x0A, .. }
                | RdpInputEvent::KeyUp { scancode: 0x0A, .. }
        )),
        "Ctrl+9 must never leak '9' (0x0A) to RDP: {ctrl_9_events:?}"
    );

    // 2. `Ctrl+Shift+Tab` on focused `RDP-tab-1` (switches away to tab 0):
    //    every modifier KeyDown (`Ctrl` 0x1D + `Shift` 0x2A) sent to RDP-tab-1
    //    must have a matching KeyUp, and `Tab` (0x0F) must never leak.
    focus_rdp_without_advancing_session_timer(&h.ui);
    let before_ctrl_shift_tab = provider.rdp_keyboard_events_for(1).len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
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
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(2);
    assert_eq!(
        h.ui.get_active_tab(),
        0,
        "Ctrl+Shift+Tab from RDP-tab-1 must switch to tab 0"
    );
    let ctrl_shift_tab_events = &provider.rdp_keyboard_events_for(1)[before_ctrl_shift_tab..];
    assert_balanced_rdp_modifiers(ctrl_shift_tab_events, "Ctrl+Shift+Tab on RDP-tab-1");
    assert!(
        !ctrl_shift_tab_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x0F, .. }
                | RdpInputEvent::KeyUp { scancode: 0x0F, .. }
        )),
        "Ctrl+Shift+Tab must never leak Tab (0x0F) to RDP: {ctrl_shift_tab_events:?}"
    );

    // 3. `RDP-tab-1 -> Ctrl+Tab -> RDP-tab-2`:
    //    `RDP-tab-1` must receive matching `KeyUp(0x1D)` for its `KeyDown(0x1D)`,
    //    and `RDP-tab-2` must receive zero leaked events from the chord.
    h.ui.invoke_select_tab(rdp1_tab);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), rdp1_tab);
    focus_rdp_without_advancing_session_timer(&h.ui);

    let before_rdp1_switch = provider.rdp_keyboard_events_for(1).len();
    let before_rdp2_switch = provider.rdp_keyboard_events_for(2).len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    pump_ticks(2); // Active tab switches to RDP-tab-2 while Ctrl+Tab are still held.
    let before_rdp2_post_switch_release = provider.rdp_keyboard_events_for(2).len();
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);

    assert_eq!(
        h.ui.get_active_tab(),
        rdp2_tab,
        "Ctrl+Tab from RDP-tab-1 must switch to RDP-tab-2"
    );
    let rdp1_switch_events = &provider.rdp_keyboard_events_for(1)[before_rdp1_switch..];
    let rdp2_switch_events = &provider.rdp_keyboard_events_for(2)[before_rdp2_switch..];
    let rdp2_post_switch_release =
        &provider.rdp_keyboard_events_for(2)[before_rdp2_post_switch_release..];
    assert_balanced_rdp_modifiers(rdp1_switch_events, "RDP-tab-1 -> Ctrl+Tab -> RDP-tab-2");
    assert!(
        !rdp1_switch_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x0F, .. }
                | RdpInputEvent::KeyUp { scancode: 0x0F, .. }
        )),
        "Ctrl+Tab must never leak Tab (0x0F) to RDP-tab-1: {rdp1_switch_events:?}"
    );
    assert!(
        !rdp2_switch_events.iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { .. } | RdpInputEvent::KeyUp { scancode: 0x0F, .. }
        )),
        "RDP-tab-2 must receive zero KeyDown or Tab events from Ctrl+Tab switch: {rdp2_switch_events:?}"
    );
    assert!(
        rdp2_post_switch_release.is_empty(),
        "releasing Tab/Control after switching to RDP-tab-2 must leak zero events to RDP-tab-2: {rdp2_post_switch_release:?}"
    );
}

fn assert_balanced_rdp_modifiers(events: &[RdpInputEvent], context: &str) {
    let mut held = std::collections::BTreeSet::new();
    let mut saw_down = false;
    for ev in events {
        match *ev {
            RdpInputEvent::KeyDown { scancode, extended } => {
                saw_down = true;
                held.insert((scancode, extended));
            }
            RdpInputEvent::KeyUp { scancode, extended } => {
                held.remove(&(scancode, extended));
            }
            _ => {}
        }
    }
    assert!(
        saw_down,
        "{context}: expected at least one physical modifier KeyDown before chord completion: {events:?}"
    );
    assert!(
        held.is_empty(),
        "{context}: every modifier KeyDown must have a matching KeyUp, left stuck: {held:?} in {events:?}"
    );
}
