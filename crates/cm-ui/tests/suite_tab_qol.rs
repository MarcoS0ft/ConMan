//! Tab quality-of-life behavior at the real Slint/controller boundary.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::ElementHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model};

use support::{find_by_id, harness, harness_with, nth_by_id, pump_ticks};

#[test]
fn tab_qol_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    mouse_reorder_keeps_model_state_and_active_identity_in_sync();
    cancelled_mouse_reorder_is_a_no_op();
    ctrl_tab_wraps_without_leaking_tab_to_a_session();
    ctrl_digits_select_visual_positions_and_ignore_missing_positions();
    ctrl_zero_targets_home_and_digits_number_connections();
    mouse_tab_selection_restores_the_destination_session_focus();
    repeated_shortcuts_work_without_pointer_refocus();
    repeated_terminal_rdp_switches_use_the_same_activation_path();
    single_pane_mounts_only_the_active_protocol_surface();
    held_ctrl_can_navigate_repeatedly_without_release_leakage();
    ctrl_shift_tab_and_backtab_select_the_previous_tab();
    editable_fields_suppress_tab_navigation_but_not_ctrl_k();
    home_is_pinned_during_mouse_reordering();
    drag_feedback_has_active_source_and_live_target_geometry();
    reattached_tabs_keep_a_stable_nonzero_model_id();
    palette_can_reopen_immediately_after_every_close_path();
    palette_reopens_without_clicking_from_terminal_and_rdp_owners();
    middle_click_closes_non_home_tab_and_ignores_home();
    close_other_tabs_and_close_tabs_to_right_single_confirmation_and_home_survival();
    tab_rename_modal_persists_across_reconnect_and_pane_promotion_and_clears_on_empty();
    double_click_rename_does_not_drag_or_double_select_and_drag_suppresses_rename();
    batch_close_and_home_insert_keep_last_active_tab_selection_and_search_in_sync();
    tab_list_menu_and_tab_rename_dialog_never_leak_keys_to_rdp();
    tab_management_available_gates_double_click_rename_and_defaults_false();
}

fn ctrl_zero_targets_home_and_digits_number_connections() {
    let (h, _repo, provider) = harness_with(false);
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let before = provider.terminal_key_input_count();

    dispatch_ctrl_key(&h.ui, "0".into());
    assert_eq!(h.ui.get_active_tab(), 0, "Ctrl+0 must select Home");
    dispatch_ctrl_key(&h.ui, "1".into());
    assert_eq!(
        h.ui.get_active_tab(),
        1,
        "Ctrl+1 must select the first connection after Home"
    );
    dispatch_ctrl_key(&h.ui, "2".into());
    assert_eq!(
        h.ui.get_active_tab(),
        2,
        "Ctrl+2 must select the second connection after Home"
    );
    assert_eq!(provider.terminal_key_input_count(), before);
}

fn mouse_tab_selection_restores_the_destination_session_focus() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 2);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);

    tab_touch(&h.ui, 0).mock_single_click(PointerEventButton::Left);
    pump_ticks(2);
    dispatch_key_pair(&h.ui, "x");

    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        1,
        "mouse selection must focus the destination session without another click"
    );
    assert!(provider.terminal_key_events_for(1).is_empty());
}

fn single_pane_mounts_only_the_active_protocol_surface() {
    let (h, _repo, _provider) = harness();
    let session_area = find_by_id(&h.ui, "AppWindow::session-area");

    let terminals =
        ElementHandle::find_by_element_id(&h.ui, "TerminalSurface::ta").collect::<Vec<_>>();
    let rdps = ElementHandle::find_by_element_id(&h.ui, "RdpSurface::rdp-ta").collect::<Vec<_>>();
    assert_eq!(
        terminals.len(),
        1,
        "the active terminal surface must be mounted"
    );
    assert!(
        rdps.is_empty(),
        "an inactive RDP surface must not consume layout"
    );
    assert!(
        (terminals[0].size().height - session_area.size().height).abs() < 1.0,
        "the terminal must receive the full single-pane session height"
    );

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-layout.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);

    let terminals =
        ElementHandle::find_by_element_id(&h.ui, "TerminalSurface::ta").collect::<Vec<_>>();
    let rdps = ElementHandle::find_by_element_id(&h.ui, "RdpSurface::rdp-ta").collect::<Vec<_>>();
    assert!(
        terminals.is_empty(),
        "an inactive terminal surface must not consume layout"
    );
    assert_eq!(rdps.len(), 1, "the active RDP surface must be mounted");
    assert!(
        (rdps[0].size().height - session_area.size().height).abs() < 1.0,
        "RDP must receive the full single-pane session height"
    );
}

fn titles(ui: &cm_ui::AppWindow) -> Vec<String> {
    let tabs = ui.get_tabs();
    (0..tabs.row_count())
        .map(|idx| tabs.row_data(idx).expect("tab row").title.to_string())
        .collect()
}

fn open_local_tabs(ui: &cm_ui::AppWindow, count: usize) {
    while ui.get_tabs().row_count() < count {
        ui.invoke_new_tab();
    }
}

fn tab_touch(ui: &cm_ui::AppWindow, index: usize) -> ElementHandle {
    nth_by_id(ui, "AppWindow::tab-item", index)
        .query_descendants()
        .match_id("Tab::touch")
        .find_first()
        .expect("tab drag surface")
}

fn center(element: &ElementHandle) -> LogicalPosition {
    let position = element.absolute_position();
    let size = element.size();
    LogicalPosition::new(
        position.x + size.width / 2.0,
        position.y + size.height / 2.0,
    )
}

fn mouse_reorder_keeps_model_state_and_active_identity_in_sync() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    h.ui.invoke_select_tab(1);

    let first = tab_touch(&h.ui, 0);
    let third = tab_touch(&h.ui, 2);
    first.mock_drag(center(&third), PointerEventButton::Left);

    assert_eq!(titles(&h.ui), ["shell 2", "shell 3", "shell 1"]);
    assert_eq!(
        h.ui.get_active_tab(),
        0,
        "the active shell 2 identity must survive moving the tab before it"
    );

    // Selecting the moved visual row must also select the matching controller
    // session, proving the Rust state and Slint model moved together.
    h.ui.invoke_select_tab(2);
    h.ui.invoke_key_input("x".into(), 0, 0);
    assert_eq!(provider.terminal_key_events_for(0).len(), 1);
    assert!(provider.terminal_key_events_for(1).is_empty());
    assert!(provider.terminal_key_events_for(2).is_empty());
}

fn cancelled_mouse_reorder_is_a_no_op() {
    let (h, _repo, _provider) = harness();
    open_local_tabs(&h.ui, 3);
    let before = titles(&h.ui);
    let first = tab_touch(&h.ui, 0);
    let third = tab_touch(&h.ui, 2);
    let start = center(&first);
    let target = center(&third);

    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: target });
    h.ui.window().dispatch_event(WindowEvent::PointerExited);

    assert_eq!(
        titles(&h.ui),
        before,
        "a cancelled drag must not move a tab"
    );
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "Tab::tab-drop-marker")
            .next()
            .is_none(),
        "cancelled drag feedback must be cleared"
    );
}

fn ctrl_tab_wraps_without_leaking_tab_to_a_session() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    assert_eq!(h.ui.get_active_tab(), 2);
    let before = provider.terminal_key_input_count();

    dispatch_ctrl_key(&h.ui, Key::Tab.into());
    assert_eq!(
        h.ui.get_active_tab(),
        0,
        "Ctrl+Tab must wrap after the last tab"
    );
    dispatch_ctrl_key(&h.ui, Key::Tab.into());
    assert_eq!(h.ui.get_active_tab(), 1);
    assert_eq!(
        provider.terminal_key_input_count(),
        before,
        "neither the Ctrl+Tab press nor its release may leak to a session"
    );
}

fn ctrl_digits_select_visual_positions_and_ignore_missing_positions() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let before = provider.terminal_key_input_count();

    dispatch_ctrl_key(&h.ui, "1".into());
    assert_eq!(h.ui.get_active_tab(), 0);
    dispatch_ctrl_key(&h.ui, "3".into());
    assert_eq!(h.ui.get_active_tab(), 2);
    dispatch_ctrl_key(&h.ui, "9".into());
    assert_eq!(
        h.ui.get_active_tab(),
        2,
        "a valid shortcut whose visual position does not exist is a no-op"
    );
    assert_eq!(
        provider.terminal_key_input_count(),
        before,
        "recognized Ctrl+1..9 chords must be consumed even when that tab is absent"
    );
}

fn repeated_shortcuts_work_without_pointer_refocus() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let before = provider.terminal_key_input_count();

    dispatch_ctrl_key(&h.ui, "1".into());
    dispatch_ctrl_key(&h.ui, "3".into());
    dispatch_ctrl_key(&h.ui, Key::Tab.into());

    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(provider.terminal_key_input_count(), before);
}

fn repeated_terminal_rdp_switches_use_the_same_activation_path() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-tab-qol.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    h.ui.invoke_new_tab();
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert!(!h.ui.get_rdp_active());
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let terminal_before = provider.terminal_key_input_count();
    let rdp_before = provider.rdp_keyboard_events().len();

    for _ in 0..3 {
        dispatch_ctrl_key(&h.ui, "2".into());
        assert!(
            h.ui.get_rdp_active(),
            "visual tab 2 must activate its RDP surface"
        );
        dispatch_ctrl_key(&h.ui, "3".into());
        assert!(
            !h.ui.get_rdp_active(),
            "visual tab 3 must restore its terminal surface"
        );
    }
    assert_eq!(provider.terminal_key_input_count(), terminal_before);
    assert!(
        provider.rdp_keyboard_events()[rdp_before..]
            .iter()
            .all(|event| !matches!(
                event,
                cm_core::RdpInputEvent::KeyDown {
                    scancode: 0x03 | 0x04 | 0x0F,
                    ..
                }
            )),
        "the tab digit/Tab itself must never reach the RDP destination"
    );
}

fn held_ctrl_can_navigate_repeatedly_without_release_leakage() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let before = provider.terminal_key_input_count();

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    dispatch_key_pair(&h.ui, "1");
    pump_ticks(2);
    dispatch_key_pair(&h.ui, "2");
    pump_ticks(2);
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(1);

    assert_eq!(h.ui.get_active_tab(), 1);
    assert_eq!(provider.terminal_key_input_count(), before);
}

fn ctrl_shift_tab_and_backtab_select_the_previous_tab() {
    let (h, _repo, provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    let before = provider.terminal_key_input_count();

    dispatch_ctrl_shift_key(&h.ui, Key::Tab.into());
    assert_eq!(h.ui.get_active_tab(), 1);
    dispatch_ctrl_shift_key(&h.ui, Key::Backtab.into());
    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(provider.terminal_key_input_count(), before);
}

fn editable_fields_suppress_tab_navigation_but_not_ctrl_k() {
    let (h, _repo, _provider) = harness();
    open_local_tabs(&h.ui, 3);
    find_by_id(&h.ui, "AppWindow::conn-filter-field").mock_single_click(PointerEventButton::Left);

    dispatch_ctrl_key(&h.ui, "1".into());
    dispatch_ctrl_key(&h.ui, Key::Tab.into());
    assert_eq!(
        h.ui.get_active_tab(),
        2,
        "an editable side-panel field must retain ordinary Ctrl chords"
    );

    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(
        h.ui.get_palette_open(),
        "Ctrl+K remains intentionally global"
    );
}

fn home_is_pinned_during_mouse_reordering() {
    let (h, _repo, _provider) = harness_with(false);
    open_local_tabs(&h.ui, 3);
    let before = titles(&h.ui);

    let home = tab_touch(&h.ui, 0);
    let third = tab_touch(&h.ui, 2);
    home.mock_drag(center(&third), PointerEventButton::Left);
    assert_eq!(titles(&h.ui), before);

    let third = tab_touch(&h.ui, 2);
    let home = tab_touch(&h.ui, 0);
    third.mock_drag(center(&home), PointerEventButton::Left);
    assert_eq!(
        titles(&h.ui),
        [before[0].clone(), before[2].clone(), before[1].clone()],
        "another tab may approach Home but never displace it"
    );
}

fn drag_feedback_has_active_source_and_live_target_geometry() {
    let (h, _repo, _provider) = harness();
    open_local_tabs(&h.ui, 3);

    let indicator = find_by_id(&h.ui, "Tab::tab-active-indicator");
    let active_tab = nth_by_id(&h.ui, "AppWindow::tab-item", 2);
    assert!((indicator.size().height - 2.0).abs() < 0.1);
    assert!((indicator.absolute_position().x - active_tab.absolute_position().x).abs() < 0.5);

    let source = tab_touch(&h.ui, 0);
    let target = tab_touch(&h.ui, 2);
    let start = center(&source);
    let end = center(&target);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: end });

    let marker = find_by_id(&h.ui, "Tab::tab-drop-marker");
    let target_tab = nth_by_id(&h.ui, "AppWindow::tab-item", 2);
    assert!((marker.size().width - 3.0).abs() < 0.1);
    assert!(
        (marker.absolute_position().x + marker.size().width
            - (target_tab.absolute_position().x + target_tab.size().width))
            .abs()
            < 0.5,
        "rightward drag marker must sit on the target's trailing boundary"
    );

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: end,
        button: PointerEventButton::Left,
    });
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "Tab::tab-drop-marker")
            .next()
            .is_none(),
        "drop feedback must clear after release"
    );
}

fn reattached_tabs_keep_a_stable_nonzero_model_id() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    h.ui.invoke_detach_session();
    pump_ticks(1);
    assert_eq!(h.ui.get_detached_count(), 1);

    h.ui.invoke_open_palette();
    let actions = h.ui.get_palette_actions();
    let reattach = (0..actions.row_count())
        .find(|idx| {
            actions
                .row_data(*idx)
                .is_some_and(|action| action.label.as_str().starts_with("Reattach: "))
        })
        .expect("detached session must be offered for reattachment");
    h.ui.invoke_palette_activated(reattach as i32);
    pump_ticks(1);

    let tabs = h.ui.get_tabs();
    let ids = (0..tabs.row_count())
        .map(|idx| tabs.row_data(idx).expect("tab row").id)
        .collect::<Vec<_>>();
    assert!(ids.iter().all(|id| *id > 0));
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(ids.len(), unique.len(), "reattach IDs must remain unique");
}

fn palette_can_reopen_immediately_after_every_close_path() {
    let (h, _repo, _provider) = harness();
    find_by_id(&h.ui, "AppWindow::settings-panel-btn").invoke_accessible_default_action();
    find_by_id(&h.ui, "SettingsPanel::settings-shell-path-field")
        .mock_single_click(PointerEventButton::Left);

    dispatch_ctrl_key(&h.ui, "k".into());
    dispatch_key_pair(&h.ui, Key::Escape);
    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(
        h.ui.get_palette_open(),
        "Escape close must permit immediate reopen"
    );

    dispatch_text(&h.ui, "new local tab");
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(
        h.ui.get_palette_open(),
        "activation close must permit immediate reopen"
    );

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
    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(
        h.ui.get_palette_open(),
        "outside close must permit immediate reopen"
    );
    assert_eq!(h.ui.get_palette_query().as_str(), "");
}

fn palette_reopens_without_clicking_from_terminal_and_rdp_owners() {
    let (h, _repo, _provider) = harness();
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    dispatch_ctrl_key(&h.ui, "k".into());
    dispatch_key_pair(&h.ui, Key::Escape);
    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(
        h.ui.get_palette_open(),
        "terminal owner must reopen immediately"
    );
    dispatch_key_pair(&h.ui, Key::Escape);

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-palette-focus.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    find_by_id(&h.ui, "RdpSurface::rdp-ta").mock_single_click(PointerEventButton::Left);
    dispatch_ctrl_key(&h.ui, "k".into());
    dispatch_key_pair(&h.ui, Key::Escape);
    dispatch_ctrl_key(&h.ui, "k".into());
    assert!(h.ui.get_palette_open(), "RDP owner must reopen immediately");
}

fn dispatch_ctrl_key(ui: &cm_ui::AppWindow, text: slint::SharedString) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    dispatch_key_pair(ui, text);
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(2);
}

fn dispatch_ctrl_shift_key(ui: &cm_ui::AppWindow, text: slint::SharedString) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    dispatch_key_pair(ui, text);
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(2);
}

fn dispatch_text(ui: &cm_ui::AppWindow, text: &str) {
    for character in text.chars() {
        dispatch_key_pair(ui, character.to_string());
    }
}

fn dispatch_key_pair(ui: &cm_ui::AppWindow, text: impl Into<slint::SharedString> + Clone) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: text.clone().into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
}

fn middle_click_closes_non_home_tab_and_ignores_home() {
    let (h, _repo, _provider) = harness_with(false);
    open_local_tabs(&h.ui, 3); // [Home, shell 2, shell 3]
    pump_ticks(1);

    // Middle-clicking Home must be ignored completely (no close, no confirm modal).
    let home = tab_touch(&h.ui, 0);
    let home_pos = center(&home);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: home_pos });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: home_pos,
        button: PointerEventButton::Middle,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: home_pos,
        button: PointerEventButton::Middle,
    });
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert!(!h.ui.get_close_confirm_open());

    // Middle-clicking a non-Home active tab routes through the same confirmation path as `×`.
    let tab1 = tab_touch(&h.ui, 1);
    let tab1_pos = center(&tab1);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: tab1_pos });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_pos,
        button: PointerEventButton::Middle,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab1_pos,
        button: PointerEventButton::Middle,
    });
    pump_ticks(1);
    assert!(
        h.ui.get_close_confirm_open(),
        "middle-click on active non-Home tab must use the close confirmation path"
    );
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    // With confirmation pref off, middle-click closes immediately without dialog.
    h.ui.invoke_settings_confirm_close_active_tab_changed(false);
    let tab1_now = tab_touch(&h.ui, 1);
    let tab1_now_pos = center(&tab1_now);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_now_pos,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_now_pos,
        button: PointerEventButton::Middle,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab1_now_pos,
        button: PointerEventButton::Middle,
    });
    pump_ticks(1);
    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert!(h.ui.get_tabs().row_data(0).unwrap().is_home);
}

fn close_other_tabs_and_close_tabs_to_right_single_confirmation_and_home_survival() {
    let (h, _repo, _provider) = harness_with(false);
    // [Home] only: both close-others and close-right are no-ops.
    h.ui.invoke_tab_close_others(0);
    h.ui.invoke_tab_close_right(0);
    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), 1);

    // [Home, A]: close-others on A is a no-op because Home is never closed;
    // close-right on A is also a no-op.
    open_local_tabs(&h.ui, 2);
    h.ui.invoke_tab_close_others(1);
    h.ui.invoke_tab_close_right(1);
    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    // [Home, A, B, C]: split B so it has 2 active panes -> closing others of A
    // closes 2 tabs (B, C) with 3 active connections in ONE confirmation dialog!
    open_local_tabs(&h.ui, 4);
    h.ui.invoke_select_tab(2);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    let tab_a_title = h.ui.get_tabs().row_data(1).unwrap().title.to_string();

    h.ui.invoke_tab_close_others(1);
    pump_ticks(1);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close 2 tabs?");
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "3 active connections will be disconnected."
    );
    // Cancel leaves all 4 tabs intact.
    h.ui.invoke_close_confirm_cancel();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 4);

    // Confirm closes B & C; Home and A survive!
    h.ui.invoke_tab_close_others(1);
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert!(h.ui.get_tabs().row_data(0).unwrap().is_home);
    assert_eq!(
        h.ui.get_tabs().row_data(1).unwrap().title.as_str(),
        tab_a_title.as_str()
    );

    // Singular count on "Close tabs to the right": [Home, A, D] -> close right of A
    // opens ONE dialog: "Close 1 tab?" / "1 active connection will be disconnected."
    open_local_tabs(&h.ui, 3);
    h.ui.invoke_tab_close_right(1);
    pump_ticks(1);
    assert!(h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_close_confirm_title().as_str(), "Close 1 tab?");
    assert_eq!(
        h.ui.get_close_confirm_message().as_str(),
        "1 active connection will be disconnected."
    );
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert!(h.ui.get_tabs().row_data(0).unwrap().is_home);

    // No confirmation dialog when confirm-close preference is off.
    open_local_tabs(&h.ui, 4);
    h.ui.invoke_settings_confirm_close_active_tab_changed(false);
    h.ui.invoke_tab_close_right(1);
    pump_ticks(1);
    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert!(h.ui.get_tabs().row_data(0).unwrap().is_home);

    // No confirmation dialog when target tabs have 0 active connections (disconnected).
    h.ui.invoke_settings_confirm_close_active_tab_changed(true);
    open_local_tabs(&h.ui, 3);
    h.ui.invoke_tab_disconnect(2);
    // Confirm disconnecting tab 2 first so it has 0 active sessions.
    if h.ui.get_close_confirm_open() {
        h.ui.invoke_close_confirm_accept();
    }
    pump_ticks(1);
    h.ui.invoke_tab_close_right(1);
    pump_ticks(1);
    assert!(
        !h.ui.get_close_confirm_open(),
        "closing tabs with 0 active connections must skip confirmation"
    );
    assert_eq!(h.ui.get_tabs().row_count(), 2);
}

fn tab_rename_modal_persists_across_reconnect_and_pane_promotion_and_clears_on_empty() {
    let (h, _repo, _provider) = harness_with(false);
    // Home cannot be renamed.
    h.ui.invoke_open_tab_rename(0);
    assert!(!h.ui.get_tab_rename_open());

    // Open a Telnet tab via Quick Connect so we can test reconnect persistence.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(2);
    h.ui.set_qc_host("rename-host.example.invalid".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    let telnet_idx = h.ui.get_active_tab();
    let auto_title =
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .to_string();

    // Open rename modal -> prefilled with current title; Escape cancels without changing.
    h.ui.invoke_open_tab_rename(telnet_idx);
    pump_ticks(1);
    assert!(h.ui.get_tab_rename_open());
    assert_eq!(h.ui.get_tab_rename_text().as_str(), auto_title.as_str());
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(1);
    assert!(!h.ui.get_tab_rename_open());
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        auto_title.as_str()
    );

    // Trims whitespace and caps at 64 chars.
    h.ui.invoke_open_tab_rename(telnet_idx);
    let long_input = format!("   {}   ", "A".repeat(80));
    h.ui.invoke_commit_tab_rename(long_input.into());
    pump_ticks(1);
    assert!(!h.ui.get_tab_rename_open());
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        "A".repeat(64).as_str()
    );

    // Rename to a crisp custom title and verify it persists across reconnect.
    h.ui.invoke_open_tab_rename(telnet_idx);
    h.ui.invoke_commit_tab_rename("Prod Core".into());
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        "Prod Core"
    );
    h.ui.invoke_tab_reconnect(telnet_idx);
    pump_ticks(2);
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        "Prod Core",
        "custom tab title must survive reconnect"
    );

    // Split the renamed Quick-Connect tab via Split Picker ("Local shell"), then
    // close pane 0 (promoting pane 1 to primary pane): custom title must STILL
    // survive pane promotion!
    h.ui.invoke_settings_confirm_close_active_tab_changed(false);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "quick-connect split opens the split picker"
    );
    h.ui.invoke_palette_activated(0); // "Local shell"
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .pane_count,
        2
    );
    h.ui.invoke_pane_disconnect(0);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .pane_count,
        1
    );
    assert_eq!(
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .as_str(),
        "Prod Core",
        "custom tab title must survive pane promotion"
    );

    // Empty / whitespace-only input restores the automatic title (now the promoted pane's title).
    h.ui.invoke_open_tab_rename(telnet_idx);
    h.ui.invoke_commit_tab_rename("   ".into());
    pump_ticks(1);
    let restored =
        h.ui.get_tabs()
            .row_data(telnet_idx as usize)
            .unwrap()
            .title
            .to_string();
    assert_ne!(restored, "Prod Core");
    assert!(!restored.is_empty());
}

fn double_click_rename_does_not_drag_or_double_select_and_drag_suppresses_rename() {
    let (h, _repo, _provider) = harness_with(false);
    open_local_tabs(&h.ui, 3); // [Home, shell 2, shell 3]
    pump_ticks(1);

    // Double-click on Home does NOT open rename modal.
    let home_pos = center(&tab_touch(&h.ui, 0));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: home_pos });
    for _ in 0..2 {
        h.ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: home_pos,
            button: PointerEventButton::Left,
        });
        h.ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: home_pos,
            button: PointerEventButton::Left,
        });
    }
    pump_ticks(1);
    assert!(!h.ui.get_tab_rename_open());

    // Double-click on non-Home tab 1 opens rename modal without starting drag!
    let tab1_pos = center(&tab_touch(&h.ui, 1));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: tab1_pos });
    for _ in 0..2 {
        h.ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: tab1_pos,
            button: PointerEventButton::Left,
        });
        h.ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: tab1_pos,
            button: PointerEventButton::Left,
        });
    }
    pump_ticks(1);
    assert!(
        h.ui.get_tab_rename_open(),
        "double-clicking a non-Home tab must open the rename modal"
    );
    assert!(!h.ui.get_tab_drag_active());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert_eq!(h.ui.get_active_tab(), 1);
    h.ui.invoke_cancel_tab_rename();
    pump_ticks(1);
    assert!(!h.ui.get_tab_rename_open());

    // A quick click followed immediately by a >= 8px drag + Esc-cancel must NOT open rename!
    let tab2_pos = center(&tab_touch(&h.ui, 2));
    let dragged_pos = LogicalPosition::new(tab2_pos.x - 24.0, tab2_pos.y);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: tab2_pos });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab2_pos,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab2_pos,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab2_pos,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: dragged_pos,
    });
    assert!(h.ui.get_tab_drag_active());
    dispatch_key_pair(&h.ui, Key::Escape);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: dragged_pos,
        button: PointerEventButton::Left,
    });
    pump_ticks(1);
    assert!(
        !h.ui.get_tab_rename_open(),
        "a >=8px drag or Esc-cancelled drag must suppress double-click rename"
    );
}

fn drag_terminal_selection(ui: &cm_ui::AppWindow) {
    let area = find_by_id(ui, "TerminalSurface::ta");
    let pos = area.absolute_position();
    let size = area.size();
    let start = LogicalPosition::new(pos.x + size.width * 0.2, pos.y + size.height * 0.25);
    let end = LogicalPosition::new(pos.x + size.width * 0.6, pos.y + size.height * 0.45);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: end });
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: end,
        button: PointerEventButton::Left,
    });
}

fn batch_close_and_home_insert_keep_last_active_tab_selection_and_search_in_sync() {
    // Part 1: "Close other tabs" shifts the surviving active tab left (2 -> 1).
    // Its live terminal selection and open Find bar must survive across ticks,
    // and `last_active_tab` must stay in bounds.
    let (h, _repo, _provider) = harness_with(false);
    open_local_tabs(&h.ui, 3); // [Home (0), shell 2 (1), shell 3 (2)]
    h.ui.invoke_settings_confirm_close_active_tab_changed(false);
    pump_ticks(2);
    assert_eq!(h.ui.get_active_tab(), 2);

    drag_terminal_selection(&h.ui);
    h.ui.invoke_session_find();
    pump_ticks(1);
    assert!(
        h.has_active_terminal_selection(),
        "seed: active tab 2 must hold a terminal selection before Close other tabs"
    );
    assert!(
        h.ui.get_terminal_search_open(),
        "seed: active tab 2 must have the Find bar open before Close other tabs"
    );

    h.ui.invoke_tab_close_others(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    pump_ticks(2);
    assert!(
        h.has_active_terminal_selection(),
        "surviving active tab shifted left by Close other tabs must keep its terminal selection across ticks"
    );
    assert!(
        h.ui.get_terminal_search_open(),
        "surviving active tab shifted left by Close other tabs must keep its Find bar open across ticks"
    );

    // Part 2: Closing the active tab via batch close ("Close tabs to the right")
    // shrinks the tab vector below the old active index; `last_active_tab` must
    // be synced immediately so `move_tab` drag-reorder works without waiting for
    // a redraw tick (no `validated_move_plan` rejection).
    let (h2, _repo2, _provider2) = harness();
    open_local_tabs(&h2.ui, 3); // [shell 1 (0), shell 2 (1), shell 3 (2)]
    h2.ui
        .invoke_settings_confirm_close_active_tab_changed(false);
    pump_ticks(2);
    assert_eq!(h2.ui.get_active_tab(), 2);
    let before_titles = titles(&h2.ui);

    h2.ui.invoke_tab_close_right(1); // closes shell 3; [shell 1 (0), shell 2 (1)], active -> 1
    assert_eq!(h2.ui.get_tabs().row_count(), 2);
    assert_eq!(h2.ui.get_active_tab(), 1);
    // Immediately reorder without pumping ticks first.
    h2.ui.invoke_move_tab(0, 1);
    assert_eq!(
        titles(&h2.ui),
        [before_titles[1].clone(), before_titles[0].clone()],
        "move_tab immediately after batch close must succeed without last_active_tab drift"
    );

    // Part 3: `open_or_focus_home_tab` inserting Home at index 0 must close the
    // open Find bar and clear the outgoing tab's terminal selection immediately.
    let (h3, _repo3, _provider3) = harness(); // single local shell tab, no Home
    pump_ticks(2);
    drag_terminal_selection(&h3.ui);
    h3.ui.invoke_session_find();
    pump_ticks(1);
    assert!(h3.has_active_terminal_selection());
    assert!(h3.ui.get_terminal_search_open());

    h3.ui.invoke_open_home_tab();
    assert_eq!(h3.ui.get_active_tab(), 0);
    assert!(h3.ui.get_tabs().row_data(0).unwrap().is_home);
    assert!(
        !h3.ui.get_terminal_search_open(),
        "open_or_focus_home_tab must close the outgoing tab's open Find bar"
    );
    // Switch back to the shifted outgoing tab (now index 1) and verify its
    // terminal selection was already cleared when Home was inserted.
    h3.ui.invoke_select_tab(1);
    assert!(
        !h3.has_active_terminal_selection(),
        "open_or_focus_home_tab must clear the outgoing tab's terminal selection"
    );
}

fn tab_list_menu_and_tab_rename_dialog_never_leak_keys_to_rdp() {
    let (h, _repo, provider) = harness_with(false);
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-key-leak.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    let rdp_idx = h.ui.get_active_tab();
    assert!(h.ui.get_rdp_active());
    find_by_id(&h.ui, "RdpSurface::rdp-ta").mock_single_click(PointerEventButton::Left);

    // (a) TabListMenu open over active RDP pane: non-Escape keys AND Escape
    // down+up must send 0 RDP key PDUs.
    let rdp_before = provider.rdp_keyboard_events().len();
    h.ui.set_tab_list_open(true);
    dispatch_key_pair(&h.ui, Key::DownArrow);
    dispatch_key_pair(&h.ui, Key::Return);
    dispatch_key_pair(&h.ui, " ");
    dispatch_key_pair(&h.ui, "a");
    assert!(
        h.ui.get_tab_list_open(),
        "non-Escape keys must keep TabListMenu open"
    );
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before,
        "non-Escape keys while TabListMenu is open must send 0 RDP key PDUs"
    );

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tab_list_open(), "Escape must close TabListMenu");
    pump_ticks(1);
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before,
        "Escape down+up closing TabListMenu must send 0 RDP key PDUs"
    );

    // Subsequent normal Escape press+release forwards cleanly to RDP.
    dispatch_key_pair(&h.ui, Key::Escape);
    let after_escape = provider.rdp_keyboard_events();
    assert_eq!(
        after_escape.len(),
        rdp_before + 2,
        "normal Escape after TabListMenu close must forward KeyDown+KeyUp to RDP"
    );
    assert!(matches!(
        &after_escape[rdp_before..],
        [
            cm_core::RdpInputEvent::KeyDown { scancode: 0x01, .. },
            cm_core::RdpInputEvent::KeyUp { scancode: 0x01, .. },
        ]
    ));

    // (b) TabRenameDialog closed via Return: pump_ticks restores rdp-fs focus
    // before Return is released -> 0 unpaired RDP KeyUp PDUs, then normal Return works.
    h.ui.invoke_open_tab_rename(rdp_idx);
    pump_ticks(1);
    assert!(h.ui.get_tab_rename_open());
    let rdp_before_enter = provider.rdp_keyboard_events().len();

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    assert!(
        !h.ui.get_tab_rename_open(),
        "Return in TabRenameDialog must commit and close immediately"
    );
    pump_ticks(2);
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_enter,
        "releasing Return after TabRenameDialog close + defer_focus_active_session must send 0 RDP KeyUp PDUs"
    );

    dispatch_key_pair(&h.ui, Key::Return);
    let after_enter = provider.rdp_keyboard_events();
    assert_eq!(
        after_enter.len(),
        rdp_before_enter + 2,
        "normal Return after TabRenameDialog close must forward KeyDown+KeyUp to RDP"
    );
    assert!(matches!(
        &after_enter[rdp_before_enter..],
        [
            cm_core::RdpInputEvent::KeyDown { scancode: 0x1c, .. },
            cm_core::RdpInputEvent::KeyUp { scancode: 0x1c, .. },
        ]
    ));

    // (c) TabRenameDialog closed via Escape: same check for 0 unpaired Escape KeyUp,
    // plus immediate post-close global shortcut (Ctrl+K) works without waiting for ticks.
    h.ui.invoke_open_tab_rename(rdp_idx);
    pump_ticks(1);
    assert!(h.ui.get_tab_rename_open());
    let rdp_before_esc = provider.rdp_keyboard_events().len();

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tab_rename_open());
    pump_ticks(2);
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_esc,
        "releasing Escape after TabRenameDialog close + defer_focus_active_session must send 0 RDP KeyUp PDUs"
    );

    dispatch_key_pair(&h.ui, Key::Escape);
    let after_esc2 = provider.rdp_keyboard_events();
    assert_eq!(after_esc2.len(), rdp_before_esc + 2);
    assert!(matches!(
        &after_esc2[rdp_before_esc..],
        [
            cm_core::RdpInputEvent::KeyDown { scancode: 0x01, .. },
            cm_core::RdpInputEvent::KeyUp { scancode: 0x01, .. },
        ]
    ));

    // Immediate post-close Ctrl+K (before any pump_ticks) must work because
    // global-shortcuts.focus() ran synchronously on close.
    h.ui.invoke_open_tab_rename(rdp_idx);
    pump_ticks(1);
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(!h.ui.get_tab_rename_open());
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    dispatch_key_pair(&h.ui, "k");
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    assert!(
        h.ui.get_palette_open(),
        "global shortcut Ctrl+K must work immediately after closing TabRenameDialog"
    );
}

fn tab_management_available_gates_double_click_rename_and_defaults_false() {
    // Raw AppWindow defaults `tab-management-available` to false (WASM / browser default).
    let raw = cm_ui::AppWindow::new().expect("raw AppWindow");
    assert!(
        !raw.get_tab_management_available(),
        "raw AppWindow must default tab-management-available to false"
    );

    let (h, _repo, _provider) = harness_with(false);
    assert!(
        h.ui.get_tab_management_available(),
        "native controller wire_tabs must enable tab-management-available"
    );
    open_local_tabs(&h.ui, 2); // [Home (0), shell 2 (1)]
    pump_ticks(1);

    h.ui.set_tab_management_available(false);
    let tab1_pos = center(&tab_touch(&h.ui, 1));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: tab1_pos });
    for _ in 0..2 {
        h.ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: tab1_pos,
            button: PointerEventButton::Left,
        });
        h.ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: tab1_pos,
            button: PointerEventButton::Left,
        });
    }
    pump_ticks(1);
    assert!(
        !h.ui.get_tab_rename_open(),
        "double-clicking a non-Home tab must not open TabRenameDialog when tab-management-available is false"
    );
}
