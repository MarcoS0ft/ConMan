//! Contextual tab-strip Session Actions menu and focused-pane routing.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use cm_core::RdpInputEvent;
use i_slint_backend_testing::{ElementHandle, ElementRoot};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model};

use support::{
    find_by_id, find_descendant_by_label, find_descendant_by_label_opt, harness, pump_ticks,
};

#[test]
fn contextual_session_actions_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    terminal_menu_and_split_targeting();
    rdp_menu_and_split_targeting();
    pane_section_gating_and_actionless_session_tab();
    compact_viewport_clamps_split_menu_without_overlapping_tab_strip();
    searchable_session_actions_filter_focus_and_rdp_safety();
    session_actions_review_regressions();
}

fn open_menu(ui: &cm_ui::AppWindow) -> i_slint_backend_testing::ElementHandle {
    find_by_id(ui, "AppWindow::session-actions-btn").invoke_accessible_default_action();
    assert!(ui.get_session_actions_open());
    find_by_id(ui, "AppWindow::session-actions-menu")
}

fn terminal_menu_and_split_targeting() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    provider.publish_terminal_grid(0, terminal_snapshot());
    pump_ticks(1);

    h.ui.invoke_open_palette();
    assert!(palette_has(&h.ui, "Copy Visible Screen"));
    assert!(!palette_has(&h.ui, "Send Alt+Tab"));
    h.ui.set_palette_open(false);

    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Copy Visible Screen").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Copy All Scrollback").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Paste").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Find").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Send Alt+Tab").is_none());
    assert_compact_anchored_menu(&h.ui, &menu, "Broadcast input");

    h.ui.set_sidebar_collapsed(true);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    assert_clamped_anchored_menu(&h.ui, &menu, "Copy Selection", "Broadcast input");
    provider.reply_to_next_terminal_buffer_export(cm_core::TerminalBufferExportReply::Complete {
        owner_content_revision: owner_revision(1),
        text: "captured primary scrollback".to_owned(),
    });
    find_descendant_by_label(&menu, "Copy All Scrollback").invoke_accessible_default_action();
    assert!(!h.ui.get_session_actions_open());
    assert_eq!(provider.terminal_search_operation_count(), 0);
    pump_ticks(1);
    assert_eq!(provider.terminal_buffer_export_request_count(), 1);
    assert_eq!(h.ui_text_copy_submission_count(), 1);

    h.ui.invoke_split_pane_h();
    provider.publish_terminal_grid(1, terminal_snapshot());
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 1);
    let menu = open_menu(&h.ui);
    provider.reply_to_next_terminal_buffer_export(cm_core::TerminalBufferExportReply::Complete {
        owner_content_revision: owner_revision(1),
        text: "captured split-pane scrollback".to_owned(),
    });
    find_descendant_by_label(&menu, "Copy All Scrollback").invoke_accessible_default_action();
    assert_eq!(provider.terminal_search_operation_count(), 0);
    pump_ticks(1);
    assert_eq!(provider.terminal_buffer_export_request_count(), 2);
    assert_eq!(provider.terminal_buffer_export_sessions(), vec![0, 1]);
    assert_eq!(h.ui_text_copy_submission_count(), 2);

    h.ui.invoke_pane_focused(0);
    let menu = open_menu(&h.ui);
    provider.reply_to_next_terminal_buffer_export(cm_core::TerminalBufferExportReply::Complete {
        owner_content_revision: owner_revision(1),
        text: "captured primary scrollback".to_owned(),
    });
    find_descendant_by_label(&menu, "Copy All Scrollback").invoke_accessible_default_action();
    assert_eq!(provider.terminal_search_operation_count(), 0);
    // The reply is already queued, but changing the focused endpoint before
    // the UI tick must prevent the old pane's text from replacing clipboard.
    h.ui.invoke_pane_focused(1);
    pump_ticks(1);
    assert_eq!(provider.terminal_buffer_export_request_count(), 3);
    assert_eq!(h.ui_text_copy_submission_count(), 2);

    h.ui.invoke_pane_focused(0);
    let menu = open_menu(&h.ui);
    provider.reply_to_next_terminal_buffer_export(cm_core::TerminalBufferExportReply::Complete {
        owner_content_revision: owner_revision(2),
        text: "stale revision must not copy".to_owned(),
    });
    find_descendant_by_label(&menu, "Copy All Scrollback").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(provider.terminal_buffer_export_request_count(), 4);
    assert_eq!(h.ui_text_copy_submission_count(), 2);

    provider.defer_next_terminal_buffer_export_reply();
    let menu = open_menu(&h.ui);
    find_descendant_by_label(&menu, "Copy All Scrollback").invoke_accessible_default_action();
    provider.publish_terminal_grid(0, terminal_snapshot_with_revision(2));
    pump_ticks(1);
    provider.complete_pending_terminal_buffer_export(
        cm_core::TerminalBufferExportReply::Complete {
            owner_content_revision: owner_revision(1),
            text: "old revision must not copy".to_owned(),
        },
    );
    pump_ticks(1);
    assert_eq!(provider.terminal_buffer_export_request_count(), 5);
    assert_eq!(
        provider.terminal_buffer_export_sessions(),
        vec![0, 1, 0, 0, 0]
    );
    assert_eq!(h.ui_text_copy_submission_count(), 2);
}

fn owner_revision(value: u64) -> cm_core::TerminalContentRevision {
    cm_core::TerminalContentRevision::new(std::num::NonZeroU64::new(value).unwrap())
}

fn terminal_snapshot() -> cm_core::GridSnapshot {
    terminal_snapshot_with_revision(1)
}

fn terminal_snapshot_with_revision(revision: u64) -> cm_core::GridSnapshot {
    cm_core::GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(revision).unwrap(),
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

fn rdp_menu_and_split_targeting() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-actions.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);

    h.ui.invoke_open_palette();
    assert!(palette_has(&h.ui, "Send Ctrl+Alt+Delete"));
    assert!(!palette_has(&h.ui, "Copy Visible Screen"));
    h.ui.set_palette_open(false);

    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Send Ctrl+Alt+Delete").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Send Windows/Super").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Send Alt+Tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Release Modifiers").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Copy Visible Screen").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Paste text").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Copy offered text").is_some());
    assert_compact_anchored_menu(&h.ui, &menu, "Broadcast input");

    h.ui.set_sidebar_collapsed(true);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    assert_clamped_anchored_menu(&h.ui, &menu, "Send Ctrl+Alt+Delete", "Broadcast input");

    // RDP has separate down/up callbacks. Esc dismisses only after its key-up
    // so neither half of the local menu gesture can leak to the destination.
    // (Opening the searchable menu moves focus off RdpSurface, which sends
    // idempotent modifier key-ups; measure from right before the Esc gesture.)
    let before_esc = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_down("".into(), 4, 0);
    assert!(h.ui.get_session_actions_open());
    h.ui.invoke_rdp_key_up("".into(), 4, 0);
    assert!(!h.ui.get_session_actions_open());
    assert_eq!(provider.rdp_keyboard_events_for(1).len(), before_esc);

    let menu = open_menu(&h.ui);
    let before_cad = provider.rdp_keyboard_events_for(1).len();
    find_descendant_by_label(&menu, "Send Ctrl+Alt+Delete").invoke_accessible_default_action();

    assert_eq!(
        key_events(&provider.rdp_keyboard_events_for(1)[before_cad..]),
        vec![
            (true, 0x1d, false),
            (true, 0x38, false),
            (true, 0x53, true),
            (false, 0x53, true),
            (false, 0x38, false),
            (false, 0x1d, false),
        ]
    );

    let before_physical = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_down("".into(), 29, 1);
    h.ui.invoke_rdp_key_down("".into(), 31, 3);
    h.ui.invoke_rdp_key_down("".into(), 10, 3);
    h.ui.invoke_rdp_key_up("".into(), 10, 3);
    h.ui.invoke_rdp_key_up("".into(), 31, 1);
    h.ui.invoke_rdp_key_up("".into(), 29, 0);
    assert_eq!(
        key_events(&provider.rdp_keyboard_events_for(1)[before_physical..]),
        vec![
            (true, 0x1d, false),
            (true, 0x38, false),
            (true, 0x53, true),
            // The production IronRDP state database discards this unmatched
            // release, retaining only the following extended Delete release.
            (false, 0x4f, true),
            (false, 0x53, true),
            (false, 0x38, false),
            (false, 0x1d, false),
        ],
        "physical Ctrl+Alt+End must not replay already-held modifiers"
    );

    // Splitting an RDP pane opens the split picker; choosing "Local shell"
    // creates and focuses a local pane. RDP-only callbacks must not leak into
    // the background RDP session until pane 0 is focused again.
    h.ui.invoke_split_pane_h();
    assert!(
        h.ui.get_palette_open(),
        "splitting an RDP pane must open the split picker"
    );
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 1);
    let before = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_session_rdp_alt_tab();
    assert_eq!(provider.rdp_keyboard_events_for(1).len(), before);

    h.ui.invoke_pane_focused(0);
    h.ui.invoke_session_rdp_alt_tab();
    assert_eq!(
        key_events(&provider.rdp_keyboard_events_for(1)[before..]),
        vec![
            (true, 0x38, false),
            (true, 0x0f, false),
            (false, 0x0f, false),
            (false, 0x38, false),
        ]
    );

    // The close confirmation is above Session Actions in keyboard priority.
    // Exercise the real Slint key down/up route, including a modifier held
    // across Escape cancelling the modal.
    let area = find_by_id(&h.ui, "RdpSurface::rdp-ta");
    let origin = area.absolute_position();
    let size = area.size();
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

    h.ui.invoke_close_tab(h.ui.get_active_tab());
    assert!(h.ui.get_close_confirm_open());
    let before_modal_keys = provider.rdp_keyboard_events_for(1).len();
    h.ui.invoke_rdp_key_down("q".into(), 0, 0);
    h.ui.invoke_rdp_key_up("q".into(), 0, 0);
    assert_eq!(
        provider.rdp_keyboard_events_for(1).len(),
        before_modal_keys,
        "direct RDP callback entry points must also respect the modal"
    );

    // The real RDP-focused Slint boundary routes Return to the safe initial
    // Cancel button, while retaining ownership of the matching key-up.
    assert_eq!(h.ui.get_close_confirm_focus_index(), 1);
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_open());
    assert!(h.ui.get_close_confirm_key_guard_active());
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Return.into(),
    });
    assert!(!h.ui.get_close_confirm_key_guard_active());
    assert_eq!(provider.rdp_keyboard_events_for(1).len(), before_modal_keys);

    h.ui.invoke_close_tab(h.ui.get_active_tab());
    assert!(h.ui.get_close_confirm_open());
    // Opening a confirmation deliberately balances any destination-side
    // modifiers, so compare subsequent modal input against that new baseline.
    let before_modal_keys = provider.rdp_keyboard_events_for(1).len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "x".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_close_confirm_open());
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    assert!(!h.ui.get_close_confirm_key_guard_active());
    assert_eq!(
        provider.rdp_keyboard_events_for(1).len(),
        before_modal_keys,
        "modal-owned RDP down/up events must never reach the destination"
    );
}

fn pane_section_gating_and_actionless_session_tab() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));

    // Single-pane native session tab: Split right, Split down, Split right with…,
    // Split down with…, Detach session, Broadcast input are present; Close pane
    // is absent until split.
    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Split pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Split right").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Split down").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Split right with\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Split down with\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Close pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Zoom pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Equalize panes").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Swap with next pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Detach session").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Stop broadcast").is_none());

    // Activating Broadcast input closes the menu and flips label to Stop broadcast.
    find_descendant_by_label(&menu, "Broadcast input").invoke_accessible_default_action();
    assert!(!h.ui.get_session_actions_open());
    assert!(h.ui.get_broadcast_active());

    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Stop broadcast").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_none());
    find_descendant_by_label(&menu, "Stop broadcast").invoke_accessible_default_action();
    assert!(!h.ui.get_broadcast_active());

    // After splitting (with only one tab), Close pane and Move pane to new tab
    // appear, while Move pane to tab… stays hidden until another target tab exists.
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Close pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Zoom pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Equalize panes").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Swap with next pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_none());

    // Adding a second tab reveals "Move pane to tab…" on the multi-pane tab.
    h.ui.invoke_new_tab();
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_some());

    // Capability gating: disabling pane-split-available / pane-move-available /
    // pane-detach-available removes those entries cleanly, while Broadcast input
    // stays present until pane-broadcast-available is disabled.
    h.ui.set_pane_split_available(false);
    h.ui.set_pane_move_available(false);
    h.ui.set_pane_detach_available(false);
    pump_ticks(1);
    assert!(find_descendant_by_label_opt(&menu, "Split pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Split right").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Split down").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Split right with\u{2026}").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Split down with\u{2026}").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Zoom pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Restore panes").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Equalize panes").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Swap with next pane").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Detach session").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Close pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_some());

    // WASM/browser gating: disabling pane-broadcast-available hides Broadcast
    // input / Stop broadcast and updates the menu's compact height calculation.
    h.ui.set_pane_broadcast_available(false);
    pump_ticks(1);
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Stop broadcast").is_none());
    assert!(find_descendant_by_label_opt(&menu, "Close pane").is_some());
    assert_compact_anchored_menu(&h.ui, &menu, "Close pane");

    // Re-enable split/move/detach/broadcast and verify menu still opens and stays compact
    // when neither terminal nor RDP actions are active on a session tab.
    h.ui.set_pane_split_available(true);
    h.ui.set_pane_move_available(true);
    h.ui.set_pane_detach_available(true);
    h.ui.set_pane_broadcast_available(true);
    h.ui.set_session_actions_terminal(false);
    h.ui.set_session_actions_rdp(false);
    h.ui.set_session_actions_open(true);
    pump_ticks(1);
    let menu = find_by_id(&h.ui, "AppWindow::session-actions-menu");
    assert!(find_descendant_by_label_opt(&menu, "Split right").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_some());
    assert_compact_anchored_menu(&h.ui, &menu, "Broadcast input");
}

fn compact_viewport_clamps_split_menu_without_overlapping_tab_strip() {
    // 1) Split Terminal tab + second target tab (all 18 actions visible):
    //    - At normal height (900x680), keeps exact natural height with no scrolling.
    //    - At compact 520x400, clamps below the 40px tab strip with y >= 40px,
    //      y + height <= 400px, and all actions still reachable inside the Flickable.
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    provider.publish_terminal_grid(0, terminal_snapshot());
    h.ui.invoke_new_tab(); // creates a target tab so "Move pane to tab…" is shown
    h.ui.invoke_request_tab_select(0);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);

    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Close pane").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_some());
    assert_compact_anchored_menu(&h.ui, &menu, "Broadcast input");

    h.ui.set_sidebar_collapsed(true);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    assert_clamped_anchored_menu(&h.ui, &menu, "Copy Selection", "Broadcast input");
    // Bottom actions inside the Flickable remain reachable and invocable after scrolling.
    find_descendant_by_label(&menu, "Broadcast input").invoke_accessible_default_action();
    assert!(!h.ui.get_session_actions_open());
    assert!(h.ui.get_broadcast_active());

    // 2) Split RDP tab + second target tab (19 actions visible, focused on RDP pane):
    //    - At 900x680, exact natural height (with pinned search bar) with no scrolling.
    //    - At 520x400, clamped cleanly below tab strip (y >= 40px, y + height <= 400px).
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-compact.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);
    // Split the RDP tab with a Local shell, then refocus RDP pane 0 (Tab 0 is the target tab).
    h.ui.invoke_split_pane_h();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0);
    pump_ticks(1);
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);

    let menu = open_menu(&h.ui);
    assert!(find_descendant_by_label_opt(&menu, "Send Ctrl+Alt+Delete").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to new tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Move pane to tab\u{2026}").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Broadcast input").is_some());
    assert_compact_anchored_menu(&h.ui, &menu, "Broadcast input");

    h.ui.set_sidebar_collapsed(true);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(1);
    assert_clamped_anchored_menu(&h.ui, &menu, "Send Ctrl+Alt+Delete", "Broadcast input");
    find_descendant_by_label(&menu, "Broadcast input").invoke_accessible_default_action();
    assert!(!h.ui.get_session_actions_open());
    assert!(h.ui.get_broadcast_active());
}

fn assert_menu_anchored_in_viewport(
    ui: &cm_ui::AppWindow,
    menu: &ElementHandle,
) -> (
    slint::LogicalPosition,
    slint::LogicalSize,
    slint::LogicalSize,
) {
    let trigger = find_by_id(ui, "AppWindow::session-actions-btn");
    let viewport = ui.root_element().size();
    let menu_position = menu.absolute_position();
    let menu_size = menu.size();
    let trigger_position = trigger.absolute_position();
    let trigger_size = trigger.size();

    let menu_right = menu_position.x + menu_size.width;
    let menu_bottom = menu_position.y + menu_size.height;
    let trigger_right = trigger_position.x + trigger_size.width;
    let trigger_bottom = trigger_position.y + trigger_size.height;

    assert!(
        menu_position.x >= -0.5
            && menu_position.y >= 40.0 - 0.5
            && menu_right <= viewport.width + 0.5
            && menu_bottom <= viewport.height + 0.5,
        "session menu must stay below the 40px tab strip and inside the viewport: \
         menu=({menu_position:?}, {menu_size:?}), viewport={viewport:?}"
    );
    assert!(
        menu_size.width <= 270.5 && menu_size.width <= viewport.width - 23.5,
        "session menu width must be bounded at normal and narrow sizes: menu={menu_size:?}, \
         viewport={viewport:?}"
    );
    assert!(
        menu_position.y >= trigger_bottom - 0.5
            && menu_position.y - trigger_bottom <= 12.5
            && trigger_right >= menu_position.x - 1.5
            // Slint backends can round the independently positioned trigger
            // and popover to adjacent logical pixels. A one-pixel seam still
            // reads as anchored and must not make this cross-platform test
            // backend-dependent.
            && trigger_position.x <= menu_right + 1.5,
        "session menu must stay anchored below the ellipsis: trigger=({trigger_position:?}, \
         {trigger_size:?}), menu=({menu_position:?}, {menu_size:?})"
    );
    (menu_position, menu_size, viewport)
}

fn assert_compact_anchored_menu(
    ui: &cm_ui::AppWindow,
    menu: &ElementHandle,
    last_action_label: &str,
) {
    let (menu_position, menu_size, _viewport) = assert_menu_anchored_in_viewport(ui, menu);
    let last_action = find_descendant_by_label(menu, last_action_label);
    let last_action_position = last_action.absolute_position();
    let last_action_size = last_action.size();

    let menu_bottom = menu_position.y + menu_size.height;
    let last_action_bottom = last_action_position.y + last_action_size.height;
    let bottom_padding = menu_bottom - last_action_bottom;

    assert!(
        (bottom_padding - 8.0).abs() <= 0.5,
        "session menu must end at the final visible row plus its 8px token padding; \
         tail={bottom_padding}, menu_bottom={menu_bottom}, last_action_bottom={last_action_bottom}"
    );
}

fn assert_clamped_anchored_menu(
    ui: &cm_ui::AppWindow,
    menu: &ElementHandle,
    first_action_label: &str,
    last_action_label: &str,
) {
    let (menu_position, menu_size, viewport) = assert_menu_anchored_in_viewport(ui, menu);
    let expected_max_height = (viewport.height - (40.0 + 4.0) - 12.0).max(120.0);
    let menu_bottom = menu_position.y + menu_size.height;

    assert!(
        menu_position.y >= 40.0,
        "clamped menu must never overlap the 40px tab strip: y={}",
        menu_position.y
    );
    assert!(
        menu_bottom <= viewport.height - 11.5,
        "clamped menu must preserve bottom margin inside viewport: menu_bottom={menu_bottom}, \
         viewport={viewport:?}"
    );
    assert!(
        (menu_size.height - expected_max_height).abs() <= 0.5,
        "overflowing menu must clamp to available viewport height: got {}, expected {expected_max_height}",
        menu_size.height
    );
    let first_action = find_descendant_by_label(menu, first_action_label);
    assert!(
        first_action.absolute_position().y >= menu_position.y - 0.5,
        "top action must sit inside the clamped menu bounds"
    );

    // Scroll the Flickable down to the bottom and verify the final action
    // scrolls cleanly into the clipped menu bounds without shifting the menu.
    let center = LogicalPosition::new(
        menu_position.x + menu_size.width / 2.0,
        menu_position.y + menu_size.height / 2.0,
    );
    ui.window().dispatch_event(WindowEvent::PointerScrolled {
        position: center,
        delta_x: 0.0,
        delta_y: -300.0,
    });
    pump_ticks(1);

    let last_action = find_descendant_by_label(menu, last_action_label);
    let last_pos = last_action.absolute_position();
    let last_bottom = last_pos.y + last_action.size().height;
    assert!(
        last_pos.y >= menu_position.y - 0.5 && last_bottom <= menu_bottom + 0.5,
        "scrolled final action must be reachable inside clamped menu bounds: \
         last=({last_pos:?}, bottom={last_bottom}), menu_y=[{}, {menu_bottom}]",
        menu_position.y
    );
}

fn key_events(events: &[RdpInputEvent]) -> Vec<(bool, u8, bool)> {
    events
        .iter()
        .filter_map(|event| match event {
            RdpInputEvent::KeyDown { scancode, extended } => Some((true, *scancode, *extended)),
            RdpInputEvent::KeyUp { scancode, extended } => Some((false, *scancode, *extended)),
            _ => None,
        })
        .collect()
}

fn palette_has(ui: &cm_ui::AppWindow, label: &str) -> bool {
    let actions = ui.get_palette_actions();
    (0..actions.row_count()).any(|idx| {
        actions
            .row_data(idx)
            .is_some_and(|action| action.label.as_str() == label)
    })
}

fn dispatch_key_pair(ui: &cm_ui::AppWindow, key: impl Into<slint::SharedString>) {
    let text = key.into();
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text });
}

fn dispatch_text(ui: &cm_ui::AppWindow, text: &str) {
    for ch in text.chars() {
        dispatch_key_pair(ui, ch.to_string());
    }
}

fn searchable_session_actions_filter_focus_and_rdp_safety() {
    // ── Terminal: focus, filter, Enter, empty-state no-op, Find focus restore, scrim ──
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    provider.publish_terminal_grid(0, terminal_snapshot());
    pump_ticks(1);

    let term_keys_before = provider.terminal_key_input_count();
    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(
        h.ui.get_editable_focus_active(),
        "opening SessionActionsMenu must focus its search LineEdit and activate EditableFocus"
    );

    dispatch_text(&h.ui, "split right");
    pump_ticks(1);
    assert_eq!(
        provider.terminal_key_input_count(),
        term_keys_before,
        "typing in SessionActionsMenu search must never leak keys to TerminalSurface"
    );
    assert_eq!(h.ui.get_session_actions_query().as_str(), "split right");
    let entries = h.ui.get_session_actions_entries();
    assert_eq!(entries.row_count(), 2);
    assert_eq!(entries.row_data(0).unwrap().label.as_str(), "Split right");
    assert_eq!(
        entries.row_data(1).unwrap().label.as_str(),
        "Split right with\u{2026}"
    );
    assert_eq!(h.ui.get_session_actions_selected(), 0);
    assert!(!h.ui.get_session_actions_has_divider());

    // Enter triggers the highlighted filtered action ("Split right") and closes cleanly.
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    assert!(!h.ui.get_editable_focus_active());
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);

    // Reopening clears the previous query and restores all visible actions.
    let menu = open_menu(&h.ui);
    pump_ticks(1);
    assert_eq!(h.ui.get_session_actions_query().as_str(), "");
    assert_eq!(h.ui.get_session_actions_selected(), 0);
    assert!(h.ui.get_session_actions_entries().row_count() >= 10);

    // Filtering to 0 matches displays "No matching actions" and Enter is a safe no-op.
    dispatch_text(&h.ui, "zzz-no-match");
    pump_ticks(1);
    assert_eq!(h.ui.get_session_actions_entries().row_count(), 0);
    assert!(find_descendant_by_label_opt(&menu, "No matching actions").is_some());
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(1);
    assert!(
        h.ui.get_session_actions_open(),
        "Enter with 0 matches must be a safe no-op"
    );

    // Escape closes and restores focus to the active TerminalSurface.
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    assert!(!h.ui.get_editable_focus_active());
    let before_post_esc = provider.terminal_key_input_count();
    dispatch_text(&h.ui, "x");
    assert_eq!(
        provider.terminal_key_input_count(),
        before_post_esc + 1,
        "Escape close must restore TerminalSurface focus"
    );

    // With SearchOverlay (Find) open, closing SessionActionsMenu via Escape keeps
    // TerminalSurface focused so typed keys continue feeding terminal-search-query.
    h.ui.invoke_session_find();
    pump_ticks(1);
    assert!(h.ui.get_terminal_search_open());
    dispatch_text(&h.ui, "ab");
    assert_eq!(h.ui.get_terminal_search_query().as_str(), "ab");
    let _menu = open_menu(&h.ui);
    pump_ticks(1);
    dispatch_text(&h.ui, "copy");
    pump_ticks(1);
    assert_eq!(h.ui.get_terminal_search_query().as_str(), "ab");
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    dispatch_text(&h.ui, "c");
    assert_eq!(
        h.ui.get_terminal_search_query().as_str(),
        "abc",
        "Escape close while Find is open must restore TerminalSurface focus for SearchOverlay"
    );

    // Scrim click dismisses and clears EditableFocus cleanly.
    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(h.ui.get_editable_focus_active());
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: LogicalPosition::new(20.0, 200.0),
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: LogicalPosition::new(20.0, 200.0),
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    assert!(!h.ui.get_editable_focus_active());

    // ── RDP: typing "alt" leaks 0 keys; Down+Enter sends Alt+Tab without Return KeyUp leak ──
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-filter.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    assert_eq!(provider.rdp_connect_count(), 1);
    find_by_id(&h.ui, "RdpSurface::rdp-ta").mock_single_click(PointerEventButton::Left);

    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(h.ui.get_editable_focus_active());
    let rdp_before = provider.rdp_keyboard_events_for(1).len();
    dispatch_text(&h.ui, "alt");
    pump_ticks(1);
    assert_eq!(
        provider.rdp_keyboard_events_for(1).len(),
        rdp_before,
        "typing 'alt' in SessionActionsMenu search must send 0 RDP key PDUs"
    );
    let entries = h.ui.get_session_actions_entries();
    assert_eq!(entries.row_count(), 2);
    assert_eq!(
        entries.row_data(0).unwrap().label.as_str(),
        "Send Ctrl+Alt+Delete"
    );
    assert_eq!(entries.row_data(1).unwrap().label.as_str(), "Send Alt+Tab");
    assert!(!h.ui.get_session_actions_has_divider());

    dispatch_key_pair(&h.ui, Key::DownArrow);
    assert_eq!(h.ui.get_session_actions_selected(), 1);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    assert!(!h.ui.get_editable_focus_active());
    assert_eq!(
        key_events(&provider.rdp_keyboard_events_for(1)[rdp_before..]),
        vec![
            (true, 0x38, false),
            (true, 0x0f, false),
            (false, 0x0f, false),
            (false, 0x38, false),
        ],
        "Down+Enter on 'alt' must dispatch Alt+Tab with zero leaked Return KeyUp"
    );

    // Escape down+up closing SessionActionsMenu over RDP leaks 0 PDUs,
    // and the following normal Escape forwards KeyDown+KeyUp cleanly.
    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    let before_esc = provider.rdp_keyboard_events_for(1).len();
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(2);
    assert!(!h.ui.get_session_actions_open());
    assert_eq!(
        provider.rdp_keyboard_events_for(1).len(),
        before_esc,
        "Escape down+up closing SessionActionsMenu must send 0 RDP key PDUs"
    );
    dispatch_key_pair(&h.ui, Key::Escape);
    assert_eq!(
        key_events(&provider.rdp_keyboard_events_for(1)[before_esc..]),
        vec![(true, 0x01, false), (false, 0x01, false)],
        "normal Escape after close must forward KeyDown+KeyUp to RDP"
    );
}

fn session_actions_review_regressions() {
    // 1. Direct set_session_actions_open(false) releases EditableFocus cleanly.
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    provider.publish_terminal_grid(0, terminal_snapshot());
    pump_ticks(1);

    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(h.ui.get_editable_focus_active());
    h.ui.set_session_actions_open(false);
    pump_ticks(1);
    assert!(
        !h.ui.get_editable_focus_active(),
        "direct set_session_actions_open(false) must release EditableFocus"
    );

    // 2. CloseRequested while SessionActionsMenu has search focus dismisses the
    //    menu cleanly, ignores open-session-actions while modal is open, and
    //    routes Enter to CloseConfirmationDialog's safe Cancel button.
    let _menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(h.ui.get_session_actions_open());
    assert!(h.ui.get_editable_focus_active());
    h.ui.window().dispatch_event(WindowEvent::CloseRequested);
    pump_ticks(2);
    assert!(
        !h.ui.get_session_actions_open(),
        "blocking modal must dismiss SessionActionsMenu"
    );
    assert!(h.ui.get_close_confirm_open());
    assert!(!h.ui.get_editable_focus_active());

    h.ui.invoke_open_session_actions();
    pump_ticks(1);
    assert!(
        !h.ui.get_session_actions_open(),
        "open_session_actions must be ignored while blocking modal is open"
    );

    assert_eq!(h.ui.get_close_confirm_focus_index(), 1);
    dispatch_key_pair(&h.ui, Key::Return);
    pump_ticks(2);
    assert!(
        !h.ui.get_close_confirm_open(),
        "Return must activate Cancel on CloseConfirmationDialog"
    );

    // 3. Async pane exit while SessionActionsMenu is open resyncs terminal/rdp flags
    //    and refreshes visible entries from Terminal to the surviving RDP pane.
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 680.0));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-resync.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    assert_eq!(provider.rdp_connect_count(), 1);

    let term_status = std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_local(term_status.clone());
    h.ui.invoke_split_pane_h();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell in pane 1
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 1);

    let menu = open_menu(&h.ui);
    pump_ticks(2);
    assert!(h.ui.get_session_actions_terminal());
    assert!(!h.ui.get_session_actions_rdp());
    assert!(find_descendant_by_label_opt(&menu, "Copy Visible Screen").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Send Alt+Tab").is_none());

    *term_status.lock().unwrap() = cm_core::SessionStatus::Exited(cm_core::ExitStatus {
        success: true,
        code: 0,
    });
    pump_ticks(3);
    assert!(h.ui.get_session_actions_open());
    assert!(
        !h.ui.get_session_actions_terminal() && h.ui.get_session_actions_rdp(),
        "async exit of focused Terminal pane must resync SessionActionsMenu to surviving RDP pane"
    );
    assert!(find_descendant_by_label_opt(&menu, "Send Alt+Tab").is_some());
    assert!(find_descendant_by_label_opt(&menu, "Copy Visible Screen").is_none());
}
