//! Split panes: H/V split growing `pane-count`, focus move between panes
//! (`active-pane`), and the broadcast toggle + targeting menu.
//! Covers split-pane focus and routing behavior.
//!
//! Every action below drives the real callback the keyboard shortcuts
//! (`Ctrl+Shift+\|-|B`, MCP/real-binary territory -- `dispatch_key_event`) and
//! the palette action ultimately call: `ui.invoke_split_pane_h()` /
//! `invoke_split_pane_v()` / `invoke_toggle_broadcast()` /
//! `invoke_pane_focused(idx)` are the exact `on_*` callbacks wired in
//! `controller/panes.rs::wire_panes`. This is the same "drive the semantic
//! action directly" pattern `suite_dialogs.rs` uses for
//! `invoke_quick_connect()`/`invoke_new_connection()` -- the keyboard-dispatch
//! *path* to these callbacks is a separate, real-input concern out of an
//! in-process element suite's reach (MCP's `dispatch_key_event` layer).

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::ElementRoot;
use slint::{ComponentHandle, Model};
use support::{
    find_by_id, find_by_id_opt, find_descendant_by_label, find_singleton, harness, harness_with,
    nth_by_id, pump_ticks, pump_until,
};

#[test]
fn panes_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    split_h_then_v_grows_pane_count();
    focus_move_updates_active_pane();
    broadcast_toggle_and_target_menu();
    broadcast_bar_and_badge_split_icon_and_label_elements();
    all_three_broadcast_toggle_paths_refresh_target_label();
    connect_in_split_is_refused_when_agent_mode_lacks_execute_scope();
    telnet_connect_in_split_dispatches_and_marks_insecure();
    promoted_telnet_split_keeps_identity_origin_and_reconnect_dispatch();
    asynchronous_telnet_split_failure_is_visible_before_collapse();
    pane_disconnect_closes_the_targeted_pane_and_collapses_the_split();
    pane_cells_carry_title_and_kind_across_split_and_promotion();
    pane_header_actions_focuses_pane_and_menu_close_pane_removes_it();
    clicking_chrome_body_on_already_active_pane_reclaims_keyboard_focus();
    inactive_pane_scrim_follows_terminal_dark_independently_of_shell_theme();
    split_of_saved_ssh_and_telnet_opens_same_connection_and_preserves_metadata();
    split_from_rdp_quick_connect_and_deleted_profile_opens_picker();
    split_picker_selection_opens_with_requested_layout_right_vs_down();
    execute_gate_refuses_default_remote_split_and_picker_selection();
    quick_connect_pane_reconnect_info_is_gone_after_detach();
    pane_resized_updates_only_subpane_and_preserves_global_session_area();
    closing_pane_zero_while_pane_two_focused_preserves_focus_and_selection();
    collapsing_two_pane_tab_restores_surviving_pane_to_full_surface();
    closing_pane_remaps_broadcast_custom_target_and_picker_without_leaking_input();
    closing_pane_shifts_or_closes_terminal_search_cleanly();
    out_of_range_pane_disconnect_is_safe_noop();
    split_output_updates_in_place_without_rerendering_clean_panes_or_dropping_focus();
    hovered_unfocused_split_scroll_and_shift_page_up_target_right_pane();
    lazy_rdp_conversion_and_lazy_background_tab_resize();
    split_search_retarget_clear_and_advance_repaint_highlights_immediately();
    join_and_separate_tabs_by_menu_and_move_pane_picker();
    reattach_into_split_and_broadcast_disarm_on_move();
    moved_saved_and_quick_connect_panes_preserve_reconnect_and_drop_auth_on_close();
    mixed_rdp_and_terminal_join_separate_preserves_session_and_triggers_single_resize();
    background_join_closes_unrelated_active_search_and_clears_incumbent_selection();
    divider_drag_guide_single_commit_cancel_and_double_click_equalize();
    keyboard_resize_moves_right_divider_clamps_and_debounces_held_keys();
    zoom_restore_full_area_pill_resizes_and_hidden_siblings_skip_rasterization();
    zoom_auto_restores_on_broadcast_focus_dir_split_close_and_move();
    swap_panes_exchanges_rects_keeps_focus_and_settles_once();
    auto_close_exited_primary_shell_tab_syncs_pane_zoomed_and_split_surface();
    split_area_resize_updates_global_surface_and_hidden_siblings_on_unzoom();
    divider_escape_swallowed_resets_after_lost_escape_release();
    tab_dock_drag_splits_single_and_multi_pane_active_tabs_on_all_four_edges();
    tab_dock_eligibility_guards_hints_and_escape_cancel();
    pane_chrome_drag_center_swap_and_directional_resplit_preserves_sessions();
    mid_drag_tab_switch_close_and_zoom_cancel_cleanly_without_reentrancy();
    drop_zone_preview_aligns_pixel_for_pixel_across_single_multi_broadcast_and_zoomed();
    reorder_dock_return_escape_cancels_and_vertical_jitter_still_clicks();
    tree_to_session_drag_splits_all_four_edges_for_ssh_rdp_and_local_with_exact_preview();
    tree_to_session_drag_guards_home_max_panes_group_return_and_execute_gate();
    broadcast_marking_matches_target_sets_and_updates_in_place_preserving_focus();
    broadcast_marking_reevaluates_on_pane_close_and_keeps_focus_bar_distinct();
    broadcast_theme_tokens_distinct_and_wcag_readable_dark_and_light();
    broadcast_excludes_rdp_and_dead_panes_and_updates_status_in_place();
    broadcast_compact_split_header_preserves_title_and_unclipped_badge_at_520x400();
    broadcast_tab_transitions_refresh_label_dismiss_popup_and_clear_draft();
    split_pane_colours_sync_on_focus_live_edit_broadcast_compact_and_reattach();
    split_extent_floor_refuses_sliver_and_clamps_dividers();
    split_pane_auto_axis_balanced_grid_and_entry_points();
}

fn active_tab_pane_count(h: &cm_ui::TestHarness) -> i32 {
    let idx = h.ui.get_active_tab();
    h.ui.get_tabs()
        .row_data(idx as usize)
        .expect("active tab row")
        .pane_count
}

/// J6/W7: `Ctrl+Shift+\` (H-split) then `Ctrl+Shift+-` (V-split) must grow
/// `pane_count` 1 -> 2 -> 3, mirroring the Windows run's "three panes"
/// journey (W7) on the N-way pane tree.
fn split_h_then_v_grows_pane_count() {
    let (h, _repo, _provider) = harness();
    assert_eq!(active_tab_pane_count(&h), 1, "harness starts single-pane");

    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2, "H-split must grow to 2 panes");

    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3, "V-split must grow to 3 panes");
}

/// The per-pane disconnect affordance's real callback
/// (`ui.invoke_pane_disconnect(pane_id)` -- the exact `on_pane_disconnect`
/// `PaneSlot`'s corner icon button fires, see `panes::wire_pane_disconnect`)
/// closes exactly the targeted pane, not necessarily the FOCUSED one, and
/// collapses a 2-pane split back to a single surface. The real-pointer
/// gesture (hovering/clicking the corner icon on real hardware) is separately
/// verified
/// territory like Bug A; this proves the callback's own effect, the same
/// "drive the semantic action directly" pattern every other scenario in this
/// suite already uses.
fn pane_disconnect_closes_the_targeted_pane_and_collapses_the_split() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2, "seed: a 2-pane split");
    // `do_split` focuses the NEW pane (id 1) -- disconnect pane 0 instead,
    // proving this targets an explicit id, not just "whatever is focused".
    assert_eq!(h.ui.get_active_pane(), 1, "seed: pane 1 is focused, not 0");

    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);

    assert_eq!(
        active_tab_pane_count(&h),
        1,
        "disconnecting one pane of a 2-pane split must collapse it back to a single surface"
    );
}

/// J6: `Ctrl+Shift+Left/Right` moves focus between panes -- driven here via
/// the real `pane-focused(int)` callback each `PaneSlot`'s click handler
/// invokes (`app.slint:733/747`), asserted against `active-pane`.
fn focus_move_updates_active_pane() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    // `do_split` focuses the newly-created pane (id 1), not the original
    // primary pane -- confirmed against the real callback below rather than
    // assumed.
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "splitting must focus the new pane"
    );

    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "focusing pane 0 must move focus back"
    );

    h.ui.invoke_pane_focused(1);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "focusing pane 1 must update active-pane"
    );
}

/// J6/W7: broadcast-armed shows the docked bar + status pill, and the
/// targeting menu ("Broadcast target...") lets a subset be selected --
/// asserted via the same `broadcast-target-label` the status pill/docked bar
/// both read (`app.slint:1643/1910`), never a separate ad hoc string.
fn broadcast_toggle_and_target_menu() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    assert!(!h.ui.get_broadcast_active(), "broadcast starts off");
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert!(h.ui.get_broadcast_active(), "toggle must arm broadcast");
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "all panes",
        "default target is every visible pane"
    );

    // Open the targeting menu (the docked bar's "Broadcast target..." pill,
    // element `bc-target-touch`) and select "Pane 2" only via its real
    // checkbox element (`broadcast-pane-checks` starts all-unchecked on open
    // -- `on_open_broadcast_target` clears the draft whenever the current
    // target isn't already `Custom`, see `controller/panes.rs`).
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open(), "targeting menu must open");

    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert!(
        !h.ui.get_broadcast_target_open(),
        "Apply must close the targeting menu"
    );
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 3 panes",
        "selecting exactly Pane 2 must produce an honest \"1 of 3 panes\" label"
    );
}

/// P14.2 Item 1: broadcast bar and status-bar badge expose separate icon
/// (`Theme.font-family-icons`) and readable text label elements, and no
/// `.slint` `Text` element mixes a private-use icon glyph with a text font.
fn broadcast_bar_and_badge_split_icon_and_label_elements() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);

    let bar_icon = find_by_id(&h.ui, "AppWindow::broadcast-bar-icon");
    let bar_label = find_by_id(&h.ui, "AppWindow::broadcast-bar-label");
    let target_chevron = find_by_id(&h.ui, "AppWindow::broadcast-target-chevron");
    assert_eq!(bar_icon.accessible_label().as_deref(), Some("\u{EAAD}"));
    assert_eq!(
        bar_label.accessible_label().as_deref(),
        Some("Broadcast on")
    );
    assert_eq!(
        target_chevron.accessible_label().as_deref(),
        Some("\u{EAB4}"),
        "broadcast bar target dropdown chevron must use bundled cod-chevron-down glyph"
    );

    // P14.2 Item 2: broadcast bar dismiss button is vertically centered and
    // symmetrically padded relative to the left side.
    let bar = find_by_id(&h.ui, "AppWindow::broadcast-bar");
    let off_btn = find_by_id(&h.ui, "AppWindow::broadcast-off-btn");
    let bar_center_y = bar.absolute_position().y + bar.size().height / 2.0;
    let btn_center_y = off_btn.absolute_position().y + off_btn.size().height / 2.0;
    assert!(
        (bar_center_y - btn_center_y).abs() <= 1.0,
        "Turn off broadcast button must be vertically centered in broadcast bar \
         (bar_center_y={bar_center_y}, btn_center_y={btn_center_y})"
    );
    let left_pad = bar_icon.absolute_position().x - bar.absolute_position().x;
    let right_pad = (bar.absolute_position().x + bar.size().width)
        - (off_btn.absolute_position().x + off_btn.size().width);
    assert!(
        (left_pad - right_pad).abs() <= 1.0,
        "broadcast bar right padding ({right_pad}) must match left padding ({left_pad})"
    );

    let badge_icon = find_by_id(&h.ui, "AppWindow::broadcast-badge-icon");
    let badge_label = find_by_id(&h.ui, "AppWindow::broadcast-badge-label");
    assert_eq!(badge_icon.accessible_label().as_deref(), Some("\u{EAAD}"));
    assert_eq!(
        badge_label.accessible_label().as_deref(),
        Some("BC · all panes")
    );

    // Source-level guards across all `.slint` files:
    // 1. Every `Text` block carrying a PUA codepoint literal (`\u{E...}` /
    //    `\u{F0...}`) must bind `Theme.font-family-icons`.
    // 2. No `.slint` source code may contain Windows-missing small geometric
    //    triangle/chevron glyphs (`U+25B4`, `U+25B6`, `U+25B8`, `U+25BC`,
    //    `U+25BE`, `U+25C0`, `U+25C2`) that render as tofu on Windows 11
    //    `Segoe UI` — use bundled `Theme.font-family-icons` chevrons instead.
    // 3. `broadcast-target-chevron` specifically binds `Theme.font-family-icons`
    //    and `"\u{EAB4}"`.
    const FORBIDDEN_GEOMETRIC_TRIANGLES: &[(char, &str)] = &[
        ('\u{25B4}', "25b4"),
        ('\u{25B6}', "25b6"),
        ('\u{25B8}', "25b8"),
        ('\u{25BC}', "25bc"),
        ('\u{25BE}', "25be"),
        ('\u{25C0}', "25c0"),
        ('\u{25C2}', "25c2"),
    ];
    let ui_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut slint_files = vec![
        ui_dir.join("app.slint"),
        ui_dir.join("components.slint"),
        ui_dir.join("theme.slint"),
    ];
    for entry in std::fs::read_dir(ui_dir.join("screens")).expect("read ui/screens") {
        let path = entry.expect("screen dir entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("slint") {
            slint_files.push(path);
        }
    }
    let mut saw_broadcast_target_chevron = false;
    for path in slint_files {
        let src = std::fs::read_to_string(&path).expect("read slint file");
        for (line_no, raw_line) in src.lines().enumerate() {
            let code = raw_line.split("//").next().unwrap_or("");
            let code_lower = code.to_ascii_lowercase();
            for &(ch, hex) in FORBIDDEN_GEOMETRIC_TRIANGLES {
                let escape = format!("\\u{{{hex}}}");
                assert!(
                    !code.contains(ch) && !code_lower.contains(&escape),
                    "{}:{} uses Windows-missing geometric triangle glyph U+{} — replace with Theme.font-family-icons:\n{}",
                    path.display(),
                    line_no + 1,
                    hex.to_ascii_uppercase(),
                    raw_line.trim()
                );
            }
        }
        let bytes = src.as_bytes();
        let mut idx = 0usize;
        while let Some(rel) = src[idx..].find("Text {") {
            let start = idx + rel;
            let mut depth = 0usize;
            let mut end = start;
            for (offset, &b) in bytes[start..].iter().enumerate() {
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        end = start + offset + 1;
                        break;
                    }
                }
            }
            let block = &src[start..end];
            if src[..start]
                .trim_end()
                .ends_with("broadcast-target-chevron :=")
            {
                saw_broadcast_target_chevron = true;
                assert!(
                    block.contains("Theme.font-family-icons") && block.contains("\\u{EAB4}"),
                    "broadcast-target-chevron must use Theme.font-family-icons with \\u{{EAB4}}:\n{block}"
                );
            }
            let has_pua = block.contains("\\u{E")
                || block.contains("\\u{e")
                || block.contains("\\u{F0")
                || block.contains("\\u{f0");
            if has_pua {
                assert!(
                    block.contains("Theme.font-family-icons"),
                    "Text block in {} contains a private-use glyph without Theme.font-family-icons:\n{block}",
                    path.display()
                );
            }
            idx = end.max(start + 6);
        }
    }
    assert!(
        saw_broadcast_target_chevron,
        "expected to audit broadcast-target-chevron in app.slint"
    );
}

/// P14.2 Item 3: callback (`invoke_toggle_broadcast`), keyboard shortcut
/// (`Ctrl+Shift+B`), and command palette ("Toggle broadcast") all route
/// through one toggle handler and refresh `broadcast-target-label`.
fn all_three_broadcast_toggle_paths_refresh_target_label() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(1);

    // Seed a non-default custom target ("1 of 3 panes").
    h.ui.invoke_toggle_broadcast();
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "1 of 3 panes");

    // 1. Direct toggle callback.
    h.ui.invoke_toggle_broadcast();
    assert!(!h.ui.get_broadcast_active());
    h.ui.set_broadcast_target_label("stale-callback".into());
    h.ui.invoke_toggle_broadcast();
    assert!(h.ui.get_broadcast_active());
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 3 panes",
        "toggle-broadcast callback must refresh broadcast-target-label"
    );

    // 2. Ctrl+Shift+B through the key-input path (MOD_CTRL=1 | MOD_SHIFT=4).
    h.ui.invoke_key_input("b".into(), 0, 1 | 4);
    assert!(!h.ui.get_broadcast_active());
    h.ui.set_broadcast_target_label("stale-shortcut".into());
    h.ui.invoke_key_input("B".into(), 0, 1 | 4);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 3 panes",
        "Ctrl+Shift+B must refresh broadcast-target-label"
    );

    // 3. Command palette "Toggle broadcast".
    h.ui.invoke_toggle_broadcast();
    assert!(!h.ui.get_broadcast_active());
    h.ui.set_broadcast_target_label("stale-palette".into());
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("toggle broadcast");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(
        &palette,
        "Toggle broadcast — Fan input to the current broadcast target",
    )
    .invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 3 panes",
        "palette Toggle broadcast must refresh broadcast-target-label"
    );
}

/// "Connect in split" establishes a live
/// session with stored credentials exactly like a fresh launch, so it's an
/// execute-scope action too -- gated identically to Reconnect (see
/// `suite_overlays.rs`'s sibling test, which has the fuller comment on why
/// `support::harness_with_agent_mode`/`agent_mode_fixture` exist, and on why
/// the fixture starts with no interaction in flight and the shared counter
/// is only flipped to 1 right before the gated action). Seeds one SSH
/// connection via the real New-connection -> Save journey with
/// `auth_method: Agent` so `resolve_ssh_auth` succeeds without needing any
/// stored credential (keeps this scenario about the gate only, not
/// credential resolution), then drives the exact callback the tree's
/// "Connect in split" context-menu item calls
/// (`on_connect_in_split_row` -- `controller::tree_ctl::wire_connect_in_split_row`).
fn connect_in_split_is_refused_when_agent_mode_lacks_execute_scope() {
    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count = agent_mode.mcp_interaction_count.clone();
    let (h, repo, provider) = support::harness_with_agent_mode(true, Some(agent_mode));

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Split Target".into();
        form.host = "mock-split-host".into();
        form.auth_method = 2; // Agent -- no stored credential needed to resolve.
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    let saved = repo.list_connections().expect("list_connections");
    let conn_id = saved
        .iter()
        .find(|c| c.name == "Split Target")
        .expect("connection was saved")
        .id
        .get();

    let pane_count_before = active_tab_pane_count(&h);
    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "seed: no connect attempt yet"
    );

    // Simulate the agent's write-tool call landing on "Connect in split":
    // the proxy would have incremented this right before forwarding the
    // click that triggers `on_connect_in_split_row`.
    interaction_count.store(1, std::sync::atomic::Ordering::SeqCst);
    h.ui.invoke_connect_in_split_row(conn_id.to_string().into());
    pump_ticks(1);

    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "a blocked connect-in-split must never dial the provider"
    );
    assert_eq!(
        active_tab_pane_count(&h),
        pane_count_before,
        "a blocked connect-in-split must never commit a new pane"
    );

    let toasts = h.ui.get_toasts();
    assert_eq!(
        toasts.row_count(),
        1,
        "the refusal must surface as a toast -- there is no per-pane error overlay"
    );
    assert!(
        toasts
            .row_data(0)
            .expect("toast row")
            .message
            .contains("execute scope not granted"),
        "the toast must surface the gate's own reason, got {:?}",
        toasts.row_data(0).map(|t| t.message)
    );
}

fn telnet_connect_in_split_dispatches_and_marks_insecure() {
    let (h, repo, provider) = harness();
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Telnet Split".into();
    form.kind = 2;
    form.host = "split-telnet".into();
    form.port = "23".into();
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();
    let conn_id = repo
        .list_connections()
        .expect("list connections")
        .into_iter()
        .find(|c| c.name == "Telnet Split")
        .expect("saved Telnet connection")
        .id
        .get();

    h.ui.invoke_connect_in_split_row(conn_id.to_string().into());
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert!(
        h.ui.get_session_insecure(),
        "a Telnet pane must make the tab's insecure transport explicit"
    );

    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);
    assert!(
        !h.ui.get_session_insecure(),
        "closing the only Telnet pane must clear the tab-level warning"
    );
}

/// Adversarial split-promotion regression: a 3-pane tab with saved SSH primary,
/// saved Telnet pane 1, and saved SSH pane 2 carries distinct protocol,
/// security, identity, origin, selection, and reconnect metadata per pane.
/// Closing pane 0 promotes Telnet to pane 0 and shifts SSH Third to pane 1
/// while preserving all of those fields; closing the promoted Telnet pane next
/// promotes SSH Third with its own title, kind, origin, and SSH reconnect info.
fn promoted_telnet_split_keeps_identity_origin_and_reconnect_dispatch() {
    let (h, repo, provider) = harness();
    h.ui.invoke_surface_resized(1200.0, 800.0);
    pump_ticks(1);

    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "SSH Primary".into();
    ssh_form.host = "primary-ssh".into();
    ssh_form.username = "operator".into();
    ssh_form.auth_method = 2; // Agent: no stored secret is needed.
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();
    let ssh_row = repo
        .list_connections()
        .expect("list SSH connection")
        .iter()
        .position(|conn| conn.name == "SSH Primary")
        .expect("saved SSH row");
    h.ui.invoke_row_activated(ssh_row as i32);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(h.ui.get_connecting_kind().as_str(), "SSH");

    h.ui.invoke_new_connection("".into());
    let mut telnet_form = h.ui.get_profile_form();
    telnet_form.name = "Telnet Extra".into();
    telnet_form.kind = 2;
    telnet_form.host = "promoted-telnet".into();
    telnet_form.port = "2323".into();
    h.ui.set_profile_form(telnet_form);
    h.ui.invoke_profile_save();
    let telnet_id = repo
        .list_connections()
        .expect("list Telnet connection")
        .into_iter()
        .find(|conn| conn.name == "Telnet Extra")
        .expect("saved Telnet connection")
        .id
        .get();

    h.ui.invoke_new_connection("".into());
    let mut ssh_third_form = h.ui.get_profile_form();
    ssh_third_form.name = "SSH Third".into();
    ssh_third_form.host = "third-ssh".into();
    ssh_third_form.username = "ops".into();
    ssh_third_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_third_form);
    h.ui.invoke_profile_save();
    let ssh_third_id = repo
        .list_connections()
        .expect("list SSH Third connection")
        .into_iter()
        .find(|conn| conn.name == "SSH Third")
        .expect("saved SSH Third connection")
        .id
        .get();

    // Build a 3-pane tab: pane 0 = SSH Primary, pane 1 = Telnet Extra, pane 2 = SSH Third.
    h.ui.invoke_connect_in_split_row(telnet_id.to_string().into());
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);

    h.ui.invoke_connect_in_split_row(ssh_third_id.to_string().into());
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 2);
    assert_eq!(active_tab_pane_count(&h), 3);

    // Publish terminal grids to pane 1 (Telnet Extra, session index 2) and pane 2
    // (SSH Third, session index 3), focus pane 1, and drag-select text in it.
    let grid = cm_core::GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size: cm_core::TerminalSize { rows: 24, cols: 80 },
        cells: (0..24 * 80)
            .map(|_| cm_core::Cell {
                grapheme: "a".to_owned(),
                fg: cm_core::Color::Default,
                bg: cm_core::Color::Default,
                attrs: cm_core::CellAttrs::empty(),
                width: 1,
            })
            .collect(),
        cursor: cm_core::CursorState {
            row: 0,
            col: 0,
            visible: false,
            shape: cm_core::CursorShape::Block,
        },
        scrollback_len: 0,
        scroll_offset: 0,
        mouse_tracking: false,
    };
    provider.publish_terminal_grid(2, grid.clone());
    provider.publish_terminal_grid(3, grid);
    pump_ticks(1);

    h.ui.invoke_pane_focused(1);
    pump_ticks(1);
    let pane1_frame =
        h.ui.get_pane_cells()
            .row_data(1)
            .expect("pane 1 cell")
            .frame
            .size();
    let (p1_w, p1_h) = (pane1_frame.width as f32, pane1_frame.height as f32);
    h.ui.invoke_pointer(1, 1, p1_w * 0.15, p1_h * 0.15, 0, p1_w, p1_h);
    h.ui.invoke_pointer(1, 3, p1_w * 0.75, p1_h * 0.15, 0, p1_w, p1_h);
    h.ui.invoke_pointer(1, 2, p1_w * 0.75, p1_h * 0.15, 0, p1_w, p1_h);
    assert!(
        h.has_active_terminal_selection(),
        "seed: pane 1 must hold an active selection before pane 0 closes"
    );

    // Close pane 0 (SSH Primary): Telnet Extra becomes pane 0 and SSH Third becomes pane 1.
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    assert!(
        h.has_active_terminal_selection(),
        "promoted pane 0 must keep its selection state immediately across Vec::remove(0)"
    );
    pump_ticks(1);
    assert!(
        h.has_active_terminal_selection(),
        "promoted pane 0 must keep its selection state after subsequent ticks"
    );

    assert_eq!(active_tab_pane_count(&h), 2);
    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 2);
    let cell0 = cells.row_data(0).expect("remaining pane 0 cell");
    let cell1 = cells.row_data(1).expect("remaining pane 1 cell");
    assert_eq!(cell0.title.as_str(), "Telnet Extra");
    assert_eq!(cell0.kind.as_str(), "TELNET");
    assert_eq!(cell1.title.as_str(), "SSH Third");
    assert_eq!(cell1.kind.as_str(), "SSH");
    assert_eq!(h.ui.get_connecting_kind().as_str(), "TELNET");
    assert_eq!(h.ui.get_session_identity().as_str(), "Telnet Extra");
    assert!(h.ui.get_session_insecure());
    let active = h.ui.get_active_tab();
    assert_eq!(
        h.ui.get_tabs()
            .row_data(active as usize)
            .expect("promoted tab row")
            .title
            .as_str(),
        "Telnet Extra"
    );

    // Promoted pane 0 keeps its saved origin ("Edit…" opens Telnet Extra's profile).
    h.ui.invoke_edit_failed_profile();
    assert!(h.ui.get_profile_editor_open());
    assert_eq!(h.ui.get_profile_form().name.as_str(), "Telnet Extra");
    h.ui.invoke_profile_editor_cancelled();

    // Promoted pane 0 reconnect dispatches Telnet, not stale primary SSH.
    h.ui.invoke_tab_reconnect(active);
    pump_ticks(1);
    assert_eq!(
        provider.telnet_connect_count(),
        2,
        "promoted pane reconnect must dispatch Telnet"
    );
    assert_eq!(
        provider.ssh_connect_count(),
        2,
        "stale primary SSH reconnect metadata must be gone"
    );
    assert_eq!(h.ui.get_connecting_kind().as_str(), "TELNET");
    assert!(h.ui.get_session_insecure());

    // Now close pane 0 (Telnet Extra) as well: SSH Third promotes to pane 0,
    // collapsing the tab to 1 pane while keeping its own title, kind, origin,
    // and SSH reconnect metadata.
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);

    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(h.ui.get_connecting_kind().as_str(), "SSH");
    assert_eq!(h.ui.get_session_identity().as_str(), "SSH Third");
    assert!(!h.ui.get_session_insecure());
    assert_eq!(
        h.ui.get_tabs()
            .row_data(active as usize)
            .expect("second promoted tab row")
            .title
            .as_str(),
        "SSH Third"
    );
    h.ui.invoke_edit_failed_profile();
    assert!(h.ui.get_profile_editor_open());
    assert_eq!(h.ui.get_profile_form().name.as_str(), "SSH Third");
    h.ui.invoke_profile_editor_cancelled();

    h.ui.invoke_tab_reconnect(active);
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        3,
        "second surviving pane must retain its SSH reconnect info"
    );
    assert_eq!(provider.telnet_connect_count(), 2);
}

/// An asynchronously failed extra pane is collapsed by the tick loop, but
/// its failure reason must remain visible through a toast.
fn asynchronous_telnet_split_failure_is_visible_before_collapse() {
    let (h, repo, provider) = harness();
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Failing Telnet Split".into();
    form.kind = 2;
    form.host = "failing-telnet".into();
    form.port = "23".into();
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();
    let conn_id = repo
        .list_connections()
        .expect("list connections")
        .into_iter()
        .find(|conn| conn.name == "Failing Telnet Split")
        .expect("saved Telnet connection")
        .id
        .get();

    let status = std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connecting));
    provider.script_next_remote(status.clone());
    h.ui.invoke_connect_in_split_row(conn_id.to_string().into());
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);

    *status.lock().expect("status cell poisoned") =
        cm_core::SessionStatus::Failed("split negotiation rejected".into());
    assert!(
        pump_until(50, || active_tab_pane_count(&h) == 1),
        "failed split pane must auto-collapse"
    );
    let toasts = h.ui.get_toasts();
    assert!(
        (0..toasts.row_count()).any(|idx| {
            toasts
                .row_data(idx)
                .is_some_and(|toast| toast.message.contains("split negotiation rejected"))
        }),
        "the asynchronous failure reason must remain visible after collapse"
    );
}

fn pane_cells_carry_title_and_kind_across_split_and_promotion() {
    let (h, repo, _provider) = harness();

    // Launch a saved SSH profile as pane 0.
    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "Edge SSH".into();
    ssh_form.host = "edge-ssh.example".into();
    ssh_form.username = "ops".into();
    ssh_form.auth_method = 2;
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();
    let ssh_row = repo
        .list_connections()
        .expect("list connections")
        .iter()
        .position(|c| c.name == "Edge SSH")
        .expect("Edge SSH row");
    h.ui.invoke_row_activated(ssh_row as i32);
    pump_ticks(1);

    // Split in a saved Telnet profile as pane 1, then a local split as pane 2.
    h.ui.invoke_new_connection("".into());
    let mut telnet_form = h.ui.get_profile_form();
    telnet_form.name = "Console Telnet".into();
    telnet_form.kind = 2;
    telnet_form.host = "console-telnet.example".into();
    telnet_form.port = "23".into();
    h.ui.set_profile_form(telnet_form);
    h.ui.invoke_profile_save();
    let telnet_id = repo
        .list_connections()
        .expect("list connections")
        .into_iter()
        .find(|c| c.name == "Console Telnet")
        .expect("Console Telnet")
        .id
        .get();

    h.ui.invoke_connect_in_split_row(telnet_id.to_string().into());
    h.ui.invoke_split_pane_v_with();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(1);

    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 3);
    let cell_by_pane = |pane_id: i32| {
        (0..cells.row_count())
            .filter_map(|i| cells.row_data(i))
            .find(|c| c.pane == pane_id)
            .unwrap_or_else(|| panic!("missing pane {pane_id}"))
    };
    assert_eq!(cell_by_pane(0).title.as_str(), "Edge SSH");
    assert_eq!(cell_by_pane(0).kind.as_str(), "SSH");
    assert_eq!(cell_by_pane(1).title.as_str(), "Console Telnet");
    assert_eq!(cell_by_pane(1).kind.as_str(), "TELNET");
    assert_eq!(cell_by_pane(2).title.as_str(), "Local shell");
    assert_eq!(cell_by_pane(2).kind.as_str(), "LOCAL");

    // Close pane 0: pane 1 ("Console Telnet") promotes to pane 0, pane 2 shifts to pane 1.
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);

    let cells_after = h.ui.get_pane_cells();
    assert_eq!(cells_after.row_count(), 2);
    let after_by_pane = |pane_id: i32| {
        (0..cells_after.row_count())
            .filter_map(|i| cells_after.row_data(i))
            .find(|c| c.pane == pane_id)
            .unwrap_or_else(|| panic!("missing promoted pane {pane_id}"))
    };
    assert_eq!(after_by_pane(0).title.as_str(), "Console Telnet");
    assert_eq!(after_by_pane(0).kind.as_str(), "TELNET");
    assert_eq!(after_by_pane(1).title.as_str(), "Local shell");
    assert_eq!(after_by_pane(1).kind.as_str(), "LOCAL");
}

fn pane_header_actions_focuses_pane_and_menu_close_pane_removes_it() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_pane(), 1, "split focuses new pane 1");

    // Focus pane 0 so its hover/focus-revealed "…" button is mounted, then focus
    // pane 1 while checking pane 1's "…" button, and test focusing via header "…".
    // Move pointer onto pane 0's chrome body while pane 1 is focused so pane 0's
    // "…" reveals even when unfocused, then invoke it: it must focus pane 0 first
    // and open SessionActionsMenu.
    let panes: Vec<_> =
        i_slint_backend_testing::ElementHandle::find_by_element_type_name(&h.ui, "PaneSlot")
            .collect();
    assert_eq!(panes.len(), 2);
    let pane0_chrome = panes[0]
        .query_descendants()
        .match_id("PaneSlot::chrome-body")
        .find_first()
        .expect("pane 0 chrome-body");
    let pos = pane0_chrome.absolute_position();
    let size = pane0_chrome.size();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(
                pos.x + size.width / 2.0,
                pos.y + size.height / 2.0,
            ),
        });
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "hover alone must not steal focus"
    );

    let pane0_actions = find_descendant_by_label(&panes[0], "Pane actions");
    pane0_actions.invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "pane-header '…' must focus its pane before opening the menu"
    );
    assert!(
        h.ui.get_session_actions_open(),
        "pane-header '…' must open SessionActionsMenu"
    );

    // Invoke "Close pane" from the menu; it routes through `pane-disconnect(active-pane)`.
    let menu = find_by_id(&h.ui, "AppWindow::session-actions-menu");
    find_descendant_by_label(&menu, "Close pane").invoke_accessible_default_action();
    assert!(!h.ui.get_session_actions_open());
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(
        active_tab_pane_count(&h),
        1,
        "Close pane menu entry must remove the focused pane"
    );
}

fn clicking_chrome_body_on_already_active_pane_reclaims_keyboard_focus() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_pane(), 1, "split focuses pane 1");

    // Move keyboard focus away from the active pane into an editable input.
    let filter = find_descendant_by_label(&h.ui.root_element(), "Filter connections");
    let fpos = filter.absolute_position();
    let fsize = filter.size();
    let fcenter =
        slint::LogicalPosition::new(fpos.x + fsize.width / 2.0, fpos.y + fsize.height / 2.0);
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved { position: fcenter });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: fcenter,
            button: slint::platform::PointerEventButton::Left,
        });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: fcenter,
            button: slint::platform::PointerEventButton::Left,
        });
    pump_ticks(1);
    assert!(
        h.ui.get_editable_focus_active(),
        "clicking Filter connections must move focus to an editable input"
    );

    let before_keys = provider.terminal_key_events_for(1).len();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "a".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "a".into() });
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_keys,
        "typing into Filter connections must not leak into pane 1"
    );

    // Click chrome-body on the ALREADY-active pane (pane 1): it must reclaim
    // keyboard focus onto pane 1's TerminalSurface without needing a surface click.
    let panes: Vec<_> =
        i_slint_backend_testing::ElementHandle::find_by_element_type_name(&h.ui, "PaneSlot")
            .collect();
    assert_eq!(panes.len(), 2);
    let pane1_chrome = panes[1]
        .query_descendants()
        .match_id("PaneSlot::chrome-body")
        .find_first()
        .expect("pane 1 chrome-body");
    let cpos = pane1_chrome.absolute_position();
    let csize = pane1_chrome.size();
    let ccenter =
        slint::LogicalPosition::new(cpos.x + csize.width / 2.0, cpos.y + csize.height / 2.0);
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved { position: ccenter });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: ccenter,
            button: slint::platform::PointerEventButton::Left,
        });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: ccenter,
            button: slint::platform::PointerEventButton::Left,
        });
    pump_ticks(1);

    assert_eq!(h.ui.get_active_pane(), 1);
    assert!(
        !h.ui.get_editable_focus_active(),
        "clicking chrome-body on an already-active pane must leave editable focus"
    );

    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "z".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "z".into() });
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_keys + 1,
        "keyboard input must reach pane 1 after clicking its chrome-body"
    );
}

fn inactive_pane_scrim_follows_terminal_dark_independently_of_shell_theme() {
    let (h, _repo, _provider) = harness();
    let theme = h.ui.global::<cm_ui::Theme>();

    // Dark shell + dark terminal -> dark canvas with 0.30 alpha.
    theme.set_dark_mode(true);
    theme.set_terminal_dark(true);
    let dark_dark = theme.get_color_pane_inactive_scrim().to_argb_u8();
    assert_eq!(
        (dark_dark.red, dark_dark.green, dark_dark.blue),
        (0x0a, 0x0c, 0x10)
    );
    assert!(
        (dark_dark.alpha as i32 - 77).abs() <= 2,
        "expected ~0.30 alpha, got {}",
        dark_dark.alpha
    );

    // Light shell + dark terminal -> MUST stay dark canvas with 0.30 alpha (never color-base!).
    theme.set_dark_mode(false);
    theme.set_terminal_dark(true);
    let light_dark = theme.get_color_pane_inactive_scrim().to_argb_u8();
    assert_eq!(
        light_dark, dark_dark,
        "scrim must follow terminal-dark, not dark-mode"
    );

    // Dark shell + light terminal -> white canvas with 0.22 alpha.
    theme.set_dark_mode(true);
    theme.set_terminal_dark(false);
    let dark_light = theme.get_color_pane_inactive_scrim().to_argb_u8();
    assert_eq!(
        (dark_light.red, dark_light.green, dark_light.blue),
        (0xff, 0xff, 0xff)
    );
    assert!(
        (dark_light.alpha as i32 - 56).abs() <= 2,
        "expected ~0.22 alpha, got {}",
        dark_light.alpha
    );

    // Light shell + light terminal -> identical to dark shell + light terminal.
    theme.set_dark_mode(false);
    theme.set_terminal_dark(false);
    let light_light = theme.get_color_pane_inactive_scrim().to_argb_u8();
    assert_eq!(light_light, dark_light);
}

fn split_of_saved_ssh_and_telnet_opens_same_connection_and_preserves_metadata() {
    let (h, repo, provider) = harness();

    // Seed saved SSH (Agent auth) and saved Telnet connections.
    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "Prod SSH".into();
    ssh_form.host = "prod-ssh.example".into();
    ssh_form.username = "ops".into();
    ssh_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();

    h.ui.invoke_new_connection("".into());
    let mut telnet_form = h.ui.get_profile_form();
    telnet_form.name = "Lab Telnet".into();
    telnet_form.kind = 2;
    telnet_form.host = "lab-telnet.example".into();
    telnet_form.port = "23".into();
    h.ui.set_profile_form(telnet_form);
    h.ui.invoke_profile_save();

    let conns = repo.list_connections().expect("list connections");
    let ssh_row = conns
        .iter()
        .position(|c| c.name == "Prod SSH")
        .expect("Prod SSH row");
    let telnet_row = conns
        .iter()
        .position(|c| c.name == "Lab Telnet")
        .expect("Lab Telnet row");

    // 1. Saved SSH tab: splitting right twice yields 3 SSH sessions on the same host.
    h.ui.invoke_row_activated(ssh_row as i32);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 1);

    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        provider.ssh_connect_count(),
        2,
        "splitting a saved SSH pane must dial another SSH session"
    );
    assert_eq!(active_tab_pane_count(&h), 2);
    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 2);
    assert_eq!(cells.row_data(0).unwrap().title.as_str(), "Prod SSH");
    assert_eq!(cells.row_data(0).unwrap().kind.as_str(), "SSH");
    assert_eq!(cells.row_data(1).unwrap().title.as_str(), "Prod SSH");
    assert_eq!(cells.row_data(1).unwrap().kind.as_str(), "SSH");

    // Focused pane is now pane 1 (the extra pane); splitting again must ALSO
    // open the same SSH connection (proves origin_connection_id carried over).
    assert_eq!(h.ui.get_active_pane(), 1);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 3);
    assert_eq!(active_tab_pane_count(&h), 3);
    let cells3 = h.ui.get_pane_cells();
    assert_eq!(cells3.row_count(), 3);
    assert_eq!(cells3.row_data(2).unwrap().title.as_str(), "Prod SSH");
    assert_eq!(cells3.row_data(2).unwrap().kind.as_str(), "SSH");

    // 2. Saved Telnet tab: splitting opens another Telnet session and preserves insecure flag.
    h.ui.invoke_row_activated(telnet_row as i32);
    pump_ticks(1);
    assert_eq!(provider.telnet_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 1);

    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        provider.telnet_connect_count(),
        2,
        "splitting a saved Telnet pane must dial another Telnet session"
    );
    assert_eq!(active_tab_pane_count(&h), 2);
    assert!(h.ui.get_session_insecure());
    let telnet_cells = h.ui.get_pane_cells();
    assert_eq!(
        telnet_cells.row_data(0).unwrap().title.as_str(),
        "Lab Telnet"
    );
    assert_eq!(telnet_cells.row_data(0).unwrap().kind.as_str(), "TELNET");
    assert_eq!(
        telnet_cells.row_data(1).unwrap().title.as_str(),
        "Lab Telnet"
    );
    assert_eq!(telnet_cells.row_data(1).unwrap().kind.as_str(), "TELNET");

    // 3. Unsaved local shell tab: splitting opens a local shell directly (no picker).
    h.ui.invoke_select_tab(0);
    pump_ticks(1);
    let ssh_before = provider.ssh_connect_count();
    let telnet_before = provider.telnet_connect_count();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(provider.ssh_connect_count(), ssh_before);
    assert_eq!(provider.telnet_connect_count(), telnet_before);
    let local_cells = h.ui.get_pane_cells();
    assert_eq!(local_cells.row_data(1).unwrap().kind.as_str(), "LOCAL");
}

fn split_from_rdp_quick_connect_and_deleted_profile_opens_picker() {
    let (h, repo, provider) = harness();

    // 1. Saved RDP connection -> splitting opens picker, does not duplicate RDP.
    h.ui.invoke_new_connection("".into());
    let mut rdp_form = h.ui.get_profile_form();
    rdp_form.name = "Corp RDP".into();
    rdp_form.kind = 1;
    rdp_form.host = "corp-rdp.example".into();
    rdp_form.port = "3389".into();
    rdp_form.username = "admin".into();
    rdp_form.cred_mode = 2; // None / inline-less for mock provider
    h.ui.set_profile_form(rdp_form);
    h.ui.invoke_profile_save();

    // Quick-connect RDP tab -> splitting opens picker; Escape cancels cleanly.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("qc-rdp.example".into());
    h.ui.set_qc_username("user".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 1);

    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "splitting an RDP pane must open the split picker"
    );
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Open in split\u{2026}"
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(
        provider.rdp_connect_count(),
        1,
        "RDP split must never silently dial a second logon"
    );
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed {
            text: slint::platform::Key::Escape.into(),
        });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased {
            text: slint::platform::Key::Escape.into(),
        });
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(
        active_tab_pane_count(&h),
        1,
        "Escape must cancel the split picker without changing pane count"
    );

    // 2. Quick-connect SSH tab -> opens picker with exact quick-connect hint;
    // never reuses the cached Direct secret.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0);
    h.ui.set_qc_host("qc-ssh.example".into());
    h.ui.set_qc_username("ops".into());
    h.ui.set_qc_auth_method(1); // Password
    h.ui.set_qc_secret("do-not-copy-into-pane".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 1);

    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "splitting a quick-connect SSH pane must open the split picker"
    );
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Open in split\u{2026}"
    );
    assert_eq!(
        h.ui.get_palette_hint().as_str(),
        "This session was opened with Quick connect — choose what to open."
    );
    assert_eq!(
        find_by_id(&h.ui, "CommandPalette::palette-hint")
            .accessible_label()
            .as_deref(),
        Some("This session was opened with Quick connect — choose what to open.")
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(provider.ssh_connect_count(), 1);
    h.ui.invoke_close_palette();
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(active_tab_pane_count(&h), 1);

    // 3. Saved SSH profile deleted since opening -> falls back to picker.
    h.ui.invoke_new_connection("".into());
    let mut temp_form = h.ui.get_profile_form();
    temp_form.name = "Ephemeral SSH".into();
    temp_form.host = "ephemeral.example".into();
    temp_form.username = "ops".into();
    temp_form.auth_method = 2; // Agent
    h.ui.set_profile_form(temp_form);
    h.ui.invoke_profile_save();
    let saved = repo.list_connections().expect("list connections");
    let eph = saved
        .iter()
        .find(|c| c.name == "Ephemeral SSH")
        .expect("saved Ephemeral SSH");
    let eph_id = eph.id;
    let eph_row = saved
        .iter()
        .position(|c| c.id == eph_id)
        .expect("Ephemeral SSH row");
    h.ui.invoke_row_activated(eph_row as i32);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 2);

    // Delete the saved connection through the real tree delete callback.
    h.ui.invoke_delete_conn_row(eph_id.get().to_string().into(), false);
    if h.ui.get_delete_confirm_open() {
        h.ui.invoke_delete_confirm_accept();
    }
    pump_ticks(1);

    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert!(
        h.ui.get_palette_open(),
        "splitting a pane whose saved connection was deleted must open the picker"
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(provider.ssh_connect_count(), 2);
}

fn split_picker_selection_opens_with_requested_layout_right_vs_down() {
    let (h, _repo, provider) = harness();

    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Pick Target".into();
    form.host = "pick-target.example".into();
    form.username = "ops".into();
    form.auth_method = 2; // Agent
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();

    // 1. Split right with… -> HSplit layout (side-by-side rects).
    h.ui.invoke_split_pane_h_with();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Open in split\u{2026}"
    );
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("Pick Target");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(&palette, "Pick Target").invoke_accessible_default_action();
    pump_ticks(1);

    assert!(!h.ui.get_palette_open());
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(
        h.ui.get_pane_layout(),
        1,
        "Split right with… must produce HSplit"
    );
    let right_cells = h.ui.get_pane_cells();
    let p0 = right_cells.row_data(0).unwrap();
    let p1 = right_cells.row_data(1).unwrap();
    assert!(
        p0.x < p1.x,
        "HSplit panes must be side-by-side (p0.x < p1.x)"
    );
    assert!((p0.y - p1.y).abs() < 0.001, "HSplit panes must share y");
    assert_eq!(p1.title.as_str(), "Pick Target");
    assert_eq!(p1.kind.as_str(), "SSH");

    // 2. Fresh tab + Split down with… -> VSplit layout (stacked rects).
    h.ui.invoke_new_tab();
    pump_ticks(1);
    h.ui.invoke_split_pane_v_with();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("Pick Target");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(&palette, "Pick Target").invoke_accessible_default_action();
    pump_ticks(1);

    assert!(!h.ui.get_palette_open());
    assert_eq!(provider.ssh_connect_count(), 2);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(
        h.ui.get_pane_layout(),
        2,
        "Split down with… must produce VSplit"
    );
    let down_cells = h.ui.get_pane_cells();
    let q0 = down_cells.row_data(0).unwrap();
    let q1 = down_cells.row_data(1).unwrap();
    assert!(q0.y < q1.y, "VSplit panes must be stacked (q0.y < q1.y)");
    assert!((q0.x - q1.x).abs() < 0.001, "VSplit panes must share x");
    assert_eq!(q1.title.as_str(), "Pick Target");
}

fn execute_gate_refuses_default_remote_split_and_picker_selection() {
    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count = agent_mode.mcp_interaction_count.clone();
    let (h, repo, provider) = support::harness_with_agent_mode(true, Some(agent_mode));

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Gated SSH".into();
        form.host = "gated-ssh.example".into();
        form.username = "ops".into();
        form.auth_method = 2; // Agent
        h.ui.set_profile_form(form);
    }
    h.ui.invoke_profile_save();
    let ssh_row = repo
        .list_connections()
        .expect("list connections")
        .iter()
        .position(|c| c.name == "Gated SSH")
        .expect("saved Gated SSH row");

    // Human opens the saved SSH tab while no agent write-tool call is active.
    h.ui.invoke_row_activated(ssh_row as i32);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 1);

    // Now an agent write-tool call lands without execute scope.
    interaction_count.store(1, std::sync::atomic::Ordering::SeqCst);

    // 1. Default split of the remote pane must be refused with the gate toast.
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "default split of remote pane must not dial without execute scope"
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    let toasts_after_default = h.ui.get_toasts();
    assert_eq!(toasts_after_default.row_count(), 1);
    assert!(
        toasts_after_default
            .row_data(0)
            .expect("default split toast")
            .message
            .contains("execute scope not granted")
    );

    // 2. Selecting the saved SSH connection in the split picker must also be refused.
    h.ui.invoke_split_pane_v_with();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("Gated SSH");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(&palette, "Gated SSH").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "split-picker selection must not dial without execute scope"
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    let toasts_after_picker = h.ui.get_toasts();
    assert_eq!(toasts_after_picker.row_count(), 2);
    assert!(
        toasts_after_picker
            .row_data(1)
            .expect("picker toast")
            .message
            .contains("execute scope not granted")
    );
}

/// P14.4 / memo C1 invariant: a quick-connect pane's `Direct` `ConnectInfo`
/// drops with its `PaneState` on detach — neither the surviving split pane nor
/// the reattached `DetachedEntry` tab retains reconnect info.
fn quick_connect_pane_reconnect_info_is_gone_after_detach() {
    let (h, _repo, provider) = harness();

    // Open a quick-connect SSH tab (pane 0 holds `SshAuthSource::Direct`).
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0); // SSH
    h.ui.set_qc_host("qc-detach.example".into());
    h.ui.set_qc_port("22".into());
    h.ui.set_qc_username("alice".into());
    h.ui.set_qc_auth_method(1); // Password
    h.ui.set_qc_secret("s3cr3t".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);

    // Split with a local shell so the tab has 2 panes and pane 0 can be detached.
    h.ui.invoke_split_pane_h_with();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Focus pane 0 (the quick-connect SSH pane) and detach it.
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_detach_session();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(h.ui.get_detached_count(), 1);

    // Reconnect on the surviving local tab must not replay the detached SSH auth.
    let surviving_tab = h.ui.get_active_tab();
    h.ui.invoke_tab_reconnect(surviving_tab);
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "surviving pane must not inherit the detached quick-connect ConnectInfo"
    );

    // Reattach the detached SSH session via the command palette.
    h.ui.invoke_open_palette();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("Reattach");
    pump_ticks(1);
    h.ui.invoke_palette_activated(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_detached_count(), 0);

    // Reconnect on the reattached tab must be a no-op: its `Direct` ConnectInfo
    // was dropped when the pane detached.
    let reattached_tab = h.ui.get_active_tab();
    h.ui.invoke_tab_reconnect(reattached_tab);
    h.ui.invoke_reconnect();
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        1,
        "quick-connect pane reconnect info must be gone after detach and reattach"
    );
}

/// P14.4 calibrated surface-size invariant: `pane-resized(0, sub_w, sub_h)` on
/// a split tab updates only `tab.pane(0)`'s dimensions and NEVER overwrites
/// global `State::{surface_w, surface_h}` — background unsplit tabs keep the
/// full session-area dimensions, and a new single-pane tab opened afterward
/// inherits the full session-area grid rather than pane 0's half-width split rect.
fn pane_resized_updates_only_subpane_and_preserves_global_session_area() {
    let (h, _repo, provider) = harness();

    // Establish the full unsplit session-area size on Tab 0 (session 0).
    h.ui.invoke_surface_resized(1200.0, 800.0);
    pump_ticks(10); // > 90ms RESIZE_DEBOUNCE
    let full_grid = *provider
        .resize_cells_for(0)
        .last()
        .expect("Tab 0 must settle to the full session-area grid");
    assert!(
        full_grid.cols >= 100,
        "1200px wide session area should yield >=100 cols (got {})",
        full_grid.cols
    );

    // Open Tab 1 (session 1) — inherits the full session-area grid — and split it.
    h.ui.invoke_new_tab();
    pump_ticks(1);
    assert_eq!(
        provider.local_spawn_sizes().last().copied(),
        Some(full_grid),
        "Tab 1 must spawn with the full session-area grid"
    );
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Drive `pane-resized(0, sub_w, sub_h)` on the split tab and settle debounce.
    let tab0_resizes_before = provider.resize_cells_for(0).len();
    h.ui.invoke_pane_resized(0, 560.0, 740.0);
    h.ui.invoke_pane_resized(1, 560.0, 740.0);
    pump_ticks(10); // > 90ms RESIZE_DEBOUNCE

    // Pane 0 of the split tab (session 1) must resize to the narrower split width.
    let pane0_grid = *provider
        .resize_cells_for(1)
        .last()
        .expect("split tab pane 0 must receive a resize for its sub-pane rect");
    assert!(
        pane0_grid.cols < full_grid.cols,
        "pane 0 split grid ({}) must be narrower than full session area ({})",
        pane0_grid.cols,
        full_grid.cols
    );

    // Background unsplit Tab 0 (session 0) must keep the full session-area
    // dimensions (no shrunk resize emitted by `apply_settled_resize`).
    let tab0_resizes_after = provider.resize_cells_for(0);
    assert_eq!(
        tab0_resizes_after.len(),
        tab0_resizes_before,
        "background unsplit Tab 0 must not be resized by another tab's pane-resized(0)"
    );
    assert_eq!(
        tab0_resizes_after.last().copied(),
        Some(full_grid),
        "background unsplit Tab 0 must retain the full session-area grid"
    );

    // Opening a brand-new single-pane tab afterward must still inherit the full
    // session-area dimensions, not pane 0's half-width split rect.
    h.ui.invoke_new_tab();
    pump_ticks(1);
    assert_eq!(
        provider.local_spawn_sizes().last().copied(),
        Some(full_grid),
        "new single-pane tab must inherit global session-area grid, not pane 0's split rect"
    );
}

fn fixture_grid(rows: u16, cols: u16, scrollback_len: u32) -> cm_core::GridSnapshot {
    cm_core::GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size: cm_core::TerminalSize { rows, cols },
        cells: (0..usize::from(rows) * usize::from(cols))
            .map(|_| cm_core::Cell {
                grapheme: "a".to_owned(),
                fg: cm_core::Color::Default,
                bg: cm_core::Color::Default,
                attrs: cm_core::CellAttrs::empty(),
                width: 1,
            })
            .collect(),
        cursor: cm_core::CursorState {
            row: 0,
            col: 0,
            visible: false,
            shape: cm_core::CursorShape::Block,
        },
        scrollback_len,
        scroll_offset: 0,
        mouse_tracking: false,
    }
}

/// Finding #1 regression: closing pane 0 while pane 2 is focused must remap
/// focus and `last_focused_pane` so pane 2 stays focused at dense index 1 and
/// keeps its active selection across ticks — for both manual close and
/// `tick_tab` auto-collapse.
fn closing_pane_zero_while_pane_two_focused_preserves_focus_and_selection() {
    let (h, repo, provider) = harness();

    // Build a 3-pane tab: pane 0 = local (session 0), pane 1 = local (session 1),
    // pane 2 = local (session 2).
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    let grid = fixture_grid(24, 80, 0);
    provider.publish_terminal_grid(0, grid.clone());
    provider.publish_terminal_grid(1, grid.clone());
    provider.publish_terminal_grid(2, grid.clone());
    pump_ticks(1);

    // Focus pane 2 and drag-select text inside it.
    h.ui.invoke_pane_focused(2);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 2);
    let pane2_frame =
        h.ui.get_pane_cells()
            .row_data(2)
            .expect("pane 2 cell")
            .frame
            .size();
    let (p2_w, p2_h) = (pane2_frame.width as f32, pane2_frame.height as f32);
    h.ui.invoke_pointer(1, 1, p2_w * 0.15, p2_h * 0.15, 0, p2_w, p2_h);
    h.ui.invoke_pointer(1, 3, p2_w * 0.75, p2_h * 0.15, 0, p2_w, p2_h);
    h.ui.invoke_pointer(1, 2, p2_w * 0.75, p2_h * 0.15, 0, p2_w, p2_h);
    assert!(h.has_active_terminal_selection());

    // Close pane 0 while pane 2 is focused: pane 2 shifts to dense index 1,
    // retaining focus and selection immediately and after subsequent ticks.
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "pane 2 must retain focus at dense index 1 after closing pane 0"
    );
    assert!(h.has_active_terminal_selection());
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 1);
    assert!(
        h.has_active_terminal_selection(),
        "pane 2 selection must survive subsequent ticks after closing pane 0"
    );

    // Also verify `tick_tab` auto-collapse: create a 3-pane tab where pane 1 is
    // a scripted failing Telnet session and pane 2 is focused with a selection.
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "AutoCollapse Telnet".into();
    form.kind = 2;
    form.host = "autocollapse-telnet.example".into();
    form.port = "23".into();
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();
    let telnet_id = repo
        .list_connections()
        .expect("list connections")
        .into_iter()
        .find(|c| c.name == "AutoCollapse Telnet")
        .expect("AutoCollapse Telnet")
        .id
        .get();

    h.ui.invoke_new_tab(); // session 3 (pane 0)
    pump_ticks(1);
    let failing_status =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_remote(failing_status.clone());
    h.ui.invoke_connect_in_split_row(telnet_id.to_string().into()); // session 4 (pane 1)
    h.ui.invoke_split_pane_v_with();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell -> session 5 (pane 2)
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    provider.publish_terminal_grid(5, grid);
    pump_ticks(1);
    h.ui.invoke_pane_focused(2);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 2);
    let cell2_frame =
        h.ui.get_pane_cells()
            .row_data(2)
            .expect("pane 2 cell")
            .frame
            .size();
    let (c2_w, c2_h) = (cell2_frame.width as f32, cell2_frame.height as f32);
    h.ui.invoke_pointer(1, 1, c2_w * 0.15, c2_h * 0.15, 0, c2_w, c2_h);
    h.ui.invoke_pointer(1, 3, c2_w * 0.75, c2_h * 0.15, 0, c2_w, c2_h);
    h.ui.invoke_pointer(1, 2, c2_w * 0.75, c2_h * 0.15, 0, c2_w, c2_h);
    assert!(h.has_active_terminal_selection());

    *failing_status.lock().expect("status lock") =
        cm_core::SessionStatus::Exited(cm_core::ExitStatus {
            code: 0,
            success: true,
        });
    assert!(pump_until(50, || active_tab_pane_count(&h) == 2));
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "pane 2 must retain focus at dense index 1 after pane 1 auto-collapses"
    );
    pump_ticks(2);
    assert!(
        h.has_active_terminal_selection(),
        "pane 2 selection must survive ticks after pane 1 auto-collapses"
    );
}

/// Finding #2 regression: collapsing a 2-pane tab back to 1 pane (via either
/// `do_close_pane` or `tick_tab` auto-collapse) must immediately restore the
/// surviving pane's `surface_w/h` and session grid/pixel dimensions to full
/// `State::{surface_w, surface_h}`.
fn collapsing_two_pane_tab_restores_surviving_pane_to_full_surface() {
    let (h, repo, provider) = harness();

    // Let the harness window's real unsplit session area settle on Tab 0 (session 0).
    pump_ticks(10);
    let full_grid = *provider
        .resize_cells_for(0)
        .last()
        .expect("Tab 0 must settle to full grid");
    assert!(full_grid.cols >= 100);

    // 1) Manual 2->1 collapse via `do_close_pane` (closing pane 0, promoting pane 1).
    h.ui.invoke_split_pane_h(); // session 1 (pane 1)
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 2);
    let spawn_split_grid = *provider
        .local_spawn_sizes()
        .last()
        .expect("pane 1 must spawn with split grid");
    assert!(
        spawn_split_grid.cols < full_grid.cols,
        "pane 1 split grid ({spawn_split_grid:?}) must be narrower than full grid ({full_grid:?})"
    );
    assert_eq!(
        provider.resize_cells_for(0).last().copied(),
        Some(spawn_split_grid),
        "pane 0 must also settle to the half-split grid"
    );

    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    // Restoration must happen synchronously inside `do_close_pane` (even before
    // any subsequent window/surface resize callback fires).
    assert_eq!(
        provider.resize_cells_for(1).last().copied(),
        Some(full_grid),
        "surviving terminal pane must immediately restore to full session-area grid on 2->1 close"
    );
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);

    // 2) Auto-collapse 2->1 via `tick_tab` (scripted remote pane exits).
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Resize Telnet".into();
    form.kind = 2;
    form.host = "resize-telnet.example".into();
    form.port = "23".into();
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();
    let telnet_id = repo
        .list_connections()
        .expect("list connections")
        .into_iter()
        .find(|c| c.name == "Resize Telnet")
        .expect("Resize Telnet")
        .id
        .get();

    let exiting_status =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_remote(exiting_status.clone());
    h.ui.invoke_connect_in_split_row(telnet_id.to_string().into()); // session 2 (pane 1)
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 2);
    let shrunk_again = *provider
        .resize_cells_for(1)
        .last()
        .expect("pane 0 (session 1) must shrink during split");
    assert!(shrunk_again.cols < full_grid.cols);

    *exiting_status.lock().expect("status lock") =
        cm_core::SessionStatus::Exited(cm_core::ExitStatus {
            code: 0,
            success: true,
        });
    assert!(pump_until(50, || active_tab_pane_count(&h) == 1));
    assert_eq!(
        provider.resize_cells_for(1).last().copied(),
        Some(full_grid),
        "surviving terminal pane must restore to full session-area grid on 2->1 auto-collapse"
    );

    // 3) Framebuffer (RDP) 2->1 collapse restores full pixel dimensions.
    provider.script_next_remote(std::sync::Arc::new(std::sync::Mutex::new(
        cm_core::SessionStatus::Connected,
    )));
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("resize-rdp.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect(); // session 3 (RDP pane 0)
    pump_ticks(10);
    assert_eq!(provider.rdp_connect_count(), 1);
    let full_rdp_px = *provider
        .resize_pixels_for(3)
        .last()
        .expect("RDP tab must settle to full session-area pixels");

    h.ui.invoke_split_pane_h_with();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell -> session 4 (pane 1)
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 2);
    let split_rdp_px = *provider
        .resize_pixels_for(3)
        .last()
        .expect("RDP pane 0 must shrink during split");
    assert!(
        split_rdp_px.0 < full_rdp_px.0,
        "RDP split width ({split_rdp_px:?}) must be narrower than full width ({full_rdp_px:?})"
    );

    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    assert_eq!(
        provider.resize_pixels_for(3).last().copied(),
        Some(full_rdp_px),
        "surviving RDP pane must immediately restore full pixel dimensions on 2->1 collapse"
    );
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);
}

/// Finding #3 regression: removing a pane must remap `BroadcastTarget::Custom`,
/// `broadcast_saved_groups`, and `bc_draft`/picker checkboxes so excluded panes
/// shifted into a lower index NEVER receive broadcast keystrokes.
fn closing_pane_remaps_broadcast_custom_target_and_picker_without_leaking_input() {
    let (h, _repo, provider) = harness();

    // Case A: 3-pane tab [0, 1, 2] (sessions 0, 1, 2) with Custom {0, 1}
    // (pane 2 excluded). Closing pane 1 remaps target & picker draft to {0}
    // and NEVER sends keystrokes to shifted pane 2 (now index 1).
    h.ui.invoke_split_pane_h(); // session 1
    h.ui.invoke_split_pane_v(); // session 2
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 3 panes");

    // Re-open the broadcast target picker so `bc_draft == {0, 1}` is live when
    // pane 1 closes.
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());

    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 2 panes",
        "Custom {{0, 1}} after closing pane 1 must remap to {{0}} (1 of 2 panes)"
    );
    let checks = h.ui.get_broadcast_pane_checks();
    assert_eq!(checks.row_count(), 2);
    assert_eq!(checks.row_data(0), Some(true));
    assert_eq!(checks.row_data(1), Some(false));
    h.ui.invoke_close_broadcast_target();
    pump_ticks(1);

    let s0_before = provider.terminal_key_events_for(0).len();
    let s2_before = provider.terminal_key_events_for(2).len();
    h.ui.invoke_key_input("x".into(), 0, 0);
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        s0_before + 1,
        "pane 0 must receive broadcast keystroke"
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        s2_before,
        "excluded pane 2 shifted to dense index 1 must NEVER receive broadcast keystrokes"
    );

    // Case B: 3-pane tab [0, 1, 2] (sessions 3, 4, 5) with Custom {1, 2}.
    // Closing pane 0 must remap to {0, 1} and deliver to both surviving panes.
    h.ui.invoke_new_tab(); // session 3
    h.ui.invoke_split_pane_h(); // session 4
    h.ui.invoke_split_pane_v(); // session 5
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 3 panes");

    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 2 panes");

    let s4_before = provider.terminal_key_events_for(4).len();
    let s5_before = provider.terminal_key_events_for(5).len();
    h.ui.invoke_key_input("y".into(), 0, 0);
    assert_eq!(provider.terminal_key_events_for(4).len(), s4_before + 1);
    assert_eq!(provider.terminal_key_events_for(5).len(), s5_before + 1);
}

/// Finding #4 regression: closing a pane earlier than `search.target_pane`
/// shifts the search target down and keeps search working against the same
/// pane; closing the searched pane itself closes the overlay and cancels search.
fn closing_pane_shifts_or_closes_terminal_search_cleanly() {
    let (h, _repo, provider) = harness();
    provider.script_terminal_search_matches(Some(vec![
        cm_core::TerminalSearchMatch {
            absolute_line: 10,
            start_column: 0,
            end_column: 3,
        },
        cm_core::TerminalSearchMatch {
            absolute_line: 25,
            start_column: 0,
            end_column: 3,
        },
    ]));

    // 3-pane tab: sessions 0, 1, 2.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 3);

    let grid = fixture_grid(24, 80, 50);
    provider.publish_terminal_grid(0, grid.clone());
    provider.publish_terminal_grid(1, grid.clone());
    provider.publish_terminal_grid(2, grid);
    pump_ticks(1);

    // Focus pane 2 (session 2), open Find, and run a query.
    h.ui.invoke_pane_focused(2);
    pump_ticks(1);
    h.ui.invoke_session_find();
    h.ui.invoke_search_edited("hit".into());
    pump_ticks(2);
    assert!(h.ui.get_terminal_search_open());
    assert_eq!(h.ui.get_terminal_search_match_count(), 2);

    // Close pane 0 (`closed_id < target_pane`): search must shift target 2 -> 1,
    // stay open, and continue targeting session 2 for advance & query edits.
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert!(
        h.ui.get_terminal_search_open(),
        "closing pane 0 must keep search open on shifted pane 2"
    );

    let s1_scrolls_before = provider.terminal_scroll_offsets_for(1).len();
    let s2_scrolls_before = provider.terminal_scroll_offsets_for(2).len();
    h.ui.invoke_search_next();
    assert_eq!(
        provider.terminal_scroll_offsets_for(1).len(),
        s1_scrolls_before,
        "advance_search must not scroll unrelated pane"
    );
    assert_eq!(
        provider.terminal_scroll_offsets_for(2).len(),
        s2_scrolls_before + 1,
        "advance_search must continue scrolling the shifted target pane (session 2)"
    );

    let s2_ops_before = provider.terminal_search_operations_for(2).len();
    h.ui.invoke_search_edited("hits".into());
    pump_ticks(2);
    assert!(
        provider.terminal_search_operations_for(2).len() > s2_ops_before,
        "editing search query after pane shift must still query session 2"
    );

    // Now close pane 1 (which is session 2, `closed_id == target_pane`):
    // search overlay must close cleanly and cancel on session 2.
    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);
    assert!(
        !h.ui.get_terminal_search_open(),
        "closing the searched pane must close the terminal search overlay"
    );
    assert!(
        provider
            .terminal_search_operations_for(2)
            .iter()
            .any(|op| matches!(op, cm_core::TerminalSearchOperation::Cancel { .. })),
        "closing the searched pane must cancel search on the closed session"
    );
}

/// Finding #5 regression: an out-of-range `pane_id` must be a safe no-op and
/// never close or detach the focused pane.
fn out_of_range_pane_disconnect_is_safe_noop() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_pane(), 1);

    h.ui.invoke_pane_disconnect(2);
    h.ui.invoke_pane_disconnect(99);
    h.ui.invoke_pane_disconnect(-1);
    pump_ticks(1);

    assert!(!h.ui.get_close_confirm_open());
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_pane(), 1);
    assert_eq!(h.ui.get_detached_count(), 0);
}

/// P14.15b Item 1: in a 3-pane split, publishing a new `GridSnapshot` to pane 1
/// updates pane 1 via `set_row_data` without re-rendering clean panes 0 and 2
/// and without tearing down the focused `PaneSlot`'s live keyboard focus.
/// Focus flips invalidate only the outgoing & incoming panes; theme and font
/// size changes invalidate every pane's cached frame.
fn split_output_updates_in_place_without_rerendering_clean_panes_or_dropping_focus() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 3);

    // Publish initial grids to all 3 panes so each has a cached frame.
    let grid0 = fixture_grid(24, 80, 10);
    provider.publish_terminal_grid(0, grid0.clone());
    provider.publish_terminal_grid(1, grid0.clone());
    provider.publish_terminal_grid(2, grid0);
    pump_ticks(2);

    // Focus pane 0 and verify keyboard focus lives on pane 0's `PaneSlot`.
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_focus_active_session();
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 0);

    let counts_before = h.active_tab_pane_render_counts();
    assert_eq!(counts_before.len(), 3);
    assert!(
        counts_before.iter().all(|&c| c > 0),
        "all 3 panes must have rendered their initial snapshot: {counts_before:?}"
    );

    // Publish a new snapshot ONLY to pane 1: only pane 1 may call
    // `TerminalRenderer::render_to_full`; panes 0 and 2 reuse their cache.
    let mut grid1 = fixture_grid(24, 80, 10);
    grid1.owner_content_revision =
        cm_core::TerminalContentRevision::new(std::num::NonZeroU64::new(2).unwrap());
    provider.publish_terminal_grid(1, grid1);
    pump_ticks(2);

    let counts_after_p1 = h.active_tab_pane_render_counts();
    assert_eq!(
        counts_after_p1[0], counts_before[0],
        "clean pane 0 must not re-rasterize when pane 1 outputs"
    );
    assert_eq!(
        counts_after_p1[1],
        counts_before[1] + 1,
        "dirty pane 1 must rasterize exactly once"
    );
    assert_eq!(
        counts_after_p1[2], counts_before[2],
        "clean pane 2 must not re-rasterize when pane 1 outputs"
    );

    // Focused pane 0 must still hold live keyboard focus (proving `set_row_data`
    // updated pane 1 in place instead of `set_vec` tearing down `PaneSlot`s).
    let keys_before = provider.terminal_key_events_for(0).len();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "z".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "z".into() });
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        keys_before + 1,
        "focused pane 0 must retain keyboard focus across sibling output ticks"
    );

    // Flipping focus from pane 0 -> pane 2 must re-render ONLY panes 0 and 2
    // (hollow/solid cursor toggle) while clean pane 1 stays cached.
    h.ui.invoke_pane_focused(2);
    pump_ticks(1);
    let counts_after_focus = h.active_tab_pane_render_counts();
    assert_eq!(counts_after_focus[0], counts_after_p1[0] + 1);
    assert_eq!(
        counts_after_focus[1], counts_after_p1[1],
        "unrelated pane 1 must not re-render on 0 -> 2 focus flip"
    );
    assert_eq!(counts_after_focus[2], counts_after_p1[2] + 1);

    // Theme change must invalidate every pane's cached frame (no stale theme).
    h.ui.invoke_settings_terminal_theme_changed(1);
    pump_ticks(1);
    let counts_after_theme = h.active_tab_pane_render_counts();
    assert!(
        counts_after_theme[0] > counts_after_focus[0]
            && counts_after_theme[1] > counts_after_focus[1]
            && counts_after_theme[2] > counts_after_focus[2],
        "theme change must invalidate all 3 cached frames: before={counts_after_focus:?}, after={counts_after_theme:?}"
    );

    // Font size change must also invalidate every pane's cached frame.
    h.ui.invoke_settings_font_size_changed(16);
    pump_ticks(1);
    let counts_after_font = h.active_tab_pane_render_counts();
    assert!(
        counts_after_font[0] > counts_after_theme[0]
            && counts_after_font[1] > counts_after_theme[1]
            && counts_after_font[2] > counts_after_theme[2],
        "font size change must invalidate all 3 cached frames: before={counts_after_theme:?}, after={counts_after_font:?}"
    );
}

/// P14.15b Item 2: wheel scrolling an unfocused split pane scrolls THAT pane on
/// the very first wheel event without stealing keyboard focus, both through the
/// real Slint `PaneSlot` `PointerScrolled` path (terminal) and `pane-rdp-scroll`
/// (RDP). `Shift+PageUp` scrolls the currently focused pane, not pane 0.
fn hovered_unfocused_split_scroll_and_shift_page_up_target_right_pane() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Seed both panes with scrollback-capable snapshots (scrollback_len = 200).
    let grid = fixture_grid(24, 80, 200);
    provider.publish_terminal_grid(0, grid.clone());
    provider.publish_terminal_grid(1, grid);
    pump_ticks(2);

    // Focus pane 0 explicitly.
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_focus_active_session();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 0);

    // Find pane 1's mounted TerminalSurface (the right-hand pane in the H-split).
    let mut surfaces: Vec<_> =
        i_slint_backend_testing::ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-content")
            .collect();
    assert_eq!(surfaces.len(), 2, "expected 2 mounted PaneSlot contents");
    surfaces.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    let pane1_pos = surfaces[1].absolute_position();
    let pane1_size = surfaces[1].size();
    let pane1_center = slint::LogicalPosition::new(
        pane1_pos.x + pane1_size.width / 2.0,
        pane1_pos.y + pane1_size.height / 2.0,
    );

    let p0_before = provider.terminal_scroll_offsets_for(0).len();
    let p1_before = provider.terminal_scroll_offsets_for(1).len();

    // Dispatch a single wheel event over unfocused pane 1.
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved {
            position: pane1_center,
        });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerScrolled {
            position: pane1_center,
            delta_x: 0.0,
            delta_y: 40.0,
        });

    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "wheel-scrolling unfocused pane 1 must NOT steal focus from pane 0"
    );
    assert_eq!(
        provider.terminal_scroll_offsets_for(0).len(),
        p0_before,
        "wheel-scrolling pane 1 must NOT scroll pane 0"
    );
    assert_eq!(
        provider.terminal_scroll_offsets_for(1).len(),
        p1_before + 1,
        "very first wheel event over unfocused pane 1 must scroll pane 1"
    );

    // Out-of-range pane indices must be safe no-ops.
    h.ui.invoke_pane_scroll(-1, 0.0, 40.0);
    h.ui.invoke_pane_scroll(99, 0.0, 40.0);
    assert_eq!(provider.terminal_scroll_offsets_for(0).len(), p0_before);
    assert_eq!(provider.terminal_scroll_offsets_for(1).len(), p1_before + 1);

    // Focus pane 1 and send Shift+PageUp (special = 11, MOD_SHIFT = 4):
    // must scroll pane 1, not hardcoded pane 0.
    h.ui.invoke_pane_focused(1);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 1);
    let p0_before_pgup = provider.terminal_scroll_offsets_for(0).len();
    let p1_before_pgup = provider.terminal_scroll_offsets_for(1).len();
    h.ui.invoke_key_input("".into(), 11, 4);
    assert_eq!(
        provider.terminal_scroll_offsets_for(0).len(),
        p0_before_pgup,
        "Shift+PageUp with pane 1 focused must not scroll pane 0"
    );
    assert_eq!(
        provider.terminal_scroll_offsets_for(1).len(),
        p1_before_pgup + 1,
        "Shift+PageUp with pane 1 focused must scroll pane 1"
    );

    // Mixed RDP (pane 0) + Terminal (pane 1): open an RDP tab via quick-connect
    // and split with a local shell (which focuses terminal pane 1), then
    // wheel-scroll unfocused RDP pane 0 via real PointerScrolled without
    // stealing focus from pane 1.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-scroll.example".into());
    h.ui.set_qc_username("alice".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    provider.publish_rdp_frame(0, 800, 600);
    pump_ticks(2);

    h.ui.invoke_split_pane_h_with();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell -> pane 1 focused
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "split must focus terminal pane 1"
    );

    let mut mixed_surfaces: Vec<_> =
        i_slint_backend_testing::ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-content")
            .collect();
    assert_eq!(mixed_surfaces.len(), 2);
    mixed_surfaces.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    // Left pane (index 0) is unfocused RDP pane 0.
    let rdp_pos = mixed_surfaces[0].absolute_position();
    let rdp_size = mixed_surfaces[0].size();
    let rdp_center = slint::LogicalPosition::new(
        rdp_pos.x + rdp_size.width / 2.0,
        rdp_pos.y + rdp_size.height / 2.0,
    );
    // Session IDs allocated so far: 0 (initial), 1 (H-split), 2 (RDP), 3 (Local split).
    let rdp_events_before = provider.rdp_pointer_events_for(2).len();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved {
            position: rdp_center,
        });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerScrolled {
            position: rdp_center,
            delta_x: 0.0,
            delta_y: 120.0,
        });
    assert_eq!(
        h.ui.get_active_pane(),
        1,
        "wheel-scrolling unfocused RDP pane 0 must NOT steal focus from pane 1"
    );
    let rdp_events_after = provider.rdp_pointer_events_for(2);
    assert!(
        rdp_events_after.len() > rdp_events_before
            && rdp_events_after
                .iter()
                .any(|e| matches!(e, cm_core::RdpInputEvent::Scroll { .. })),
        "very first wheel event over unfocused RDP pane 0 must forward RDP scroll events: {rdp_events_after:?}"
    );
}

/// P14.15b Items 4 & 5:
/// - Publishing 5 `FrameUpdate`s to a background RDP tab performs 0
///   `frame_to_image` conversions until `select_tab` activates it (then 1).
/// - Resizing the window with 3 open tabs sends `ResizeCells`/`ResizePixels`
///   ONLY to the active tab until switching to the background tabs.
/// - `surface-resized` does not trigger per-pixel synchronous `render_active`
///   before `RESIZE_DEBOUNCE` settles.
fn lazy_rdp_conversion_and_lazy_background_tab_resize() {
    let (h, _repo, provider) = harness();
    // Tab 0 (session 0): local terminal. Seed a snapshot so we can also verify
    // `surface-resized` does not eagerly re-render before debounce settles.
    provider.publish_terminal_grid(0, fixture_grid(24, 80, 10));
    pump_ticks(2);

    // Tab 1 (session 1, rdp_index 0): RDP via quick-connect.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("bg-rdp.example".into());
    h.ui.set_qc_username("alice".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);

    // Tab 2 (session 2): local terminal (now active).
    h.ui.invoke_new_tab();
    pump_ticks(2);
    provider.publish_terminal_grid(1, fixture_grid(24, 80, 10));
    pump_ticks(2);
    assert_eq!(h.ui.get_active_tab(), 2);

    let tab0_resizes_before = provider.resize_cells_for(0).len();
    let tab1_resizes_before = provider.resize_pixels_for(1).len();
    let tab2_resizes_before = provider.resize_cells_for(2).len();

    // Verify `surface-resized` does not perform eager per-pixel re-renders
    // before the 90ms debounce settles.
    let active_renders_before_drag = h.active_tab_pane_render_counts();
    h.ui.invoke_surface_resized(1100.0, 750.0);
    h.ui.invoke_surface_resized(1200.0, 800.0);
    h.ui.invoke_surface_resized(1400.0, 900.0);
    assert_eq!(
        h.active_tab_pane_render_counts(),
        active_renders_before_drag,
        "surface-resized must not synchronously re-rasterize on every drag pixel"
    );

    // Publish 5 FrameUpdates to background RDP Tab 1 across 5 ticks:
    // MUST perform 0 `frame_to_image` conversions while Tab 1 is in background.
    let conv_before = h.rdp_frame_to_image_count();
    for step in 0..5u16 {
        provider.publish_rdp_frame(0, 640 + step * 16, 480);
        pump_ticks(1);
    }
    assert_eq!(
        h.rdp_frame_to_image_count(),
        conv_before,
        "5 FrameUpdates on background RDP tab must perform 0 frame_to_image conversions"
    );

    // Let the 90ms resize debounce settle.
    pump_ticks(10);

    assert!(
        provider.resize_cells_for(2).len() > tab2_resizes_before,
        "settled resize must commit ResizeCells to active Tab 2"
    );
    assert_eq!(
        provider.resize_cells_for(0).len(),
        tab0_resizes_before,
        "settled resize must NOT flood background terminal Tab 0"
    );
    assert_eq!(
        provider.resize_pixels_for(1).len(),
        tab1_resizes_before,
        "settled resize must NOT flood background RDP Tab 1"
    );

    // Switch to Tab 1 (RDP): must materialize the latest frame ONCE and
    // reconcile Tab 1's deferred ResizePixels immediately.
    h.ui.invoke_select_tab(1);
    assert_eq!(
        h.rdp_frame_to_image_count(),
        conv_before + 1,
        "activating background RDP tab must materialize its latest frame exactly once"
    );
    assert_eq!(
        provider.resize_pixels_for(1).len(),
        tab1_resizes_before + 1,
        "activating resized background RDP tab must apply deferred ResizePixels once"
    );
    assert_eq!(
        provider.resize_cells_for(0).len(),
        tab0_resizes_before,
        "Tab 0 is still in background and must remain un-resized"
    );

    // Switch to Tab 0 (terminal): must apply deferred ResizeCells once.
    h.ui.invoke_select_tab(0);
    assert_eq!(
        provider.resize_cells_for(0).len(),
        tab0_resizes_before + 1,
        "activating resized background terminal tab must apply deferred ResizeCells once"
    );
}

fn frame_has_rgb(img: &slint::Image, rgb: cm_ui::Rgb) -> bool {
    let Some(buf) = img.to_rgba8() else {
        return false;
    };
    buf.as_bytes()
        .chunks_exact(4)
        .any(|px| (px[0], px[1], px[2]) == rgb)
}

fn frame_has_search_highlight(img: &slint::Image) -> bool {
    let theme = cm_ui::TerminalTheme::dark();
    frame_has_rgb(img, theme.search_bg) || frame_has_rgb(img, theme.search_current_bg)
}

fn first_y_with_rgb(img: &slint::Image, rgb: cm_ui::Rgb) -> Option<u32> {
    let buf = img.to_rgba8()?;
    let width = buf.width();
    let height = buf.height();
    let bytes = buf.as_bytes();
    for y in 0..height {
        let row = &bytes[(y * width * 4) as usize..((y + 1) * width * 4) as usize];
        if row.chunks_exact(4).any(|px| (px[0], px[1], px[2]) == rgb) {
            return Some(y);
        }
    }
    None
}

/// P14.15b Finding #3 regression:
/// - Retargeting Find from pane 0 to pane 1 in a split tab synchronously clears
///   pane 0's cached highlight pixels and repaints pane 1 once matches arrive.
/// - `advance_search` synchronously repaints the active pane so the current
///   match highlight moves immediately without waiting for a new snapshot.
/// - Clearing the search query to `""` synchronously clears highlight pixels on
///   both split and single-pane tabs.
fn split_search_retarget_clear_and_advance_repaint_highlights_immediately() {
    let (h, _repo, provider) = harness();
    let theme = cm_ui::TerminalTheme::dark();
    provider.script_terminal_search_matches(Some(vec![
        cm_core::TerminalSearchMatch {
            absolute_line: 0,
            start_column: 0,
            end_column: 4,
        },
        cm_core::TerminalSearchMatch {
            absolute_line: 1,
            start_column: 0,
            end_column: 4,
        },
    ]));

    // Build a 2-pane split tab and seed visible snapshots on both panes.
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);
    let grid = fixture_grid(24, 80, 0);
    provider.publish_terminal_grid(0, grid.clone());
    provider.publish_terminal_grid(1, grid.clone());
    pump_ticks(2);

    // 1. Open Find on pane 0 and run a query: pane 0 gets highlights, pane 1 does not.
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    h.ui.invoke_session_find();
    h.ui.invoke_search_edited("hit".into());
    pump_ticks(2);
    assert!(h.ui.get_terminal_search_open());
    assert_eq!(h.ui.get_terminal_search_match_count(), 2);

    let pane0_frame =
        h.ui.get_pane_cells()
            .row_data(0)
            .expect("pane 0 cell")
            .frame;
    let pane1_frame =
        h.ui.get_pane_cells()
            .row_data(1)
            .expect("pane 1 cell")
            .frame;
    assert!(
        frame_has_rgb(&pane0_frame, theme.search_current_bg)
            && frame_has_rgb(&pane0_frame, theme.search_bg),
        "pane 0 must display current and secondary search highlight pixels"
    );
    assert!(
        !frame_has_search_highlight(&pane1_frame),
        "pane 1 must not have search highlights while Find targets pane 0"
    );

    // 2. Focus pane 1 and retarget Find onto pane 1 while Find is still open:
    //    pane 0's cached highlight pixels must clear SYNCHRONOUSLY before any tick!
    h.ui.invoke_pane_focused(1);
    h.ui.invoke_session_find();
    let pane0_after_retarget =
        h.ui.get_pane_cells()
            .row_data(0)
            .expect("pane 0 cell")
            .frame;
    assert!(
        !frame_has_search_highlight(&pane0_after_retarget),
        "retargeting Find from pane 0 to pane 1 must immediately clear pane 0's highlight pixels"
    );

    // Let pane 1's search reply arrive: pane 1 now displays highlights and pane 0 stays clean.
    pump_ticks(2);
    let pane0_settled =
        h.ui.get_pane_cells()
            .row_data(0)
            .expect("pane 0 cell")
            .frame;
    let pane1_settled =
        h.ui.get_pane_cells()
            .row_data(1)
            .expect("pane 1 cell")
            .frame;
    assert!(!frame_has_search_highlight(&pane0_settled));
    assert!(
        frame_has_rgb(&pane1_settled, theme.search_current_bg)
            && frame_has_rgb(&pane1_settled, theme.search_bg),
        "pane 1 must display search highlight pixels after Find retarget"
    );

    // 3. `advance_search` must synchronously move the brighter current-match
    //    highlight down from line 0 to line 1 without waiting for a new snapshot.
    let current_y_before = first_y_with_rgb(&pane1_settled, theme.search_current_bg)
        .expect("pane 1 current match highlight before advance");
    h.ui.invoke_search_next();
    let pane1_after_next =
        h.ui.get_pane_cells()
            .row_data(1)
            .expect("pane 1 cell")
            .frame;
    let current_y_after = first_y_with_rgb(&pane1_after_next, theme.search_current_bg)
        .expect("pane 1 current match highlight after advance");
    assert!(
        current_y_after > current_y_before,
        "advance_search must synchronously repaint current-match highlight onto line 1 \
         (before y={current_y_before}, after y={current_y_after})"
    );

    // 4. Clearing search query to "" must synchronously clear highlight pixels
    //    on pane 1 before any tick.
    h.ui.invoke_search_edited("".into());
    let pane1_after_clear =
        h.ui.get_pane_cells()
            .row_data(1)
            .expect("pane 1 cell")
            .frame;
    assert!(
        !frame_has_search_highlight(&pane1_after_clear),
        "clearing search query to empty string must immediately clear highlight pixels on split pane"
    );

    // 5. Verify the single-pane path too: clearing query to "" repaints `ui.frame` synchronously.
    h.ui.invoke_new_tab();
    pump_ticks(1);
    provider.publish_terminal_grid(2, grid);
    pump_ticks(2);
    h.ui.invoke_session_find();
    h.ui.invoke_search_edited("hit".into());
    pump_ticks(2);
    assert!(
        frame_has_search_highlight(&h.ui.get_frame()),
        "single-pane tab must display search highlight pixels"
    );
    h.ui.invoke_search_edited("".into());
    assert!(
        !frame_has_search_highlight(&h.ui.get_frame()),
        "clearing search query to empty string must immediately clear highlight pixels on single-pane tab"
    );
}

/// P14.6: Join two single-pane tabs through the tab context menu callback ->
/// one tab with 2 panes, expected titles, selection & scrollback intact, and
/// zero session teardown; separate a pane to a new tab -> two tabs; then move
/// a pane into another tab via the Session Actions "Move pane to tab…" picker.
fn join_and_separate_tabs_by_menu_and_move_pane_picker() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(2);

    // Tab 0 (session 0) + Tab 1 (session 1) with distinct scrollback and selection.
    h.ui.invoke_new_tab();
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    let tab0_row = h.ui.get_tabs().row_data(0).expect("tab 0");
    let tab1_row = h.ui.get_tabs().row_data(1).expect("tab 1");
    assert_eq!(tab0_row.move_targets.row_count(), 2);
    assert_eq!(
        tab0_row.move_targets.row_data(0).unwrap().label.as_str(),
        format!("Right of {}", tab1_row.title)
    );
    assert_eq!(
        tab0_row.move_targets.row_data(1).unwrap().label.as_str(),
        format!("Below {}", tab1_row.title)
    );
    assert_eq!(tab1_row.move_targets.row_count(), 2);
    assert_eq!(
        tab1_row.move_targets.row_data(0).unwrap().label.as_str(),
        format!("Right of {}", tab0_row.title)
    );

    // Publish terminal grids with scrollback and create a live selection on Tab 1.
    provider.publish_terminal_grid(0, fixture_grid(24, 80, 12));
    provider.publish_terminal_grid(1, fixture_grid(24, 80, 35));
    pump_ticks(2);
    let f_size = h.ui.get_frame().size();
    let (fw, fh) = (f_size.width as f32, f_size.height as f32);
    h.ui.invoke_pointer(1, 1, fw * 0.10, fh * 0.10, 0, fw, fh);
    h.ui.invoke_pointer(1, 3, fw * 0.50, fh * 0.10, 0, fw, fh);
    h.ui.invoke_pointer(1, 2, fw * 0.50, fh * 0.10, 0, fw, fh);
    assert!(
        h.has_active_terminal_selection(),
        "seed: Tab 1 must hold an active selection before join"
    );

    let shutdowns_before = provider.shutdown_count();
    let spawns_before = provider.local_spawn_count();

    // Join Tab 1 right of Tab 0 via the tab context menu callback.
    h.ui.invoke_tab_move_into_split(tab1_row.id, tab0_row.id, 1);
    pump_ticks(2);

    assert_eq!(
        provider.shutdown_count(),
        shutdowns_before,
        "joining tabs must never shut down live sessions"
    );
    assert_eq!(
        provider.local_spawn_count(),
        spawns_before,
        "joining tabs must never spawn replacement sessions"
    );
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(h.ui.get_active_pane(), 1);
    assert!(
        h.has_active_terminal_selection(),
        "moved pane selection must survive join and subsequent ticks"
    );
    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 2);
    assert_eq!(cells.row_data(0).unwrap().title, tab0_row.title);
    assert_eq!(cells.row_data(0).unwrap().scrollback_len, 12);
    assert_eq!(cells.row_data(1).unwrap().title, tab1_row.title);
    assert_eq!(cells.row_data(1).unwrap().scrollback_len, 35);

    // Separate pane 1 back to a new tab through Session Actions menu.
    find_by_id(&h.ui, "AppWindow::session-actions-btn").invoke_accessible_default_action();
    let menu = find_by_id(&h.ui, "AppWindow::session-actions-menu");
    find_descendant_by_label(&menu, "Move pane to new tab").invoke_accessible_default_action();
    pump_ticks(2);

    assert_eq!(provider.shutdown_count(), shutdowns_before);
    assert_eq!(provider.local_spawn_count(), spawns_before);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert_eq!(h.ui.get_active_pane(), 0);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 1);
    assert_eq!(h.ui.get_tabs().row_data(1).unwrap().pane_count, 1);
    assert_eq!(h.ui.get_tabs().row_data(1).unwrap().title, tab1_row.title);
    assert_eq!(h.ui.get_term_scrollback_len(), 35);
    assert!(
        h.has_active_terminal_selection(),
        "moved pane selection must survive separation to a new tab"
    );

    // Split Tab 0 (2 panes) and move its focused pane into Tab 1 via
    // Session Actions -> "Move pane to tab…" palette picker ("Below ...").
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 2);

    find_by_id(&h.ui, "AppWindow::session-actions-btn").invoke_accessible_default_action();
    let menu = find_by_id(&h.ui, "AppWindow::session-actions-menu");
    find_descendant_by_label(&menu, "Move pane to tab\u{2026}").invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_palette_open());
    assert_eq!(
        h.ui.get_palette_placeholder().as_str(),
        "Move pane to tab\u{2026}"
    );
    let palette_actions = h.ui.get_palette_actions();
    assert_eq!(palette_actions.row_count(), 2);
    assert_eq!(
        palette_actions.row_data(1).unwrap().label.as_str(),
        format!("Below {}", tab1_row.title)
    );
    // Activate "Below <tab1>" (row 1).
    h.ui.invoke_palette_activated(1);
    pump_ticks(1);
    assert!(!h.ui.get_palette_open());
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 1);
    assert_eq!(h.ui.get_tabs().row_data(1).unwrap().pane_count, 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert_eq!(h.ui.get_pane_layout(), 2, "Below must produce VSplit");
}

/// P14.6: Reattach into split via palette "Reattach in split: <label>", and
/// broadcast is turned off with a toast + target reset whenever panes move.
fn reattach_into_split_and_broadcast_disarm_on_move() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Detach pane 1 so it lands in the detached pool.
    h.ui.invoke_detach_session();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 1);
    assert_eq!(h.ui.get_detached_count(), 1);

    // Open palette and verify "Reattach in split: ..." is listed right next to
    // "Reattach: ...", then activate it.
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("reattach");
    let actions = h.ui.get_palette_actions();
    assert_eq!(actions.row_count(), 2);
    assert!(
        actions
            .row_data(0)
            .unwrap()
            .label
            .as_str()
            .starts_with("Reattach: ")
    );
    assert!(
        actions
            .row_data(1)
            .unwrap()
            .label
            .as_str()
            .starts_with("Reattach in split: ")
    );
    let palette = find_singleton(&h.ui, "CommandPalette");
    let reattach_split_label = actions.row_data(1).unwrap().label.to_string();
    let reattach_split_detail = actions.row_data(1).unwrap().detail.to_string();
    find_descendant_by_label(
        &palette,
        &format!("{reattach_split_label} — {reattach_split_detail}"),
    )
    .invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_detached_count(), 0);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert!(
        h.ui.get_pane_cells()
            .row_data(1)
            .unwrap()
            .title
            .as_str()
            .starts_with("[r] ")
    );

    // Arm broadcast with a custom target, then move pane 1 to a new tab ->
    // broadcast must turn off with a toast and target must reset to "all panes".
    h.ui.invoke_toggle_broadcast();
    assert!(h.ui.get_broadcast_active());
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "1 of 2 panes");

    let toasts_before = h.ui.get_toasts().row_count();
    h.ui.invoke_pane_move_to_new_tab(1);
    pump_ticks(1);

    assert!(
        !h.ui.get_broadcast_active(),
        "moving a pane out of a broadcast-active tab must turn broadcast off"
    );
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
    assert!(h.ui.get_toasts().row_count() > toasts_before);
    let last_toast =
        h.ui.get_toasts()
            .row_data(h.ui.get_toasts().row_count() - 1)
            .unwrap();
    assert!(
        last_toast.message.contains("Broadcast turned off"),
        "expected broadcast-off toast, got {:?}",
        last_toast.message
    );
    // Source tab also reset its broadcast target to "all panes".
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
}

/// P14.6 / Memo C1: Reconnect from a moved saved-profile pane targets its
/// original connection id; a moved quick-connect pane can still reconnect;
/// after closing/detaching it, no reconnect info remains.
fn moved_saved_and_quick_connect_panes_preserve_reconnect_and_drop_auth_on_close() {
    let (h, repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));

    // 1) Saved SSH profile tab -> join into Tab 0 -> separate -> reconnect targets saved profile.
    h.ui.invoke_new_connection("".into());
    let mut ssh_form = h.ui.get_profile_form();
    ssh_form.name = "Moved Saved SSH".into();
    ssh_form.host = "moved-saved.example".into();
    ssh_form.username = "ops".into();
    ssh_form.auth_method = 2; // Agent
    h.ui.set_profile_form(ssh_form);
    h.ui.invoke_profile_save();
    let saved_row = repo
        .list_connections()
        .expect("list connections")
        .iter()
        .position(|c| c.name == "Moved Saved SSH")
        .expect("saved SSH row");
    h.ui.invoke_row_activated(saved_row as i32);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 1);

    let tab0_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let saved_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(saved_tab_id, tab0_id, 1);
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);

    h.ui.invoke_pane_move_to_new_tab(1);
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(
        h.ui.get_tabs().row_data(1).unwrap().can_duplicate,
        "moved saved-profile pane must retain origin_connection_id (can_duplicate)"
    );
    h.ui.invoke_tab_reconnect(1);
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        2,
        "reconnect from moved saved-profile pane must dial the original saved connection"
    );

    // 2) Quick-connect SSH tab -> join into Tab 0 -> separate -> reconnect still works!
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0); // SSH
    h.ui.set_qc_host("moved-qc.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_auth_method(1); // Password (Direct auth)
    h.ui.set_qc_secret("ephemeral-pass".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 3);
    assert_eq!(h.ui.get_tabs().row_count(), 3);

    let qc_tab_id = h.ui.get_tabs().row_data(2).unwrap().id;
    h.ui.invoke_tab_move_into_split(qc_tab_id, tab0_id, 1);
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 2);

    // Separate the moved quick-connect pane into its own tab and verify reconnect works.
    h.ui.invoke_pane_move_to_new_tab(1);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(
        !h.ui.get_tabs().row_data(1).unwrap().can_duplicate,
        "moved quick-connect pane must keep can_duplicate == false"
    );
    h.ui.invoke_tab_reconnect(1);
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        4,
        "moved quick-connect pane must still reconnect with its carried Direct ConnectInfo"
    );

    // Move it back into Tab 0 and close that pane: the surviving local pane
    // becomes primary and must hold zero leftover ConnectInfo (Memo C1).
    let qc_new_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(qc_new_tab_id, tab0_id, 1);
    pump_ticks(1);
    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_data(0).unwrap().pane_count, 1);
    h.ui.invoke_reconnect();
    pump_ticks(1);
    assert_eq!(
        provider.ssh_connect_count(),
        4,
        "closing a moved quick-connect pane must leave zero ConnectInfo behind"
    );
}

/// P14.6: Mixed RDP + Terminal join and separate without reconnecting the RDP
/// session, preserving framebuffer + cursor, and triggering EXACTLY ONE RDP
/// pixel geometry update per move (including across the 90ms resize debounce).
fn mixed_rdp_and_terminal_join_separate_preserves_session_and_triggers_single_resize() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10); // settle initial layout & surface-resized

    // Seed terminal Tab 0 (session 0).
    provider.publish_terminal_grid(0, fixture_grid(24, 80, 5));
    pump_ticks(2);

    // Open RDP Tab 1 (session 1, rdp_index 0).
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("mixed-rdp.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    provider.publish_rdp_frame(0, 1280, 720);
    provider.publish_rdp_cursor(
        0,
        cm_core::RdpCursor::Bitmap {
            width: 16,
            height: 16,
            hotspot_x: 2,
            hotspot_y: 3,
            rgba: vec![255; 16 * 16 * 4].into(),
        },
    );
    pump_ticks(10); // settle initial RDP resize

    assert_eq!(provider.rdp_connect_count(), 1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert!(h.ui.get_rdp_active());
    assert_eq!(h.ui.get_rdp_cursor().kind, 2);

    let rdp_connects_before = provider.rdp_connect_count();
    let shutdowns_before = provider.shutdown_count();
    let rdp_resizes_before = provider.resize_pixels_for(1).len();

    let term_tab_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let rdp_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;

    // 1) Join RDP Tab 1 right of Terminal Tab 0.
    h.ui.invoke_tab_move_into_split(rdp_tab_id, term_tab_id, 1);
    pump_ticks(12); // well past 90ms RESIZE_DEBOUNCE

    assert_eq!(
        provider.rdp_connect_count(),
        rdp_connects_before,
        "joining RDP tab into terminal tab must not reconnect RDP"
    );
    assert_eq!(
        provider.shutdown_count(),
        shutdowns_before,
        "joining RDP tab into terminal tab must not shut down any session"
    );
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 2);
    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 2);
    assert!(!cells.row_data(0).unwrap().is_rdp);
    let rdp_cell = cells.row_data(1).unwrap();
    assert!(rdp_cell.is_rdp);
    assert_eq!(rdp_cell.frame.size().width, 1280);
    assert_eq!(rdp_cell.frame.size().height, 720);
    assert_eq!(rdp_cell.cursor.kind, 2);

    let rdp_resizes_after_join = provider.resize_pixels_for(1);
    assert_eq!(
        rdp_resizes_after_join.len(),
        rdp_resizes_before + 1,
        "moving an RDP pane into a split must emit exactly one ResizePixels update, got {:?}",
        &rdp_resizes_after_join[rdp_resizes_before..]
    );

    // 2) Separate RDP pane 1 back out to its own tab.
    h.ui.invoke_pane_move_to_new_tab(1);
    pump_ticks(12); // well past 90ms RESIZE_DEBOUNCE

    assert_eq!(provider.rdp_connect_count(), rdp_connects_before);
    assert_eq!(provider.shutdown_count(), shutdowns_before);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(h.ui.get_rdp_active());
    assert_eq!(h.ui.get_rdp_frame().size().width, 1280);
    assert_eq!(h.ui.get_rdp_frame().size().height, 720);
    assert_eq!(h.ui.get_rdp_cursor().kind, 2);

    let rdp_resizes_after_separate = provider.resize_pixels_for(1);
    assert_eq!(
        rdp_resizes_after_separate.len(),
        rdp_resizes_before + 2,
        "separating an RDP pane back to a new tab must emit exactly one ResizePixels update, got {:?}",
        &rdp_resizes_after_separate[rdp_resizes_before..]
    );
}

/// P14.6 Finding #3 regression:
/// (a) Joining two background tabs while an unrelated active tab has
///     `SearchOverlay` open closes `SearchOverlay` cleanly on switch.
/// (b) `dst_tab`'s incumbent terminal selection is cleared on join while
///     `moved_pane`'s selection survives across `pump_ticks(1)`.
fn background_join_closes_unrelated_active_search_and_clears_incumbent_selection() {
    let (h, _repo, provider) = harness();
    let theme = cm_ui::TerminalTheme::dark();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(2);

    // Build 3 terminal tabs: Tab 0 (dst), Tab 1 (src), Tab 2 (unrelated active tab).
    h.ui.invoke_new_tab();
    h.ui.invoke_new_tab();
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert_eq!(h.ui.get_active_tab(), 2);

    provider.publish_terminal_grid(0, fixture_grid(24, 80, 10));
    provider.publish_terminal_grid(1, fixture_grid(24, 80, 20));
    provider.publish_terminal_grid(2, fixture_grid(24, 80, 30));
    pump_ticks(2);

    provider.script_terminal_search_matches(Some(vec![cm_core::TerminalSearchMatch {
        absolute_line: 0,
        start_column: 0,
        end_column: 4,
    }]));
    // (a) Open SearchOverlay on active Tab 2, then join background Tab 1 into
    //     background Tab 0 -> switching to Tab 0 must close SearchOverlay cleanly.
    h.ui.invoke_session_find();
    h.ui.invoke_search_edited("hit".into());
    pump_ticks(2);
    assert!(
        h.ui.get_terminal_search_open(),
        "seed: SearchOverlay must be open on unrelated active Tab 2"
    );
    assert_eq!(h.ui.get_terminal_search_match_count(), 1);

    let tab0_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let tab1_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(tab1_id, tab0_id, 1);
    assert!(
        !h.ui.get_terminal_search_open(),
        "joining two background tabs must immediately close the unrelated active tab's SearchOverlay"
    );
    assert_eq!(
        h.ui.get_terminal_search_match_count(),
        0,
        "closing SearchOverlay on tab switch must refresh match count to 0"
    );
    pump_ticks(1);
    assert!(
        !h.ui.get_terminal_search_open(),
        "SearchOverlay must stay closed after tick on the newly active joined tab"
    );
    assert!(
        provider
            .terminal_search_operations_for(2)
            .iter()
            .any(|op| matches!(op, cm_core::TerminalSearchOperation::Cancel { .. })),
        "unrelated active Tab 2 must have its backend search session cancelled on switch"
    );
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(active_tab_pane_count(&h), 2);

    // (b) Separate Tab 1 back out, then seed selections on BOTH `dst_tab` (Tab 0)
    //     and `src_tab` (Tab 1) right before joining Tab 1 into Tab 0:
    //     - `dst_tab`'s newly unfocused incumbent pane 0 must clear its selection.
    //     - `moved_pane` (pane 1) must preserve its selection across `pump_ticks(1)`.
    h.ui.invoke_pane_move_to_new_tab(1);
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert_eq!(h.ui.get_active_tab(), 1);

    // Create live selection on Tab 1 (src_tab).
    let f1 = h.ui.get_frame().size();
    let (f1w, f1h) = (f1.width as f32, f1.height as f32);
    h.ui.invoke_pointer(1, 1, f1w * 0.10, f1h * 0.10, 0, f1w, f1h);
    h.ui.invoke_pointer(1, 3, f1w * 0.50, f1h * 0.10, 0, f1w, f1h);
    h.ui.invoke_pointer(1, 2, f1w * 0.50, f1h * 0.10, 0, f1w, f1h);
    assert!(
        h.has_active_terminal_selection(),
        "seed: src_tab (Tab 1) must hold a selection before join"
    );

    // Switch to Tab 0 (dst_tab) without ticking so Tab 1 retains its selection,
    // and create a live selection on Tab 0 as well.
    h.ui.invoke_request_tab_select(0);
    let f0 = h.ui.get_frame().size();
    let (f0w, f0h) = (f0.width as f32, f0.height as f32);
    h.ui.invoke_pointer(1, 1, f0w * 0.10, f0h * 0.10, 0, f0w, f0h);
    h.ui.invoke_pointer(1, 3, f0w * 0.50, f0h * 0.10, 0, f0w, f0h);
    h.ui.invoke_pointer(1, 2, f0w * 0.50, f0h * 0.10, 0, f0w, f0h);
    assert!(
        h.has_active_terminal_selection(),
        "seed: dst_tab (Tab 0) must hold an incumbent selection before join"
    );

    let dst_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let src_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(src_id, dst_id, 1);
    pump_ticks(1);

    assert_eq!(h.ui.get_active_tab(), 0);
    assert_eq!(h.ui.get_active_pane(), 1);
    assert!(
        h.has_active_terminal_selection(),
        "moved_pane's selection must survive join and pump_ticks(1)"
    );
    let cells = h.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 2);
    assert!(
        !frame_has_rgb(&cells.row_data(0).unwrap().frame, theme.selection_bg),
        "dst_tab's unfocused incumbent pane 0 must clear its selection highlight on join"
    );
    assert!(
        frame_has_rgb(&cells.row_data(1).unwrap().frame, theme.selection_bg),
        "moved_pane (pane 1) must still render its preserved selection highlight"
    );
}

/// P14.7 Items 1 & 2:
/// - `min-split-ratio` / `max-split-ratio` mirror `cm_session` constants.
/// - Dragging a divider displays the 2px accent guide line clamped to those
///   limits with ZERO intermediate resizes while dragging.
/// - Pressing Escape during a drag discards without committing or leaking
///   Escape into the focused session.
/// - Releasing a completed drag commits ONCE (exactly one resize per affected
///   session across the 90ms debounce).
/// - Double-clicking a divider equalizes without starting a drag; palette and
///   menu `"Equalize panes"` also equalize.
fn divider_drag_guide_single_commit_cancel_and_double_click_equalize() {
    use slint::LogicalPosition;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    assert!(
        (h.ui.get_min_split_ratio() - cm_session::MIN_SPLIT_RATIO).abs() < 1e-6,
        "min-split-ratio must mirror cm_session::MIN_SPLIT_RATIO"
    );
    assert!(
        (h.ui.get_max_split_ratio() - cm_session::MAX_SPLIT_RATIO).abs() < 1e-6,
        "max-split-ratio must mirror cm_session::MAX_SPLIT_RATIO"
    );

    h.ui.invoke_split_pane_h();
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_pane_dividers().row_count(), 1);
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_element_id(
            &h.ui,
            "AppWindow::divider-drag-guide",
        )
        .next()
        .is_none(),
        "guide line must not be mounted at rest"
    );

    let divider = find_by_id(&h.ui, "PaneDividerHandle::divider-area");
    let div_pos = divider.absolute_position();
    let div_size = divider.size();
    let start = LogicalPosition::new(
        div_pos.x + div_size.width / 2.0,
        div_pos.y + div_size.height / 2.0,
    );
    let cards = find_by_id(&h.ui, "AppWindow::pane-cards-area");
    let cards_pos = cards.absolute_position();
    let cards_size = cards.size();

    let r0_before = provider.resize_cells_for(0).len();
    let r1_before = provider.resize_cells_for(1).len();
    let term_keys_before = provider.terminal_key_input_count();

    // 1) Drag right, verify guide tracks & clamps at MAX_SPLIT_RATIO, ZERO resizes mid-drag,
    //    then press Escape to cancel without committing or leaking Escape.
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    let mid_drag = LogicalPosition::new(start.x + 120.0, start.y);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: mid_drag });

    let guide = find_by_id(&h.ui, "AppWindow::divider-drag-guide");
    assert!(
        (guide.size().width - 2.0).abs() <= 0.5,
        "vertical drag guide must be 2px wide, got {:?}",
        guide.size()
    );
    assert!(
        guide.absolute_position().x > start.x + 100.0,
        "guide line must track the dragged pointer"
    );
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before);

    // Drag far past the right boundary -> guide clamps to MAX_SPLIT_RATIO.
    let over_drag = LogicalPosition::new(start.x + 2000.0, start.y);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: over_drag,
    });
    let guide_clamped = find_by_id(&h.ui, "AppWindow::divider-drag-guide");
    let expected_max_x = cards_pos.x + cm_session::MAX_SPLIT_RATIO * cards_size.width - 1.0;
    assert!(
        (guide_clamped.absolute_position().x - expected_max_x).abs() <= 2.0,
        "guide must clamp to MAX_SPLIT_RATIO: got {}, expected {expected_max_x}",
        guide_clamped.absolute_position().x
    );
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before);

    // Escape cancels the drag cleanly without committing or leaking Escape.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_element_id(
            &h.ui,
            "AppWindow::divider-drag-guide",
        )
        .next()
        .is_none(),
        "Escape must hide the drag guide immediately"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: over_drag,
        button: PointerEventButton::Left,
    });
    pump_ticks(10);
    assert!(
        (h.ui.get_pane_cells().row_data(0).unwrap().w - 0.5).abs() < 1e-4,
        "cancelled drag must leave original 0.5/0.5 split unchanged"
    );
    assert_eq!(
        provider.resize_cells_for(0).len(),
        r0_before,
        "cancelled drag must send 0 resizes to pane 0"
    );
    assert_eq!(
        provider.resize_cells_for(1).len(),
        r1_before,
        "cancelled drag must send 0 resizes to pane 1"
    );
    assert_eq!(
        provider.terminal_key_input_count(),
        term_keys_before,
        "Escape cancelling a divider drag must not leak to the terminal"
    );

    // 2) Completed drag: drag +160px right and release -> ONE single resize per affected pane.
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    let commit_pos = LogicalPosition::new(start.x + 160.0, start.y);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: commit_pos,
    });
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: commit_pos,
        button: PointerEventButton::Left,
    });
    pump_ticks(12); // well past 90ms RESIZE_DEBOUNCE
    let w0_after_drag = h.ui.get_pane_cells().row_data(0).unwrap().w;
    let w1_after_drag = h.ui.get_pane_cells().row_data(1).unwrap().w;
    assert!(
        w0_after_drag > 0.6 && w1_after_drag < 0.4,
        "released drag must move split ratio: w0={w0_after_drag}, w1={w1_after_drag}"
    );
    assert_eq!(
        provider.resize_cells_for(0).len(),
        r0_before + 1,
        "completed divider drag must emit exactly 1 resize for pane 0"
    );
    assert_eq!(
        provider.resize_cells_for(1).len(),
        r1_before + 1,
        "completed divider drag must emit exactly 1 resize for pane 1"
    );

    // 3) Double-click on the moved divider equalizes back to 0.5/0.5 without starting a drag.
    let moved_div = find_by_id(&h.ui, "PaneDividerHandle::divider-area");
    let mpos = moved_div.absolute_position();
    let msize = moved_div.size();
    let mcenter = LogicalPosition::new(mpos.x + msize.width / 2.0, mpos.y + msize.height / 2.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: mcenter });
    for _ in 0..2 {
        h.ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: mcenter,
            button: PointerEventButton::Left,
        });
        h.ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: mcenter,
            button: PointerEventButton::Left,
        });
    }
    pump_ticks(12);
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_element_id(
            &h.ui,
            "AppWindow::divider-drag-guide",
        )
        .next()
        .is_none(),
        "double-click must not leave a drag guide active"
    );
    assert!(
        (h.ui.get_pane_cells().row_data(0).unwrap().w - 0.5).abs() < 1e-4
            && (h.ui.get_pane_cells().row_data(1).unwrap().w - 0.5).abs() < 1e-4,
        "double-clicking divider must equalize panes back to 0.5/0.5"
    );
    assert_eq!(provider.resize_cells_for(0).len(), r0_before + 2);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before + 2);

    // 4) Palette "Equalize panes" also equalizes an uneven split.
    h.ui.invoke_pane_divider_moved(0, 0.25);
    pump_ticks(10);
    assert!((h.ui.get_pane_cells().row_data(0).unwrap().w - 0.25).abs() < 1e-4);
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("equalize panes");
    assert_eq!(h.ui.get_palette_actions().row_count(), 1);
    h.ui.invoke_palette_activated(0);
    h.ui.set_palette_open(false);
    pump_ticks(10);
    assert!(
        (h.ui.get_pane_cells().row_data(0).unwrap().w - 0.5).abs() < 1e-4,
        "palette Equalize panes must restore 0.5/0.5"
    );
}

/// P14.7 Item 3:
/// - `Ctrl+Shift+Alt+Arrows` moves the adjacent divider in 5% steps and clamps.
/// - Rapid held repeats debounce into ONE single resize per affected pane and
///   send 0 resizes to unaffected panes.
/// - Works from an RDP pane without leaking any key-down or key-up to RDP.
fn keyboard_resize_moves_right_divider_clamps_and_debounces_held_keys() {
    let (h, _repo, provider) = harness();
    // Use 1200x1000 so a 0.15 split child still clears the 96px content floor
    // (+28px chrome, +4px gutter) and the test exercises MAX_SPLIT_RATIO (0.85).
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 1000.0));
    pump_ticks(10);

    // Build 3-pane mixed split: 0 (left) | { 1 (top-right) / 2 (bottom-right) }.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 3);

    h.ui.invoke_pane_focused(1); // top-right
    pump_ticks(2);

    let r0_before = provider.resize_cells_for(0).len();
    let r1_before = provider.resize_cells_for(1).len();
    let r2_before = provider.resize_cells_for(2).len();

    // Hold Ctrl+Shift+Alt+Down (special=6, mods=1|2|4) 5 times rapidly (within debounce).
    for _ in 0..5 {
        h.ui.invoke_key_input("".into(), 6, 1 | 2 | 4);
    }
    let cells = h.ui.get_pane_cells();
    assert!(
        (cells.row_data(1).unwrap().h - 0.75).abs() < 1e-4
            && (cells.row_data(2).unwrap().h - 0.25).abs() < 1e-4
            && (cells.row_data(0).unwrap().w - 0.5).abs() < 1e-4,
        "5 steps of Ctrl+Shift+Alt+Down must move horizontal divider to 0.75/0.25 without touching pane 0"
    );
    // Still inside the 90ms debounce window: ZERO remote resizes sent yet!
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before);
    assert_eq!(provider.resize_cells_for(2).len(), r2_before);

    // Let RESIZE_DEBOUNCE (90ms) settle -> exactly ONE resize each for panes 1 & 2, 0 for pane 0.
    pump_ticks(10);
    assert_eq!(
        provider.resize_cells_for(0).len(),
        r0_before,
        "unaffected left pane 0 must receive 0 resizes"
    );
    assert_eq!(
        provider.resize_cells_for(1).len(),
        r1_before + 1,
        "held keyboard resize must coalesce into 1 resize for pane 1"
    );
    assert_eq!(
        provider.resize_cells_for(2).len(),
        r2_before + 1,
        "held keyboard resize must coalesce into 1 resize for pane 2"
    );

    // Repeat past MAX_SPLIT_RATIO -> clamps at 0.85.
    for _ in 0..5 {
        h.ui.invoke_key_input("".into(), 6, 1 | 2 | 4);
    }
    pump_ticks(10);
    assert!(
        (h.ui.get_pane_cells().row_data(1).unwrap().h - cm_session::MAX_SPLIT_RATIO).abs() < 1e-4,
        "keyboard resize must clamp at MAX_SPLIT_RATIO"
    );

    // Ctrl+Shift+Alt+Left on pane 1 moves vertical divider 0 (shrinking pane 0 to 0.45).
    h.ui.invoke_key_input("".into(), 7, 1 | 2 | 4);
    pump_ticks(10);
    assert!(
        (h.ui.get_pane_cells().row_data(0).unwrap().w - 0.45).abs() < 1e-4,
        "Ctrl+Shift+Alt+Left on right pane must move vertical divider to 0.45"
    );

    // RDP pane: Ctrl+Shift+Alt+Right and Ctrl+Shift+Enter must not leak keys to RDP.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP (session_id = 3)
    h.ui.set_qc_host("rdp-key-resize.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    h.ui.invoke_split_pane_h_with();
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(10);
    h.ui.invoke_pane_focused(0); // focus RDP pane 0
    pump_ticks(2);

    let rdp_events_before = provider.rdp_keyboard_events_for(3).len();
    h.ui.invoke_rdp_key_down("".into(), 8, 1 | 2 | 4); // Ctrl+Shift+Alt+Right
    h.ui.invoke_rdp_key_up("".into(), 8, 1 | 2 | 4);
    pump_ticks(10);
    assert!(
        (h.ui.get_pane_cells().row_data(0).unwrap().w - 0.55).abs() < 1e-4,
        "Ctrl+Shift+Alt+Right from RDP pane must resize divider to 0.55"
    );
    assert!(
        provider.rdp_keyboard_events_for(3)[rdp_events_before..]
            .iter()
            .all(|ev| matches!(ev, cm_core::RdpInputEvent::KeyUp { .. })),
        "Ctrl+Shift+Alt+Right must not press any key on RDP"
    );

    // Ctrl+Shift+Enter from RDP pane toggles zoom cleanly without leaking Enter to RDP.
    let rdp_events_before_zoom = provider.rdp_keyboard_events_for(3).len();
    h.ui.invoke_rdp_key_down("".into(), 1, 1 | 4);
    h.ui.invoke_rdp_key_up("".into(), 1, 1 | 4);
    pump_ticks(2);
    assert!(
        h.ui.get_pane_zoomed(),
        "Ctrl+Shift+Enter from RDP pane must zoom the RDP pane"
    );
    assert_eq!(h.ui.get_pane_cells().row_count(), 1);
    assert!(
        provider.rdp_keyboard_events_for(3)[rdp_events_before_zoom..]
            .iter()
            .all(|ev| matches!(ev, cm_core::RdpInputEvent::KeyUp { .. })),
        "Ctrl+Shift+Enter must not leak Enter to RDP"
    );
}

/// P14.7 Item 4 (including calibrated hidden-sibling skip-raster invariant):
/// - Zoom sets 1 cell to `(0, 0, 1, 1)`, hides dividers, preserves tab
///   `pane_count`, and shows the persistent clickable `"Zoomed"` pill.
/// - Zoom/restore sends 1 resize per transition for the focused pane and 0 for
///   hidden siblings until restore.
/// - While zoomed, hidden terminal AND RDP siblings keep draining `Latest`
///   updates with 0 `render_to_full` calls and 0 `frame_to_image` calls, then
///   render/materialize 1 catch-up frame on restore.
fn zoom_restore_full_area_pill_resizes_and_hidden_siblings_skip_rasterization() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    // Build a 3-pane mixed tab: Pane 0 = Terminal (sess 0), Pane 1 = Terminal (sess 1),
    // Pane 2 = RDP (sess 2, rdp_index 0).
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    // Open an RDP tab and join it below pane 1 so tab 0 has mixed Terminal + Terminal + RDP.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP (sess 2, rdp_index 0)
    h.ui.set_qc_host("zoom-rdp.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    pump_ticks(2);
    let term_tab_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let rdp_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(rdp_tab_id, term_tab_id, 2); // Below pane 1
    pump_ticks(10);

    assert_eq!(active_tab_pane_count(&h), 3);
    provider.publish_terminal_grid(0, fixture_grid(24, 80, 10));
    provider.publish_terminal_grid(1, fixture_grid(24, 80, 10));
    provider.publish_rdp_frame(0, 640, 480);
    pump_ticks(10);

    // Customize divider ratio so restore proves the exact non-default layout returns.
    h.ui.invoke_pane_divider_moved(0, 0.35);
    pump_ticks(10);

    let pre_zoom_rects: Vec<(i32, f32, f32, f32, f32)> = (0..3)
        .map(|i| {
            let c = h.ui.get_pane_cells().row_data(i).unwrap();
            (c.pane, c.x, c.y, c.w, c.h)
        })
        .collect();
    assert_eq!(h.ui.get_pane_dividers().row_count(), 2);

    // Focus Pane 1 (terminal) and zoom via Ctrl+Shift+Enter.
    h.ui.invoke_pane_focused(1);
    pump_ticks(2);
    let r0_before = provider.resize_cells_for(0).len();
    let r1_before = provider.resize_cells_for(1).len();
    let r2_before = provider.resize_pixels_for(2).len();

    h.ui.invoke_key_input("".into(), 1, 1 | 4); // Ctrl+Shift+Enter
    pump_ticks(12); // past RESIZE_DEBOUNCE

    assert!(h.ui.get_pane_zoomed(), "pane must be zoomed");
    assert_eq!(
        active_tab_pane_count(&h),
        3,
        "tab pane-count badge must remain unchanged while zoomed"
    );
    assert_eq!(h.ui.get_pane_dividers().row_count(), 0);
    let zoomed_cells = h.ui.get_pane_cells();
    assert_eq!(zoomed_cells.row_count(), 1);
    let zcell = zoomed_cells.row_data(0).unwrap();
    assert_eq!(zcell.pane, 1);
    assert!((zcell.x - 0.0).abs() < 1e-4 && (zcell.y - 0.0).abs() < 1e-4);
    assert!((zcell.w - 1.0).abs() < 1e-4 && (zcell.h - 1.0).abs() < 1e-4);

    // Persistent clickable "Zoomed" pill with button role and label.
    let pill = find_by_id(&h.ui, "PaneSlot::pane-zoomed-pill");
    assert_eq!(
        pill.accessible_role(),
        Some(i_slint_backend_testing::AccessibleRole::Button)
    );
    assert_eq!(pill.accessible_label().as_deref(), Some("Zoomed"));

    // Resize invariant on zoom: 1 resize for zoomed pane 1, 0 for hidden panes 0 & 2.
    assert_eq!(provider.resize_cells_for(1).len(), r1_before + 1);
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_pixels_for(2).len(), r2_before);

    // Calibrated skip-raster invariant: publish 4 updates each to hidden terminal
    // Pane 0 (growing scrollback 11..=14) and hidden RDP Pane 2 across 4 ticks.
    let renders_before_hidden_burst = h.active_tab_pane_render_counts();
    let rdp_conv_before_hidden_burst = h.rdp_frame_to_image_count();
    for step in 1..=4u32 {
        provider.publish_terminal_grid(0, fixture_grid(24, 80, 10 + step));
        provider.publish_rdp_frame(0, 640 + (step as u16) * 16, 480);
        pump_ticks(1);
    }
    let renders_while_zoomed = h.active_tab_pane_render_counts();
    assert_eq!(
        renders_while_zoomed[0], renders_before_hidden_burst[0],
        "hidden terminal sibling pane 0 must perform 0 render_to_full calls while zoomed"
    );
    assert_eq!(
        h.rdp_frame_to_image_count(),
        rdp_conv_before_hidden_burst,
        "hidden RDP sibling pane 2 must perform 0 frame_to_image conversions while zoomed"
    );

    // Click the "Zoomed" pill to restore.
    pill.invoke_accessible_default_action();
    pump_ticks(12); // past RESIZE_DEBOUNCE

    assert!(!h.ui.get_pane_zoomed(), "clicking Zoomed pill must restore");
    assert_eq!(h.ui.get_pane_dividers().row_count(), 2);
    let restored_rects: Vec<(i32, f32, f32, f32, f32)> = (0..3)
        .map(|i| {
            let c = h.ui.get_pane_cells().row_data(i).unwrap();
            (c.pane, c.x, c.y, c.w, c.h)
        })
        .collect();
    assert_eq!(
        restored_rects, pre_zoom_rects,
        "restore must return the exact pre-zoom rects"
    );
    // Hidden siblings catch up with exactly 1 render / 1 RDP conversion and latest scrollback.
    let renders_after_restore = h.active_tab_pane_render_counts();
    assert_eq!(
        renders_after_restore[0],
        renders_before_hidden_burst[0] + 1,
        "hidden terminal sibling pane 0 must render 1 catch-up frame on restore"
    );
    assert_eq!(
        h.ui.get_pane_cells().row_data(0).unwrap().scrollback_len,
        14,
        "hidden terminal sibling must have kept draining Latest while zoomed"
    );
    assert_eq!(
        h.rdp_frame_to_image_count(),
        rdp_conv_before_hidden_burst + 1,
        "hidden RDP sibling pane 2 must materialize 1 catch-up frame on restore"
    );
    // Resize invariant on restore: 1 resize for pane 1, 0 for hidden panes 0 & 2.
    assert_eq!(provider.resize_cells_for(1).len(), r1_before + 2);
    assert_eq!(provider.resize_cells_for(0).len(), r0_before);
    assert_eq!(provider.resize_pixels_for(2).len(), r2_before);
}

/// P14.7 Item 4 auto-restore matrix:
/// - Broadcast-while-zoomed restores the layout and preserves broadcast recipients.
/// - Switching focus by direction (`Ctrl+Shift+Arrows`), splitting, closing the
///   zoomed pane, and moving panes all restore zoom cleanly.
fn zoom_auto_restores_on_broadcast_focus_dir_split_close_and_move() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(2);

    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Seed custom broadcast target ("1 of 2 panes") then turn broadcast off.
    h.ui.invoke_toggle_broadcast();
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "1 of 2 panes");
    h.ui.invoke_toggle_broadcast();
    assert!(!h.ui.get_broadcast_active());

    // 1) Broadcast ON while zoomed restores layout and keeps custom target unchanged.
    h.ui.invoke_toggle_pane_zoom();
    assert!(h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 1);
    h.ui.invoke_toggle_broadcast();
    assert!(
        !h.ui.get_pane_zoomed(),
        "turning broadcast on while zoomed must restore the layout"
    );
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "1 of 2 panes",
        "broadcast recipients must be unchanged across zoom/restore"
    );
    h.ui.invoke_toggle_broadcast();

    // 2) Switching focus by direction (`Ctrl+Shift+Left`, special=7, mods=1|4) restores first.
    h.ui.invoke_pane_focused(1);
    h.ui.invoke_toggle_pane_zoom();
    assert!(h.ui.get_pane_zoomed());
    h.ui.invoke_key_input("".into(), 7, 1 | 4);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    assert_eq!(h.ui.get_active_pane(), 0);

    // 3) Splitting while zoomed restores first, then splits (2 -> 3 panes).
    h.ui.invoke_toggle_pane_zoom();
    assert!(h.ui.get_pane_zoomed());
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(active_tab_pane_count(&h), 3);
    assert_eq!(h.ui.get_pane_cells().row_count(), 3);

    // 4) Closing the zoomed pane restores cleanly (3 -> 2 panes).
    h.ui.invoke_toggle_pane_zoom();
    assert!(h.ui.get_pane_zoomed());
    let zoomed_id = h.ui.get_active_pane();
    h.ui.invoke_pane_disconnect(zoomed_id);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(2);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);

    // 5) Moving a zoomed pane to a new tab restores/clears zoom cleanly.
    h.ui.invoke_toggle_pane_zoom();
    assert!(h.ui.get_pane_zoomed());
    let zoomed_id = h.ui.get_active_pane();
    h.ui.invoke_pane_move_to_new_tab(zoomed_id);
    pump_ticks(2);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_tabs().row_count(), 2);
}

/// P14.7 Item 5:
/// - Palette `"Swap pane left/right/up/down"` and menu `"Swap with next pane"`
///   exchange pane rects while keeping `active-pane` on the same session id,
///   preserving broadcast target & input routing, and settling each affected
///   pane once.
fn swap_panes_exchanges_rects_keeps_focus_and_settles_once() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    h.ui.invoke_split_pane_h();
    pump_ticks(10);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Use an asymmetric 0.35 / 0.65 split so swapping changes both panes' sizes.
    h.ui.invoke_pane_divider_moved(0, 0.35);
    pump_ticks(10);
    assert_eq!(h.ui.get_active_pane(), 1);
    let p0_before = h.ui.get_pane_cells().row_data(0).unwrap();
    let p1_before = h.ui.get_pane_cells().row_data(1).unwrap();
    assert!((p0_before.x - 0.0).abs() < 1e-4 && (p0_before.w - 0.35).abs() < 1e-4);
    assert!((p1_before.x - 0.35).abs() < 1e-4 && (p1_before.w - 0.65).abs() < 1e-4);

    let r0_before = provider.resize_cells_for(0).len();
    let r1_before = provider.resize_cells_for(1).len();

    // Swap pane 1 left via Command Palette ("Swap pane left").
    h.ui.invoke_open_palette();
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("swap pane left");
    assert_eq!(h.ui.get_palette_actions().row_count(), 1);
    assert_eq!(
        h.ui.get_palette_actions()
            .row_data(0)
            .unwrap()
            .label
            .as_str(),
        "Swap pane left"
    );
    h.ui.invoke_palette_activated(0);
    h.ui.set_palette_open(false);
    pump_ticks(12); // past RESIZE_DEBOUNCE

    // Rects exchanged while `active-pane` stays on pane 1 (session 1)!
    assert_eq!(h.ui.get_active_pane(), 1);
    let p0_after = h.ui.get_pane_cells().row_data(0).unwrap();
    let p1_after = h.ui.get_pane_cells().row_data(1).unwrap();
    assert!((p0_after.x - 0.35).abs() < 1e-4 && (p0_after.w - 0.65).abs() < 1e-4);
    assert!((p1_after.x - 0.0).abs() < 1e-4 && (p1_after.w - 0.35).abs() < 1e-4);
    assert_eq!(
        provider.resize_cells_for(0).len(),
        r0_before + 1,
        "swap must emit exactly 1 resize for pane 0"
    );
    assert_eq!(
        provider.resize_cells_for(1).len(),
        r1_before + 1,
        "swap must emit exactly 1 resize for pane 1"
    );

    // Typing still lands in session 1 (not session 0).
    let s0_keys_before = provider.terminal_key_events_for(0).len();
    let s1_keys_before = provider.terminal_key_events_for(1).len();
    h.ui.invoke_key_input("z".into(), 0, 0);
    assert_eq!(provider.terminal_key_events_for(0).len(), s0_keys_before);
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        s1_keys_before + 1,
        "focus must remain on session 1 after swap"
    );

    // Swap with next pane (from SessionActionsMenu callback) exchanges them back.
    h.ui.invoke_swap_with_next_pane();
    pump_ticks(12);
    assert_eq!(h.ui.get_active_pane(), 1);
    let p0_back = h.ui.get_pane_cells().row_data(0).unwrap();
    let p1_back = h.ui.get_pane_cells().row_data(1).unwrap();
    assert!((p0_back.x - 0.0).abs() < 1e-4 && (p0_back.w - 0.35).abs() < 1e-4);
    assert!((p1_back.x - 0.35).abs() < 1e-4 && (p1_back.w - 0.65).abs() < 1e-4);
    assert_eq!(provider.resize_cells_for(0).len(), r0_before + 2);
    assert_eq!(provider.resize_cells_for(1).len(), r1_before + 2);
}

/// P14.7 review Finding #1 regression:
/// - (a) When Tab 0 is a zoomed split tab and Tab 1's local shell exits
///   (`SessionStatus::Exited`), auto-closing Tab 1 onto Tab 0 restores
///   `pane-zoomed == true`, `split-surface-active == true` (`pane-area` mounted),
///   `pane-layout`, `active-pane`, and the `"Zoomed"` pill.
/// - (b) When a zoomed split tab's primary shell exits and auto-closes onto an
///   unzoomed split tab, `pane-zoomed` resets to `false` while keeping
///   `split-surface-active == true` and all split cells mounted.
fn auto_close_exited_primary_shell_tab_syncs_pane_zoomed_and_split_surface() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    // Build zoomed split Tab 0 (panes 0 and 1; focus pane 1 and zoom it).
    h.ui.invoke_split_pane_h();
    pump_ticks(4);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_active_pane(), 1);
    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(2);
    assert!(h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 1);
    let _ = find_by_id(&h.ui, "AppWindow::pane-area");
    let _ = find_by_id(&h.ui, "PaneSlot::pane-zoomed-pill");

    // (a) Open local shell Tab 1 with a scripted status cell, then let it exit.
    let tab1_status = std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_local(tab1_status.clone());
    h.ui.invoke_new_tab();
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 0);

    *tab1_status.lock().expect("tab1 status lock") =
        cm_core::SessionStatus::Exited(cm_core::ExitStatus {
            code: 0,
            success: true,
        });
    assert!(pump_until(50, || h.ui.get_tabs().row_count() == 1));
    assert_eq!(h.ui.get_active_tab(), 0);
    assert!(
        h.ui.get_pane_zoomed(),
        "auto-closing Tab 1 onto zoomed Tab 0 must restore pane-zoomed == true"
    );
    assert_eq!(h.ui.get_pane_layout(), 1, "Tab 0 HSplit layout must sync");
    assert_eq!(h.ui.get_active_pane(), 1, "Tab 0 focused pane must sync");
    assert_eq!(h.ui.get_pane_cells().row_count(), 1);
    let _ = find_by_id(&h.ui, "AppWindow::pane-area");
    let _ = find_by_id(&h.ui, "PaneSlot::pane-zoomed-pill");

    // (b) Unzoom Tab 0, open a zoomed split Tab 1 whose primary shell exits,
    //     and confirm falling back onto unzoomed split Tab 0 clears pane-zoomed.
    h.ui.invoke_restore_pane_zoom();
    pump_ticks(2);
    assert!(!h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);

    let tab1_primary_status =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_local(tab1_primary_status.clone());
    h.ui.invoke_new_tab();
    pump_ticks(2);
    h.ui.invoke_split_pane_h();
    pump_ticks(4);
    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(h.ui.get_pane_zoomed());
    assert_eq!(h.ui.get_pane_cells().row_count(), 1);

    *tab1_primary_status.lock().expect("tab1 primary lock") =
        cm_core::SessionStatus::Exited(cm_core::ExitStatus {
            code: 0,
            success: true,
        });
    assert!(pump_until(50, || h.ui.get_tabs().row_count() == 1));
    assert_eq!(h.ui.get_active_tab(), 0);
    assert!(
        !h.ui.get_pane_zoomed(),
        "auto-closing a zoomed split tab onto an unzoomed split tab must reset pane-zoomed"
    );
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    let _ = find_by_id(&h.ui, "AppWindow::pane-area");
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_element_id(
            &h.ui,
            "PaneSlot::pane-zoomed-pill",
        )
        .next()
        .is_none(),
        "Zoomed pill must not appear on unzoomed Tab 0"
    );
}

/// P14.7 review Finding #2 regression:
/// - Resizing the window while a split tab is active (both unzoomed and zoomed)
///   updates `State::{surface_w, surface_h}` via `pane-area`'s `split-area-resized`.
/// - While zoomed, hidden sibling panes receive zero resizes during window resize,
///   then immediately receive the updated post-resize split dimensions on unzoom.
/// - Background split tabs switched into after a resize also immediately compute
///   fresh split-pane dimensions from the updated `(surface_w, surface_h)`.
fn split_area_resize_updates_global_surface_and_hidden_siblings_on_unzoom() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    pump_ticks(12);

    let full_grid_900 = *provider
        .resize_cells_for(0)
        .last()
        .expect("Tab 0 must settle to 900x600 full grid");

    // Split Tab 0 H (sessions 0 and 1) at 900x600.
    h.ui.invoke_split_pane_h();
    pump_ticks(12);
    assert_eq!(active_tab_pane_count(&h), 2);
    let split_900_s0 = *provider
        .resize_cells_for(0)
        .last()
        .expect("session 0 must settle at 900x600 split");

    // 1) Resize window AFTER splitting (unzoomed): 900x600 -> 1300x750.
    h.ui.window()
        .set_size(slint::LogicalSize::new(1300.0, 750.0));
    pump_ticks(12);
    let split_1300_s0 = *provider
        .resize_cells_for(0)
        .last()
        .expect("session 0 must settle at 1300x750 split");
    let split_1300_s1 = *provider
        .resize_cells_for(1)
        .last()
        .expect("session 1 must settle at 1300x750 split");
    assert!(
        split_1300_s0.cols > split_900_s0.cols && split_1300_s0.rows > split_900_s0.rows,
        "pane 0 must grow after resizing window while split ({split_900_s0:?} -> {split_1300_s0:?})"
    );
    assert_eq!(split_1300_s0, split_1300_s1);

    // Open Tab 1 (session 2): its spawn grid proves `State::{surface_w, surface_h}`
    // updated to the 1300x750 split area rather than staying stuck at 900x600.
    h.ui.invoke_new_tab();
    pump_ticks(2);
    let full_grid_1300 = *provider
        .local_spawn_sizes()
        .last()
        .expect("Tab 1 spawn size");
    assert!(
        full_grid_1300.cols > full_grid_900.cols && full_grid_1300.rows > full_grid_900.rows,
        "State::{{surface_w, surface_h}} must reflect 1300x750 resize ({full_grid_900:?} -> {full_grid_1300:?})"
    );

    // Split Tab 1 H (sessions 2 and 3) so we also verify background split-tab
    // reconciliation after a later resize.
    h.ui.invoke_split_pane_h();
    pump_ticks(12);
    let bg_split_1300_s2 = *provider
        .resize_cells_for(2)
        .last()
        .expect("Tab 1 pane 0 settled at 1300x750");
    assert_eq!(bg_split_1300_s2, split_1300_s0);

    // 2) Return to Tab 0, zoom pane 1 (hiding pane 0), then resize to 1700x900.
    h.ui.invoke_select_tab(0);
    pump_ticks(4);
    assert_eq!(h.ui.get_active_pane(), 1);
    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(12);
    assert!(h.ui.get_pane_zoomed());
    let zoomed_1300_s1 = *provider
        .resize_cells_for(1)
        .last()
        .expect("zoomed pane 1 settled at 1300x750");
    let s0_resizes_before_zoom_resize = provider.resize_cells_for(0).len();
    let s2_resizes_before_zoom_resize = provider.resize_cells_for(2).len();

    h.ui.window()
        .set_size(slint::LogicalSize::new(1700.0, 900.0));
    pump_ticks(12);
    let zoomed_1700_s1 = *provider
        .resize_cells_for(1)
        .last()
        .expect("zoomed pane 1 must resize on 1700x900 window resize");
    assert!(
        zoomed_1700_s1.cols > zoomed_1300_s1.cols && zoomed_1700_s1.rows > zoomed_1300_s1.rows,
        "zoomed pane 1 must grow to 1700x900 ({zoomed_1300_s1:?} -> {zoomed_1700_s1:?})"
    );
    assert_eq!(
        provider.resize_cells_for(0).len(),
        s0_resizes_before_zoom_resize,
        "hidden sibling pane 0 must skip resize while zoomed"
    );
    assert_eq!(
        provider.resize_cells_for(2).len(),
        s2_resizes_before_zoom_resize,
        "background split Tab 1 must stay lazy while inactive"
    );

    // Unzoom Tab 0: hidden sibling pane 0 must IMMEDIATELY receive the updated
    // post-1700x900 half-split dimensions (before any subsequent Slint timer).
    h.ui.invoke_restore_pane_zoom();
    assert!(!h.ui.get_pane_zoomed());
    let split_1700_s0 = *provider
        .resize_cells_for(0)
        .last()
        .expect("hidden sibling pane 0 must receive post-resize dims immediately on unzoom");
    let split_1700_s1 = *provider
        .resize_cells_for(1)
        .last()
        .expect("restored pane 1 must settle to post-resize split dims");
    assert!(
        split_1700_s0.cols > split_1300_s0.cols && split_1700_s0.rows > split_1300_s0.rows,
        "hidden sibling must get post-1700x900 dims on unzoom ({split_1300_s0:?} -> {split_1700_s0:?})"
    );
    assert_eq!(
        split_1700_s0, split_1700_s1,
        "both panes must settle to matching 1700x900 split dims on unzoom"
    );

    // Switching to background split Tab 1 must immediately reconcile both panes
    // from the updated (1700x900) `State::{surface_w, surface_h}`.
    h.ui.invoke_select_tab(1);
    let bg_split_1700_s2 = *provider
        .resize_cells_for(2)
        .last()
        .expect("background Tab 1 pane 0 must reconcile on switch");
    let bg_split_1700_s3 = *provider
        .resize_cells_for(3)
        .last()
        .expect("background Tab 1 pane 1 must reconcile on switch");
    assert_eq!(
        bg_split_1700_s2, split_1700_s0,
        "background split Tab 1 pane 0 must match updated 1700x900 split dims"
    );
    assert_eq!(
        bg_split_1700_s3, split_1700_s0,
        "background split Tab 1 pane 1 must match updated 1700x900 split dims"
    );

    // Opening a new single-pane tab confirms global `State::{surface_w, surface_h}`
    // reflects the 1700x900 zoomed resize.
    h.ui.invoke_new_tab();
    let full_grid_1700 = *provider
        .local_spawn_sizes()
        .last()
        .expect("new tab spawn size after 1700x900 zoomed resize");
    assert!(
        full_grid_1700.cols > full_grid_1300.cols && full_grid_1700.rows > full_grid_1300.rows,
        "global session area must reflect 1700x900 resize ({full_grid_1300:?} -> {full_grid_1700:?})"
    );
}

/// P14.7 review Finding #3 regression:
/// Cancelling a divider drag with Escape when window focus is lost before the
/// Escape key-up arrives must NOT leave `divider-escape-swallowed` latched and
/// swallow a subsequent RDP Escape `KeyUp`.
fn divider_escape_swallowed_resets_after_lost_escape_release() {
    use slint::LogicalPosition;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    // Open an RDP tab (session 1) and join it right of Tab 0 (session 0) so we
    // have a live vertical pane divider alongside a real RDP pane (pane 1).
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("esc-latch-rdp.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    pump_ticks(4);
    let term_tab_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let rdp_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(rdp_tab_id, term_tab_id, 1);
    pump_ticks(4);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Start dragging the divider, cancel with Escape KeyPressed, and deliberately
    // omit KeyReleased (simulating window focus loss before release).
    let divider = find_by_id(&h.ui, "PaneDividerHandle::divider-area");
    let div_pos = divider.absolute_position();
    let div_size = divider.size();
    let start = LogicalPosition::new(
        div_pos.x + div_size.width / 2.0,
        div_pos.y + div_size.height / 2.0,
    );
    let dragged = LogicalPosition::new(start.x + 80.0, start.y);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: dragged });
    let _ = find_by_id(&h.ui, "AppWindow::divider-drag-guide");

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    // No KeyReleased here!
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: dragged,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // Focus the RDP pane (pane 1, session 1) and send a fresh Escape press+release.
    h.ui.invoke_pane_focused(1);
    h.ui.invoke_focus_active_session();
    pump_ticks(2);
    let rdp_before = provider.rdp_keyboard_events_for(1).len();

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });

    let rdp_events = provider.rdp_keyboard_events_for(1);
    let new_events = &rdp_events[rdp_before..];
    assert_eq!(
        new_events.len(),
        2,
        "RDP pane must receive both Escape KeyDown and KeyUp after an earlier lost Escape release (got {new_events:?})"
    );
    assert!(
        matches!(new_events[0], cm_core::RdpInputEvent::KeyDown { .. }),
        "first event must be KeyDown, got {:?}",
        new_events[0]
    );
    assert!(
        matches!(new_events[1], cm_core::RdpInputEvent::KeyUp { .. }),
        "second event must be KeyUp (must not be swallowed by stale latch), got {:?}",
        new_events[1]
    );
}

fn tab_touch_handle(ui: &cm_ui::AppWindow, index: usize) -> i_slint_backend_testing::ElementHandle {
    nth_by_id(ui, "AppWindow::tab-item", index)
        .query_descendants()
        .match_id("Tab::touch")
        .find_first()
        .expect("tab drag TouchArea")
}

fn element_center(el: &i_slint_backend_testing::ElementHandle) -> slint::LogicalPosition {
    let pos = el.absolute_position();
    let size = el.size();
    slint::LogicalPosition::new(pos.x + size.width / 2.0, pos.y + size.height / 2.0)
}

fn pane_slot_for_pane(
    ui: &cm_ui::AppWindow,
    pane_id: i32,
) -> i_slint_backend_testing::ElementHandle {
    let cells = ui.get_pane_cells();
    let slot_idx = (0..cells.row_count())
        .find(|&row| cells.row_data(row).is_some_and(|cell| cell.pane == pane_id))
        .expect("pane row for pane_id");
    let slots: Vec<_> =
        i_slint_backend_testing::ElementHandle::find_by_element_type_name(ui, "PaneSlot").collect();
    slots.into_iter().nth(slot_idx).expect("PaneSlot")
}

fn pane_chrome_body_for_pane(
    ui: &cm_ui::AppWindow,
    pane_id: i32,
) -> i_slint_backend_testing::ElementHandle {
    pane_slot_for_pane(ui, pane_id)
        .query_descendants()
        .match_id("PaneSlot::chrome-body")
        .find_first()
        .expect("PaneSlot::chrome-body")
}

fn assert_preview_matches_rect(
    ui: &cm_ui::AppWindow,
    area_pos: slint::LogicalPosition,
    expect_x: f32,
    expect_y: f32,
    expect_w: f32,
    expect_h: f32,
    label: &str,
) {
    let preview = find_by_id(ui, "AppWindow::drop-zone-preview");
    let rel_x = preview.absolute_position().x - area_pos.x;
    let rel_y = preview.absolute_position().y - area_pos.y;
    let size = preview.size();
    assert!(
        (rel_x - expect_x).abs() < 0.5
            && (rel_y - expect_y).abs() < 0.5
            && (size.width - expect_w).abs() < 0.5
            && (size.height - expect_h).abs() < 0.5,
        "{label}: drop-zone-preview mismatch: got ({rel_x}, {rel_y}, {}, {}), expected ({expect_x}, {expect_y}, {expect_w}, {expect_h})",
        size.width,
        size.height
    );
}

/// P14.14 Slice (a) Part 1:
/// - Real pointer drag of a background single-pane tab downward past
///   `Theme.tab-dock-threshold` enters dock mode, hides `tab-drop-marker`,
///   mounts `drop-zone-overlay`, previews exact half-rects on all 4 edges
///   (Left, Right, Top, Bottom) of a single-pane active tab, returns to reorder
///   mode when moved back into the strip, cancels safely in the middle 40%, and
///   commits `move_pane_to_tab` on release (closing the source tab and keeping
///   live sessions intact).
/// - Also docks a background single-pane tab onto a specific pane inside a
///   multi-pane active tab.
fn tab_dock_drag_splits_single_and_multi_pane_active_tabs_on_all_four_edges() {
    use slint::LogicalPosition;
    use slint::platform::{PointerEventButton, WindowEvent};

    let edges: [(&str, f32, f32, f32, f32, f32, f32); 4] = [
        // (name, nx, ny, expect_moved_x, expect_moved_y, expect_moved_w, expect_moved_h)
        ("Left", 0.10, 0.50, 0.0, 0.0, 0.5, 1.0),
        ("Right", 0.90, 0.50, 0.5, 0.0, 0.5, 1.0),
        ("Top", 0.50, 0.10, 0.0, 0.0, 1.0, 0.5),
        ("Bottom", 0.50, 0.90, 0.0, 0.5, 1.0, 0.5),
    ];

    for (edge_name, nx, ny, mx, my, mw, mh) in edges {
        let (h, _repo, provider) = harness();
        h.ui.window()
            .set_size(slint::LogicalSize::new(1200.0, 800.0));
        pump_ticks(6);

        // Open background tab 1 ("shell 2"), then select tab 0 ("shell 1") as active.
        h.ui.invoke_new_tab();
        pump_ticks(2);
        h.ui.invoke_select_tab(0);
        pump_ticks(2);
        assert_eq!(h.ui.get_tabs().row_count(), 2);
        assert_eq!(h.ui.get_active_tab(), 0);
        assert_eq!(active_tab_pane_count(&h), 1);

        let area = find_by_id(&h.ui, "AppWindow::session-area");
        let area_pos = area.absolute_position();
        let area_size = area.size();

        let bg_tab = tab_touch_handle(&h.ui, 1);
        let start = element_center(&bg_tab);
        let tab0_center = element_center(&tab_touch_handle(&h.ui, 0));

        // Start pointer press on background tab 1.
        h.ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: start });
        h.ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: start,
            button: PointerEventButton::Left,
        });

        // Horizontal drag in strip -> reorder marker visible, dock overlay inactive.
        h.ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: tab0_center,
        });
        assert!(
            find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_some(),
            "{edge_name}: horizontal strip drag must show tab-drop-marker"
        );
        assert!(!h.ui.get_drop_drag_active());

        // Drag downward into the middle 40% -> dock overlay active (blocks pointer),
        // reorder marker hidden, preview hidden (EdgeOnly ignores middle 40%).
        let mid_pos = LogicalPosition::new(
            area_pos.x + area_size.width * 0.50,
            area_pos.y + area_size.height * 0.50,
        );
        h.ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: mid_pos });
        assert!(h.ui.get_drop_drag_active());
        assert!(
            find_by_id_opt(&h.ui, "AppWindow::drop-zone-overlay").is_some(),
            "{edge_name}: drop-zone-overlay must mount in dock mode"
        );
        assert!(
            find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_none(),
            "{edge_name}: tab-drop-marker must disappear in dock mode"
        );
        assert!(
            !h.ui.get_drop_zone_visible(),
            "{edge_name}: middle 40% must show no drop zone in EdgeOnly mode"
        );

        // Move back up into the tab strip -> exits dock mode & returns to reorder mode.
        h.ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: tab0_center,
        });
        assert!(
            !h.ui.get_drop_drag_active(),
            "{edge_name}: returning to tab strip must exit dock mode"
        );
        assert!(
            find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_some(),
            "{edge_name}: returning to tab strip must restore reorder marker"
        );

        // Drag back down onto the target outer 30% edge zone.
        let edge_pos = LogicalPosition::new(
            area_pos.x + area_size.width * nx,
            area_pos.y + area_size.height * ny,
        );
        h.ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: edge_pos });
        assert!(h.ui.get_drop_drag_active());
        assert!(h.ui.get_drop_zone_visible());
        assert_preview_matches_rect(
            &h.ui,
            area_pos,
            area_size.width * mx,
            area_size.height * my,
            area_size.width * mw,
            area_size.height * mh,
            edge_name,
        );

        // Release -> commits split, closes source tab 1, keeps both live sessions intact.
        h.ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: edge_pos,
            button: PointerEventButton::Left,
        });
        pump_ticks(4);

        assert!(!h.ui.get_drop_drag_active());
        assert!(!h.ui.get_drop_zone_visible());
        assert_eq!(
            h.ui.get_tabs().row_count(),
            1,
            "{edge_name}: source tab must close"
        );
        assert_eq!(
            active_tab_pane_count(&h),
            2,
            "{edge_name}: destination must have 2 panes"
        );
        let cells = h.ui.get_pane_cells();
        assert_eq!(cells.row_count(), 2);
        let moved = (0..2)
            .map(|r| cells.row_data(r).unwrap())
            .find(|c| c.pane == 1)
            .expect("docked pane id 1");
        assert_eq!(moved.title.as_str(), "shell 2");
        assert!(
            (moved.x - mx).abs() < 1e-3
                && (moved.y - my).abs() < 1e-3
                && (moved.w - mw).abs() < 1e-3
                && (moved.h - mh).abs() < 1e-3,
            "{edge_name}: moved pane rect mismatch (got x={} y={} w={} h={})",
            moved.x,
            moved.y,
            moved.w,
            moved.h
        );
        // Verify typing lands in session 1 (the docked pane, now focused).
        let s1_before = provider.terminal_key_events_for(1).len();
        h.ui.invoke_key_input("k".into(), 0, 0);
        assert_eq!(provider.terminal_key_events_for(1).len(), s1_before + 1);
    }

    // Multi-pane active tab target + middle-40% safe cancel check.
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(6);
    h.ui.invoke_split_pane_h(); // Tab 0 now has 2 panes (0 left, 1 right).
    pump_ticks(2);
    h.ui.invoke_new_tab(); // Tab 1 ("shell 2") single-pane.
    pump_ticks(2);
    h.ui.invoke_select_tab(0);
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(active_tab_pane_count(&h), 2);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();

    // Release in middle 40% of pane 1 cancels safely.
    let bg_start = element_center(&tab_touch_handle(&h.ui, 1));
    let pane1_mid = LogicalPosition::new(
        area_pos.x + area_size.width * 0.75,
        area_pos.y + area_size.height * 0.50,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: bg_start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: bg_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: pane1_mid,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: pane1_mid,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Drop on pane 1's Bottom outer 30% -> splits pane 1 vertically (total 3 panes).
    let pane1_bottom = LogicalPosition::new(
        area_pos.x + area_size.width * 0.75,
        area_pos.y + area_size.height * 0.90,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: bg_start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: bg_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: pane1_bottom,
    });
    assert!(h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: pane1_bottom,
        button: PointerEventButton::Left,
    });
    pump_ticks(4);

    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 3);
    let cells = h.ui.get_pane_cells();
    let docked = (0..3)
        .map(|r| cells.row_data(r).unwrap())
        .find(|c| c.pane == 2)
        .expect("docked pane 2");
    assert_eq!(docked.title.as_str(), "shell 2");
    assert!(
        (docked.x - 0.5).abs() < 1e-3
            && (docked.y - 0.5).abs() < 1e-3
            && (docked.w - 0.5).abs() < 1e-3
            && (docked.h - 0.5).abs() < 1e-3,
        "docking onto pane 1 bottom must occupy bottom-right quarter, got ({}, {}, {}, {})",
        docked.x,
        docked.y,
        docked.w,
        docked.h
    );
}

/// P14.14 Slice (a) Part 1 eligibility guards, status-bar hints, Escape cancel,
/// Escape-latch reset, pointer cancel, and pointer-blocking over RDP/terminal.
fn tab_dock_eligibility_guards_hints_and_escape_cancel() {
    use slint::LogicalPosition;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    // 1) Active tab drag -> no zones + exact status-bar hint.
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(4);
    h.ui.invoke_new_tab();
    pump_ticks(2);
    h.ui.invoke_select_tab(0);
    pump_ticks(2);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();
    let left_edge = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );

    let active_start = element_center(&tab_touch_handle(&h.ui, 0));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: active_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: active_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        "Drag a background tab onto this session to split"
    );
    let hint_label = find_by_id(&h.ui, "AppWindow::drag-status-hint-label");
    assert_eq!(
        hint_label.accessible_label().as_deref(),
        Some("Drag a background tab onto this session to split")
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    // 2) Multi-pane background tab drag -> no zones + hint.
    h.ui.invoke_select_tab(1);
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    h.ui.invoke_select_tab(0);
    pump_ticks(2);
    let multi_start = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: multi_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: multi_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        "Only single-pane tabs can be docked into a split"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(active_tab_pane_count(&h), 1);

    // 3) Destination at MAX_PANES -> no zones + hint.
    // Arrange a 3x2 grid (3 H columns split vertically) so all 6 panes comfortably
    // clear the 160x96 logical px minimum content floor inside 1200x800.
    h.ui.invoke_new_tab(); // tab 2 single-pane
    pump_ticks(2);
    h.ui.invoke_select_tab(0);
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_h();
    for col in 0..3 {
        h.ui.invoke_pane_focused(col);
        h.ui.invoke_split_pane_v();
    }
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), cm_session::MAX_PANES as i32);

    let tab2_start = element_center(&tab_touch_handle(&h.ui, 2));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab2_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab2_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        format!("Pane limit reached ({} panes max)", cm_session::MAX_PANES)
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h.ui.get_tabs().row_count(), 3);

    // 4) Home active destination -> no zones + hint.
    let (h_home, _repo_h, _provider_h) = harness_with(false);
    h_home
        .ui
        .window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(4);
    h_home.ui.invoke_new_tab(); // tab 1 ("shell 1")
    pump_ticks(2);
    h_home.ui.invoke_select_tab(0); // Home active
    pump_ticks(2);
    let home_area = find_by_id(&h_home.ui, "AppWindow::session-area");
    let home_edge = LogicalPosition::new(
        home_area.absolute_position().x + home_area.size().width * 0.10,
        home_area.absolute_position().y + home_area.size().height * 0.50,
    );
    let bg_home_start = element_center(&tab_touch_handle(&h_home.ui, 1));
    h_home
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerMoved {
            position: bg_home_start,
        });
    h_home
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerPressed {
            position: bg_home_start,
            button: PointerEventButton::Left,
        });
    h_home
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerMoved {
            position: home_edge,
        });
    assert!(!h_home.ui.get_drop_zone_visible());
    assert_eq!(
        h_home.ui.get_drag_status_hint().as_str(),
        "Open a session first to split into it"
    );
    h_home
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position: home_edge,
            button: PointerEventButton::Left,
        });
    pump_ticks(2);
    assert_eq!(h_home.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h_home.ui.get_tabs().row_count(), 2);

    // 5) Escape cancel + lost Escape release latch reset + PointerExited cancel on RDP.
    let (h_rdp, _repo_r, rdp_provider) = harness();
    h_rdp
        .ui
        .window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(6);
    h_rdp.ui.invoke_quick_connect();
    h_rdp.ui.set_qc_kind(1); // RDP tab 1
    h_rdp.ui.set_qc_host("dock-esc-rdp.example".into());
    h_rdp.ui.set_qc_username("admin".into());
    h_rdp.ui.set_qc_secret("secret".into());
    h_rdp.ui.invoke_qc_connect();
    pump_ticks(4);
    assert!(h_rdp.ui.get_rdp_active());
    assert_eq!(h_rdp.ui.get_tabs().row_count(), 2);

    let rdp_area = find_by_id(&h_rdp.ui, "AppWindow::session-area");
    let rdp_edge = LogicalPosition::new(
        rdp_area.absolute_position().x + rdp_area.size().width * 0.10,
        rdp_area.absolute_position().y + rdp_area.size().height * 0.50,
    );
    let rdp_keys_before = rdp_provider.rdp_keyboard_events().len();
    let rdp_ptr_before = rdp_provider.rdp_pointer_events_for(1).len();

    let tab0_start = element_center(&tab_touch_handle(&h_rdp.ui, 0));
    h_rdp.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_start,
    });
    h_rdp
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerPressed {
            position: tab0_start,
            button: PointerEventButton::Left,
        });
    h_rdp
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerMoved { position: rdp_edge });
    assert!(h_rdp.ui.get_drop_drag_active());
    assert!(h_rdp.ui.get_drop_zone_visible());
    assert_eq!(
        rdp_provider.rdp_pointer_events_for(1).len(),
        rdp_ptr_before,
        "dragging over the active RDP surface must not leak pointer events underneath"
    );

    // Press Escape without releasing (simulating lost focus before key-up).
    h_rdp.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h_rdp.ui.get_drop_drag_active());
    assert!(!h_rdp.ui.get_drop_zone_visible());
    assert_eq!(
        rdp_provider.rdp_keyboard_events().len(),
        rdp_keys_before,
        "Escape cancelling dock drag must not leak to RDP"
    );
    // Releasing mouse after Escape must NOT commit the drop.
    h_rdp
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position: rdp_edge,
            button: PointerEventButton::Left,
        });
    pump_ticks(2);
    assert_eq!(h_rdp.ui.get_tabs().row_count(), 2);
    assert_eq!(active_tab_pane_count(&h_rdp), 1);

    // Subsequent Escape press+release onto focused RDP surface must deliver both KeyDown and KeyUp.
    find_by_id(&h_rdp.ui, "RdpSurface::rdp-ta").mock_single_click(PointerEventButton::Left);
    pump_ticks(2);
    let rdp_before_fresh = rdp_provider.rdp_keyboard_events().len();
    h_rdp.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h_rdp.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    let rdp_all = rdp_provider.rdp_keyboard_events();
    let fresh = &rdp_all[rdp_before_fresh..];
    assert_eq!(
        fresh.len(),
        2,
        "RDP must receive fresh Escape KeyDown+KeyUp after lost Escape release (got {fresh:?})"
    );

    // PointerExited cancels cleanly too.
    h_rdp.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_start,
    });
    h_rdp
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerPressed {
            position: tab0_start,
            button: PointerEventButton::Left,
        });
    h_rdp
        .ui
        .window()
        .dispatch_event(WindowEvent::PointerMoved { position: rdp_edge });
    assert!(h_rdp.ui.get_drop_zone_visible());
    h_rdp.ui.window().dispatch_event(WindowEvent::PointerExited);
    pump_ticks(2);
    assert!(!h_rdp.ui.get_drop_drag_active());
    assert!(!h_rdp.ui.get_drop_zone_visible());
    assert_eq!(h_rdp.ui.get_tabs().row_count(), 2);
    let _ = provider;
}

/// P14.14 Slice (a) Part 2 (Decision C5):
/// - Intra-tab `pane-chrome` header drag past 8px threshold:
///   - Center 40% drop -> `PaneGroup::swap` (rects exchanged, sessions/scrollback
///     intact, focus follows moved pane, single settled resize pass).
///   - Outer 30% edge drops (both `source < target` and `source > target`) ->
///     directional re-split with live sessions, scrollback, broadcast custom
///     membership, and C2 autobalance preserved.
///   - Drag over source pane itself or upward onto tab strip -> no highlight,
///     release is no-op (never tears off to a new tab).
///   - Escape cancels cleanly; clicking `< 8px` focuses; action buttons stay
///     non-overlapping and never start a drag.
fn pane_chrome_drag_center_swap_and_directional_resplit_preserves_sessions() {
    use slint::LogicalPosition;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(10);

    // Seed 2-pane asymmetric H-split (0.35 | 0.65) with distinct scrollback lengths.
    h.ui.invoke_split_pane_h();
    pump_ticks(10);
    h.ui.invoke_pane_divider_moved(0, 0.35);
    pump_ticks(10);
    provider.publish_terminal_grid(0, fixture_grid(24, 80, 11));
    provider.publish_terminal_grid(1, fixture_grid(24, 80, 22));
    pump_ticks(6);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();

    // 1) Center 40% drop: drag pane 0's chrome-body onto pane 1's center.
    let r0_before = provider.resize_cells_for(0).len();
    let r1_before = provider.resize_cells_for(1).len();
    let p0_start = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    let p1_center = LogicalPosition::new(
        area_pos.x + area_size.width * 0.675,
        area_pos.y + area_size.height * 0.50,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0_start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_start,
        button: PointerEventButton::Left,
    });
    // Over self (pane 0) -> drag active, but drop-zone-visible is false (source == target excluded).
    let p0_self = LogicalPosition::new(p0_start.x + 15.0, p0_start.y + 40.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0_self });
    assert!(h.ui.get_drop_drag_active());
    assert!(
        !h.ui.get_drop_zone_visible(),
        "dragging over source pane itself must not highlight a drop zone"
    );

    // Move onto pane 1 center -> full target PaneSlot rect previewed pixel-for-pixel.
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p1_center,
    });
    assert!(h.ui.get_drop_zone_visible());
    let p1_slot = pane_slot_for_pane(&h.ui, 1);
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        p1_slot.absolute_position().x - area_pos.x,
        p1_slot.absolute_position().y - area_pos.y,
        p1_slot.size().width,
        p1_slot.size().height,
        "pane 1 center swap preview",
    );

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p1_center,
        button: PointerEventButton::Left,
    });
    pump_ticks(12);

    assert!(!h.ui.get_drop_drag_active());
    assert_eq!(h.ui.get_active_pane(), 0, "focus must follow moved pane 0");
    let cells = h.ui.get_pane_cells();
    let c0 = (0..2)
        .map(|r| cells.row_data(r).unwrap())
        .find(|c| c.pane == 0)
        .unwrap();
    let c1 = (0..2)
        .map(|r| cells.row_data(r).unwrap())
        .find(|c| c.pane == 1)
        .unwrap();
    assert!((c0.x - 0.35).abs() < 1e-3 && (c0.w - 0.65).abs() < 1e-3);
    assert!((c1.x - 0.0).abs() < 1e-3 && (c1.w - 0.35).abs() < 1e-3);
    assert_eq!(c0.scrollback_len, 11, "pane 0 scrollback preserved");
    assert_eq!(c1.scrollback_len, 22, "pane 1 scrollback preserved");
    assert_eq!(
        provider.resize_cells_for(0).len(),
        r0_before + 1,
        "swap must emit a single settled resize for pane 0"
    );
    assert_eq!(
        provider.resize_cells_for(1).len(),
        r1_before + 1,
        "swap must emit a single settled resize for pane 1"
    );

    // 2) Dragging upward onto tab strip -> no highlight, release does NOT tear off tab.
    let p0_start_2 = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    let strip_pos = element_center(&tab_touch_handle(&h.ui, 0));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p0_start_2,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_start_2,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: strip_pos,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(
        !h.ui.get_drop_zone_visible(),
        "dragging header onto tab strip must clear highlight"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: strip_pos,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        h.ui.get_tabs().row_count(),
        1,
        "releasing header on tab strip must never tear off into a new tab"
    );
    assert_eq!(active_tab_pane_count(&h), 2);

    // 3) Escape cancels a header drag without mutating geometry.
    let p1_start = element_center(&pane_chrome_body_for_pane(&h.ui, 1));
    let p0_center_now = LogicalPosition::new(
        area_pos.x + area_size.width * 0.675,
        area_pos.y + area_size.height * 0.50,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p1_start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p1_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p0_center_now,
    });
    assert!(h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_drop_drag_active());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p0_center_now,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    let c0_unchanged = (0..2)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .find(|c| c.pane == 0)
        .unwrap();
    assert!((c0_unchanged.x - 0.35).abs() < 1e-3);

    // 4) Directional edge re-splits (both source < target and source > target)
    //    with custom broadcast membership and C2 autobalance preserved!
    h.ui.invoke_equalize_panes();
    h.ui.invoke_split_pane_h(); // 3 panes: sessions 0, 1, 2
    pump_ticks(6);
    assert_eq!(active_tab_pane_count(&h), 3);
    provider.publish_terminal_grid(2, fixture_grid(24, 80, 33));
    pump_ticks(4);

    // Arm custom broadcast on Pane 1 (id 0 -> session 0) and Pane 3 (id 2 -> session 2).
    h.ui.invoke_toggle_broadcast();
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 3 panes");

    // Re-read pane 2's geometry (note broadcast bar reduces surface height by 46px).
    let surf_w = area.size().width;
    let surf_h = area.size().height - 46.0;
    let p2_cell = (0..3)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .find(|c| c.pane == 2)
        .unwrap();
    let p2_bottom_edge = LogicalPosition::new(
        area_pos.x + (p2_cell.x + p2_cell.w * 0.50) * surf_w,
        area_pos.y + (p2_cell.y + p2_cell.h * 0.90) * surf_h,
    );

    // (a) source < target: drag pane 0 (session 0) onto pane 2's Bottom outer 30%.
    let p0_drag = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0_drag });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_drag,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p2_bottom_edge,
    });
    assert!(h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p2_bottom_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);

    assert!(
        h.ui.get_broadcast_active(),
        "intra-tab re-split must keep broadcast armed"
    );
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 3 panes");
    assert_eq!(h.ui.get_active_pane(), 2, "moved pane becomes dense id 2");
    let s0_k = provider.terminal_key_events_for(0).len();
    let s1_k = provider.terminal_key_events_for(1).len();
    let s2_k = provider.terminal_key_events_for(2).len();
    h.ui.invoke_key_input("q".into(), 0, 0);
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        s0_k + 1,
        "broadcast must still hit session 0 after source < target re-split"
    );
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        s1_k,
        "broadcast must still exclude session 1"
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        s2_k + 1,
        "broadcast must still hit session 2"
    );
    // Moved pane (id 2, session 0) sits directly below pane 1 (session 2) with equalized halves.
    let c_below = (0..3)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .find(|c| c.pane == 2)
        .unwrap();
    let c_above = (0..3)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .find(|c| c.pane == 1)
        .unwrap();
    assert_eq!(c_below.scrollback_len, 11);
    assert_eq!(c_above.scrollback_len, 33);
    assert!(
        c_below.y > c_above.y && (c_below.x - c_above.x).abs() < 1e-3,
        "pane 0 (now id 2) must sit directly below old pane 2 (now id 1)"
    );

    // (b) source > target: drag pane 2 (session 0) onto pane 0's (session 1) Left outer 30%.
    let p0_now = (0..3)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .find(|c| c.pane == 0)
        .unwrap();
    let p0_left_edge = LogicalPosition::new(
        area_pos.x + (p0_now.x + p0_now.w * 0.10) * surf_w,
        area_pos.y + (p0_now.y + p0_now.h * 0.50) * surf_h,
    );
    let p2_drag = element_center(&pane_chrome_body_for_pane(&h.ui, 2));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p2_drag });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p2_drag,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p0_left_edge,
    });
    assert!(h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p0_left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);

    // All three panes are now in one horizontal run -> C2 autobalance gives ~1/3 each,
    // with moved pane (id 2, session 0) leftmost at x = 0.0!
    let final_cells: Vec<_> = (0..3)
        .map(|r| h.ui.get_pane_cells().row_data(r).unwrap())
        .collect();
    let leftmost = final_cells.iter().find(|c| c.pane == 2).unwrap();
    assert!(
        leftmost.x.abs() < 1e-3 && (leftmost.w - (1.0 / 3.0)).abs() < 0.02,
        "source > target left re-split must place moved pane leftmost with C2 autobalance, got {:?}",
        final_cells
            .iter()
            .map(|c| (c.pane, c.x, c.y, c.w, c.h))
            .collect::<Vec<_>>()
    );
    // Broadcast still targets sessions 0 and 2 only.
    let s0_k2 = provider.terminal_key_events_for(0).len();
    let s1_k2 = provider.terminal_key_events_for(1).len();
    let s2_k2 = provider.terminal_key_events_for(2).len();
    h.ui.invoke_key_input("w".into(), 0, 0);
    assert_eq!(provider.terminal_key_events_for(0).len(), s0_k2 + 1);
    assert_eq!(provider.terminal_key_events_for(1).len(), s1_k2);
    assert_eq!(provider.terminal_key_events_for(2).len(), s2_k2 + 1);

    // 5) Clicking (< 8px) on chrome-body focuses pane 0 without starting a drag;
    //    clicking pane-split-right-btn opens a split without starting a drag.
    let p0_click = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0_click });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_click,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p0_click,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 0);
    assert!(!h.ui.get_drop_drag_active());

    let split_btn = find_by_id(&h.ui, "PaneSlot::pane-split-right-btn");
    split_btn.mock_single_click(PointerEventButton::Left);
    pump_ticks(2);
    assert!(!h.ui.get_drop_drag_active());
    assert_eq!(active_tab_pane_count(&h), 4);
}

/// Regression test for Carbon Finding 1:
/// Mid-drag `select_tab`, `close_tab`, and `toggle_zoom_active_tab` must never
/// re-enter `RefCell<State>` (`BorrowMutError`), must clear overlay & tab-drag
/// properties (`tab-drag-source == -1`, `tab-drag-target == -1`,
/// `!tab-drag-active`), must prevent an in-flight pointer release from
/// committing, and must leave subsequent drags working cleanly.
fn mid_drag_tab_switch_close_and_zoom_cancel_cleanly_without_reentrancy() {
    use slint::LogicalPosition;
    use slint::platform::{PointerEventButton, WindowEvent};

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(6);

    // 3 single-pane tabs: tab 0 active, tab 1 and tab 2 background.
    h.ui.invoke_new_tab();
    h.ui.invoke_new_tab();
    pump_ticks(2);
    h.ui.invoke_select_tab(0);
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert_eq!(h.ui.get_active_tab(), 0);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();
    let left_edge = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );

    // 1) Mid-drag `select_tab` while dragging background tab 1 over tab 0's left edge.
    let tab1_start = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), 1);
    assert!(h.ui.get_tab_drag_active());

    // Switch active tab mid-drag: must not panic (BorrowMutError) and must clear all drag state.
    h.ui.invoke_select_tab(2);
    pump_ticks(2);
    assert_eq!(h.ui.get_active_tab(), 2);
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert_eq!(h.ui.get_tab_drag_target(), -1);
    assert!(!h.ui.get_tab_drag_active());

    // Releasing the cancelled pointer must NOT commit a dock or reorder.
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 3);
    assert_eq!(active_tab_pane_count(&h), 1);

    // Subsequent fresh drag of tab 1 over tab 2's left edge must update preview cleanly.
    let tab1_again = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_again,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_again,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(
        h.ui.get_drop_zone_visible(),
        "subsequent drag after mid-drag select_tab must show drop-zone preview"
    );

    // 2) Mid-drag `close_tab` (closing active tab 2 so active shifts to 1).
    h.ui.invoke_close_tab(2);
    if h.ui.get_close_confirm_open() {
        h.ui.invoke_close_confirm_accept();
    }
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert_eq!(h.ui.get_tab_drag_target(), -1);
    assert!(!h.ui.get_tab_drag_active());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    // Also test closing active tab 0 when active stays 0 -> 0.
    h.ui.invoke_select_tab(0);
    pump_ticks(2);
    let tab1_start_2 = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_start_2,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_start_2,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_zone_visible());
    h.ui.invoke_close_tab(0);
    if h.ui.get_close_confirm_open() {
        h.ui.invoke_close_confirm_accept();
    }
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(h.ui.get_active_tab(), 0);
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert!(!h.ui.get_tab_drag_active());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // 3) Mid-drag `toggle_zoom_active_tab`:
    //    (a) Zooming during an active pane-chrome drag.
    h.ui.invoke_split_pane_h();
    pump_ticks(6);
    assert_eq!(active_tab_pane_count(&h), 2);
    let p0_chrome = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    let p1_center = element_center(&pane_slot_for_pane(&h.ui, 1));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p0_chrome,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_chrome,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p1_center,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());

    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(4);
    assert!(h.ui.get_pane_zoomed());
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p1_center,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    //    (b) Subsequent tab-dock drag onto zoomed split tab works, then unzooming
    //        mid-drag cancels cleanly and a final fresh drag still updates preview.
    h.ui.invoke_new_tab();
    pump_ticks(2);
    h.ui.invoke_select_tab(0); // Back to zoomed 2-pane tab 0
    pump_ticks(2);
    assert!(h.ui.get_pane_zoomed());

    let bg_start = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: bg_start });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: bg_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), 1);

    // Unzoom mid-drag: clears overlay & tab-drag state without BorrowMutError.
    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(4);
    assert!(!h.ui.get_pane_zoomed());
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert!(!h.ui.get_tab_drag_active());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Final fresh drag commits cleanly onto pane 0's left edge.
    let bg_final = element_center(&tab_touch_handle(&h.ui, 1));
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: bg_final });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: bg_final,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(4);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 3);
}

/// Regression test for Carbon Finding 2:
/// Verifies pixel-for-pixel equality (`< 0.5px`) between `drop-zone-preview`
/// and the actual rendered target `PaneSlot` (or `session-area` for single-pane)
/// across single-pane, multi-pane (broadcast bar OFF and ON, plus 4px inter-pane
/// gutter returning no hit), and zoomed split tabs.
fn drop_zone_preview_aligns_pixel_for_pixel_across_single_multi_broadcast_and_zoomed() {
    use slint::LogicalPosition;
    use slint::platform::{PointerEventButton, WindowEvent};

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(6);

    h.ui.invoke_new_tab(); // tab 1 background
    pump_ticks(2);
    h.ui.invoke_select_tab(0); // tab 0 single-pane active
    pump_ticks(2);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();

    // 1) Single-pane active tab: edge-to-edge (no split gutter).
    let tab1_pos = element_center(&tab_touch_handle(&h.ui, 1));
    let single_right = LogicalPosition::new(
        area_pos.x + area_size.width * 0.90,
        area_pos.y + area_size.height * 0.50,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: tab1_pos });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_pos,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: single_right,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        area_size.width * 0.5,
        0.0,
        area_size.width * 0.5,
        area_size.height,
        "single-pane Right edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab1_pos,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // 2) Multi-pane active tab (asymmetric 0.35 | 0.65 H-split), broadcast bar OFF.
    h.ui.invoke_split_pane_h();
    pump_ticks(6);
    h.ui.invoke_pane_divider_moved(0, 0.35);
    pump_ticks(6);

    let slot0 = pane_slot_for_pane(&h.ui, 0);
    let slot1 = pane_slot_for_pane(&h.ui, 1);
    let s0_pos = slot0.absolute_position();
    let s0_size = slot0.size();
    let s1_pos = slot1.absolute_position();
    let s1_size = slot1.size();

    // Confirm real 4px gutter between rendered PaneSlot 0 and PaneSlot 1.
    let gutter_gap = s1_pos.x - (s0_pos.x + s0_size.width);
    assert!(
        (gutter_gap - 4.0).abs() < 0.5,
        "expected 4px inter-pane gutter between PaneSlots, got {gutter_gap}"
    );

    // Drag background tab 1 over:
    //  (a) the 4px inter-pane gutter -> must NOT highlight any drop zone!
    //  (b) pane 1's Right edge -> matches right half of rendered slot1 (< 0.5px).
    let tab1_pos_2 = element_center(&tab_touch_handle(&h.ui, 1));
    let gutter_mid = LogicalPosition::new(
        s0_pos.x + s0_size.width + gutter_gap * 0.5,
        s0_pos.y + s0_size.height * 0.5,
    );
    let slot1_right = LogicalPosition::new(
        s1_pos.x + s1_size.width * 0.90,
        s1_pos.y + s1_size.height * 0.50,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_pos_2,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_pos_2,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: gutter_mid,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(
        !h.ui.get_drop_zone_visible(),
        "pointer inside 4px inter-pane gutter must not highlight an adjacent pane"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: slot1_right,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        (s1_pos.x - area_pos.x) + s1_size.width * 0.5,
        s1_pos.y - area_pos.y,
        s1_size.width * 0.5,
        s1_size.height,
        "multi-pane (broadcast OFF) pane 1 Right edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: gutter_mid,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // 3) Multi-pane active tab with broadcast bar ON (46px bottom strip):
    //    both tab-dock Bottom edge and pane-chrome Center swap match rendered PaneSlot < 0.5px.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(4);
    assert!(h.ui.get_broadcast_active());

    let slot1_bc = pane_slot_for_pane(&h.ui, 1);
    let s1_bc_pos = slot1_bc.absolute_position();
    let s1_bc_size = slot1_bc.size();
    assert!(
        (s1_bc_size.height - (s1_size.height - 46.0)).abs() < 0.5,
        "broadcast bar must reduce PaneSlot height by 46px"
    );

    let p0_chrome_bc = element_center(&pane_chrome_body_for_pane(&h.ui, 0));
    let s1_bc_center = element_center(&slot1_bc);
    let s1_bc_bottom = LogicalPosition::new(
        s1_bc_pos.x + s1_bc_size.width * 0.50,
        s1_bc_pos.y + s1_bc_size.height * 0.90,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: p0_chrome_bc,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0_chrome_bc,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: s1_bc_center,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        s1_bc_pos.x - area_pos.x,
        s1_bc_pos.y - area_pos.y,
        s1_bc_size.width,
        s1_bc_size.height,
        "multi-pane (broadcast ON) pane 1 Center swap",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: s1_bc_bottom,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        s1_bc_pos.x - area_pos.x,
        (s1_bc_pos.y - area_pos.y) + s1_bc_size.height * 0.5,
        s1_bc_size.width,
        s1_bc_size.height * 0.5,
        "multi-pane (broadcast ON) pane 1 Bottom edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p0_chrome_bc,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // 4) Zoomed split tab (`pane_group.count() > 1` with `pane-zoomed == true`):
    //    `PaneSlot` still renders inside `pane-cards-area` with 4px outer gutter on all sides!
    h.ui.invoke_toggle_pane_zoom();
    pump_ticks(4);
    assert!(h.ui.get_pane_zoomed());
    let focused_id = h.ui.get_active_pane();
    let zoomed_slot = pane_slot_for_pane(&h.ui, focused_id);
    let z_pos = zoomed_slot.absolute_position();
    let z_size = zoomed_slot.size();
    assert!(
        ((z_pos.x - area_pos.x) - 4.0).abs() < 0.5 && ((z_pos.y - area_pos.y) - 4.0).abs() < 0.5,
        "zoomed split PaneSlot must keep 4px outer gutter, got ({}, {})",
        z_pos.x - area_pos.x,
        z_pos.y - area_pos.y
    );

    let tab1_zoom = element_center(&tab_touch_handle(&h.ui, 1));
    let zoomed_left = LogicalPosition::new(
        z_pos.x + z_size.width * 0.10,
        z_pos.y + z_size.height * 0.50,
    );
    let zoomed_bottom = LogicalPosition::new(
        z_pos.x + z_size.width * 0.50,
        z_pos.y + z_size.height * 0.90,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab1_zoom,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab1_zoom,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: zoomed_left,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        z_pos.x - area_pos.x,
        z_pos.y - area_pos.y,
        z_size.width * 0.5,
        z_size.height,
        "zoomed split Left edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: zoomed_bottom,
    });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        z_pos.x - area_pos.x,
        (z_pos.y - area_pos.y) + z_size.height * 0.5,
        z_size.width,
        z_size.height * 0.5,
        "zoomed split Bottom edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab1_zoom,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
}

/// Regression test for Carbon Finding 3:
/// 1) `reorder -> dock -> return-to-strip -> Escape -> release` (and pure strip
///    reorder -> Escape -> release) must cancel the tab drag, swallow Escape
///    without leaking to the active terminal, clear all markers/hints, and never
///    commit a reorder or dock on pointer release.
/// 2) A 9px vertical pointer jitter inside a background tab (`|dx| <= 4px`,
///    `py <= Theme.tab-dock-threshold`) must still fire `clicked()` and select
///    that tab.
fn reorder_dock_return_escape_cancels_and_vertical_jitter_still_clicks() {
    use slint::LogicalPosition;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1200.0, 800.0));
    pump_ticks(6);

    h.ui.invoke_new_tab(); // tab 1 ("shell 2")
    h.ui.invoke_new_tab(); // tab 2 ("shell 3")
    pump_ticks(2);
    h.ui.invoke_select_tab(0); // tab 0 ("shell 1") active
    pump_ticks(2);

    // Focus tab 0's terminal surface so any leaked Escape would be recorded on session 0.
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    pump_ticks(2);

    let tab_titles = |ui: &cm_ui::AppWindow| -> Vec<String> {
        let model = ui.get_tabs();
        (0..model.row_count())
            .map(|i| model.row_data(i).unwrap().title.to_string())
            .collect()
    };
    let initial_titles = tab_titles(&h.ui);
    assert_eq!(initial_titles, vec!["shell 1", "shell 2", "shell 3"]);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();
    let dock_left_edge = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );

    // 1) Pure strip reorder -> Escape -> release.
    let tab2_center = element_center(&tab_touch_handle(&h.ui, 2));
    let tab0_center = element_center(&tab_touch_handle(&h.ui, 0));
    let keys_before_reorder_esc = provider.terminal_key_events_for(0).len();

    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab2_center,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab2_center,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_center,
    });
    assert!(h.ui.get_tab_drag_active());
    assert!(!h.ui.get_drop_drag_active());
    assert!(find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_some());

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tab_drag_active());
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert_eq!(h.ui.get_tab_drag_target(), -1);
    assert!(find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_none());
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        keys_before_reorder_esc,
        "Escape during pure strip reorder must be swallowed, not leaked to terminal"
    );

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab0_center,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        tab_titles(&h.ui),
        initial_titles,
        "releasing after Escape during strip reorder must not reorder tabs"
    );

    // 2) reorder -> dock -> return-to-strip -> Escape -> release.
    let keys_before_roundtrip_esc = provider.terminal_key_events_for(0).len();
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab2_center,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: tab2_center,
        button: PointerEventButton::Left,
    });
    // Strip reorder:
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_center,
    });
    assert!(h.ui.get_tab_drag_active());
    assert!(find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_some());
    // Down into dock zone:
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: dock_left_edge,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());
    assert!(h.ui.get_tab_drag_active());
    // Return to strip (dock exits, drop-drag-active becomes false, tab-drag-active stays true):
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: tab0_center,
    });
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert!(h.ui.get_tab_drag_active());
    assert!(find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_some());

    // Escape after returning to strip must still cancel and swallow Escape!
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tab_drag_active());
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h.ui.get_tab_drag_source(), -1);
    assert_eq!(h.ui.get_tab_drag_target(), -1);
    assert!(find_by_id_opt(&h.ui, "Tab::tab-drop-marker").is_none());
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        keys_before_roundtrip_esc,
        "Escape after dock -> return-to-strip must be swallowed, not leaked to terminal"
    );

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: tab0_center,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(tab_titles(&h.ui), initial_titles, "zero reorder on release");
    assert_eq!(active_tab_pane_count(&h), 1, "zero dock on release");

    // 3) 9px vertical jitter inside background tab 1 (|dx| <= 4px, py <= Theme.tab-dock-threshold)
    //    must NOT start a drag and must still fire clicked() to select tab 1!
    let tab1_touch = tab_touch_handle(&h.ui, 1);
    let t1_pos = tab1_touch.absolute_position();
    let t1_size = tab1_touch.size();
    let press_pos = LogicalPosition::new(t1_pos.x + t1_size.width * 0.5, t1_pos.y + 6.0);
    let jitter_pos = LogicalPosition::new(press_pos.x + 4.0, press_pos.y + 9.0);
    assert!(
        jitter_pos.y - area_pos.y <= 16.0,
        "vertical jitter must stay above Theme.tab-dock-threshold"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: press_pos,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: press_pos,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: jitter_pos,
    });
    assert!(
        !h.ui.get_tab_drag_active(),
        "9px vertical jitter inside tab strip must not start a tab drag"
    );
    assert!(
        !h.ui.get_drop_drag_active(),
        "9px vertical jitter inside tab strip must not enter dock mode"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: jitter_pos,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        h.ui.get_active_tab(),
        1,
        "9px vertical jitter inside a background tab must still fire clicked() and select tab 1"
    );
    assert_eq!(tab_titles(&h.ui), initial_titles);
}

fn conn_row_by_label(ui: &cm_ui::AppWindow, label: &str) -> i_slint_backend_testing::ElementHandle {
    i_slint_backend_testing::ElementHandle::find_by_element_id(ui, "AppWindow::conn-row")
        .find(|row| row.accessible_label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("connection row {label:?} not found"))
}

fn conn_row_drag_origin(row: &i_slint_backend_testing::ElementHandle) -> slint::LogicalPosition {
    let origin = row.absolute_position();
    let size = row.size();
    slint::LogicalPosition::new(origin.x + 40.0, origin.y + size.height * 0.5)
}

/// P14.14 Slice (b): Dragging saved SSH, RDP, and Local connections from the
/// connection tree onto all 4 edge zones of single-pane and multi-pane session
/// areas previews with `< 0.5px` alignment and calls `connect_in_split_at` at
/// the exact dropped `(target_pane, layout, side)` — bypassing P14.3's RDP
/// split picker.
fn tree_to_session_drag_splits_all_four_edges_for_ssh_rdp_and_local_with_exact_preview() {
    use slint::LogicalPosition;
    use slint::platform::{PointerEventButton, WindowEvent};

    let (h, repo, provider) = support::harness_with_memory_secrets();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 800.0));
    pump_ticks(6);

    // Seed saved SSH (Agent), saved RDP (with stored credential), and saved Local profiles.
    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Drop SSH".into();
        form.kind = 0; // SSH
        form.host = "drop-ssh.example".into();
        form.username = "ops".into();
        form.auth_method = 2; // Agent
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Drop RDP".into();
        form.kind = 1; // RDP
        form.host = "drop-rdp.example".into();
        form.username = "admin".into();
        form.cred_mode = 1; // Inline
        form.inline_password = "rdp-secret".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Drop Local".into();
        form.kind = 3; // Local
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Drop SSH Top".into();
        form.kind = 0;
        form.host = "drop-top.example".into();
        form.username = "ops".into();
        form.auth_method = 2;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(4);
    assert_eq!(repo.list_connections().expect("list").len(), 4);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();

    // 1) Left edge on single-pane tab: drag "Drop SSH" -> opens on LEFT (x == 0.0, Side::Before).
    let ssh_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Drop SSH"));
    let left_edge = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: ssh_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: ssh_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: left_edge,
    });
    assert!(h.ui.get_tree_drag_active());
    assert!(h.ui.get_drop_drag_active());
    assert!(h.ui.get_drop_zone_visible());
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        0.0,
        0.0,
        area_size.width * 0.5,
        area_size.height,
        "tree-to-session single-pane Left edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: left_edge,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);

    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(provider.ssh_connect_count(), 1);
    let cells = h.ui.get_pane_cells();
    let ssh_cell = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.title.as_str() == "Drop SSH")
        .expect("Drop SSH pane");
    let orig_cell = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 0)
        .expect("original pane 0");
    assert!(
        ssh_cell.x < orig_cell.x,
        "Left edge drop must place Drop SSH to the left of pane 0 (ssh.x={}, orig.x={})",
        ssh_cell.x,
        orig_cell.x
    );

    // 2) Right edge on pane 0 (even though pane 1 is currently focused!):
    //    drag saved "Drop RDP" onto Right edge of pane 0 -> opens RDP directly (no picker!).
    let slot0 = pane_slot_for_pane(&h.ui, 0);
    let s0_pos = slot0.absolute_position();
    let s0_size = slot0.size();
    let rdp_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Drop RDP"));
    let s0_right = LogicalPosition::new(
        s0_pos.x + s0_size.width * 0.90,
        s0_pos.y + s0_size.height * 0.50,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: rdp_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: rdp_start,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: s0_right });
    assert!(h.ui.get_drop_zone_visible());
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        (s0_pos.x - area_pos.x) + s0_size.width * 0.5,
        s0_pos.y - area_pos.y,
        s0_size.width * 0.5,
        s0_size.height,
        "tree-to-session multi-pane pane 0 Right edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: s0_right,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);

    assert!(
        !h.ui.get_palette_open(),
        "tree-to-session RDP drop must connect directly without opening P14.3 split picker"
    );
    assert_eq!(active_tab_pane_count(&h), 3);
    assert_eq!(provider.rdp_connect_count(), 1);
    let cells = h.ui.get_pane_cells();
    let rdp_cell = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.title.as_str() == "Drop RDP")
        .expect("Drop RDP pane");
    assert!(rdp_cell.is_rdp);
    let p0_after = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 0)
        .unwrap();
    assert!(
        rdp_cell.x > p0_after.x,
        "Right edge drop on pane 0 must place Drop RDP to the right of pane 0"
    );

    // 3) Top edge on pane 1 ("Drop SSH"): drag "Drop SSH Top" -> placed above pane 1 (y == 0.0).
    let slot1 = pane_slot_for_pane(&h.ui, 1);
    let s1_pos = slot1.absolute_position();
    let s1_size = slot1.size();
    let top_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Drop SSH Top"));
    let s1_top = LogicalPosition::new(
        s1_pos.x + s1_size.width * 0.50,
        s1_pos.y + s1_size.height * 0.10,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: top_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: top_start,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: s1_top });
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        s1_pos.x - area_pos.x,
        s1_pos.y - area_pos.y,
        s1_size.width,
        s1_size.height * 0.5,
        "tree-to-session pane 1 Top edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: s1_top,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);
    assert_eq!(active_tab_pane_count(&h), 4);
    assert_eq!(provider.ssh_connect_count(), 2);
    let cells = h.ui.get_pane_cells();
    let top_cell = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.title.as_str() == "Drop SSH Top")
        .unwrap();
    let p1_after = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 1)
        .unwrap();
    assert!(
        top_cell.y < p1_after.y && (top_cell.x - p1_after.x).abs() < 1e-3,
        "Top edge drop on pane 1 must place Drop SSH Top directly above pane 1"
    );

    // 4) Bottom edge on pane 0: drag "Drop Local" -> placed below pane 0.
    let slot0_b = pane_slot_for_pane(&h.ui, 0);
    let s0b_pos = slot0_b.absolute_position();
    let s0b_size = slot0_b.size();
    let local_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Drop Local"));
    let s0_bottom = LogicalPosition::new(
        s0b_pos.x + s0b_size.width * 0.50,
        s0b_pos.y + s0b_size.height * 0.90,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: local_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: local_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: s0_bottom,
    });
    assert_preview_matches_rect(
        &h.ui,
        area_pos,
        s0b_pos.x - area_pos.x,
        (s0b_pos.y - area_pos.y) + s0b_size.height * 0.5,
        s0b_size.width,
        s0b_size.height * 0.5,
        "tree-to-session pane 0 Bottom edge",
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: s0_bottom,
        button: PointerEventButton::Left,
    });
    pump_ticks(6);
    assert_eq!(active_tab_pane_count(&h), 5);
    let cells = h.ui.get_pane_cells();
    let local_cell = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.title.as_str() == "Drop Local")
        .unwrap();
    let p0_final = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 0)
        .unwrap();
    assert!(
        local_cell.y > p0_final.y && (local_cell.x - p0_final.x).abs() < 1e-3,
        "Bottom edge drop on pane 0 must place Drop Local directly below pane 0"
    );
}

/// P14.14 Slice (b) tree-to-session eligibility & mode switching:
/// - Dragging a group row onto `session-area` never shows split drop zones
/// - Moving connection back into tree clears session overlay & status hint
/// - Active tab is Home -> no drop zones, status hint `"Open a session first to split into it"`
/// - Active tab at `MAX_PANES` -> no drop zones, status hint `"Pane limit reached (6 panes max)"`
/// - Agent-mode execute gate (`agent_mode_execute_blocked`) -> no drop zones, hint, and drop refused with toast
fn tree_to_session_drag_guards_home_max_panes_group_return_and_execute_gate() {
    use slint::LogicalPosition;
    use slint::platform::{PointerEventButton, WindowEvent};
    use std::sync::atomic::Ordering;

    // Part A: Home destination, group row over session, return-to-tree, and MAX_PANES.
    let (h, _repo, provider) = harness_with(false); // starts on Home (launchpad)
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 800.0));
    pump_ticks(4);

    h.ui.invoke_new_group("".into());
    {
        let mut form = h.ui.get_group_form();
        form.name = "Guard Group".into();
        h.ui.set_group_form(form);
    }
    find_by_id(&h.ui, "GroupEditor::group-save-btn").invoke_accessible_default_action();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Guard SSH".into();
        form.kind = 0;
        form.host = "guard-ssh.example".into();
        form.username = "ops".into();
        form.auth_method = 2;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(4);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();
    let sess_left = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );

    // 1) Home destination shows hint & no drop zone; moving back to tree clears overlay & hint.
    let conn_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Guard SSH"));
    let grp_mid = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Guard Group"));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: conn_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: conn_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: sess_left,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        "Open a session first to split into it"
    );

    // Move back into sidebar tree over Guard Group -> session overlay & hint clear, group highlights!
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: grp_mid });
    assert!(!h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    assert_eq!(h.ui.get_tree_drop_group_index(), 0);
    // Release back on start row (no-op) so Guard SSH stays at root.
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: conn_start,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(provider.ssh_connect_count(), 0);

    // 2) Open a real session tab, verify dragging a GROUP onto session-area never activates drop overlay.
    h.ui.invoke_new_tab();
    pump_ticks(4);
    let grp_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Guard Group"));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: grp_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: grp_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: sess_left,
    });
    assert!(h.ui.get_tree_drag_active());
    assert!(
        !h.ui.get_drop_drag_active(),
        "dragging a group row over session-area must never activate session drop overlay"
    );
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(h.ui.get_drag_status_hint().as_str(), "");
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: sess_left,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    // 3) Fill active tab to MAX_PANES (6 panes) -> shows pane limit hint and refuses drop.
    // Arrange a 3x2 grid so every pane clears the 160x96 content floor.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_h();
    for col in 0..3 {
        h.ui.invoke_pane_focused(col);
        h.ui.invoke_split_pane_v();
    }
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), cm_session::MAX_PANES as i32);

    let conn_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Guard SSH"));
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: conn_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: conn_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: sess_left,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(!h.ui.get_drop_zone_visible());
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        format!("Pane limit reached ({} panes max)", cm_session::MAX_PANES)
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: sess_left,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(provider.ssh_connect_count(), 0);
    assert_eq!(active_tab_pane_count(&h), cm_session::MAX_PANES as i32);

    // Part B: Agent-mode execute gate refusal (SSH AND Local).
    let agent_mode = support::agent_mode_fixture(0, true, true, false);
    let interaction_count = agent_mode.mcp_interaction_count.clone();
    let (h, _repo, provider) = support::harness_with_agent_mode(true, Some(agent_mode));
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 800.0));
    pump_ticks(4);

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Gated SSH".into();
        form.kind = 0;
        form.host = "gated-ssh.example".into();
        form.username = "ops".into();
        form.auth_method = 2;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(2);

    // Engage agent-mode write interaction without execute scope.
    interaction_count.store(1, Ordering::SeqCst);

    let area = find_by_id(&h.ui, "AppWindow::session-area");
    let area_pos = area.absolute_position();
    let area_size = area.size();
    let sess_left = LogicalPosition::new(
        area_pos.x + area_size.width * 0.10,
        area_pos.y + area_size.height * 0.50,
    );
    let gated_start = conn_row_drag_origin(&conn_row_by_label(&h.ui, "Gated SSH"));
    let toasts_before = h.ui.get_toasts().row_count();

    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: gated_start,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: gated_start,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: sess_left,
    });
    assert!(h.ui.get_drop_drag_active());
    assert!(
        !h.ui.get_drop_zone_visible(),
        "execute-blocked agent mode must suppress drop zones"
    );
    assert_eq!(
        h.ui.get_drag_status_hint().as_str(),
        "agent mode: execute scope not granted"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: sess_left,
        button: PointerEventButton::Left,
    });
    pump_ticks(4);

    assert_eq!(
        provider.ssh_connect_count(),
        0,
        "execute-blocked agent mode must refuse tree-to-session connect"
    );
    assert_eq!(active_tab_pane_count(&h), 1);
    assert!(h.ui.get_toasts().row_count() > toasts_before);
    let toast =
        h.ui.get_toasts()
            .row_data(h.ui.get_toasts().row_count() - 1)
            .unwrap();
    assert!(
        toast.message.contains("execute scope not granted"),
        "expected execute-gate toast, got {:?}",
        toast.message
    );
}

fn pane_cell_broadcast_flags(h: &cm_ui::TestHarness) -> Vec<(i32, bool)> {
    let model = h.ui.get_pane_cells();
    (0..model.row_count())
        .filter_map(|i| model.row_data(i))
        .map(|cell| (cell.pane, cell.receives_broadcast))
        .collect()
}

/// P14.10 Part A: toggling broadcast and switching between "all panes",
/// custom selections, and saved groups marks the exact resolved target set
/// in place via `set_row_data` without recreating `PaneSlot` elements or
/// dropping live keyboard focus. Single-pane tabs stay unmarked (no pane
/// header), and switching split tabs reflects each tab's own target set.
fn broadcast_marking_matches_target_sets_and_updates_in_place_preserving_focus() {
    use i_slint_backend_testing::ElementHandle;

    let (h, _repo, provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 800.0));
    pump_ticks(2);

    // Single-pane tab with broadcast on: no pane cells or pane badges.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(h.ui.get_pane_cells().row_count(), 0);
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        0,
        "single-pane tab must not render per-pane broadcast badges"
    );
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);

    // Split into 3 panes and seed initial frames so render counts are live.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 3);

    let grid = fixture_grid(24, 80, 10);
    for id in 0..3 {
        provider.publish_terminal_grid(id, grid.clone());
    }
    pump_ticks(2);

    // Focus pane 0 so keyboard input lands on pane 0's FocusScope.
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_focus_active_session();
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 0);

    // Broadcast off: every cell reports `receives_broadcast == false` and 0 badges exist.
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, false), (2, false)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        0
    );

    // Capture live PaneSlot element handles and frame render counts before
    // toggling broadcast and switching targets — `set_row_data` must keep
    // every PaneSlot alive and avoid unnecessary terminal re-renders.
    let slot_handles: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome").collect();
    assert_eq!(slot_handles.len(), 3);
    let counts_before = h.active_tab_pane_render_counts();

    // 1. Toggle broadcast ON -> "all panes" marks panes 0, 1, 2.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, true), (2, true)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        3
    );
    for icon in ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-icon") {
        assert_eq!(icon.accessible_label().as_deref(), Some("\u{EAAD}"));
    }
    for lbl in ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-label") {
        assert_eq!(lbl.accessible_label().as_deref(), Some("Broadcast"));
    }
    assert!(
        slot_handles.iter().all(ElementHandle::is_valid),
        "toggling broadcast on must update via set_row_data without recreating PaneSlots"
    );
    assert_eq!(
        h.active_tab_pane_render_counts(),
        counts_before,
        "toggling broadcast must not re-render terminal grids"
    );

    // Keyboard focus survived: typing 'a' fans out to all 3 panes.
    let before_all: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "a".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "a".into() });
    for (i, &before_len) in before_all.iter().enumerate() {
        assert_eq!(
            provider.terminal_key_events_for(i).len(),
            before_len + 1,
            "all-panes broadcast must deliver key to pane {i}"
        );
    }

    // 2. Switch to custom selection {0, 2} via targeting popup.
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 3 panes");
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, false), (2, true)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        2
    );
    assert!(
        slot_handles.iter().all(ElementHandle::is_valid),
        "changing target to custom selection must update via set_row_data without recreating PaneSlots"
    );
    assert_eq!(h.active_tab_pane_render_counts(), counts_before);

    // Keyboard focus still alive: typing 'b' fans out ONLY to panes 0 and 2.
    let before_custom: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "b".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "b".into() });
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        before_custom[0] + 1
    );
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_custom[1],
        "unmarked pane 1 must not receive broadcast input"
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        before_custom[2] + 1
    );

    // 3. Save a named group "ops" targeting pane 1 only, switch to "all panes",
    //    then re-select the saved group — PaneSlots still survive in place.
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    // Uncheck Pane 1 & Pane 3, check Pane 2.
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    h.ui.set_broadcast_group_name_draft("ops".into());
    h.ui.invoke_save_broadcast_group();
    pump_ticks(1);

    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "group: ops");
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, true), (2, false)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        1
    );
    assert!(slot_handles.iter().all(ElementHandle::is_valid));

    // Switch back to "all panes" and then re-select saved group index 0.
    h.ui.invoke_select_broadcast_visible();
    pump_ticks(1);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, true), (2, true)]
    );
    assert!(slot_handles.iter().all(ElementHandle::is_valid));

    h.ui.invoke_select_broadcast_group(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "group: ops");
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, true), (2, false)]
    );
    assert!(slot_handles.iter().all(ElementHandle::is_valid));

    // Keyboard focus survived saved-group switching: typing 'c' hits ONLY pane 1.
    let before_group: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "c".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "c".into() });
    assert_eq!(provider.terminal_key_events_for(0).len(), before_group[0]);
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_group[1] + 1,
        "saved group 'ops' must deliver key only to pane 1"
    );
    assert_eq!(provider.terminal_key_events_for(2).len(), before_group[2]);

    // 4. Toggle broadcast OFF -> all marks clear in place, focus still on pane 0.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert!(!h.ui.get_broadcast_active());
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, false), (2, false)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        0
    );
    assert!(
        slot_handles.iter().all(ElementHandle::is_valid),
        "toggling broadcast off must update via set_row_data without recreating PaneSlots"
    );
    let before_off: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "d".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "d".into() });
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        before_off[0] + 1,
        "focused pane 0 must still hold keyboard focus after full broadcast cycle"
    );
    assert_eq!(provider.terminal_key_events_for(1).len(), before_off[1]);
    assert_eq!(provider.terminal_key_events_for(2).len(), before_off[2]);

    // 5. Tab switching while broadcast is ON: marks reflect each tab's own target.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, true), (2, false)]
    );
    h.ui.invoke_new_tab();
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, true)],
        "new split tab defaults to all panes receiving while broadcast is active"
    );
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, true), (2, false)],
        "switching back to tab 0 must restore its saved-group marks"
    );
}

/// P14.10 Part A: closing a pane in a split tab re-evaluates `receives_broadcast`
/// on surviving panes (remapping indices cleanly), and a focused receiving pane
/// retains its distinct 2px accent top bar alongside the broadcast badge/border
/// without clipping pane header action buttons.
fn broadcast_marking_reevaluates_on_pane_close_and_keeps_focus_bar_distinct() {
    use i_slint_backend_testing::ElementHandle;

    let (h, _repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(960.0, 640.0));
    pump_ticks(2);

    // Create 3 panes and target custom set {0, 2}; focus pane 0 so pane 0 is
    // both focused AND receiving, pane 1 is unfocused & non-receiving, and
    // pane 2 is unfocused & receiving.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    h.ui.invoke_toggle_broadcast();
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(2);

    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, false), (2, true)]
    );

    // Focused receiving pane keeps the 2px accent top bar (`pane-active-bar`)
    // AND has a broadcast badge that never clips the action buttons.
    let active_bars: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-active-bar").collect();
    assert_eq!(
        active_bars.len(),
        1,
        "exactly the focused pane must show the 2px accent top bar"
    );
    assert!(
        (active_bars[0].size().height - 2.0).abs() <= 0.5,
        "pane-active-bar must remain 2px tall, got {}",
        active_bars[0].size().height
    );
    let scrims: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-inactive-scrim").collect();
    assert_eq!(
        scrims.len(),
        2,
        "both unfocused panes (including non-receiving pane 1) must keep P14.1 inactive dim"
    );

    // Verify focused receiving pane's badge sits inside pane-chrome and strictly
    // left of its split/actions/close buttons (no clipping).
    let chromes: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome").collect();
    let badges: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").collect();
    let close_btns: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-disconnect-btn").collect();
    assert_eq!(chromes.len(), 3);
    assert_eq!(badges.len(), 2);
    assert_eq!(close_btns.len(), 3);

    // Pane 0's active bar sits at the top of pane 0's chrome, and pane 0's
    // broadcast badge sits strictly left of pane 0's split-right button.
    let p0_chrome = &chromes[0];
    assert!(
        (active_bars[0].absolute_position().x - p0_chrome.absolute_position().x).abs() <= 1.0
            && (active_bars[0].absolute_position().y - p0_chrome.absolute_position().y).abs()
                <= 1.0,
        "pane-active-bar must anchor at the top of focused receiving pane 0"
    );
    let p0_badge = &badges[0];
    let p0_split_right = find_by_id(&h.ui, "PaneSlot::pane-split-right-btn");
    assert!(
        p0_badge.absolute_position().x + p0_badge.size().width
            <= p0_split_right.absolute_position().x + 0.5,
        "broadcast badge (right={}) must not overlap action buttons (left={})",
        p0_badge.absolute_position().x + p0_badge.size().width,
        p0_split_right.absolute_position().x
    );
    assert!(
        badges[1].absolute_position().x + badges[1].size().width
            <= close_btns[2].absolute_position().x + 0.5,
        "unfocused receiving pane badge must not overlap close button"
    );

    // Close non-receiving pane 1 -> surviving panes {0, 2} remap to {0, 1},
    // both marked as receiving.
    h.ui.invoke_pane_disconnect(1);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "2 of 2 panes");
    assert_eq!(pane_cell_broadcast_flags(&h), vec![(0, true), (1, true)]);
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        2
    );

    // Split again to 3 panes, target {0, 1}, then close targeted pane 0 ->
    // surviving pane 0 (former pane 1) stays marked, surviving pane 1 (former
    // excluded pane 2) MUST stay unmarked.
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 3);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, true), (2, false)]
    );
    h.ui.invoke_pane_disconnect(0);
    assert!(h.ui.get_close_confirm_open());
    h.ui.invoke_close_confirm_accept();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, false)],
        "closing targeted pane 0 must remap {{0, 1}} -> {{0}} and never leak mark onto former pane 2"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        1
    );
}

/// P14.10 Part A: `Theme.color-broadcast` and `Theme.color-broadcast-subtle`
/// define distinct warning-hue tokens for both Dark and Light themes that stay
/// clearly separate from `Theme.color-accent` (all presets) and fixed status
/// colors while meeting WCAG AA (>= 4.5:1) normal-text contrast on every
/// chrome surface and on `Theme.color-broadcast-subtle`.
fn broadcast_theme_tokens_distinct_and_wcag_readable_dark_and_light() {
    fn luminance(r: u8, g: u8, b: u8) -> f64 {
        let lin = |c: u8| {
            let v = f64::from(c) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    }

    fn contrast_ratio(fg: slint::Color, bg_rgb: (u8, u8, u8)) -> f64 {
        let f = fg.to_argb_u8();
        let l1 = luminance(f.red, f.green, f.blue);
        let l2 = luminance(bg_rgb.0, bg_rgb.1, bg_rgb.2);
        (l1.max(l2) + 0.05) / (l1.min(l2) + 0.05)
    }

    fn composite(over: slint::Color, under: slint::Color) -> (u8, u8, u8) {
        let o = over.to_argb_u8();
        let u = under.to_argb_u8();
        let a = f64::from(o.alpha) / 255.0;
        let ch = |fg: u8, bg: u8| (f64::from(fg) * a + f64::from(bg) * (1.0 - a)).round() as u8;
        (ch(o.red, u.red), ch(o.green, u.green), ch(o.blue, u.blue))
    }

    fn rgb_distance(a: slint::Color, b: slint::Color) -> f64 {
        let a = a.to_argb_u8();
        let b = b.to_argb_u8();
        let dr = f64::from(a.red) - f64::from(b.red);
        let dg = f64::from(a.green) - f64::from(b.green);
        let db = f64::from(a.blue) - f64::from(b.blue);
        (dr * dr + dg * dg + db * db).sqrt()
    }

    let (h, _repo, _provider) = harness();
    let theme = h.ui.global::<cm_ui::Theme>();
    let presets: Vec<slint::Color> = theme.get_accent_presets().iter().collect();
    assert!(!presets.is_empty());

    let mut dark_bc = None;
    let mut light_bc = None;

    for dark_mode in [true, false] {
        theme.set_dark_mode(dark_mode);
        let bc = theme.get_color_broadcast();
        let bc_subtle = theme.get_color_broadcast_subtle();
        let bc_edge = theme.get_color_broadcast_edge();

        if dark_mode {
            dark_bc = Some(bc);
        } else {
            light_bc = Some(bc);
        }

        // Subtle and edge tokens are translucent tints of the broadcast hue.
        assert!(
            bc_subtle.to_argb_u8().alpha > 0 && bc_subtle.to_argb_u8().alpha < 128,
            "color-broadcast-subtle must be a low-alpha tint (dark_mode={dark_mode})"
        );
        assert!(
            bc_edge.to_argb_u8().alpha > bc_subtle.to_argb_u8().alpha,
            "color-broadcast-edge must be stronger than subtle (dark_mode={dark_mode})"
        );

        // Clearly distinct from every accent preset.
        for (idx, preset) in presets.iter().enumerate() {
            theme.set_accent(*preset);
            let accent = theme.get_color_accent();
            let dist = rgb_distance(bc, accent);
            assert!(
                dist >= 80.0,
                "color-broadcast must be distinct from accent preset {idx} (dist={dist:.1}, dark_mode={dark_mode})"
            );
        }

        // Clearly distinct from fixed status colors (connected/connecting/disconnected/error).
        for (name, status_color) in [
            ("connected", theme.get_color_connected()),
            ("connecting", theme.get_color_connecting()),
            ("disconnected", theme.get_color_disconnected()),
            ("error", theme.get_color_error()),
        ] {
            let dist = rgb_distance(bc, status_color);
            assert!(
                dist >= 35.0,
                "color-broadcast must be distinct from status '{name}' (dist={dist:.1}, dark_mode={dark_mode})"
            );
        }

        // WCAG AA (>= 4.5:1) normal-text contrast on every surface AND over
        // `color-broadcast-subtle` composited onto every surface.
        let surfaces = [
            ("strip", theme.get_color_strip()),
            ("base", theme.get_color_base()),
            ("elevated", theme.get_color_elevated()),
            ("card", theme.get_color_card()),
            ("overlay", theme.get_color_overlay()),
        ];
        for (sname, surface) in surfaces {
            let s = surface.to_argb_u8();
            let direct = contrast_ratio(bc, (s.red, s.green, s.blue));
            assert!(
                direct >= 4.5,
                "color-broadcast contrast on {sname} is {direct:.2}:1 (< 4.5:1, dark_mode={dark_mode})"
            );
            let tinted = composite(bc_subtle, surface);
            let over_subtle = contrast_ratio(bc, tinted);
            assert!(
                over_subtle >= 4.5,
                "color-broadcast contrast on color-broadcast-subtle over {sname} is {over_subtle:.2}:1 (< 4.5:1, dark_mode={dark_mode})"
            );
        }
    }

    assert_ne!(
        dark_bc, light_bc,
        "color-broadcast must define distinct tuned values for dark and light themes"
    );
}

/// P14.10 Part A Finding #1: mixed Terminal + RDP splits and disconnected/dead
/// terminal panes never receive broadcast keystrokes or `receives_broadcast`
/// markings, and live status transitions update `PaneCell.receives_broadcast`
/// in place via `set_row_data` without rebuilding `PaneSlot`s.
fn broadcast_excludes_rdp_and_dead_panes_and_updates_status_in_place() {
    use i_slint_backend_testing::ElementHandle;

    let (h, _repo, provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1100.0, 720.0));
    pump_ticks(2);

    // Pane 0 = initial local terminal (session 0).
    // Pane 1 = local terminal (session 1) with a test-controlled status cell.
    let pane1_status =
        std::sync::Arc::new(std::sync::Mutex::new(cm_core::SessionStatus::Connected));
    provider.script_next_local(pane1_status.clone());
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(active_tab_pane_count(&h), 2);

    // Open an RDP tab (session 2, rdp_index 0) and join it into Tab 0 -> pane 2.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("bc-rdp.example".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret("secret".into());
    h.ui.invoke_qc_connect();
    provider.publish_rdp_frame(0, 800, 600);
    pump_ticks(2);

    let term_tab_id = h.ui.get_tabs().row_data(0).unwrap().id;
    let rdp_tab_id = h.ui.get_tabs().row_data(1).unwrap().id;
    h.ui.invoke_tab_move_into_split(rdp_tab_id, term_tab_id, 1);
    pump_ticks(3);
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(active_tab_pane_count(&h), 3);

    let grid = fixture_grid(24, 80, 10);
    provider.publish_terminal_grid(0, grid.clone());
    provider.publish_terminal_grid(1, grid);
    pump_ticks(2);

    // Focus pane 0 so keyboard input is routed through pane 0's FocusScope.
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_focus_active_session();
    pump_ticks(2);
    assert_eq!(h.ui.get_active_pane(), 0);

    // Enable broadcast ("all panes"): live terminal panes 0 and 1 are marked,
    // while RDP pane 2 MUST be excluded from both marks and key delivery.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    assert!(h.ui.get_broadcast_active());
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, true), (2, false)],
        "RDP pane 2 must not be marked as receiving broadcast"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        2
    );

    let before_rdp_check: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "x".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "x".into() });
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        before_rdp_check[0] + 1
    );
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_rdp_check[1] + 1
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        before_rdp_check[2],
        "RDP pane 2 must never receive terminal broadcast keystrokes"
    );

    // Live transition of pane 1 to Disconnected must clear pane 1's broadcast
    // mark and badge IN PLACE via `set_row_data` (keeping PaneSlot handles valid).
    let slot_handles: Vec<ElementHandle> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome").collect();
    assert_eq!(slot_handles.len(), 3);

    *pane1_status.lock().unwrap() = cm_core::SessionStatus::Disconnected;
    pump_ticks(1);
    assert!(
        slot_handles.iter().all(ElementHandle::is_valid),
        "live status transition to Disconnected must update PaneCell in place without rebuild"
    );
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, true), (1, false), (2, false)],
        "Disconnected terminal pane 1 must drop receives_broadcast immediately"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        1
    );

    // Keystrokes now reach ONLY live terminal pane 0.
    let before_dead_check: Vec<usize> = (0..3)
        .map(|i| provider.terminal_key_events_for(i).len())
        .collect();
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "y".into() });
    h.ui.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "y".into() });
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        before_dead_check[0] + 1
    );
    assert_eq!(
        provider.terminal_key_events_for(1).len(),
        before_dead_check[1],
        "Disconnected pane 1 must not receive broadcast keystrokes"
    );
    assert_eq!(
        provider.terminal_key_events_for(2).len(),
        before_dead_check[2],
        "RDP pane 2 must not receive broadcast keystrokes"
    );

    // Even if the user explicitly picks pane 1 (Disconnected) and pane 2 (RDP)
    // in a custom broadcast target, neither may show `receives_broadcast` or
    // receive keystrokes.
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 2").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    find_by_id(&h.ui, "AppWindow::apply-broadcast-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, false), (2, false)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        0
    );

    // Transitioning pane 1 back to Connected restores its broadcast mark in place.
    *pane1_status.lock().unwrap() = cm_core::SessionStatus::Connected;
    pump_ticks(1);
    assert!(slot_handles.iter().all(ElementHandle::is_valid));
    assert_eq!(
        pane_cell_broadcast_flags(&h),
        vec![(0, false), (1, true), (2, false)]
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").count(),
        1
    );
}

/// P14.10 Part A Finding #3: at compact `520x400` window sizes (both sidebar
/// open and sidebar collapsed), split-pane headers keep `pane-broadcast-badge`
/// visible and unclipped inside `chrome-body` / `PaneSlot` and preserve a
/// strictly positive width for `pane-title`.
fn broadcast_compact_split_header_preserves_title_and_unclipped_badge_at_520x400() {
    use i_slint_backend_testing::{AccessibleRole, ElementHandle};

    let (h, _repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    // Build the 2-pane split at a readable viewport, then shrink to 520x400 so
    // the test exercises compact-header rendering without bypassing the 160x96
    // split-creation floor guard.
    h.ui.window()
        .set_size(slint::LogicalSize::new(1000.0, 680.0));
    pump_ticks(2);

    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(2);
    h.ui.invoke_pane_focused(0);
    h.ui.invoke_toggle_broadcast();
    pump_ticks(2);

    // 1. Sidebar open (default 252px): each HSplit pane is ultra-narrow (< 132px).
    //    Inline split buttons hide (keeping `…` and `✕`), broadcast badge
    //    collapses to the icon-only pill while keeping its accessible label,
    //    and both `pane-title` and `pane-broadcast-badge` fit cleanly unclipped.
    assert!(!h.ui.get_sidebar_collapsed());
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-split-right-btn").count(),
        0,
        "ultra-narrow (< 132px) split pane must hide inline split-right button"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-split-down-btn").count(),
        0,
        "ultra-narrow (< 132px) split pane must hide inline split-down button"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-actions-btn").count(),
        1,
        "focused ultra-narrow pane must retain pane-actions (`…`) button"
    );
    assert_eq!(
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-label").count(),
        0,
        "compact header budget (< 112px) must collapse Broadcast text to icon-only pill"
    );

    let assert_compact_header_geometry = |context: &str, expected_panes: usize| {
        let chromes: Vec<ElementHandle> =
            ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome").collect();
        let bodies: Vec<ElementHandle> =
            ElementHandle::find_by_element_id(&h.ui, "PaneSlot::chrome-body").collect();
        let titles: Vec<ElementHandle> =
            ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-title").collect();
        let badges: Vec<ElementHandle> =
            ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-broadcast-badge").collect();
        let close_btns: Vec<ElementHandle> =
            ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-disconnect-btn").collect();
        assert_eq!(
            chromes.len(),
            expected_panes,
            "{context}: pane-chrome count"
        );
        assert_eq!(bodies.len(), expected_panes, "{context}: chrome-body count");
        assert_eq!(titles.len(), expected_panes, "{context}: pane-title count");
        assert_eq!(
            badges.len(),
            expected_panes,
            "{context}: pane-broadcast-badge count"
        );
        assert_eq!(
            close_btns.len(),
            expected_panes,
            "{context}: pane-disconnect-btn count"
        );

        for i in 0..expected_panes {
            let chrome_pos = chromes[i].absolute_position();
            let chrome_size = chromes[i].size();
            let body_pos = bodies[i].absolute_position();
            let body_size = bodies[i].size();
            let title_pos = titles[i].absolute_position();
            let title_size = titles[i].size();
            let badge_pos = badges[i].absolute_position();
            let badge_size = badges[i].size();
            let close_pos = close_btns[i].absolute_position();

            assert_eq!(
                badges[i].accessible_role(),
                Some(AccessibleRole::Text),
                "{context} pane {i}: badge must preserve text accessible role"
            );
            assert_eq!(
                badges[i].accessible_label().as_deref(),
                Some("Broadcast"),
                "{context} pane {i}: badge must preserve accessible-label even when icon-only"
            );
            assert!(
                title_size.width > 0.0,
                "{context} pane {i}: pane-title must keep strictly positive width (got {}, body_w={}, chrome_w={})",
                title_size.width,
                body_size.width,
                chrome_size.width
            );
            assert!(
                badge_size.width > 0.0 && badge_size.height > 0.0,
                "{context} pane {i}: pane-broadcast-badge must have positive size"
            );
            assert!(
                badge_pos.x >= body_pos.x - 0.5
                    && badge_pos.x + badge_size.width <= body_pos.x + body_size.width + 0.5,
                "{context} pane {i}: badge [{:.1}, {:.1}] must stay unclipped inside chrome-body [{:.1}, {:.1}]",
                badge_pos.x,
                badge_pos.x + badge_size.width,
                body_pos.x,
                body_pos.x + body_size.width
            );
            assert!(
                badge_pos.x + badge_size.width <= chrome_pos.x + chrome_size.width + 0.5,
                "{context} pane {i}: badge must stay inside PaneSlot chrome bounds"
            );
            assert!(
                title_pos.x + title_size.width <= badge_pos.x + 0.5,
                "{context} pane {i}: pane-title right ({:.1}) must stay left of badge ({:.1})",
                title_pos.x + title_size.width,
                badge_pos.x
            );
            assert!(
                badge_pos.x + badge_size.width <= close_pos.x + 0.5,
                "{context} pane {i}: badge right ({:.1}) must stay left of close button ({:.1})",
                badge_pos.x + badge_size.width,
                close_pos.x
            );
        }
    };

    assert_compact_header_geometry("520x400 sidebar-open 2-pane", 2);

    // 2. Sidebar collapsed at 520x400 with 2-pane HSplit and 3-pane HSplit.
    h.ui.set_sidebar_collapsed(true);
    pump_ticks(2);
    assert_compact_header_geometry("520x400 sidebar-collapsed 2-pane", 2);

    h.ui.window()
        .set_size(slint::LogicalSize::new(1000.0, 680.0));
    pump_ticks(2);
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(2);
    assert_compact_header_geometry("520x400 sidebar-collapsed 3-pane", 3);
}

/// P14.10 Part A Finding #4: opening a New/Home tab while broadcast has a
/// custom/group target refreshes `broadcast-target-label` cleanly, and
/// switching or closing tabs dismisses an open `broadcast-target` popup and
/// clears `bc_draft` so stale pane indices can never mutate the new tab.
fn broadcast_tab_transitions_refresh_label_dismiss_popup_and_clear_draft() {
    let (h, _repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window()
        .set_size(slint::LogicalSize::new(1000.0, 680.0));
    pump_ticks(2);

    // Build a 3-pane Tab 0 with broadcast ON and a saved named group "ops" -> {0, 2}.
    h.ui.invoke_split_pane_h();
    h.ui.invoke_split_pane_v();
    pump_ticks(2);
    h.ui.invoke_toggle_broadcast();
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 1").invoke_accessible_default_action();
    find_descendant_by_label(&h.ui.root_element(), "Pane 3").invoke_accessible_default_action();
    h.ui.set_broadcast_group_name_draft("ops".into());
    h.ui.invoke_save_broadcast_group();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "group: ops");

    // (a1) Opening a new tab while broadcast has a custom/group target must
    //      refresh `broadcast-target-label` immediately to the new tab's default ("all panes")
    //      and dismiss any open popup + draft.
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());
    h.ui.invoke_new_tab();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 1);
    assert!(
        !h.ui.get_broadcast_target_open(),
        "opening a new tab must dismiss an open broadcast-target popup"
    );
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "all panes",
        "opening a new tab must refresh broadcast-target-label to the new tab's target"
    );
    // Split Tab 1 so it has 2 panes (both receiving under "all panes").
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    assert_eq!(pane_cell_broadcast_flags(&h), vec![(0, true), (1, true)]);

    // Stale apply/save calls after dismissal must NOT mutate Tab 1.
    h.ui.invoke_apply_broadcast_custom();
    h.ui.set_broadcast_group_name_draft("stale".into());
    h.ui.invoke_save_broadcast_group();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
    assert_eq!(pane_cell_broadcast_flags(&h), vec![(0, true), (1, true)]);

    // (a2) Switch back to Tab 0 -> label restores "group: ops". Open popup on
    //      Tab 0 (draft = {0, 2}), then open Home tab -> popup closes, draft clears,
    //      and label updates to "all panes".
    h.ui.invoke_request_tab_select(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "group: ops");

    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());
    h.ui.invoke_open_home_tab();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_tab(), 0, "Home tab pins at index 0");
    assert!(
        !h.ui.get_broadcast_target_open(),
        "opening Home tab must dismiss an open broadcast-target popup"
    );
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "all panes",
        "opening Home tab must refresh broadcast-target-label"
    );

    // (b1) Switch to former Tab 0 (now index 1, 3 panes, "group: ops"), open
    //      popup with draft {0, 2}, then switch to Tab 2 (2 panes, "all panes"):
    //      popup must close, draft must clear, and Tab 2 must remain "all panes".
    h.ui.invoke_request_tab_select(1);
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "group: ops");
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());

    h.ui.invoke_request_tab_select(2);
    pump_ticks(1);
    assert!(
        !h.ui.get_broadcast_target_open(),
        "switching tabs must dismiss an open broadcast-target popup"
    );
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
    h.ui.invoke_apply_broadcast_custom();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_broadcast_target_label().as_str(),
        "all panes",
        "stale apply after tab switch must not mutate the newly active tab"
    );
    assert_eq!(pane_cell_broadcast_flags(&h), vec![(0, true), (1, true)]);

    // (b2) Switch back to Tab 1 (3 panes, "group: ops"), open popup (draft = {0, 2}),
    //      then close Tab 1 -> popup must close, draft must clear, and surviving
    //      Tab 2 (now index 1) must stay "all panes" with no stale draft leak.
    h.ui.invoke_request_tab_select(1);
    pump_ticks(1);
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    assert!(h.ui.get_broadcast_target_open());
    h.ui.invoke_close_tab(1);
    if h.ui.get_close_confirm_open() {
        h.ui.invoke_close_confirm_accept();
    }
    pump_ticks(2);
    assert!(
        !h.ui.get_broadcast_target_open(),
        "closing active tab must dismiss an open broadcast-target popup"
    );
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");
    h.ui.invoke_apply_broadcast_custom();
    pump_ticks(1);
    assert_eq!(h.ui.get_broadcast_target_label().as_str(), "all panes");

    // Re-opening the popup on the remaining 2-pane tab must show fresh unchecked
    // checkboxes (from BroadcastTarget::Visible), never Tab 1's stale {0, 2}.
    let active_idx = h.ui.get_active_tab();
    if active_idx == 0 {
        // Landed on Home; switch to the remaining 2-pane tab at index 1.
        h.ui.invoke_request_tab_select(1);
        pump_ticks(1);
    }
    assert_eq!(active_tab_pane_count(&h), 2);
    find_by_id(&h.ui, "AppWindow::bc-target-touch").invoke_accessible_default_action();
    let checks: Vec<bool> = h.ui.get_broadcast_pane_checks().iter().collect();
    assert_eq!(
        checks,
        vec![false, false],
        "re-opening popup on another tab must never inherit stale bc_draft indices"
    );
    h.ui.invoke_close_broadcast_target();
}

/// P14.10 Part B Slice (c): Per-pane effective colours on split pane headers,
/// focused-pane -> TabItem colour synchronization, in-place live update on edit
/// without destroying panes, coexistence with broadcast + focus bar at 520x400,
/// and colour preservation across detach/reattach and separate-to-new-tab.
fn split_pane_colours_sync_on_focus_live_edit_broadcast_compact_and_reattach() {
    use std::ops::ControlFlow;

    let (h, repo, _provider) = harness();

    // Create group "Prod" (Red = 1) with "prod-db" (inherits Red),
    // and standalone "dev-box" (Blue = 6).
    h.ui.invoke_new_group("".into());
    pump_ticks(1);
    {
        let mut g = h.ui.get_group_form();
        g.name = "Prod".into();
        g.color = 1; // red
        h.ui.set_group_form(g);
    }
    find_by_id(&h.ui, "GroupEditor::group-save-btn").invoke_accessible_default_action();
    pump_ticks(1);
    let prod = repo
        .list_groups()
        .expect("list_groups")
        .into_iter()
        .find(|g| g.name == "Prod")
        .expect("Prod saved");

    h.ui.invoke_new_connection(prod.id.get().to_string().into());
    pump_ticks(1);
    {
        let mut f = h.ui.get_profile_form();
        f.name = "prod-db".into();
        f.host = "prod-db.lab".into();
        f.auth_method = 2; // Agent
        f.color = 0; // inherit Red from Prod
        h.ui.set_profile_form(f);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);

    h.ui.invoke_new_connection("".into());
    pump_ticks(1);
    {
        let mut f = h.ui.get_profile_form();
        f.name = "dev-box".into();
        f.host = "dev-box.lab".into();
        f.auth_method = 2; // Agent
        f.color = 6; // blue
        h.ui.set_profile_form(f);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);

    let conns = repo.list_connections().expect("list_connections");
    let prod_db = conns.iter().find(|c| c.name == "prod-db").unwrap().clone();
    let dev_box = conns.iter().find(|c| c.name == "dev-box").unwrap().clone();

    // Expand Prod so prod-db is visible, launch prod-db into a new tab, then split with dev-box.
    let prod_group_row = (0..h.ui.get_connections().row_count())
        .find(|&i| h.ui.get_connections().row_data(i).unwrap().label == "Prod")
        .expect("Prod group row");
    if !h
        .ui
        .get_connections()
        .row_data(prod_group_row)
        .unwrap()
        .expanded
    {
        h.ui.invoke_toggle_conn_row(prod_group_row as i32);
        pump_ticks(1);
    }
    let prod_row = (0..h.ui.get_connections().row_count())
        .find(|&i| h.ui.get_connections().row_data(i).unwrap().label == "prod-db")
        .expect("prod-db row");
    h.ui.invoke_row_activated(prod_row as i32);
    pump_ticks(2);
    let split_tab_idx = h.ui.get_active_tab() as usize;
    assert_eq!(
        h.ui.get_tabs().row_data(split_tab_idx).unwrap().color_label,
        1
    );

    h.ui.invoke_connect_in_split_row(dev_box.id.get().to_string().into());
    pump_ticks(2);

    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    assert_eq!(
        h.ui.get_pane_cells().row_data(0).unwrap().color_label,
        1,
        "pane 0 (prod-db) must inherit Red (1)"
    );
    assert_eq!(
        h.ui.get_pane_cells().row_data(1).unwrap().color_label,
        6,
        "pane 1 (dev-box) must show Blue (6)"
    );
    // Newly opened pane 1 is focused, so the tab strip tracks Blue (6).
    assert_eq!(h.ui.get_active_pane(), 1);
    assert_eq!(
        h.ui.get_tabs().row_data(split_tab_idx).unwrap().color_label,
        6,
        "tab colour must sync with focused pane 1 (blue)"
    );

    // Focusing pane 0 switches tab colour back to Red (1).
    h.ui.invoke_pane_focused(0);
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 0);
    assert_eq!(
        h.ui.get_tabs().row_data(split_tab_idx).unwrap().color_label,
        1,
        "focusing pane 0 must sync tab colour to pane 0's effective colour (red)"
    );

    // Capture live PaneSlot handles before editing Prod's colour so we prove
    // the live colour update uses in-place `set_row_data` without destroying panes.
    let slot_handles: Vec<i_slint_backend_testing::ElementHandle> =
        i_slint_backend_testing::ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome")
            .collect();
    assert_eq!(slot_handles.len(), 2);

    // Live-editing Prod group from Red (1) -> Yellow (3) updates BOTH pane 0
    // and the tab in place without destroying panes or changing active pane!
    h.ui.invoke_edit_group(prod.id.get().to_string().into());
    pump_ticks(1);
    {
        let mut g = h.ui.get_group_form();
        g.color = 3; // yellow
        h.ui.set_group_form(g);
    }
    find_by_id(&h.ui, "GroupEditor::group-save-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert!(
        slot_handles.iter().all(|el| el.is_valid()),
        "live colour edit must update PaneCell in place via set_row_data without recreating PaneSlots"
    );

    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "live colour edit must preserve focused pane"
    );
    assert_eq!(
        h.ui.get_pane_cells().row_data(0).unwrap().color_label,
        3,
        "pane 0 must live-update to Yellow (3)"
    );
    assert_eq!(
        h.ui.get_pane_cells().row_data(1).unwrap().color_label,
        6,
        "pane 1 (dev-box) must stay Blue (6)"
    );
    assert_eq!(
        h.ui.get_tabs().row_data(split_tab_idx).unwrap().color_label,
        3,
        "tab must live-update to Yellow (3)"
    );

    // Turn broadcast ON and shrink to compact 520x400: verify pane-color-stripe,
    // pane-active-bar, pane-broadcast-badge, and pane-title all coexist unclipped.
    h.ui.invoke_toggle_broadcast();
    pump_ticks(1);
    h.ui.window()
        .set_size(slint::LogicalSize::new(520.0, 400.0));
    pump_ticks(2);

    let mut color_stripe_count = 0usize;
    let mut broadcast_badge_count = 0usize;
    let mut active_bar_count = 0usize;
    h.ui.root_element().visit_descendants(|elem| {
        match elem.id().as_deref() {
            Some("PaneSlot::pane-color-stripe") => {
                assert!(elem.size().width > 20.0 && elem.size().height >= 1.5);
                color_stripe_count += 1;
            }
            Some("PaneSlot::pane-broadcast-badge") => {
                assert!(elem.size().width > 0.0 && elem.size().height > 0.0);
                broadcast_badge_count += 1;
            }
            Some("PaneSlot::pane-active-bar") => {
                assert!(elem.size().width > 20.0 && elem.size().height >= 1.5);
                active_bar_count += 1;
            }
            _ => {}
        }
        ControlFlow::<()>::Continue(())
    });
    assert_eq!(
        color_stripe_count, 2,
        "both coloured panes must render pane-color-stripe"
    );
    assert_eq!(
        broadcast_badge_count, 2,
        "both receiving panes must render broadcast badge"
    );
    assert_eq!(
        active_bar_count, 1,
        "focused pane must keep its distinct 2px active bar"
    );

    // Verify each pane-color-stripe and pane-broadcast-badge sits within its pane-chrome at 520x400.
    let chromes: Vec<i_slint_backend_testing::ElementHandle> =
        i_slint_backend_testing::ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome")
            .collect();
    assert_eq!(chromes.len(), 2);
    for chrome in &chromes {
        let cp = chrome.absolute_position();
        let cs = chrome.size();
        let mut saw_stripe = false;
        let mut saw_badge = false;
        let mut saw_title = false;
        chrome.visit_descendants(|elem| {
            let p = elem.absolute_position();
            let s = elem.size();
            match elem.id().as_deref() {
                Some("PaneSlot::pane-color-stripe") => {
                    assert!(
                        p.x >= cp.x - 0.5
                            && p.x + s.width <= cp.x + cs.width + 0.5
                            && p.y >= cp.y - 0.5
                            && p.y + s.height <= cp.y + cs.height + 0.5,
                        "pane-color-stripe must stay inside pane-chrome at 520x400"
                    );
                    saw_stripe = true;
                }
                Some("PaneSlot::pane-broadcast-badge") => {
                    assert!(
                        p.x >= cp.x - 0.5 && p.x + s.width <= cp.x + cs.width + 0.5,
                        "pane-broadcast-badge must stay unclipped at 520x400"
                    );
                    saw_badge = true;
                }
                Some("PaneSlot::pane-title") => {
                    assert!(
                        s.width > 0.0,
                        "pane-title must keep strictly positive width at 520x400 (got {})",
                        s.width
                    );
                    saw_title = true;
                }
                _ => {}
            }
            ControlFlow::<()>::Continue(())
        });
        assert!(saw_stripe && saw_badge && saw_title);
    }

    h.ui.invoke_toggle_broadcast();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);

    // Detach pane 1 (dev-box, Blue 6) from the 2-pane split, then reattach it
    // as a new tab -> Blue (6) colour survives detach & reattach, while the
    // remaining single-pane split tab keeps prod-db's Yellow (3) colour!
    h.ui.invoke_pane_focused(1);
    pump_ticks(1);
    h.ui.invoke_detach_session();
    pump_ticks(2);
    assert_eq!(h.ui.get_detached_count(), 1);
    assert_eq!(
        h.ui.get_tabs().row_data(split_tab_idx).unwrap().color_label,
        3,
        "surviving pane 0 tab must keep prod-db's Yellow (3) colour"
    );

    h.ui.invoke_open_palette();
    pump_ticks(1);
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("reattach");
    pump_ticks(1);
    let actions = h.ui.get_palette_actions();
    let reattach_idx = (0..actions.row_count())
        .find(|&i| {
            let label = actions.row_data(i).unwrap().label;
            label.starts_with("Reattach:") && !label.contains("in split")
        })
        .expect("Reattach action in palette");
    h.ui.invoke_palette_activated(reattach_idx as i32);
    pump_ticks(2);
    let reattached_idx = h.ui.get_active_tab() as usize;
    assert_eq!(
        h.ui.get_tabs()
            .row_data(reattached_idx)
            .unwrap()
            .color_label,
        6,
        "detaching and reattaching a saved connection must preserve its effective colour"
    );

    // Split the reattached dev-box tab with prod-db and move pane 1 to a new tab
    // -> moving a pane to a new tab preserves its effective colour too!
    h.ui.invoke_connect_in_split_row(prod_db.id.get().to_string().into());
    pump_ticks(2);
    assert_eq!(h.ui.get_pane_cells().row_count(), 2);
    assert_eq!(h.ui.get_pane_cells().row_data(0).unwrap().color_label, 6);
    assert_eq!(h.ui.get_pane_cells().row_data(1).unwrap().color_label, 3);
    h.ui.invoke_open_session_actions();
    pump_ticks(1);
    let menu = find_singleton(&h.ui, "SessionActionsMenu");
    find_descendant_by_label(&menu, "Move pane to new tab").invoke_accessible_default_action();
    pump_ticks(2);
    let moved_tab_idx = h.ui.get_active_tab() as usize;
    assert_eq!(
        h.ui.get_tabs().row_data(moved_tab_idx).unwrap().color_label,
        3,
        "moving pane to a new tab must preserve its Yellow (3) colour"
    );
    assert_eq!(
        h.ui.get_tabs()
            .row_data(reattached_idx)
            .unwrap()
            .color_label,
        6,
        "source tab must keep dev-box's Blue (6) colour"
    );

    // Sanity-check prod_db still carries its persisted group inheritance.
    assert_eq!(prod_db.color, None);
}

fn split_extent_floor_refuses_sliver_and_clamps_dividers() {
    let (h, _repo, _provider) = harness();
    let theme = h.ui.global::<cm_ui::Theme>();
    let chrome_h = theme.get_pane_chrome_height();
    let gutter = theme.get_pane_split_gutter();

    // 1. Alternating splits at 1024x720 refuse the sliver split with warning toast.
    // Split once to mount `pane-area`, then pin the split container explicitly
    // so `split-area-init-timer` does not overwrite the 1024x720 test area.
    h.ui.invoke_split_area_resized(1024.0, 720.0);
    h.ui.invoke_split_pane_h();
    pump_ticks(2);
    h.ui.invoke_split_area_resized(1024.0, 720.0);
    pump_ticks(1);

    let toasts_before = h.ui.get_toasts().row_count();
    let mut refused = false;
    for step in 1..(cm_core::pane::MAX_PANES - 1) {
        let count_before = active_tab_pane_count(&h);
        if step % 2 == 0 {
            h.ui.invoke_split_pane_h();
        } else {
            h.ui.invoke_split_pane_v();
        }
        pump_ticks(1);
        if active_tab_pane_count(&h) == count_before {
            refused = true;
            break;
        }
    }
    assert!(
        refused,
        "alternating splits at 1024x720 must refuse the sliver pane"
    );
    assert_eq!(h.ui.get_toasts().row_count(), toasts_before + 1);
    let toast = h.ui.get_toasts().row_data(toasts_before).expect("toast");
    assert_eq!(toast.kind, 2, "sliver refusal must emit a warning toast");
    assert_eq!(
        toast.message.as_str(),
        "Not enough space to split this pane."
    );
    let limits = cm_core::pane::PaneExtentLimits::new(1024.0, 720.0, chrome_h, gutter);
    for i in 0..h.ui.get_pane_cells().row_count() {
        let cell = h.ui.get_pane_cells().row_data(i).unwrap();
        let (cw, ch) = limits.leaf_content_dims(cm_core::pane::PaneRect {
            pane: cell.pane as usize,
            x: cell.x,
            y: cell.y,
            w: cell.w,
            h: cell.h,
        });
        assert!(
            cw + 0.01 >= cm_core::pane::MIN_PANE_CONTENT_WIDTH
                && ch + 0.01 >= cm_core::pane::MIN_PANE_CONTENT_HEIGHT,
            "pane {} ({cw:.1}x{ch:.1}) fell below 160x96 floor",
            cell.pane
        );
    }

    // 2. Contiguous same-axis autobalanced H splits (33/33/33) stay allowed at 500x300.
    let (h_auto, _repo2, _provider2) = harness();
    h_auto.ui.invoke_split_area_resized(500.0, 300.0);
    h_auto.ui.invoke_split_pane_h();
    pump_ticks(2);
    h_auto.ui.invoke_split_area_resized(500.0, 300.0);
    pump_ticks(1);
    h_auto.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(
        active_tab_pane_count(&h_auto),
        3,
        "three equal HSplit panes must fit inside 500x300"
    );
    h_auto.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(
        active_tab_pane_count(&h_auto),
        3,
        "fourth contiguous HSplit pane must be refused inside 500x300"
    );

    // 3. Divider clamping prevents squashing below 160x96 on both HSplit and VSplit.
    let (h_div, _repo3, _provider3) = harness();
    h_div.ui.invoke_split_area_resized(644.0, 404.0);
    h_div.ui.invoke_split_pane_h();
    pump_ticks(2);
    h_div.ui.invoke_split_area_resized(644.0, 404.0);
    pump_ticks(1);
    let expected_h_min = (cm_core::pane::MIN_PANE_CONTENT_WIDTH + gutter) / (644.0 - gutter);
    h_div.ui.invoke_pane_divider_moved(0, 0.15);
    pump_ticks(1);
    assert!(
        (h_div.ui.get_pane_cells().row_data(0).unwrap().w - expected_h_min).abs() < 1e-4,
        "HSplit divider must clamp to minimum width floor"
    );

    let (v_div, _repo4, _provider4) = harness();
    v_div.ui.invoke_split_area_resized(644.0, 404.0);
    v_div.ui.invoke_split_pane_v();
    pump_ticks(2);
    v_div.ui.invoke_split_area_resized(644.0, 404.0);
    pump_ticks(1);
    let expected_v_max =
        1.0 - (cm_core::pane::MIN_PANE_CONTENT_HEIGHT + gutter + chrome_h) / (404.0 - gutter);
    v_div.ui.invoke_pane_divider_moved(0, 0.85);
    pump_ticks(1);
    assert!(
        (v_div.ui.get_pane_cells().row_data(0).unwrap().h - expected_v_max).abs() < 1e-4,
        "VSplit divider must clamp to minimum height floor"
    );
}

fn split_pane_auto_axis_balanced_grid_and_entry_points() {
    let (h, _repo, _provider) = harness();
    let theme = h.ui.global::<cm_ui::Theme>();
    let chrome_h = theme.get_pane_chrome_height();
    let gutter = theme.get_pane_split_gutter();
    let limits = cm_core::pane::PaneExtentLimits::new(1024.0, 720.0, chrome_h, gutter);

    // 1. 5 consecutive `Split pane` invocations across focused panes in 1024x720
    //    produce a balanced 6-pane grid where every pane exceeds 160x96 px (~20x5 cells).
    h.ui.invoke_split_area_resized(1024.0, 720.0);
    h.ui.invoke_split_pane();
    pump_ticks(2);
    // Pin split area after `pane-area` mounts so init timer doesn't overwrite 1024x720.
    h.ui.invoke_split_area_resized(1024.0, 720.0);
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), 2);

    for focus in [0, 1, 0, 1] {
        h.ui.invoke_pane_focused(focus);
        h.ui.invoke_split_pane();
        pump_ticks(1);
    }
    assert_eq!(
        active_tab_pane_count(&h),
        cm_core::pane::MAX_PANES as i32,
        "5 auto-axis splits must fill all MAX_PANES = 6 slots"
    );
    for i in 0..h.ui.get_pane_cells().row_count() {
        let cell = h.ui.get_pane_cells().row_data(i).unwrap();
        let (cw, ch) = limits.leaf_content_dims(cm_core::pane::PaneRect {
            pane: cell.pane as usize,
            x: cell.x,
            y: cell.y,
            w: cell.w,
            h: cell.h,
        });
        assert!(
            cw >= cm_core::pane::MIN_PANE_CONTENT_WIDTH
                && ch >= cm_core::pane::MIN_PANE_CONTENT_HEIGHT,
            "balanced grid pane {} ({cw:.1}x{ch:.1}) must exceed 160x96 floor",
            cell.pane
        );
    }
    let toasts_before = h.ui.get_toasts().row_count();
    h.ui.invoke_split_pane();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h), cm_core::pane::MAX_PANES as i32);
    assert_eq!(h.ui.get_toasts().row_count(), toasts_before + 1);
    assert_eq!(
        h.ui.get_toasts()
            .row_data(toasts_before)
            .unwrap()
            .message
            .as_str(),
        format!(
            "This tab already has the maximum of {} panes.",
            cm_core::pane::MAX_PANES
        )
    );

    // 2. Repeatedly calling `Split pane` on the newly focused pane refuses the
    //    5th split in 1024x720 when leaf p4 (251x147) fails both axes under 160x96.
    let (h_seq, _repo2, _provider2) = harness();
    h_seq.ui.invoke_split_area_resized(1024.0, 720.0);
    h_seq.ui.invoke_split_pane();
    pump_ticks(2);
    h_seq.ui.invoke_split_area_resized(1024.0, 720.0);
    pump_ticks(1);
    for _ in 0..3 {
        h_seq.ui.invoke_split_pane();
        pump_ticks(1);
    }
    assert_eq!(active_tab_pane_count(&h_seq), 5);
    let seq_toasts_before = h_seq.ui.get_toasts().row_count();
    h_seq.ui.invoke_split_pane();
    pump_ticks(1);
    assert_eq!(active_tab_pane_count(&h_seq), 5);
    assert_eq!(h_seq.ui.get_toasts().row_count(), seq_toasts_before + 1);
    assert_eq!(
        h_seq
            .ui
            .get_toasts()
            .row_data(seq_toasts_before)
            .unwrap()
            .message
            .as_str(),
        "Not enough space to split this pane."
    );

    // 3. SessionActionsMenu and Ctrl+K command palette both expose & trigger `Split pane`.
    let (h_ui, _repo3, _provider3) = harness();
    h_ui.ui.invoke_split_area_resized(1024.0, 720.0);
    h_ui.ui.invoke_open_session_actions();
    pump_ticks(1);
    let menu = find_singleton(&h_ui.ui, "SessionActionsMenu");
    find_descendant_by_label(&menu, "Split pane").invoke_accessible_default_action();
    pump_ticks(2);
    assert!(!h_ui.ui.get_session_actions_open());
    assert_eq!(active_tab_pane_count(&h_ui), 2);

    // Palette triggers `Split pane` on focused tall pane (506x684 -> VSplit).
    h_ui.ui.invoke_split_area_resized(1024.0, 720.0);
    pump_ticks(1);
    for query in ["auto", "smart", "axis", "split pane"] {
        h_ui.ui.invoke_open_palette();
        h_ui.ui.invoke_palette_edited(query.into());
        let actions = h_ui.ui.get_palette_actions();
        let has_split_pane = (0..actions.row_count())
            .filter_map(|i| actions.row_data(i))
            .any(|row| row.label.as_str() == "Split pane");
        assert!(
            has_split_pane,
            "Ctrl+K query {query:?} must surface 'Split pane'"
        );
        h_ui.ui.invoke_close_palette();
    }
    // Zoom pane 0 (unzoomed 506x684 is tall; zoomed viewport 1024x720 is wide).
    // Invoking `Split pane` via Ctrl+K must evaluate the unzoomed leaf rect -> VSplit!
    h_ui.ui.invoke_pane_focused(0);
    h_ui.ui.invoke_toggle_pane_zoom();
    pump_ticks(1);
    assert!(h_ui.ui.get_pane_zoomed());
    h_ui.ui.invoke_open_palette();
    h_ui.ui.invoke_palette_edited("split pane".into());
    let actions = h_ui.ui.get_palette_actions();
    let idx = (0..actions.row_count())
        .find(|&i| actions.row_data(i).unwrap().label.as_str() == "Split pane")
        .expect("Split pane entry in Ctrl+K");
    h_ui.ui.invoke_palette_activated(idx as i32);
    pump_ticks(2);
    assert!(!h_ui.ui.get_pane_zoomed(), "auto-split must restore zoom");
    assert_eq!(active_tab_pane_count(&h_ui), 3);
    let cells = h_ui.ui.get_pane_cells();
    let p0 = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 0)
        .expect("pane 0");
    let p2 = (0..cells.row_count())
        .map(|i| cells.row_data(i).unwrap())
        .find(|c| c.pane == 2)
        .expect("pane 2");
    assert!(
        (p0.w - p2.w).abs() < 1e-4 && p2.y > p0.y,
        "zoomed unzoomed-tall pane must auto-split vertically (VSplit), got p0={p0:?} p2={p2:?}"
    );

    // Home tab and `!pane-split-available` must hide `Split pane` in Ctrl+K.
    h_ui.ui.invoke_open_home_tab();
    pump_ticks(1);
    assert_eq!(h_ui.ui.get_active_tab(), 0, "Home tab pins at index 0");
    h_ui.ui.invoke_open_palette();
    h_ui.ui.invoke_palette_edited("split pane".into());
    let home_actions = h_ui.ui.get_palette_actions();
    assert!(
        !(0..home_actions.row_count())
            .filter_map(|i| home_actions.row_data(i))
            .any(|row| row.label.as_str() == "Split pane"),
        "Home tab must hide 'Split pane' in Ctrl+K"
    );
    h_ui.ui.invoke_close_palette();

    h_ui.ui.invoke_request_tab_select(1);
    h_ui.ui.set_pane_split_available(false);
    pump_ticks(1);
    h_ui.ui.invoke_open_palette();
    h_ui.ui.invoke_palette_edited("split pane".into());
    let disabled_actions = h_ui.ui.get_palette_actions();
    assert!(
        !(0..disabled_actions.row_count())
            .filter_map(|i| disabled_actions.row_data(i))
            .any(|row| row.label.as_str() == "Split pane"),
        "!pane-split-available must hide 'Split pane' in Ctrl+K"
    );
    h_ui.ui.invoke_close_palette();
}
