//! Real Slint pointer-boundary regression coverage for terminal selection.
//!
//! These scenarios deliberately drive the generated `TerminalSurface`'s
//! `TouchArea`. They do not invoke `AppWindow::pointer` directly: Slint's
//! buttonless move translation is the behavior that regressed.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use cm_core::{
    Cell, CellAttrs, Color, CursorShape, CursorState, GridSnapshot, MouseAction, MouseButton,
    RdpInputEvent, TerminalSize,
};
use i_slint_backend_testing::ElementHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model};

use support::{find_by_id, harness, pump_ticks};

#[test]
fn terminal_selection_pointer_boundary_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    local_drag_selects_without_forwarding_mouse_input();
    tmux_mouse_tracking_owns_drag_and_right_click();
    shift_overrides_tmux_mouse_tracking_for_local_selection();
    pointer_cancel_ends_selection_and_mouse_capture();
    mouse_tracking_is_scoped_to_the_targeted_split_pane();
    split_focus_switch_after_hover_routes_the_current_rdp_pane();
    split_focus_switch_during_drag_releases_the_original_tui();
    tab_switch_after_hover_routes_the_current_rdp_tab();
    rdp_click_uses_geometry_from_the_mounted_surface_event();
    tab_switch_during_drag_releases_the_original_tui();
    first_drag_after_split_focus_survives_redraw_tick();
    padding_band_presses_and_drags_map_to_nearest_edge_cells();
    grid_size_and_frame_shrink_by_exact_terminal_padding();
    split_panes_have_independent_padding_below_chrome_and_exact_mapping();
    overlay_scrollbar_stays_flush_on_outer_right_edge();
    terminal_background_tracks_terminal_theme_independently_of_app_theme();
    rdp_surfaces_get_zero_padding_in_single_and_split_modes();
}

fn terminal_touch_areas(ui: &cm_ui::AppWindow) -> Vec<ElementHandle> {
    let mut areas: Vec<_> = ElementHandle::find_by_element_id(ui, "TerminalSurface::ta").collect();
    areas.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    areas
}

fn terminal_touch_area(ui: &cm_ui::AppWindow) -> ElementHandle {
    let mut areas = terminal_touch_areas(ui).into_iter();
    let area = areas
        .next()
        .expect("active single-pane terminal must expose TerminalSurface::ta");
    assert!(
        areas.next().is_none(),
        "single-pane harness must expose exactly one terminal TouchArea"
    );
    area
}

fn drag_target(area: &ElementHandle) -> LogicalPosition {
    let position = area.absolute_position();
    let size = area.size();
    LogicalPosition::new(
        position.x + size.width * 0.75,
        position.y + size.height * 0.5,
    )
}

fn terminal_snapshot(mouse_tracking: bool) -> GridSnapshot {
    let size = TerminalSize { rows: 24, cols: 80 };
    GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size,
        cells: (0..usize::from(size.rows) * usize::from(size.cols))
            .map(|_| Cell {
                grapheme: "x".to_owned(),
                fg: Color::Default,
                bg: Color::Default,
                attrs: CellAttrs::empty(),
                width: 1,
            })
            .collect(),
        cursor: CursorState {
            row: 0,
            col: 0,
            visible: false,
            shape: CursorShape::Block,
        },
        scrollback_len: 0,
        scroll_offset: 0,
        mouse_tracking,
    }
}

fn local_drag_selects_without_forwarding_mouse_input() {
    let (h, _repo, provider) = harness();
    let area = terminal_touch_area(&h.ui);

    area.mock_drag(drag_target(&area), PointerEventButton::Left);

    assert!(
        h.has_active_terminal_selection(),
        "a real TouchArea left drag must create a terminal selection"
    );

    assert!(
        provider.terminal_mouse_events().is_empty(),
        "without DEC mouse tracking the local selection gesture must not leak into the shell"
    );
}

fn tmux_mouse_tracking_owns_drag_and_right_click() {
    let (h, _repo, provider) = harness();
    provider.publish_terminal_grid(0, terminal_snapshot(true));
    pump_ticks(1);
    let area = terminal_touch_area(&h.ui);

    area.mock_drag(drag_target(&area), PointerEventButton::Left);

    assert!(
        !h.has_active_terminal_selection(),
        "a tmux-like mouse-tracking application must own an unmodified drag"
    );
    let events = provider.terminal_mouse_events();
    assert_eq!(
        events.first().map(|event| event.action),
        Some(MouseAction::Press),
        "drag must begin with a terminal left press"
    );
    assert_eq!(
        events.last().map(|event| event.action),
        Some(MouseAction::Release),
        "drag must end with a terminal left release"
    );
    assert!(
        events.iter().any(|event| event.action == MouseAction::Move),
        "Slint's buttonless captured moves must reach terminal mouse reporting"
    );
    assert!(
        events.iter().all(|event| event.button == MouseButton::Left),
        "every event in the captured left-drag sequence must retain the left button"
    );

    let before_right = events.len();
    let position = area.absolute_position();
    let center = LogicalPosition::new(position.x + 20.0, position.y + 20.0);
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: center,
        button: PointerEventButton::Right,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: center,
        button: PointerEventButton::Right,
    });
    let events = provider.terminal_mouse_events();
    assert!(
        matches!(
            &events[before_right..],
            [press, release]
                if press.button == MouseButton::Right
                    && press.action == MouseAction::Press
                    && release.button == MouseButton::Right
                    && release.action == MouseAction::Release
        ),
        "tracking must receive right-click instead of ConMan consuming it as paste"
    );
}

fn shift_overrides_tmux_mouse_tracking_for_local_selection() {
    let (h, _repo, provider) = harness();
    provider.publish_terminal_grid(0, terminal_snapshot(true));
    pump_ticks(1);
    let area = terminal_touch_area(&h.ui);

    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    area.mock_drag(drag_target(&area), PointerEventButton::Left);
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });

    assert!(
        h.has_active_terminal_selection(),
        "Shift must override terminal mouse reporting for local selection"
    );
    assert!(
        provider.terminal_mouse_events().is_empty(),
        "a Shift-local drag must not leak any press, move, or release to the TUI"
    );
}

fn pointer_cancel_ends_selection_and_mouse_capture() {
    let (h, _repo, provider) = harness();
    provider.publish_terminal_grid(0, terminal_snapshot(true));
    pump_ticks(1);
    let area = terminal_touch_area(&h.ui);
    let position = area.absolute_position();
    let size = area.size();
    let center = LogicalPosition::new(
        position.x + size.width * 0.5,
        position.y + size.height * 0.5,
    );
    let later_hover = LogicalPosition::new(center.x + size.width * 0.2, center.y);

    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: center });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: center,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerExited);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: later_hover,
    });

    assert!(
        !h.has_active_terminal_selection(),
        "hover after a cancelled press must not create a selection"
    );
    assert!(
        matches!(
            provider.terminal_mouse_events().as_slice(),
            [press, release]
                if press.button == MouseButton::Left
                    && press.action == MouseAction::Press
                    && release.button == MouseButton::Left
                    && release.action == MouseAction::Release
        ),
        "cancelled capture must forward exactly a left press/release pair and no later move"
    );
}

fn mouse_tracking_is_scoped_to_the_targeted_split_pane() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    provider.publish_terminal_grid(1, terminal_snapshot(true));
    pump_ticks(1);

    let areas = terminal_touch_areas(&h.ui);
    assert_eq!(areas.len(), 2);
    areas[1].mock_drag(drag_target(&areas[1]), PointerEventButton::Left);
    assert!(
        !h.has_active_terminal_selection(),
        "the tracking extra pane must own its drag"
    );
    let tracking_event_count = provider.terminal_mouse_events().len();
    assert!(tracking_event_count >= 3);

    // The first gesture can redraw pane chrome/focus state. Re-query the
    // Slint elements so the second gesture targets the live primary surface,
    // not a handle from the previous item-tree generation.
    pump_ticks(1);
    let areas = terminal_touch_areas(&h.ui);
    areas[0].mock_drag(drag_target(&areas[0]), PointerEventButton::Left);
    assert_eq!(h.ui.get_active_pane(), 0);
    assert!(
        h.has_active_terminal_selection(),
        "the non-tracking primary pane must still make a local selection"
    );
    assert_eq!(
        provider.terminal_mouse_events().len(),
        tracking_event_count,
        "the primary pane's local drag must not be forwarded through the extra pane"
    );
}

fn center(area: &ElementHandle) -> LogicalPosition {
    let origin = area.absolute_position();
    let size = area.size();
    LogicalPosition::new(origin.x + size.width * 0.5, origin.y + size.height * 0.5)
}

fn press_left(ui: &cm_ui::AppWindow, position: LogicalPosition) {
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    ui.window().dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
}

fn release_left(ui: &cm_ui::AppWindow, position: LogicalPosition) {
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
}

fn assert_balanced_left_click(events: &[cm_core::MouseEvent], label: &str) {
    assert!(
        matches!(
            events,
            [press, release]
                if press.button == MouseButton::Left
                    && press.action == MouseAction::Press
                    && release.button == MouseButton::Left
                    && release.action == MouseAction::Release
        ),
        "{label}: expected a balanced left press/release on the original endpoint, got {events:?}"
    );
}

fn quick_connect_rdp(h: &cm_ui::TestHarness, provider: &support::MockSessionProvider) {
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("rdp-pointer.example.invalid".into());
    h.ui.set_qc_username("synthetic-user".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    provider.publish_rdp_frame(0, 1280, 720);
    pump_ticks(1);
}

fn rdp_touch_area(ui: &cm_ui::AppWindow) -> ElementHandle {
    let mut areas = ElementHandle::find_by_element_id(ui, "RdpSurface::rdp-ta");
    let area = areas
        .next()
        .expect("active RDP pane must expose its TouchArea");
    assert!(areas.next().is_none(), "test expects exactly one RDP pane");
    area
}

fn split_focus_switch_after_hover_routes_the_current_rdp_pane() {
    let (h, _repo, provider) = harness();
    quick_connect_rdp(&h, &provider);
    h.ui.invoke_split_pane_h();
    assert!(
        h.ui.get_palette_open(),
        "splitting an RDP pane opens the split picker"
    );
    h.ui.invoke_palette_activated(0); // Local shell
    pump_ticks(1);
    provider.publish_terminal_grid(1, terminal_snapshot(true));
    pump_ticks(1);

    let area = terminal_touch_area(&h.ui);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: center(&area),
    });
    h.ui.invoke_pane_focused(0);
    let area = rdp_touch_area(&h.ui);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: center(&area),
    });

    assert!(
        matches!(
            provider.rdp_pointer_events_for(1).as_slice(),
            [RdpInputEvent::MouseMove { .. }]
        ),
        "buttonless terminal hover must not pin routing away from the newly focused RDP pane"
    );
}

fn rdp_click_uses_geometry_from_the_mounted_surface_event() {
    let (h, _repo, provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1000.0, 900.0));
    quick_connect_rdp(&h, &provider);
    pump_ticks(1); // Let the RdpSurface complete layout; do not invoke resized.

    assert!(
        h.ui.get_rdp_active(),
        "the active pane must render the RDP surface"
    );
    assert!(
        !h.ui.get_overlay_connecting() && !h.ui.get_overlay_error(),
        "the mounted pointer target must not be covered by a session overlay"
    );

    let area = rdp_touch_area(&h.ui);
    let size = area.size();
    assert!(
        size.width > 0.0 && size.height > 0.0,
        "mounted RdpSurface TouchArea must receive its parent's positive geometry, got {size:?}"
    );
    let position = center(&area);
    press_left(&h.ui, position);
    release_left(&h.ui, position);

    let events = provider.rdp_pointer_events_for(1);
    let down = events.iter().find_map(|event| match event {
        RdpInputEvent::MouseDown {
            button: cm_core::RdpMouseButton::Left,
            x,
            y,
        } => Some((*x, *y)),
        _ => None,
    });
    let up = events.iter().find_map(|event| match event {
        RdpInputEvent::MouseUp {
            button: cm_core::RdpMouseButton::Left,
            x,
            y,
        } => Some((*x, *y)),
        _ => None,
    });
    assert!(
        down.is_some() && down == up,
        "mounted RdpSurface click must produce a balanced, mapped RDP pointer; got {events:?}"
    );
    let (x, y) = down.unwrap();
    assert!(
        x < 1280 && y < 720,
        "mapped point is inside the RDP desktop"
    );

    // The mounted surface is deliberately taller/narrower than 16:9, so a
    // second captured drag can end in its top letterbox bar.
    let origin = area.absolute_position();
    let size = area.size();
    let scale = (size.width / 1280.0).min(size.height / 720.0);
    let display_h = 720.0 * scale;
    let top_bar = (size.height - display_h) * 0.5;
    assert!(
        top_bar > 1.0,
        "test surface must expose a top letterbox bar: {size:?}"
    );
    let down_position =
        LogicalPosition::new(origin.x + size.width * 0.5, origin.y + size.height * 0.5);
    let bar_position = LogicalPosition::new(origin.x + size.width * 0.5, origin.y + top_bar * 0.5);
    press_left(&h.ui, down_position);
    release_left(&h.ui, bar_position);
    let events = provider.rdp_pointer_events_for(1);
    let down = events.iter().rev().find_map(|event| match event {
        RdpInputEvent::MouseDown {
            button: cm_core::RdpMouseButton::Left,
            x,
            y,
        } => Some((*x, *y)),
        _ => None,
    });
    let up = events.iter().rev().find_map(|event| match event {
        RdpInputEvent::MouseUp {
            button: cm_core::RdpMouseButton::Left,
            x,
            y,
        } => Some((*x, *y)),
        _ => None,
    });
    assert!(
        down.is_some() && down == up,
        "captured release in letterbox must balance at the last desktop point: {events:?}"
    );
}

fn split_focus_switch_during_drag_releases_the_original_tui() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    provider.publish_terminal_grid(1, terminal_snapshot(true));
    pump_ticks(1);

    let areas = terminal_touch_areas(&h.ui);
    assert_eq!(areas.len(), 2);
    let extra_position = center(&areas[1]);
    press_left(&h.ui, extra_position);
    h.ui.invoke_pane_focused(0);
    release_left(&h.ui, extra_position);

    assert_balanced_left_click(&provider.terminal_mouse_events_for(1), "split focus switch");
    assert!(
        provider.terminal_mouse_events_for(0).is_empty(),
        "release after a split focus switch must not leak into the newly focused pane"
    );
}

fn tab_switch_during_drag_releases_the_original_tui() {
    let (h, _repo, provider) = harness();
    h.ui.invoke_new_tab();
    pump_ticks(1);
    provider.publish_terminal_grid(1, terminal_snapshot(true));
    pump_ticks(1);

    let area = terminal_touch_area(&h.ui);
    let position = center(&area);
    press_left(&h.ui, position);
    h.ui.invoke_select_tab(0);
    release_left(&h.ui, position);

    assert_balanced_left_click(&provider.terminal_mouse_events_for(1), "tab switch");
    assert!(
        provider.terminal_mouse_events_for(0).is_empty(),
        "release after a tab switch must not leak into the newly selected tab"
    );
}

fn tab_switch_after_hover_routes_the_current_rdp_tab() {
    let (h, _repo, provider) = harness();
    quick_connect_rdp(&h, &provider);
    h.ui.invoke_new_tab();
    pump_ticks(1);
    provider.publish_terminal_grid(1, terminal_snapshot(true));
    pump_ticks(1);

    let area = terminal_touch_area(&h.ui);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: center(&area),
    });
    h.ui.invoke_select_tab(1);
    let area = rdp_touch_area(&h.ui);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: center(&area),
    });

    assert!(
        matches!(
            provider.rdp_pointer_events_for(1).as_slice(),
            [RdpInputEvent::MouseMove { .. }]
        ),
        "buttonless terminal hover must not pin routing away from the newly selected RDP tab"
    );
}

fn first_drag_after_split_focus_survives_redraw_tick() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    assert_eq!(h.ui.get_active_pane(), 1, "new split pane starts focused");

    let areas = terminal_touch_areas(&h.ui);
    assert_eq!(areas.len(), 2, "horizontal split must expose two terminals");
    let previously_unfocused_primary = &areas[0];
    previously_unfocused_primary.mock_drag(
        drag_target(previously_unfocused_primary),
        PointerEventButton::Left,
    );

    assert_eq!(
        h.ui.get_active_pane(),
        0,
        "dragging the primary pane must focus it through PaneSlot"
    );
    assert!(
        h.has_active_terminal_selection(),
        "the focus-changing drag must create a selection"
    );

    pump_ticks(1);
    assert!(
        h.has_active_terminal_selection(),
        "the next redraw tick must not erase the focus-changing drag selection"
    );
}

fn terminal_viewports(ui: &cm_ui::AppWindow) -> Vec<ElementHandle> {
    let mut viewports: Vec<_> =
        ElementHandle::find_by_element_id(ui, "TerminalSurface::viewport").collect();
    viewports.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    viewports
}

fn terminal_snapshot_sized(
    size: TerminalSize,
    scrollback_len: u32,
    mouse_tracking: bool,
) -> GridSnapshot {
    GridSnapshot {
        owner_content_revision: cm_core::TerminalContentRevision::new(
            std::num::NonZeroU64::new(1).unwrap(),
        ),
        size,
        cells: (0..usize::from(size.rows) * usize::from(size.cols))
            .map(|_| Cell {
                grapheme: "x".to_owned(),
                fg: Color::Default,
                bg: Color::Default,
                attrs: CellAttrs::empty(),
                width: 1,
            })
            .collect(),
        cursor: CursorState {
            row: 0,
            col: 0,
            visible: false,
            shape: CursorShape::Block,
        },
        scrollback_len,
        scroll_offset: 0,
        mouse_tracking,
    }
}

fn drag_between(ui: &cm_ui::AppWindow, start: LogicalPosition, end: LogicalPosition) {
    press_left(ui, start);
    let mid = LogicalPosition::new((start.x + end.x) * 0.5, (start.y + end.y) * 0.5);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: mid });
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: end });
    release_left(ui, end);
}

fn padding_band_presses_and_drags_map_to_nearest_edge_cells() {
    let (h, _repo, provider) = harness();
    pump_ticks(10); // Settle initial resize debounce so frame == viewport 1:1.

    let pad = h.ui.global::<cm_ui::Theme>().get_terminal_padding();
    assert_eq!(pad, 6.0, "Theme.terminal-padding must be 6px logical");

    let settled = *provider
        .resize_cells_for(0)
        .last()
        .expect("initial single-pane terminal must settle");
    provider.publish_terminal_grid(0, terminal_snapshot_sized(settled, 0, true));
    pump_ticks(1);

    let area = terminal_touch_area(&h.ui);
    let origin = area.absolute_position();
    let size = area.size();
    let mid_x = origin.x + size.width * 0.5;
    let mid_y = origin.y + size.height * 0.5;
    let last_col = settled.cols - 1;
    let last_row = settled.rows - 1;

    // 1) Mouse-tracking presses in all four 6px padding bands + corners map to
    // the exact nearest edge cell rather than being dropped.
    let cases: [(&str, LogicalPosition, Option<u16>, Option<u16>); 6] = [
        (
            "left padding band",
            LogicalPosition::new(origin.x + 2.0, mid_y),
            None,
            Some(0),
        ),
        (
            "right padding band",
            LogicalPosition::new(origin.x + size.width - 2.0, mid_y),
            None,
            Some(last_col),
        ),
        (
            "top padding band",
            LogicalPosition::new(mid_x, origin.y + 2.0),
            Some(0),
            None,
        ),
        (
            "bottom padding band",
            LogicalPosition::new(mid_x, origin.y + size.height - 2.0),
            Some(last_row),
            None,
        ),
        (
            "top-left padding corner",
            LogicalPosition::new(origin.x + 1.0, origin.y + 1.0),
            Some(0),
            Some(0),
        ),
        (
            "bottom-right padding corner",
            LogicalPosition::new(origin.x + size.width - 1.0, origin.y + size.height - 1.0),
            Some(last_row),
            Some(last_col),
        ),
    ];

    for (label, pos, expected_row, expected_col) in cases {
        let before = provider.terminal_mouse_events_for(0).len();
        press_left(&h.ui, pos);
        release_left(&h.ui, pos);
        let events = provider.terminal_mouse_events_for(0);
        let slice = &events[before..];
        assert_eq!(
            slice.len(),
            2,
            "{label}: press+release in padding band must not be dropped (got {slice:?})"
        );
        assert_eq!(slice[0].action, MouseAction::Press);
        assert_eq!(slice[1].action, MouseAction::Release);
        if let Some(row) = expected_row {
            assert_eq!(
                slice[0].row, row,
                "{label}: expected nearest edge row {row}, got {}",
                slice[0].row
            );
        }
        if let Some(col) = expected_col {
            assert_eq!(
                slice[0].col, col,
                "{label}: expected nearest edge col {col}, got {}",
                slice[0].col
            );
        }
    }

    // 2) Local selection drags starting in each of the four 6px padding bands
    // must create a live terminal selection (e.g. selecting col 0 from the left gutter).
    provider.publish_terminal_grid(0, terminal_snapshot_sized(settled, 0, false));
    pump_ticks(1);

    let drag_cases: [(&str, LogicalPosition, LogicalPosition); 4] = [
        (
            "left gutter drag",
            LogicalPosition::new(origin.x + 2.0, mid_y),
            LogicalPosition::new(origin.x + 80.0, mid_y),
        ),
        (
            "right gutter drag",
            LogicalPosition::new(origin.x + size.width - 2.0, mid_y),
            LogicalPosition::new(origin.x + size.width - 80.0, mid_y),
        ),
        (
            "top gutter drag",
            LogicalPosition::new(mid_x, origin.y + 2.0),
            LogicalPosition::new(mid_x + 60.0, origin.y + 60.0),
        ),
        (
            "bottom gutter drag",
            LogicalPosition::new(mid_x, origin.y + size.height - 2.0),
            LogicalPosition::new(mid_x - 60.0, origin.y + size.height - 60.0),
        ),
    ];

    for (label, start, end) in drag_cases {
        // Plain click inside grid clears any previous selection before the next band test.
        let clear = LogicalPosition::new(mid_x, mid_y);
        press_left(&h.ui, clear);
        release_left(&h.ui, clear);
        assert!(!h.has_active_terminal_selection());

        drag_between(&h.ui, start, end);
        assert!(
            h.has_active_terminal_selection(),
            "{label}: drag starting in 6px padding band must create a terminal selection"
        );
    }
}

fn grid_size_and_frame_shrink_by_exact_terminal_padding() {
    let (h, _repo, provider) = harness();
    pump_ticks(10);

    let pad = h.ui.global::<cm_ui::Theme>().get_terminal_padding();
    assert_eq!(pad, 6.0);
    let font_size = h.ui.get_settings_font_size() as f32;
    let scale = h.ui.window().scale_factor();
    let probe = cm_ui::TerminalRenderer::new(font_size, scale, cm_ui::TerminalTheme::dark());
    let metrics = probe.cell_metrics();

    // Pick a window size whose outer TerminalSurface lands just above an exact
    // cell multiple on both axes so subtracting 12px (2 * 6px) strictly shrinks
    // BOTH cols and rows compared to an unpadded surface.
    let area_before = terminal_touch_area(&h.ui);
    let chrome_w = 1600.0 - area_before.size().width;
    let chrome_h = 1200.0 - area_before.size().height;
    let target_outer_w = (metrics.cell_w * 100 + 4) as f32 / scale;
    let target_outer_h = (metrics.cell_h * 40 + 4) as f32 / scale;
    h.ui.window().set_size(slint::LogicalSize::new(
        chrome_w + target_outer_w,
        chrome_h + target_outer_h,
    ));
    pump_ticks(10);

    let area = terminal_touch_area(&h.ui);
    let viewports = terminal_viewports(&h.ui);
    assert_eq!(viewports.len(), 1);
    let viewport = &viewports[0];

    let outer_w = area.size().width;
    let outer_h = area.size().height;
    assert!(
        (viewport.absolute_position().x - (area.absolute_position().x + pad)).abs() < 0.5,
        "viewport must be inset by 6px on the left"
    );
    assert!(
        (viewport.absolute_position().y - (area.absolute_position().y + pad)).abs() < 0.5,
        "viewport must be inset by 6px on the top"
    );
    assert!(
        (viewport.size().width - (outer_w - 2.0 * pad)).abs() < 0.5,
        "viewport width must shrink by exactly 2 * Theme.terminal-padding"
    );
    assert!(
        (viewport.size().height - (outer_h - 2.0 * pad)).abs() < 0.5,
        "viewport height must shrink by exactly 2 * Theme.terminal-padding"
    );

    let full_cols = ((outer_w * scale) as u32 / metrics.cell_w).max(1) as u16;
    let full_rows = ((outer_h * scale) as u32 / metrics.cell_h).max(1) as u16;
    let expected_cols = (((outer_w - 2.0 * pad) * scale) as u32 / metrics.cell_w).max(1) as u16;
    let expected_rows = (((outer_h - 2.0 * pad) * scale) as u32 / metrics.cell_h).max(1) as u16;
    assert!(
        expected_cols < full_cols && expected_rows < full_rows,
        "chosen window size must distinguish padded ({expected_cols}x{expected_rows}) from unpadded ({full_cols}x{full_rows})"
    );

    let settled = *provider
        .resize_cells_for(0)
        .last()
        .expect("terminal must settle after window resize");
    assert_eq!(
        settled,
        TerminalSize {
            cols: expected_cols,
            rows: expected_rows,
        },
        "settled grid must match the inner padded surface size exactly"
    );

    provider.publish_terminal_grid(0, terminal_snapshot_sized(settled, 0, false));
    pump_ticks(1);
    let frame_size = h.ui.get_frame().size();
    assert_eq!(
        (frame_size.width, frame_size.height),
        (
            (viewport.size().width * scale).round() as u32,
            (viewport.size().height * scale).round() as u32,
        ),
        "rendered SharedPixelBuffer must match padded viewport pixel size 1:1"
    );
}

fn split_panes_have_independent_padding_below_chrome_and_exact_mapping() {
    let (h, _repo, provider) = harness();
    pump_ticks(10);
    h.ui.invoke_split_pane_h();
    pump_ticks(10);

    let pad = h.ui.global::<cm_ui::Theme>().get_terminal_padding();
    let chrome_h = h.ui.global::<cm_ui::Theme>().get_pane_chrome_height();
    let scale = h.ui.window().scale_factor();

    let pane0_grid = *provider
        .resize_cells_for(0)
        .last()
        .expect("split pane 0 must settle");
    let pane1_grid = provider
        .resize_cells_for(1)
        .last()
        .copied()
        .or_else(|| provider.local_spawn_sizes().last().copied())
        .expect("split pane 1 must have settled or spawned grid");
    provider.publish_terminal_grid(0, terminal_snapshot_sized(pane0_grid, 0, true));
    provider.publish_terminal_grid(1, terminal_snapshot_sized(pane1_grid, 0, true));
    pump_ticks(2);

    let mut contents: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-content").collect();
    contents.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    let mut chromes: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-chrome").collect();
    chromes.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    let viewports = terminal_viewports(&h.ui);
    let areas = terminal_touch_areas(&h.ui);
    assert_eq!(contents.len(), 2);
    assert_eq!(chromes.len(), 2);
    assert_eq!(viewports.len(), 2);
    assert_eq!(areas.len(), 2);

    let cells: Vec<_> = h.ui.get_pane_cells().iter().collect();
    assert_eq!(cells.len(), 2);

    for idx in 0..2 {
        let chrome = &chromes[idx];
        let content = &contents[idx];
        let viewport = &viewports[idx];
        assert!(
            (chrome.size().height - chrome_h).abs() < 0.5,
            "pane {idx} chrome height must match Theme.pane-chrome-height"
        );
        assert!(
            (viewport.absolute_position().y - (chrome.absolute_position().y + chrome_h + pad))
                .abs()
                < 0.5,
            "pane {idx} viewport must sit 6px below its pane header"
        );
        assert!(
            (viewport.absolute_position().x - (content.absolute_position().x + pad)).abs() < 0.5,
            "pane {idx} viewport must be inset 6px from pane-content left edge"
        );
        assert!(
            (viewport.size().width - (content.size().width - 2.0 * pad)).abs() < 0.5,
            "pane {idx} viewport width must equal pane-content width minus 12px"
        );
        assert!(
            (viewport.size().height - (content.size().height - 2.0 * pad)).abs() < 0.5,
            "pane {idx} viewport height must equal pane-content height minus 12px"
        );

        let cell = cells
            .iter()
            .find(|cell| cell.pane == idx as i32)
            .expect("matching PaneCell");
        let frame_size = cell.frame.size();
        assert_eq!(
            (frame_size.width, frame_size.height),
            (
                (viewport.size().width * scale).round() as u32,
                (viewport.size().height * scale).round() as u32,
            ),
            "pane {idx} rendered frame must match its padded viewport 1:1"
        );
    }

    // Verify padding-band edge-cell mapping in BOTH split panes (pane 1 is
    // already focused; focus pane 0 via click, then test its padding bands too).
    for (pane_idx, grid) in [(1usize, pane1_grid), (0usize, pane0_grid)] {
        if h.ui.get_active_pane() != pane_idx as i32 {
            h.ui.invoke_pane_focused(pane_idx as i32);
            pump_ticks(1);
        }
        let area = &terminal_touch_areas(&h.ui)[pane_idx];
        let origin = area.absolute_position();
        let size = area.size();

        // PaneDividerHandle is 12px centered on the 4px inter-pane gutter
        // (overlapping 4px of the divider-adjacent edge), so 5px inside the
        // horizontal 6px padding band still lands in the padding band while
        // clearing the divider handle on both panes.
        let left_top = LogicalPosition::new(origin.x + 5.0, origin.y + 2.0);
        let before = provider.terminal_mouse_events_for(pane_idx).len();
        press_left(&h.ui, left_top);
        release_left(&h.ui, left_top);
        let events = provider.terminal_mouse_events_for(pane_idx);
        assert_eq!(events.len() - before, 2);
        assert_eq!(
            (events[before].row, events[before].col),
            (0, 0),
            "pane {pane_idx} top-left padding corner must map to (0, 0)"
        );

        let right_bottom =
            LogicalPosition::new(origin.x + size.width - 5.0, origin.y + size.height - 2.0);
        let before = provider.terminal_mouse_events_for(pane_idx).len();
        press_left(&h.ui, right_bottom);
        release_left(&h.ui, right_bottom);
        let events = provider.terminal_mouse_events_for(pane_idx);
        assert_eq!(events.len() - before, 2);
        assert_eq!(
            (events[before].row, events[before].col),
            (grid.rows - 1, grid.cols - 1),
            "pane {pane_idx} bottom-right padding corner must map to (last_row, last_col)"
        );
    }
}

fn overlay_scrollbar_stays_flush_on_outer_right_edge() {
    let (h, _repo, provider) = harness();
    pump_ticks(10);
    let settled = *provider
        .resize_cells_for(0)
        .last()
        .expect("single-pane terminal must settle");
    provider.publish_terminal_grid(0, terminal_snapshot_sized(settled, 500, false));
    pump_ticks(1);

    let area = terminal_touch_area(&h.ui);
    let rail = find_by_id(&h.ui, "TerminalScrollbar::sb-touch");
    assert_eq!(rail.size().width, 10.0, "scrollbar rail must be visible");
    assert!(
        ((rail.absolute_position().x + rail.size().width)
            - (area.absolute_position().x + area.size().width))
            .abs()
            < 0.5,
        "single-pane overlay scrollbar must stay flush on outer right edge"
    );
    assert!(
        (rail.absolute_position().y - area.absolute_position().y).abs() < 0.5
            && (rail.size().height - area.size().height).abs() < 0.5,
        "single-pane overlay scrollbar must span full outer height"
    );

    // Split pane: both overlay scrollbars stay flush on their own pane-content outer right edges.
    h.ui.invoke_split_pane_h();
    pump_ticks(10);
    let pane0_grid = *provider.resize_cells_for(0).last().expect("pane 0 grid");
    let pane1_grid = provider
        .resize_cells_for(1)
        .last()
        .copied()
        .or_else(|| provider.local_spawn_sizes().last().copied())
        .expect("pane 1 grid");
    provider.publish_terminal_grid(0, terminal_snapshot_sized(pane0_grid, 500, false));
    provider.publish_terminal_grid(1, terminal_snapshot_sized(pane1_grid, 500, false));
    pump_ticks(2);

    let mut contents: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-content").collect();
    contents.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    let mut rails: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "TerminalScrollbar::sb-touch").collect();
    rails.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    assert_eq!(contents.len(), 2);
    assert_eq!(rails.len(), 2);

    for idx in 0..2 {
        let content = &contents[idx];
        let rail = &rails[idx];
        assert_eq!(rail.size().width, 10.0);
        assert!(
            ((rail.absolute_position().x + rail.size().width)
                - (content.absolute_position().x + content.size().width))
                .abs()
                < 0.5,
            "split pane {idx} overlay scrollbar must stay flush on outer right edge"
        );
        assert!(
            (rail.absolute_position().y - content.absolute_position().y).abs() < 0.5
                && (rail.size().height - content.size().height).abs() < 0.5,
            "split pane {idx} overlay scrollbar must span full outer pane-content height"
        );
    }
}

fn terminal_background_tracks_terminal_theme_independently_of_app_theme() {
    let (h, _repo, _provider) = harness();
    let dark_rgb = cm_ui::TerminalTheme::dark().bg;
    let light_rgb = cm_ui::TerminalTheme::light().bg;
    let current_rgb = |ui: &cm_ui::AppWindow| {
        let color = ui.get_terminal_background().color();
        (color.red(), color.green(), color.blue())
    };

    assert_eq!(
        current_rgb(&h.ui),
        dark_rgb,
        "terminal-background must start at TerminalTheme::dark().bg"
    );

    // Switching App theme to Light must NOT alter terminal-background.
    h.ui.invoke_theme_changed(1);
    assert!(!h.ui.get_dark_mode(), "app theme switched to light");
    assert_eq!(
        current_rgb(&h.ui),
        dark_rgb,
        "app theme light must leave dark terminal-background unchanged"
    );

    // Switching Terminal theme to Light immediately updates terminal-background.
    h.ui.invoke_settings_terminal_theme_changed(1);
    assert_eq!(
        current_rgb(&h.ui),
        light_rgb,
        "terminal theme light must update terminal-background to TerminalTheme::light().bg"
    );

    // Switching App theme back to Dark must NOT revert light terminal-background.
    h.ui.invoke_theme_changed(0);
    assert!(h.ui.get_dark_mode(), "app theme switched back to dark");
    assert_eq!(
        current_rgb(&h.ui),
        light_rgb,
        "app theme dark must leave light terminal-background unchanged"
    );

    // Switching Terminal theme back to Dark restores dark terminal-background.
    h.ui.invoke_settings_terminal_theme_changed(0);
    assert_eq!(
        current_rgb(&h.ui),
        dark_rgb,
        "terminal theme dark must restore terminal-background to TerminalTheme::dark().bg"
    );
}

fn rdp_surfaces_get_zero_padding_in_single_and_split_modes() {
    let (h, _repo, provider) = harness();
    pump_ticks(10);

    let pad = h.ui.global::<cm_ui::Theme>().get_terminal_padding();
    let scale = h.ui.window().scale_factor();
    let term_outer = terminal_touch_area(&h.ui).size();

    // 1) Single-pane RDP surface fills the full outer session-area with ZERO padding.
    quick_connect_rdp(&h, &provider);
    pump_ticks(10);
    let rdp_area = rdp_touch_area(&h.ui);
    assert!(
        (rdp_area.size().width - term_outer.width).abs() < 0.5
            && (rdp_area.size().height - term_outer.height).abs() < 0.5,
        "single-pane RdpSurface must match full outer session area with zero padding"
    );

    // Resizing the window while single-pane RDP is active must emit the full
    // unpadded surface size through `rdp-surface-resized` -> `resize_pixels`.
    h.ui.window()
        .set_size(slint::LogicalSize::new(1500.0, 1100.0));
    pump_ticks(10);
    let resized_rdp_area = rdp_touch_area(&h.ui);
    assert_eq!(
        provider.resize_pixels_for(1).last().copied(),
        Some((
            (resized_rdp_area.size().width * scale).round() as u32,
            (resized_rdp_area.size().height * scale).round() as u32,
        )),
        "single-pane RDP resize must forward full unpadded pixel dimensions"
    );

    // 2) Mixed split (RDP pane 0 + Terminal pane 1): RDP gets ZERO padding while
    // Terminal gets 6px padding on all four sides and a 1:1 padded frame.
    h.ui.invoke_split_pane_h();
    assert!(h.ui.get_palette_open());
    h.ui.invoke_palette_activated(0); // Local shell in pane 1 (session 2)
    pump_ticks(10);

    let term_grid = provider
        .resize_cells_for(2)
        .last()
        .copied()
        .or_else(|| provider.local_spawn_sizes().last().copied())
        .expect("terminal pane in mixed split must have a grid");
    provider.publish_terminal_grid(1, terminal_snapshot_sized(term_grid, 0, false));
    pump_ticks(2);

    let mut contents: Vec<_> =
        ElementHandle::find_by_element_id(&h.ui, "PaneSlot::pane-content").collect();
    contents.sort_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x));
    assert_eq!(contents.len(), 2);

    let split_rdp = rdp_touch_area(&h.ui);
    assert!(
        (split_rdp.absolute_position().x - contents[0].absolute_position().x).abs() < 0.5
            && (split_rdp.absolute_position().y - contents[0].absolute_position().y).abs() < 0.5
            && (split_rdp.size().width - contents[0].size().width).abs() < 0.5
            && (split_rdp.size().height - contents[0].size().height).abs() < 0.5,
        "split RDP pane must fill 100% of PaneSlot::pane-content with zero padding"
    );
    assert_eq!(
        provider.resize_pixels_for(1).last().copied(),
        Some((
            (contents[0].size().width * scale).round() as u32,
            (contents[0].size().height * scale).round() as u32,
        )),
        "split RDP pane must negotiate full unpadded pane-content pixels"
    );

    let viewports = terminal_viewports(&h.ui);
    assert_eq!(viewports.len(), 1);
    let term_vp = &viewports[0];
    assert!(
        (term_vp.absolute_position().x - (contents[1].absolute_position().x + pad)).abs() < 0.5
            && (term_vp.absolute_position().y - (contents[1].absolute_position().y + pad)).abs()
                < 0.5
            && (term_vp.size().width - (contents[1].size().width - 2.0 * pad)).abs() < 0.5
            && (term_vp.size().height - (contents[1].size().height - 2.0 * pad)).abs() < 0.5,
        "split terminal pane next to RDP must still be inset by 6px on all four sides"
    );
    let term_cell =
        h.ui.get_pane_cells()
            .iter()
            .find(|cell| !cell.is_rdp)
            .expect("terminal PaneCell");
    assert_eq!(
        (term_cell.frame.size().width, term_cell.frame.size().height),
        (
            (term_vp.size().width * scale).round() as u32,
            (term_vp.size().height * scale).round() as u32,
        ),
        "split terminal frame next to RDP must match its padded viewport 1:1"
    );
}
