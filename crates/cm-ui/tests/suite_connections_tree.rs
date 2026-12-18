//! Connection-tree row click semantics: single click selects
//! (`row-selected`), double click / accessible-default-action launches
//! (`row-activated`); the two must never be conflated.
//!
//! This suite covers single-click selection and double-click/accessibility
//! activation, plus a literal pointer regression for the connection-row Edit
//! hover action. Pointer coordinates come from the laid-out row and its
//! accessible Edit button so the test exercises Slint hit testing and the
//! actual shared edit callback rather than invoking it directly.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use cm_core::SessionStatus;
use i_slint_backend_testing::ElementHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize, Model};

use support::{find_by_id, find_by_id_opt, harness, nth_by_id, pump_ticks};

#[test]
fn connections_tree_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    select_does_not_launch_but_activate_does();
    pointer_clicking_edit_opens_existing_agent_profile();
    tree_row_status_dot_tracks_its_connection_s_live_tab();
    connection_row_still_carries_its_context_menu_area();
    delete_confirmation_preserves_on_cancel_and_recursively_deletes_on_accept();
    connection_delete_also_requires_confirmation();
    tree_drag_reorders_connections_and_moves_into_expanded_and_collapsed_groups();
    native_editor_group_change_assigns_next_sort_in_group();
    tree_drag_reorders_and_nests_groups_and_rejects_self_or_descendant();
    tree_drag_guards_filter_readonly_escape_and_autoscroll();
    tree_drag_after_click_suppresses_double_click_activation();
    connection_and_group_colour_stripes_inherit_override_and_clear();
}

fn dispatch_left_click(ui: &cm_ui::AppWindow, position: LogicalPosition) {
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

fn row_with_label(ui: &cm_ui::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_element_id(ui, "AppWindow::conn-row")
        .find(|row| row.accessible_label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("connection row {label:?} not found"))
}

fn row_body_point(row: &ElementHandle) -> LogicalPosition {
    let origin = row.absolute_position();
    let size = row.size();
    LogicalPosition::new(origin.x + 40.0, origin.y + size.height / 2.0)
}

fn accessible_descendant_summary(row: &ElementHandle) -> String {
    let mut entries = Vec::new();
    row.visit_descendants(|element| {
        if entries.len() < 12 {
            entries.push(format!(
                "id={:?},type={:?},label={:?}",
                element.id().map(|value| value.to_string()),
                element.type_name().map(|value| value.to_string()),
                element.accessible_label().map(|value| value.to_string()),
            ));
        }
        ControlFlow::<()>::Continue(())
    });
    entries.join("; ")
}

fn center(element: &ElementHandle) -> LogicalPosition {
    let origin = element.absolute_position();
    let size = element.size();
    LogicalPosition::new(origin.x + size.width / 2.0, origin.y + size.height / 2.0)
}

/// A credential-free SSH Agent profile remains editable through the row's
/// real hover pencil. This intentionally sends physical pointer events at
/// the current Slint geometry, reproducing the browser failure where the
/// hover strip vanished on click but `on_edit_conn` never opened the modal.
fn pointer_clicking_edit_opens_existing_agent_profile() {
    let (h, repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window().set_size(LogicalSize::new(1280.0, 760.0));
    pump_ticks(2);

    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "Agent metadata profile".into();
    form.host = "agent.example.invalid".into();
    form.auth_method = 2;
    h.ui.set_profile_form(form);
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    assert!(!h.ui.get_profile_editor_open());

    let saved = repo.list_connections().expect("saved Agent profile");
    assert_eq!(saved.len(), 1);
    let connection = &saved[0];
    assert!(matches!(
        &connection.settings,
        cm_core::ConnectionSettings::Ssh(settings)
            if matches!(settings.auth_method, cm_core::SshAuthMethod::Agent)
    ));
    assert!(connection.credential_source.is_none());
    let row = row_with_label(&h.ui, "Agent metadata profile");

    // Select via the visible row surface exactly as the production sequence
    // does, then resolve the pencil from its post-hover accessible geometry.
    let row_origin = row.absolute_position();
    let row_size = row.size();
    assert!(
        row_size.width > 40.0 && row_size.height > 0.0,
        "row must be laid out before pointer input: origin={row_origin:?}, size={row_size:?}"
    );
    let row_body = row_body_point(&row);
    dispatch_left_click(&h.ui, row_body);
    pump_ticks(1);
    let row = row_with_label(&h.ui, "Agent metadata profile");
    assert_eq!(row.accessible_item_selected(), Some(true));
    assert!(!h.ui.get_profile_editor_open());

    let away = LogicalPosition::new(4.0, 4.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: away });
    pump_ticks(1);
    let row = row_with_label(&h.ui, "Agent metadata profile");
    let hovered_row_origin = row.absolute_position();
    let hovered_row_size = row.size();
    let row_body = row_body_point(&row);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: row_body });
    pump_ticks(2);
    // The action-hover conditional can remount descendants (and the row can
    // be recycled by ListView), so search the newly settled accessibility
    // tree instead of retaining the handle captured before hover.
    let row = row_with_label(&h.ui, "Agent metadata profile");
    let edit = support::find_descendant_by_label_opt(&row, "Edit").unwrap_or_else(|| {
        panic!(
            "row hover did not expose Edit: origin={hovered_row_origin:?}, size={hovered_row_size:?}, body={row_body:?}, live_origin={:?}, live_size={:?}, descendants=[{}]",
            row.absolute_position(),
            row.size(),
            accessible_descendant_summary(&row),
        )
    });
    let edit_origin = edit.absolute_position();
    let edit_size = edit.size();
    let edit_center = center(&edit);
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: edit_center,
    });
    pump_ticks(1);

    // Re-query geometry after the hover update and click the center of the
    // live Edit target. This avoids stale coordinates if the strip's layout
    // changes as it appears. Include bounded geometry/state if the action
    // vanishes during transfer to the button.
    let row = row_with_label(&h.ui, "Agent metadata profile");
    let edit = support::find_descendant_by_label_opt(&row, "Edit").unwrap_or_else(|| {
        panic!(
            "Edit vanished during hover transfer: pre-move target origin={edit_origin:?}, size={edit_size:?}, center={edit_center:?}, live row origin={:?}, size={:?}, descendants=[{}]",
            row.absolute_position(),
            row.size(),
            accessible_descendant_summary(&row),
        )
    });
    let edit_center = center(&edit);
    dispatch_left_click(&h.ui, edit_center);
    pump_ticks(1);

    assert!(
        h.ui.get_profile_editor_open(),
        "a literal click on the connection-row Edit button must open the profile editor"
    );
    let edited = h.ui.get_profile_form();
    let expected_id = connection.id.get().to_string();
    assert_eq!(edited.id.as_str(), expected_id.as_str());
    assert_eq!(
        edited.auth_method, 2,
        "Agent authentication remains selected"
    );
    assert_eq!(edited.cred_mode, 0, "Agent profile remains credential-free");
}

fn tab_count(ui: &cm_ui::AppWindow) -> usize {
    ElementHandle::find_by_element_id(ui, "AppWindow::tab-item").count()
}

/// Seeds one root-level Local connection via the real "New connection" ->
/// Save journey (mirrors `suite_dialogs.rs`'s profile-editor save scenario),
/// then drives the tree row's two callbacks directly:
/// - `row-selected(0)` must select the row (`accessible-item-selected`
///   becomes `true`) and must NOT open a new tab.
/// - `row-activated(0)` (the double-click / Enter / accessible-default-action
///   target) DOES open a new tab.
///
/// Local (not SSH/RDP) keeps this scenario about click semantics only --
/// `spawn_local` on `MockSessionProvider` always succeeds immediately, no
/// credential/host resolution to account for.
fn select_does_not_launch_but_activate_does() {
    let (h, repo, _provider) = harness();
    let tabs_before = tab_count(&h.ui);

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Test Row".into();
        form.kind = 3; // Local
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    assert!(
        !h.ui.get_profile_editor_open(),
        "Save must close the profile editor"
    );
    let saved = repo.list_connections().expect("list_connections");
    assert_eq!(saved.len(), 1, "seed: exactly one connection persisted");

    let row = nth_by_id(&h.ui, "AppWindow::conn-row", 0);
    assert_eq!(
        row.accessible_item_selected(),
        Some(false),
        "a freshly-created row starts unselected"
    );

    // Single click's real callback: select, not launch.
    h.ui.invoke_row_selected(0);
    assert_eq!(
        tab_count(&h.ui),
        tabs_before,
        "row-selected (single click) must NOT open a new tab"
    );
    let row = nth_by_id(&h.ui, "AppWindow::conn-row", 0);
    assert_eq!(
        row.accessible_item_selected(),
        Some(true),
        "row-selected must mark the row selected"
    );

    // Double click's (and Enter's, and the accessible default action's) real
    // callback: launch.
    h.ui.invoke_row_activated(0);
    assert_eq!(
        tab_count(&h.ui),
        tabs_before + 1,
        "row-activated (double click / Enter) must open a new tab"
    );
}

fn save_group(ui: &cm_ui::AppWindow, parent_id: &str, name: &str) {
    ui.invoke_new_group(parent_id.into());
    let mut form = ui.get_group_form();
    form.name = name.into();
    ui.set_group_form(form);
    find_by_id(ui, "GroupEditor::group-save-btn").invoke_accessible_default_action();
    assert!(!ui.get_group_editor_open(), "group save must close editor");
}

/// Destructive deletion is deliberately two-step. The request must not mutate
/// storage, cancellation must preserve the complete subtree, and confirmation
/// must remove the selected group, all descendants, and their connections.
fn delete_confirmation_preserves_on_cancel_and_recursively_deletes_on_accept() {
    let (h, repo, _provider) = harness();

    save_group(&h.ui, "", "Delete root");
    let root_id = repo.list_groups().expect("list root")[0].id;
    save_group(&h.ui, &root_id.get().to_string(), "Delete child");
    let child_id = repo
        .list_groups()
        .expect("list child")
        .into_iter()
        .find(|group| group.parent_id == Some(root_id))
        .expect("child group")
        .id;

    h.ui.invoke_new_connection(child_id.get().to_string().into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Nested connection".into();
        form.kind = 3; // Local
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    assert_eq!(repo.list_connections().expect("list connections").len(), 1);

    h.ui.invoke_delete_conn_row(root_id.get().to_string().into(), true);
    assert!(h.ui.get_delete_confirm_open());
    assert!(h.ui.get_delete_confirm_is_group());
    assert_eq!(h.ui.get_delete_confirm_group_count(), 2);
    assert_eq!(h.ui.get_delete_confirm_connection_count(), 1);
    assert_eq!(
        h.ui.get_delete_confirm_target_name().as_str(),
        "Delete root"
    );
    assert_eq!(
        repo.list_groups().expect("request preserves groups").len(),
        2
    );
    assert_eq!(
        repo.list_connections()
            .expect("request preserves connections")
            .len(),
        1
    );

    find_by_id(&h.ui, "DeleteConfirmationDialog::delete-cancel-btn")
        .invoke_accessible_default_action();
    assert!(!h.ui.get_delete_confirm_open());
    assert_eq!(
        repo.list_groups().expect("cancel preserves groups").len(),
        2
    );
    assert_eq!(
        repo.list_connections()
            .expect("cancel preserves connections")
            .len(),
        1
    );

    h.ui.invoke_delete_conn_row(root_id.get().to_string().into(), true);
    find_by_id(&h.ui, "DeleteConfirmationDialog::delete-confirm-btn")
        .invoke_accessible_default_action();
    assert!(!h.ui.get_delete_confirm_open());
    assert!(repo.list_groups().expect("confirmed groups").is_empty());
    assert!(
        repo.list_connections()
            .expect("confirmed connections")
            .is_empty()
    );
    assert_eq!(
        h.ui.get_group_name_list().row_count(),
        1,
        "group selector must refresh back to only the root sentinel"
    );
}

fn connection_delete_also_requires_confirmation() {
    let (h, repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Delete leaf".into();
        form.kind = 3; // Local
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    let id = repo.list_connections().expect("saved connection")[0].id;

    h.ui.invoke_delete_conn_row(id.get().to_string().into(), false);
    assert!(h.ui.get_delete_confirm_open());
    assert!(!h.ui.get_delete_confirm_is_group());
    assert_eq!(h.ui.get_delete_confirm_group_count(), 0);
    assert_eq!(h.ui.get_delete_confirm_connection_count(), 1);
    find_by_id(&h.ui, "DeleteConfirmationDialog::delete-cancel-btn")
        .invoke_accessible_default_action();
    assert_eq!(
        repo.list_connections()
            .expect("cancel preserves leaf")
            .len(),
        1
    );

    h.ui.invoke_delete_conn_row(id.get().to_string().into(), false);
    find_by_id(&h.ui, "DeleteConfirmationDialog::delete-confirm-btn")
        .invoke_accessible_default_action();
    assert!(
        repo.list_connections()
            .expect("confirmed leaf delete")
            .is_empty()
    );
}

/// The connection tree's `StatusDot` reflects live connection status rather
/// than remaining hardcoded to "disconnected" at construction. This proves the
/// live-status overlay (`tree_ctl::overlay_live_status`, triggered off the
/// tab's own status-transition detection in `tick_tab`) actually reaches the
/// row, across a real connecting -> connected -> disconnected lifecycle
/// driven through the exact tree-launch path (`row-activated`) a real
/// double-click/Enter goes through.
///
/// Known, documented behavior (not a bug): the row only picks up a
/// tab's status once that tab's status actually CHANGES at least once after
/// being pushed -- `tick_tab`'s refresh hook rides the existing "did this
/// tab's own status change" detection rather than an unconditional every-
/// tick walk of the whole tree, so the dot briefly lags the FIRST connecting
/// after launch (a cosmetically minor, well-bounded trade-off, not an inert
/// state). This test starts its
/// assertions from the FIRST transition onward, where the dot is always
/// accurate.
fn tree_row_status_dot_tracks_its_connection_s_live_tab() {
    let (h, repo, provider) = harness();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Live Dot Target".into();
        form.host = "mock-live-dot-host".into();
        form.auth_method = 2; // Agent -- no stored credential needed to resolve.
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    let saved = repo.list_connections().expect("list_connections");
    assert_eq!(saved.len(), 1, "seed: exactly one connection persisted");

    let cell = Arc::new(Mutex::new(SessionStatus::Connecting));
    provider.script_next_remote(cell.clone());
    h.ui.invoke_row_activated(0);
    pump_ticks(1);

    // First transition: Connecting -> Connected.
    *cell.lock().expect("cell poisoned") = SessionStatus::Connected;
    pump_ticks(1);
    assert_eq!(
        h.ui.get_connections()
            .row_data(0)
            .expect("tree row")
            .status
            .as_str(),
        "connected",
        "the tree row must reflect its connection's now-Connected tab"
    );

    // Second transition: Connected -> Disconnected -- the dot must revert,
    // not get stuck showing a stale "connected".
    *cell.lock().expect("cell poisoned") = SessionStatus::Disconnected;
    pump_ticks(1);
    assert_eq!(
        h.ui.get_connections()
            .row_data(0)
            .expect("tree row")
            .status
            .as_str(),
        "disconnected",
        "the tree row must revert once its tab disconnects, not stay stuck showing connected"
    );
}

/// Right-click regression: `ContextMenuArea` is not
/// queryable the way an ordinary `Rectangle`/`TouchArea` is via
/// `accessible_*` attributes, and its `Menu`/`MenuItem` children are
/// invisible to `ElementHandle` entirely until the menu actually opens (a
/// real right-click gesture -- confirmed empirically: `find_by_element_
/// type_name(&h.ui, "Menu"/"MenuItem")` returns zero even with rows present).
/// So this can't prove the right-click GESTURE reaches the menu (that's
/// separately verified, same as the rest of the pointer behavior) -- but
/// `ContextMenuArea` itself
/// IS queryable by type name, so this proves the fix's declaration-order
/// move (to the end of `ConnectionRow`, past the `HorizontalLayout`) didn't
/// accidentally drop, duplicate, or mis-nest it: exactly one extra
/// `ContextMenuArea` must exist per row added to the tree.
fn connection_row_still_carries_its_context_menu_area() {
    let (h, _repo, _provider) = harness();
    let before = ElementHandle::find_by_element_type_name(&h.ui, "ContextMenuArea").count();

    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Ctx Menu Row".into();
        form.kind = 3; // Local
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    let after = ElementHandle::find_by_element_type_name(&h.ui, "ContextMenuArea").count();
    assert_eq!(
        after,
        before + 1,
        "a new connection row must add exactly one ContextMenuArea, proving the \
         declaration order (after the row's HorizontalLayout) keeps it \
         present -- not dropped or accidentally duplicated"
    );
}

fn save_local_connection(ui: &cm_ui::AppWindow, group_id: &str, name: &str) {
    ui.invoke_new_connection(group_id.into());
    {
        let mut form = ui.get_profile_form();
        form.name = name.into();
        form.kind = 3; // Local
        ui.set_profile_form(form);
    }
    find_by_id(ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    assert!(
        !ui.get_profile_editor_open(),
        "profile save must close editor"
    );
}

fn tree_labels(ui: &cm_ui::AppWindow) -> Vec<String> {
    let model = ui.get_connections();
    (0..model.row_count())
        .map(|i| model.row_data(i).unwrap().label.to_string())
        .collect()
}

/// P14.14 Slice (b):
/// - Real pointer drag (< 8px jitter does not start drag and still selects; >= 8px starts drag)
/// - Reorder sibling connections via drag -> horizontal insertion line + repo sort + UI diff
/// - Move connection into expanded group & collapsed group -> group highlight + `next_sort_in_group`
/// - Move connection back out to Root via `IntoRootEnd` (below last row)
fn tree_drag_reorders_connections_and_moves_into_expanded_and_collapsed_groups() {
    let (h, repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window().set_size(LogicalSize::new(1280.0, 760.0));
    pump_ticks(2);

    save_group(&h.ui, "", "ExpandedGrp");
    save_group(&h.ui, "", "CollapsedGrp");
    let groups = repo.list_groups().expect("groups");
    let exp_gid = groups.iter().find(|g| g.name == "ExpandedGrp").unwrap().id;
    let col_gid = groups.iter().find(|g| g.name == "CollapsedGrp").unwrap().id;

    // Seed existing connections with non-zero sort in both groups to prove `next_sort_in_group`.
    save_local_connection(&h.ui, &exp_gid.get().to_string(), "exp-0");
    save_local_connection(&h.ui, &exp_gid.get().to_string(), "exp-1");
    save_local_connection(&h.ui, &col_gid.get().to_string(), "col-0");
    save_local_connection(&h.ui, "", "root-A");
    save_local_connection(&h.ui, "", "root-B");
    save_local_connection(&h.ui, "", "root-C");
    pump_ticks(2);

    // Newly created groups start collapsed on reload; expand ExpandedGrp and keep CollapsedGrp collapsed.
    let exp_idx = tree_labels(&h.ui)
        .iter()
        .position(|l| l == "ExpandedGrp")
        .expect("ExpandedGrp row");
    h.ui.invoke_toggle_conn_row(exp_idx as i32);
    pump_ticks(2);
    assert_eq!(
        tree_labels(&h.ui),
        vec![
            "ExpandedGrp",
            "exp-0",
            "exp-1",
            "CollapsedGrp",
            "root-A",
            "root-B",
            "root-C",
        ]
    );

    // 1) Sub-8px pointer move must NOT start drag and must still select the row.
    let row_a = row_with_label(&h.ui, "root-A");
    let start_a = row_body_point(&row_a);
    let jitter_a = LogicalPosition::new(start_a.x + 5.0, start_a.y + 5.0);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: jitter_a });
    assert!(
        !h.ui.get_tree_drag_active(),
        "sub-8px movement must not start a tree drag"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: jitter_a,
        button: PointerEventButton::Left,
    });
    pump_ticks(1);
    assert_eq!(
        row_with_label(&h.ui, "root-A").accessible_item_selected(),
        Some(true),
        "sub-8px click must still select the connection row"
    );

    // 2) Drag root-A below root-B (bottom half of root-B) -> reorder [root-B, root-A, root-C].
    let row_a = row_with_label(&h.ui, "root-A");
    let row_b = row_with_label(&h.ui, "root-B");
    let start_a = row_body_point(&row_a);
    let below_b = LogicalPosition::new(
        row_b.absolute_position().x + 40.0,
        row_b.absolute_position().y + row_b.size().height * 0.80,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: below_b });
    assert!(h.ui.get_tree_drag_active());
    assert!(
        h.ui.get_tree_drop_line_visible(),
        "dragging between sibling connections must show horizontal insertion line"
    );
    assert_eq!(h.ui.get_tree_drop_group_index(), -1);
    assert!(find_by_id_opt(&h.ui, "AppWindow::tree-drop-line").is_some());

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: below_b,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert!(!h.ui.get_tree_drag_active());
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(
        tree_labels(&h.ui),
        vec![
            "ExpandedGrp",
            "exp-0",
            "exp-1",
            "CollapsedGrp",
            "root-B",
            "root-A",
            "root-C",
        ]
    );
    let mut root_conns: Vec<_> = repo
        .list_connections()
        .expect("list")
        .into_iter()
        .filter(|c| c.group_id.is_none())
        .collect();
    root_conns.sort_by_key(|c| (c.sort, c.id.get()));
    let root_names: Vec<_> = root_conns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(root_names, vec!["root-B", "root-A", "root-C"]);

    // 3) Drag root-C onto ExpandedGrp -> moves into ExpandedGrp with next_sort_in_group (sort == 2).
    let row_c = row_with_label(&h.ui, "root-C");
    let row_exp = row_with_label(&h.ui, "ExpandedGrp");
    let start_c = row_body_point(&row_c);
    let over_exp = row_body_point(&row_exp);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_c });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_c,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: over_exp });
    assert!(h.ui.get_tree_drag_active());
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(h.ui.get_tree_drop_group_index(), 0);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: over_exp,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    let saved_c = repo
        .list_connections()
        .expect("list")
        .into_iter()
        .find(|c| c.name == "root-C")
        .expect("root-C");
    assert_eq!(saved_c.group_id, Some(exp_gid));
    assert_eq!(
        saved_c.sort, 2,
        "moving into ExpandedGrp must assign next_sort_in_group (after exp-0=0, exp-1=1)"
    );
    assert_eq!(
        tree_labels(&h.ui),
        vec![
            "ExpandedGrp",
            "exp-0",
            "exp-1",
            "root-C",
            "CollapsedGrp",
            "root-B",
            "root-A",
        ]
    );

    // 4) Drag root-A onto CollapsedGrp -> moves into CollapsedGrp with next_sort_in_group (sort == 1).
    let row_a = row_with_label(&h.ui, "root-A");
    let row_col = row_with_label(&h.ui, "CollapsedGrp");
    let start_a = row_body_point(&row_a);
    let over_col = row_body_point(&row_col);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: over_col });
    assert_eq!(h.ui.get_tree_drop_group_index(), 4);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: over_col,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);

    let saved_a = repo
        .list_connections()
        .expect("list")
        .into_iter()
        .find(|c| c.name == "root-A")
        .expect("root-A");
    assert_eq!(saved_a.group_id, Some(col_gid));
    assert_eq!(
        saved_a.sort, 1,
        "moving into CollapsedGrp must assign next_sort_in_group (after col-0=0)"
    );

    // 5) Drag exp-0 below the last row (empty space inside scroll viewport) -> moves to Root end.
    let row_exp0 = row_with_label(&h.ui, "exp-0");
    let row_last = row_with_label(&h.ui, "root-B");
    let start_exp0 = row_body_point(&row_exp0);
    let below_last = LogicalPosition::new(
        row_last.absolute_position().x + 40.0,
        row_last.absolute_position().y + row_last.size().height + 40.0,
    );
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: start_exp0,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_exp0,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: below_last,
    });
    assert!(h.ui.get_tree_drop_line_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: below_last,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    let saved_exp0 = repo
        .list_connections()
        .expect("list")
        .into_iter()
        .find(|c| c.name == "exp-0")
        .expect("exp-0");
    assert_eq!(saved_exp0.group_id, None);
    assert_eq!(tree_labels(&h.ui).last().map(String::as_str), Some("exp-0"));
}

/// Spec line 25 parity: editing an existing connection in the native profile
/// editor and changing its group assigns `next_sort_in_group(new_group_id)`
/// rather than keeping its old `sort`; saving without changing its group
/// preserves its existing `sort`.
fn native_editor_group_change_assigns_next_sort_in_group() {
    let (h, repo, _provider) = harness();

    save_group(&h.ui, "", "SrcGroup");
    save_group(&h.ui, "", "DstGroup");
    let groups = repo.list_groups().expect("groups");
    let src_gid = groups.iter().find(|g| g.name == "SrcGroup").unwrap().id;
    let dst_gid = groups.iter().find(|g| g.name == "DstGroup").unwrap().id;

    save_local_connection(&h.ui, &src_gid.get().to_string(), "mover");
    save_local_connection(&h.ui, &dst_gid.get().to_string(), "dst-0");
    save_local_connection(&h.ui, &dst_gid.get().to_string(), "dst-1");
    save_local_connection(&h.ui, &dst_gid.get().to_string(), "dst-2");

    let mover = repo
        .list_connections()
        .expect("list")
        .into_iter()
        .find(|c| c.name == "mover")
        .unwrap();
    assert_eq!(mover.sort, 0);

    // Edit mover and move it to DstGroup via profile editor.
    h.ui.invoke_edit_conn(mover.id.get().to_string().into());
    assert!(h.ui.get_profile_editor_open());
    let group_names = h.ui.get_group_name_list();
    let dst_picker_idx = (0..group_names.row_count())
        .find(|&i| group_names.row_data(i).unwrap().as_str() == "DstGroup")
        .expect("DstGroup in picker") as i32;
    {
        let mut form = h.ui.get_profile_form();
        form.selected_group_idx = dst_picker_idx;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    assert!(!h.ui.get_profile_editor_open());

    let moved = repo
        .get_connection(mover.id)
        .expect("get")
        .expect("mover exists");
    assert_eq!(moved.group_id, Some(dst_gid));
    assert_eq!(
        moved.sort, 3,
        "native profile save on group change must assign next_sort_in_group (after dst-0..2)"
    );

    // Rename without changing group -> keeps existing sort == 3.
    h.ui.invoke_edit_conn(mover.id.get().to_string().into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "mover-renamed".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    let renamed = repo
        .get_connection(mover.id)
        .expect("get")
        .expect("mover exists");
    assert_eq!(renamed.group_id, Some(dst_gid));
    assert_eq!(renamed.sort, 3, "unchanged group must preserve sort");
}

/// P14.14 Slice (b): group drag reorders among siblings, nests into another
/// group, and rejects dropping onto self or any descendant with zero mutation.
fn tree_drag_reorders_and_nests_groups_and_rejects_self_or_descendant() {
    let (h, repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window().set_size(LogicalSize::new(1280.0, 760.0));
    pump_ticks(2);

    save_group(&h.ui, "", "GrpA");
    let grp_a_id = repo.list_groups().expect("list")[0].id;
    save_group(&h.ui, &grp_a_id.get().to_string(), "GrpA1");
    save_group(&h.ui, "", "GrpB");
    let grp_b_id = repo
        .list_groups()
        .expect("list")
        .into_iter()
        .find(|g| g.name == "GrpB")
        .unwrap()
        .id;
    pump_ticks(2);
    // Expand GrpA so its child GrpA1 is visible in the flat list.
    h.ui.invoke_toggle_conn_row(0);
    pump_ticks(2);
    assert_eq!(tree_labels(&h.ui), vec!["GrpA", "GrpA1", "GrpB"]);

    // 1) Dropping GrpA onto its descendant GrpA1 must show no indicator and mutate nothing.
    let row_a = row_with_label(&h.ui, "GrpA");
    let row_a1 = row_with_label(&h.ui, "GrpA1");
    let start_a = row_body_point(&row_a);
    let over_a1 = row_body_point(&row_a1);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: over_a1 });
    assert!(h.ui.get_tree_drag_active());
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(h.ui.get_tree_drop_group_index(), -1);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: over_a1,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(tree_labels(&h.ui), vec!["GrpA", "GrpA1", "GrpB"]);
    assert_eq!(
        repo.list_groups()
            .expect("list")
            .into_iter()
            .find(|g| g.id == grp_a_id)
            .unwrap()
            .parent_id,
        None
    );

    // 2) Reorder GrpA after GrpB (bottom 25% of GrpB).
    let row_a = row_with_label(&h.ui, "GrpA");
    let row_b = row_with_label(&h.ui, "GrpB");
    let start_a = row_body_point(&row_a);
    let bottom_b = LogicalPosition::new(
        row_b.absolute_position().x + 40.0,
        row_b.absolute_position().y + row_b.size().height * 0.90,
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: bottom_b });
    assert!(h.ui.get_tree_drop_line_visible());
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: bottom_b,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(tree_labels(&h.ui), vec!["GrpB", "GrpA", "GrpA1"]);

    // 3) Nest GrpA into GrpB (middle 50% of GrpB).
    let row_a = row_with_label(&h.ui, "GrpA");
    let row_b = row_with_label(&h.ui, "GrpB");
    let start_a = row_body_point(&row_a);
    let mid_b = row_body_point(&row_b);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_a });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_a,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: mid_b });
    assert_eq!(h.ui.get_tree_drop_group_index(), 0);
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: mid_b,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        repo.list_groups()
            .expect("list")
            .into_iter()
            .find(|g| g.id == grp_a_id)
            .unwrap()
            .parent_id,
        Some(grp_b_id)
    );
}

/// P14.14 Slice (b) guards:
/// - Active filter suppresses drag (pointer + direct callback)
/// - Read-only workspace suppresses drag (pointer + direct callback)
/// - Escape mid-drag cancels, swallows Escape (no leak to terminal), leaves repo unchanged
/// - Auto-scroll moves viewport when dragging near bottom edge and stops on cancel
fn tree_drag_guards_filter_readonly_escape_and_autoscroll() {
    let (h, repo, provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window().set_size(LogicalSize::new(1280.0, 500.0));
    pump_ticks(2);

    // Seed enough rows to exceed the tree ScrollView height so auto-scroll is exercisable.
    for i in 0..25 {
        save_local_connection(&h.ui, "", &format!("item-{i:02}"));
    }
    pump_ticks(2);
    let initial_labels = tree_labels(&h.ui);

    // 1) Active filter suppresses tree drag.
    h.ui.set_conn_filter("item".into());
    h.ui.invoke_conn_filter_changed("item".into());
    pump_ticks(2);
    let r0 = row_with_label(&h.ui, "item-00");
    let r2 = row_with_label(&h.ui, "item-02");
    let p0 = row_body_point(&r0);
    let p2 = row_body_point(&r2);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0 });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p2 });
    assert!(
        !h.ui.get_tree_drag_active(),
        "active filter must suppress tree drag"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p2,
        button: PointerEventButton::Left,
    });
    // Direct callback while filtered must also be a no-op.
    h.ui.invoke_tree_drag_drop(0, 60.0, 26.0);
    h.ui.set_conn_filter("".into());
    h.ui.invoke_conn_filter_changed("".into());
    pump_ticks(2);
    assert_eq!(tree_labels(&h.ui), initial_labels);

    // 2) Read-only workspace suppresses tree drag.
    h.ui.set_workspace_writable(false);
    pump_ticks(1);
    let r0 = row_with_label(&h.ui, "item-00");
    let r2 = row_with_label(&h.ui, "item-02");
    let p0 = row_body_point(&r0);
    let p2 = row_body_point(&r2);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p0 });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p0,
        button: PointerEventButton::Left,
    });
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p2 });
    assert!(
        !h.ui.get_tree_drag_active(),
        "read-only workspace must suppress tree drag"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p2,
        button: PointerEventButton::Left,
    });
    h.ui.invoke_tree_drag_drop(0, 60.0, 26.0);
    h.ui.set_workspace_writable(true);
    pump_ticks(2);
    assert_eq!(tree_labels(&h.ui), initial_labels);

    // 3) Auto-scroll near bottom edge + Escape cancel swallows Escape and leaves tree unchanged.
    find_by_id(&h.ui, "TerminalSurface::ta").mock_single_click(PointerEventButton::Left);
    pump_ticks(1);
    let keys_before = provider.terminal_key_events_for(0).len();

    let scroll = find_by_id(&h.ui, "AppWindow::conn-tree-scroll");
    let scroll_pos = scroll.absolute_position();
    let scroll_size = scroll.size();
    let r0 = row_with_label(&h.ui, "item-00");
    let r10_y_before = row_with_label(&h.ui, "item-10").absolute_position().y;
    let start_p0 = row_body_point(&r0);
    let bottom_band =
        LogicalPosition::new(scroll_pos.x + 40.0, scroll_pos.y + scroll_size.height - 8.0);

    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_p0 });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_p0,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: bottom_band,
    });
    assert!(h.ui.get_tree_drag_active());
    // Pump ticks so the 16ms auto-scroll timer fires and scrolls the list upward (viewport-y negative).
    pump_ticks(6);
    let r10_y_after = row_with_label(&h.ui, "item-10").absolute_position().y;
    assert!(
        r10_y_after < r10_y_before,
        "dragging in bottom 24px edge band must auto-scroll the tree (before={r10_y_before}, after={r10_y_after})"
    );

    // Press Escape mid-drag -> cancels cleanly, swallows Escape, stops auto-scroll.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tree_drag_active());
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(h.ui.get_tree_drop_group_index(), -1);
    assert_eq!(
        provider.terminal_key_events_for(0).len(),
        keys_before,
        "Escape during tree drag must be swallowed, never leaked to terminal"
    );
    let r10_y_at_cancel = row_with_label(&h.ui, "item-10").absolute_position().y;
    pump_ticks(4);
    assert!(
        (row_with_label(&h.ui, "item-10").absolute_position().y - r10_y_at_cancel).abs() < 0.5,
        "auto-scroll timer must stop immediately once drag is cancelled"
    );

    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: bottom_band,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        tree_labels(&h.ui),
        initial_labels,
        "releasing after Escape must leave tree unchanged"
    );

    // 4) workspace_refresh_required mid-drag cancels drag, clears auto-scroll, and ignores drop.
    //    Use `item-05` (guaranteed inside the scrolled viewport after step 3's downward auto-scroll).
    let r5 = row_with_label(&h.ui, "item-05");
    let start_p5 = row_body_point(&r5);
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: start_p5 });
    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: start_p5,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: bottom_band,
    });
    assert!(h.ui.get_tree_drag_active());
    assert_eq!(
        h.ui.get_tree_auto_scroll_dir(),
        1,
        "dragging in bottom band must engage downward auto-scroll before refresh-required"
    );

    h.ui.set_workspace_refresh_required(true);
    pump_ticks(1);
    assert!(
        !h.ui.get_tree_drag_active(),
        "workspace_refresh_required=true mid-drag must cancel tree_drag_active"
    );
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(h.ui.get_tree_drop_group_index(), -1);
    assert_eq!(
        h.ui.get_tree_auto_scroll_dir(),
        0,
        "workspace_refresh_required=true mid-drag must clear tree_auto_scroll_dir"
    );
    let r10_y_at_refresh = row_with_label(&h.ui, "item-10").absolute_position().y;
    pump_ticks(4);
    assert!(
        (row_with_label(&h.ui, "item-10").absolute_position().y - r10_y_at_refresh).abs() < 0.5,
        "auto-scroll timer must remain stopped after workspace_refresh_required cancel"
    );
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: bottom_band,
        button: PointerEventButton::Left,
    });
    // Direct move/drop callbacks while refresh is required must also be ignored.
    h.ui.invoke_tree_drag_move(0, 60.0, 26.0);
    assert!(!h.ui.get_tree_drop_line_visible());
    assert_eq!(h.ui.get_tree_drop_group_index(), -1);
    h.ui.invoke_tree_drag_drop(0, 60.0, 26.0);
    h.ui.set_workspace_refresh_required(false);
    pump_ticks(2);
    assert_eq!(
        tree_labels(&h.ui),
        initial_labels,
        "workspace_refresh_required must ignore subsequent drops and leave tree unchanged"
    );
    assert_eq!(repo.list_connections().expect("list").len(), 25);
}

/// Regression: in Slint 1.17, MouseEvent::Released fires `clicked` -> `double-clicked` ->
/// `pointer-event(up)`. Clicking a leaf row and immediately dragging >= 8px (then releasing back
/// inside `content`, with or without Escape) must suppress BOTH `clicked` and `double-clicked` so
/// no unintended session launches, while a subsequent normal click + double-click still selects
/// and connects properly.
fn tree_drag_after_click_suppresses_double_click_activation() {
    let (h, _repo, _provider) = harness();
    h.ui.show().expect("test AppWindow shows");
    h.ui.window().set_size(LogicalSize::new(1280.0, 760.0));
    pump_ticks(2);

    save_local_connection(&h.ui, "", "Alpha");
    save_local_connection(&h.ui, "", "Beta");
    pump_ticks(2);

    let tabs_before = tab_count(&h.ui);
    let row_alpha = row_with_label(&h.ui, "Alpha");
    let p_alpha = row_body_point(&row_alpha);
    let drag_away = LogicalPosition::new(p_alpha.x + 16.0, p_alpha.y + 16.0);

    // 1) Click leaf -> immediate press-drag >= 8px -> return over source row -> release (no Escape).
    dispatch_left_click(&h.ui, p_alpha);
    pump_ticks(1);
    assert_eq!(tab_count(&h.ui), tabs_before);
    assert_eq!(
        row_with_label(&h.ui, "Alpha").accessible_item_selected(),
        Some(true)
    );

    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p_alpha,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: drag_away,
    });
    assert!(
        h.ui.get_tree_drag_active(),
        "dragging >= 8px must start tree drag"
    );
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p_alpha });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p_alpha,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert!(!h.ui.get_tree_drag_active());
    assert_eq!(
        tab_count(&h.ui),
        tabs_before,
        "aborted drag released over source row within double-click window must not open a session"
    );

    // Expire Slint's double-click window before the next scenario.
    pump_ticks(40);

    // 2) Click leaf -> immediate press-drag >= 8px -> Escape -> return & release inside `content`.
    dispatch_left_click(&h.ui, p_alpha);
    pump_ticks(1);
    assert_eq!(tab_count(&h.ui), tabs_before);

    h.ui.window().dispatch_event(WindowEvent::PointerPressed {
        position: p_alpha,
        button: PointerEventButton::Left,
    });
    h.ui.window().dispatch_event(WindowEvent::PointerMoved {
        position: drag_away,
    });
    assert!(h.ui.get_tree_drag_active());
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_tree_drag_active());
    h.ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position: p_alpha });
    h.ui.window().dispatch_event(WindowEvent::PointerReleased {
        position: p_alpha,
        button: PointerEventButton::Left,
    });
    pump_ticks(2);
    assert_eq!(
        tab_count(&h.ui),
        tabs_before,
        "Escape-cancelled drag released inside source row within double-click window must not open a session"
    );

    // Expire Slint's double-click window before testing normal click + double-click.
    pump_ticks(40);

    // 3) Subsequent normal single click selects Beta without opening a tab, and normal double-click
    //    on Alpha (the previously dragged row) selects then opens a session tab.
    let row_beta = row_with_label(&h.ui, "Beta");
    let p_beta = row_body_point(&row_beta);
    dispatch_left_click(&h.ui, p_beta);
    pump_ticks(1);
    assert_eq!(
        row_with_label(&h.ui, "Beta").accessible_item_selected(),
        Some(true)
    );
    assert_eq!(
        tab_count(&h.ui),
        tabs_before,
        "single click on Beta must only select"
    );

    pump_ticks(40);

    let p_alpha = row_body_point(&row_with_label(&h.ui, "Alpha"));
    dispatch_left_click(&h.ui, p_alpha);
    pump_ticks(1);
    assert_eq!(
        row_with_label(&h.ui, "Alpha").accessible_item_selected(),
        Some(true),
        "normal single click on Alpha after suppressed drags must select it"
    );
    assert_eq!(tab_count(&h.ui), tabs_before);

    dispatch_left_click(&h.ui, p_alpha);
    pump_ticks(2);
    assert_eq!(
        tab_count(&h.ui),
        tabs_before + 1,
        "normal double-click on Alpha after suppressed drags must open a session tab"
    );
}

/// P14.10 Part B Slice (c): Group colour propagates as a 3px leading stripe onto
/// child and nested-child connection rows, explicit connection colour overrides
/// group colour, and clearing returns to inherited.
fn connection_and_group_colour_stripes_inherit_override_and_clear() {
    let (h, repo, _provider) = harness();

    // Create root group "Prod" with Orange (2).
    h.ui.invoke_new_group("".into());
    pump_ticks(1);
    {
        let mut g = h.ui.get_group_form();
        g.name = "Prod".into();
        g.color = 2; // orange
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

    // Create nested subgroup "EU" under Prod with no explicit colour (inherits Orange).
    h.ui.invoke_new_group(prod.id.get().to_string().into());
    pump_ticks(1);
    assert_eq!(
        h.ui.get_group_form().inherited_color,
        2,
        "new child group under Prod must report inherited orange (2)"
    );
    {
        let mut g = h.ui.get_group_form();
        g.name = "EU".into();
        g.color = 0; // inherit
        h.ui.set_group_form(g);
    }
    find_by_id(&h.ui, "GroupEditor::group-save-btn").invoke_accessible_default_action();
    pump_ticks(1);
    let eu = repo
        .list_groups()
        .expect("list_groups")
        .into_iter()
        .find(|g| g.name == "EU")
        .expect("EU saved");

    // Expand Prod, then expand EU so both nested subgroup and child rows are visible.
    let prod_idx = (0..h.ui.get_connections().row_count())
        .find(|&i| h.ui.get_connections().row_data(i).unwrap().label == "Prod")
        .expect("Prod row present");
    if !h.ui.get_connections().row_data(prod_idx).unwrap().expanded {
        h.ui.invoke_toggle_conn_row(prod_idx as i32);
        pump_ticks(1);
    }
    let eu_idx = (0..h.ui.get_connections().row_count())
        .find(|&i| h.ui.get_connections().row_data(i).unwrap().label == "EU")
        .expect("EU row present");
    if !h.ui.get_connections().row_data(eu_idx).unwrap().expanded {
        h.ui.invoke_toggle_conn_row(eu_idx as i32);
        pump_ticks(1);
    }

    // Create child connection under Prod (inheriting Orange), nested child under EU
    // (inheriting Orange from ancestor Prod), and uncoloured root connection.
    for (parent_id, name, color) in [
        (prod.id.get().to_string(), "prod-direct", 0),
        (eu.id.get().to_string(), "eu-nested", 0),
        (String::new(), "root-plain", 0),
    ] {
        h.ui.invoke_new_connection(parent_id.into());
        pump_ticks(1);
        {
            let mut form = h.ui.get_profile_form();
            form.name = name.into();
            form.host = format!("{name}.lab").into();
            form.auth_method = 2; // Agent
            form.color = color;
            h.ui.set_profile_form(form);
        }
        find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
        pump_ticks(1);
    }

    let row_color = |label: &str| -> i32 {
        let model = h.ui.get_connections();
        (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .find(|r| r.label.as_str() == label)
            .unwrap_or_else(|| panic!("ConnRow {label:?} not found"))
            .color_label
    };
    let row_has_3px_stripe = |label: &str| -> bool {
        let row = row_with_label(&h.ui, label);
        let mut found = false;
        row.visit_descendants(|elem| {
            if elem.id().as_deref() == Some("ConnectionRow::conn-color-stripe") {
                assert!(
                    (elem.size().width - 3.0).abs() < 0.5,
                    "conn-color-stripe on {label:?} must be 3px wide, got {}",
                    elem.size().width
                );
                found = true;
            }
            ControlFlow::<()>::Continue(())
        });
        found
    };

    assert_eq!(row_color("Prod"), 2);
    assert_eq!(row_color("EU"), 2, "nested subgroup inherits parent colour");
    assert_eq!(
        row_color("prod-direct"),
        2,
        "direct child inherits group colour"
    );
    assert_eq!(
        row_color("eu-nested"),
        2,
        "nested child inherits ancestor group colour"
    );
    assert_eq!(row_color("root-plain"), 0, "uncoloured root row has 0");

    assert!(row_has_3px_stripe("Prod"));
    assert!(row_has_3px_stripe("EU"));
    assert!(row_has_3px_stripe("prod-direct"));
    assert!(row_has_3px_stripe("eu-nested"));
    assert!(
        !row_has_3px_stripe("root-plain"),
        "uncoloured row must not render conn-color-stripe"
    );

    // Override eu-nested explicitly to Purple (7).
    let eu_nested = repo
        .list_connections()
        .expect("list_connections")
        .into_iter()
        .find(|c| c.name == "eu-nested")
        .expect("eu-nested saved");
    h.ui.invoke_edit_conn(eu_nested.id.get().to_string().into());
    pump_ticks(1);
    {
        let mut form = h.ui.get_profile_form();
        form.color = 7; // purple
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        row_color("eu-nested"),
        7,
        "explicit connection colour must override ancestor group colour"
    );
    assert_eq!(
        row_color("prod-direct"),
        2,
        "sibling connection must still inherit group colour"
    );

    // Clear eu-nested back to None (0) -> returns to inherited Orange (2).
    h.ui.invoke_edit_conn(eu_nested.id.get().to_string().into());
    pump_ticks(1);
    {
        let mut form = h.ui.get_profile_form();
        form.color = 0;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        row_color("eu-nested"),
        2,
        "clearing explicit colour must return tree row to inherited colour"
    );
}
