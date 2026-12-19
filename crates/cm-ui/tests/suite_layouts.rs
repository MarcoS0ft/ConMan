//! Integration suite for P14.12 Slice (c):
//! - Restore-last V2 with recursive splits, divider ratios, focus, per-pane
//!   `origin_connection_id`, effective colour, and legacy V1 fallback.
//! - Deleted connection pruning & all-deleted skip.
//! - Quick-connect remote pane omission (local shell kept, sibling takes space).
//! - Corrupt stored snapshots (`"session.tabs.v2"` and `"layouts"`) -> clean start.
//! - Named layouts: Save, Overwrite confirmation, Open in new tab, Rename,
//!   Delete, Home list, Command Palette actions, Home/unsaved refusal, 50-layout
//!   limit inline error, and `EditableFocus` hygiene.
//! - Open Group as Grid ("Open all in split") for 0, 1, 6, 7, and 13 direct
//!   connections (exact tab & pane counts, confirmation shown for 7 & 13 and
//!   skipped for 1 & 6, subgroups excluded, RDP included).
//! - Execute-scope gate (`agent-mode`) refusal produces 0 panes and 1 toast per
//!   action for restore, named layout, and group grid.
//! - Failed connect on one pane during restore / layout open leaves remaining
//!   panes alive with failure presentation.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use std::sync::Arc;

use cm_core::{
    AppSettings, AppStateRepository, AppStateService, ColorLabel, Connection, ConnectionId,
    ConnectionKind, ConnectionRepository, ConnectionSettings, CredentialPurpose, CredentialRef,
    CredentialSource, CredentialStore, Group, GroupId, MAX_NAMED_LAYOUTS, NamedLayout,
    PaneTreeSnapshot, RdpSettings, STATE_NAMED_LAYOUTS, STATE_SESSION_TABS, STATE_SESSION_TABS_V2,
    Secret, SessionTabEntry, SessionTabSnapshot, SettingsService, SplitDir, SshAuthMethod,
    SshSettings, StartupBehavior, TabLayoutSnapshot,
};
use cm_storage::SqliteRepository;
use slint::{Model, SharedString};
use support::{
    MemoryConfigStore, MemoryCredentialStore, MockSessionProvider, agent_mode_fixture,
    harness_from_parts, harness_from_parts_with_secrets, pump_ticks, test_terminal_staging_budget,
};

#[test]
fn layouts_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    persist_and_restore_3_pane_mixed_tab_reproduces_rects_focus_origin_and_color();
    legacy_v1_snapshot_falls_back_once_on_restore();
    deleted_connection_prunes_and_all_deleted_falls_back_to_home();
    quick_connect_remote_omitted_while_local_shell_persists();
    corrupt_stored_snapshots_yield_normal_clean_start();
    named_layouts_save_open_overwrite_rename_delete_home_palette_and_limits();
    group_grid_open_all_in_split_for_0_1_6_7_13_excludes_subgroups_includes_rdp();
    execute_gate_refusal_produces_zero_panes_and_one_toast_per_action();
    failed_connect_on_one_pane_leaves_remaining_panes_alive_with_failure_presentation();
    startup_restore_preserves_80x24_terminal_and_saved_rdp_resolution_before_layout();
    single_pane_local_spawn_failure_toasts_and_clears_stale_remote_error_overlay();
}

fn new_restore_config_store() -> Arc<MemoryConfigStore> {
    let store = Arc::new(MemoryConfigStore::default());
    let settings = AppSettings {
        startup: StartupBehavior::Restore,
        ..AppSettings::default()
    };
    SettingsService::new(store.as_ref())
        .save(&settings)
        .expect("save restore startup setting");
    store
}

fn insert_group(
    sqlite: &SqliteRepository,
    parent_id: Option<GroupId>,
    name: &str,
    sort: i64,
    color: Option<ColorLabel>,
) -> GroupId {
    sqlite
        .upsert_group(&Group {
            id: GroupId::UNSAVED,
            parent_id,
            name: name.to_owned(),
            sort,
            default_credential: None,
            color,
        })
        .expect("upsert_group")
}

fn insert_ssh(
    sqlite: &SqliteRepository,
    group_id: Option<GroupId>,
    name: &str,
    host: &str,
    sort: i64,
    color: Option<ColorLabel>,
) -> ConnectionId {
    let mut conn = Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_owned(),
        ConnectionKind::Ssh,
        ConnectionSettings::Ssh(SshSettings::new(host, 22, "ops", SshAuthMethod::Agent)),
        None,
        sort,
        0,
        0,
    )
    .expect("valid SSH connection");
    conn.color = color;
    sqlite.upsert_connection(&conn).expect("upsert SSH")
}

fn insert_rdp(
    sqlite: &SqliteRepository,
    secrets: &dyn CredentialStore,
    group_id: Option<GroupId>,
    name: &str,
    host: &str,
    sort: i64,
    color: Option<ColorLabel>,
) -> ConnectionId {
    let mut conn = Connection::new(
        ConnectionId::UNSAVED,
        group_id,
        name.to_owned(),
        ConnectionKind::Rdp,
        ConnectionSettings::Rdp(RdpSettings {
            host: host.to_owned(),
            port: 3389,
            username: Some("admin".to_owned()),
            domain: None,
            width: 1280,
            height: 720,
            color_depth: 32,
        }),
        Some(CredentialSource::Inline {
            username: "admin".to_owned(),
            domain: None,
            has_secret: true,
        }),
        sort,
        0,
        0,
    )
    .expect("valid RDP connection");
    conn.color = color;
    let id = sqlite.upsert_connection(&conn).expect("upsert RDP");
    secrets
        .store(
            &CredentialRef::for_connection(id, CredentialPurpose::Password),
            &Secret::from_string("test-rdp-pass".to_owned()),
        )
        .expect("store RDP password");
    id
}

fn toast_messages(ui: &cm_ui::AppWindow) -> Vec<(i32, String)> {
    let model = ui.get_toasts();
    (0..model.row_count())
        .filter_map(|i| model.row_data(i))
        .map(|t| (t.kind, t.message.to_string()))
        .collect()
}

fn clear_toasts(ui: &cm_ui::AppWindow) {
    let ids: Vec<i32> = {
        let model = ui.get_toasts();
        (0..model.row_count())
            .filter_map(|i| model.row_data(i).map(|t| t.id))
            .collect()
    };
    for id in ids {
        ui.invoke_toast_dismissed(id);
    }
}

fn palette_labels(ui: &cm_ui::AppWindow) -> Vec<(String, String)> {
    let model = ui.get_palette_actions();
    (0..model.row_count())
        .filter_map(|i| model.row_data(i))
        .map(|a| (a.category.to_string(), a.label.to_string()))
        .collect()
}

fn activate_palette_by_label(ui: &cm_ui::AppWindow, label: &str) {
    ui.invoke_open_palette();
    let model = ui.get_palette_actions();
    let idx = (0..model.row_count())
        .find(|&i| model.row_data(i).is_some_and(|a| a.label.as_str() == label))
        .unwrap_or_else(|| {
            panic!(
                "palette action {label:?} not found; available: {:?}",
                palette_labels(ui)
            )
        });
    ui.invoke_close_palette();
    ui.invoke_palette_activated(idx as i32);
}

fn persist_and_restore_3_pane_mixed_tab_reproduces_rects_focus_origin_and_color() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let ssh_a = insert_ssh(
        &sqlite,
        None,
        "web-01",
        "10.0.0.1",
        0,
        Some(ColorLabel::Red),
    );
    let ssh_b = insert_ssh(
        &sqlite,
        None,
        "db-01",
        "10.0.0.2",
        1,
        Some(ColorLabel::Green),
    );
    let config_store = new_restore_config_store();
    let provider1 = MockSessionProvider::new(test_terminal_staging_budget());

    // Harness 1: arrange a 3-pane mixed tab (SSH A | [Local / SSH B]) with custom
    // divider ratios (0.35 and 0.65) and focus on pane 2 (SSH B).
    let (expected_rects, expected_focused) = {
        let h1 = harness_from_parts(
            sqlite.clone(),
            config_store.clone(),
            provider1.clone(),
            false,
            None,
        );
        assert!(h1.ui.get_layouts_available());
        // Open a Local shell tab (index 1, after Home at 0).
        h1.ui.invoke_new_tab();
        // On the Local tab (active): connect SSH A in horizontal split -> pane 1 = SSH A.
        h1.ui
            .invoke_connect_in_split_row(SharedString::from(ssh_a.get().to_string()));
        // Now focused pane is 1 (SSH A). Connect SSH B in vertical split via palette picker.
        h1.ui.invoke_split_pane_v_with();
        let model = h1.ui.get_palette_actions();
        let db_idx = (0..model.row_count())
            .find(|&i| {
                model
                    .row_data(i)
                    .is_some_and(|a| a.label.as_str() == "db-01")
            })
            .expect("db-01 in split picker");
        h1.ui.invoke_palette_activated(db_idx as i32);

        // Resize both split dividers to non-default custom ratios and focus pane 2 (db-01).
        h1.ui.invoke_pane_divider_moved(0, 0.35);
        h1.ui.invoke_pane_divider_moved(1, 0.65);
        h1.ui.invoke_pane_focused(2);
        pump_ticks(1);

        let snap = h1.tab_layouts_snapshot();
        let real_tab = snap
            .iter()
            .find(|(is_home, _, _)| !*is_home)
            .expect("real tab");
        assert_eq!(real_tab.1, 2, "focused pane before quit must be 2");
        assert_eq!(real_tab.2.len(), 3, "must have 3 panes before quit");
        assert_eq!(real_tab.2[0].1, None, "pane 0 is local shell");
        assert_eq!(real_tab.2[1].1, Some(ssh_a), "pane 1 is ssh_a");
        assert_eq!(real_tab.2[2].1, Some(ssh_b), "pane 2 is ssh_b");

        let rects: Vec<_> = real_tab.2.iter().map(|(r, _, _)| *r).collect();
        (rects, real_tab.1)
    };

    // Harness 2: relaunch with `startup = restore` against the exact same SQLite DB.
    let provider2 = MockSessionProvider::new(test_terminal_staging_budget());
    let h2 = harness_from_parts(
        sqlite.clone(),
        config_store.clone(),
        provider2.clone(),
        false,
        None,
    );
    pump_ticks(1);

    let restored = h2.tab_layouts_snapshot();
    assert_eq!(
        restored.len(),
        1,
        "restored exactly 1 real tab (Home is not persisted)"
    );
    assert!(!restored[0].0, "restored tab is not Home");
    assert_eq!(
        restored[0].1, expected_focused,
        "restored focused pane must match"
    );
    assert_eq!(restored[0].2.len(), 3, "restored tab must have 3 panes");

    for (i, (rect, origin, _status)) in restored[0].2.iter().enumerate() {
        assert!(
            (rect.x - expected_rects[i].x).abs() < 1e-3
                && (rect.y - expected_rects[i].y).abs() < 1e-3
                && (rect.w - expected_rects[i].w).abs() < 1e-3
                && (rect.h - expected_rects[i].h).abs() < 1e-3,
            "pane {i} rect mismatch: got {rect:?}, expected {:?}",
            expected_rects[i]
        );
        let expected_origin = match i {
            0 => None,
            1 => Some(ssh_a),
            2 => Some(ssh_b),
            _ => unreachable!(),
        };
        assert_eq!(
            *origin, expected_origin,
            "pane {i} origin_connection_id mismatch"
        );
    }

    // Verify per-pane colour labels were preserved in the live Slint PaneCell model
    // and TabItem reflects the focused pane's colour (Green = 4).
    let cells = h2.ui.get_pane_cells();
    assert_eq!(cells.row_count(), 3);
    assert_eq!(cells.row_data(0).unwrap().color_label, 0);
    assert!(
        cells.row_data(1).unwrap().color_label > 0,
        "ssh_a pane must carry Red colour"
    );
    assert!(
        cells.row_data(2).unwrap().color_label > 0,
        "ssh_b pane must carry Green colour"
    );
    assert_eq!(
        h2.ui.get_tabs().row_data(0).unwrap().color_label,
        cells.row_data(2).unwrap().color_label,
        "tab colour must match focused pane colour"
    );
}

fn legacy_v1_snapshot_falls_back_once_on_restore() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let ssh_a = insert_ssh(&sqlite, None, "legacy-host", "10.0.1.1", 0, None);
    let svc = AppStateService::new(sqlite.as_ref());
    svc.save_session_tabs(&SessionTabSnapshot {
        tabs: vec![SessionTabEntry::Connection(ssh_a), SessionTabEntry::Local],
        active: 1,
    })
    .expect("seed legacy V1 snapshot");
    assert!(sqlite.get_state(STATE_SESSION_TABS_V2).unwrap().is_none());

    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    let h = harness_from_parts(sqlite.clone(), config_store, provider, false, None);
    pump_ticks(1);

    let tabs = h.tab_layouts_snapshot();
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].2[0].1, Some(ssh_a));
    assert_eq!(tabs[1].2[0].1, None);
    assert_eq!(h.ui.get_active_tab(), 1);
    // After restore, V2 key is written.
    assert!(sqlite.get_state(STATE_SESSION_TABS_V2).unwrap().is_some());
}

fn deleted_connection_prunes_and_all_deleted_falls_back_to_home() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let ssh_a = insert_ssh(&sqlite, None, "keep-a", "10.0.2.1", 0, None);
    let ssh_b = insert_ssh(&sqlite, None, "delete-b", "10.0.2.2", 1, None);
    let ssh_c = insert_ssh(&sqlite, None, "keep-c", "10.0.2.3", 2, None);

    let snap = cm_core::SessionTabSnapshotV2 {
        tabs: vec![
            TabLayoutSnapshot {
                panes: PaneTreeSnapshot::Split {
                    dir: SplitDir::Right,
                    ratio: 0.4,
                    first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ssh_a))),
                    second: Box::new(PaneTreeSnapshot::Split {
                        dir: SplitDir::Down,
                        ratio: 0.5,
                        first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ssh_b))),
                        second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(
                            ssh_c,
                        ))),
                    }),
                },
                focused: 2, // ssh_c
            },
            // Second tab references only ssh_b (will be deleted -> whole tab skipped)
            TabLayoutSnapshot {
                panes: PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ssh_b)),
                focused: 0,
            },
        ],
        active: 0,
    };
    AppStateService::new(sqlite.as_ref())
        .save_session_tabs_v2(&snap)
        .expect("save v2");

    // Delete ssh_b before relaunch.
    sqlite.delete_connection(ssh_b).expect("delete ssh_b");

    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    let h = harness_from_parts(sqlite.clone(), config_store.clone(), provider, false, None);
    pump_ticks(1);

    let restored = h.tab_layouts_snapshot();
    assert_eq!(restored.len(), 1, "all-deleted second tab must be skipped");
    assert_eq!(restored[0].2.len(), 2, "deleted middle pane must be pruned");
    assert_eq!(
        restored[0].1, 1,
        "ssh_c must remain focused at dense index 1"
    );
    assert_eq!(restored[0].2[0].1, Some(ssh_a));
    assert_eq!(restored[0].2[1].1, Some(ssh_c));
    // ssh_c took the entire right sibling space (x=0.4, w=0.6, h=1.0).
    assert!((restored[0].2[1].0.x - 0.4).abs() < 1e-3);
    assert!((restored[0].2[1].0.w - 0.6).abs() < 1e-3);
    assert!((restored[0].2[1].0.h - 1.0).abs() < 1e-3);
    drop(h);

    // Now delete ssh_a and ssh_c too -> restore finds 0 valid tabs -> falls back to Home.
    sqlite.delete_connection(ssh_a).expect("delete ssh_a");
    sqlite.delete_connection(ssh_c).expect("delete ssh_c");
    let provider2 = MockSessionProvider::new(test_terminal_staging_budget());
    let h2 = harness_from_parts(sqlite, config_store, provider2, false, None);
    pump_ticks(1);
    let fallback = h2.tab_layouts_snapshot();
    assert_eq!(fallback.len(), 1);
    assert!(
        fallback[0].0,
        "must fall back to Home tab when all connections deleted"
    );
    assert!(h2.ui.get_launchpad_open());
}

fn quick_connect_remote_omitted_while_local_shell_persists() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let ssh_saved = insert_ssh(&sqlite, None, "saved-ssh", "10.0.3.1", 0, None);
    let config_store = new_restore_config_store();
    let provider1 = MockSessionProvider::new(test_terminal_staging_budget());

    {
        let h1 = harness_from_parts(
            sqlite.clone(),
            config_store.clone(),
            provider1.clone(),
            false,
            None,
        );
        // Open a quick-connect SSH tab (unsaved remote -> must be omitted!).
        h1.ui.set_qc_kind(0);
        h1.ui.set_qc_host("10.0.3.99".into());
        h1.ui.set_qc_port("22".into());
        h1.ui.set_qc_username("anon".into());
        h1.ui.set_qc_auth_method(0); // Agent
        h1.ui.set_qc_save_as_connection(false);
        h1.ui.invoke_qc_connect();
        pump_ticks(1);

        // Saving layout from an unsaved-quick-connect-only tab must refuse with a warning toast.
        clear_toasts(&h1.ui);
        let qc_tab_idx = h1.ui.get_active_tab();
        h1.ui.invoke_open_save_layout(qc_tab_idx);
        assert!(
            !h1.ui.get_layout_name_open(),
            "Save layout dialog must not open for unsaved-quick-connect-only tab"
        );
        let toasts = toast_messages(&h1.ui);
        assert_eq!(toasts.len(), 1);
        assert_eq!(toasts[0].0, 2, "refusal toast must be a warning");

        // Split that quick-connect tab with a saved SSH connection so we have
        // [quick-connect SSH (omitted) | saved-ssh (survives!)].
        h1.ui
            .invoke_connect_in_split_row(SharedString::from(ssh_saved.get().to_string()));
        // Also open a genuine local shell tab.
        h1.ui.invoke_new_tab();
        // Also open a second standalone unsaved quick-connect SSH tab (must be omitted completely).
        h1.ui.set_qc_kind(0);
        h1.ui.set_qc_host("10.0.3.100".into());
        h1.ui.set_qc_port("22".into());
        h1.ui.set_qc_username("anon2".into());
        h1.ui.set_qc_auth_method(0);
        h1.ui.set_qc_save_as_connection(false);
        h1.ui.invoke_qc_connect();
        pump_ticks(1);
    }

    // Relaunch with restore: only [saved-ssh (single pane, full width), Local] should come back!
    let provider2 = MockSessionProvider::new(test_terminal_staging_budget());
    let h2 = harness_from_parts(sqlite, config_store, provider2, false, None);
    pump_ticks(1);

    let restored = h2.tab_layouts_snapshot();
    assert_eq!(
        restored.len(),
        2,
        "standalone quick-connect SSH tab must be omitted; only [saved-ssh, Local] survive"
    );
    assert_eq!(
        restored[0].2.len(),
        1,
        "unsaved quick-connect sibling omitted; saved-ssh takes full tab"
    );
    assert_eq!(restored[0].2[0].1, Some(ssh_saved));
    assert!((restored[0].2[0].0.w - 1.0).abs() < 1e-3);
    assert_eq!(restored[1].2.len(), 1);
    assert_eq!(
        restored[1].2[0].1, None,
        "genuine local shell restored as Local"
    );
}

fn corrupt_stored_snapshots_yield_normal_clean_start() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    sqlite
        .set_state(STATE_SESSION_TABS_V2, "{not valid json!!!")
        .expect("seed corrupt v2");
    sqlite
        .set_state(STATE_SESSION_TABS, "also corrupt")
        .expect("seed corrupt v1");
    sqlite
        .set_state(STATE_NAMED_LAYOUTS, "[{\"broken\": true}]")
        .expect("seed corrupt layouts");

    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    let h = harness_from_parts(sqlite, config_store, provider, false, None);
    pump_ticks(1);

    let tabs = h.tab_layouts_snapshot();
    assert_eq!(tabs.len(), 1);
    assert!(
        tabs[0].0,
        "corrupt snapshots must yield a normal clean Home start"
    );
    assert!(h.ui.get_launchpad_open());
    assert_eq!(h.ui.get_launchpad_saved_layouts().row_count(), 0);
}

fn named_layouts_save_open_overwrite_rename_delete_home_palette_and_limits() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let ssh_a = insert_ssh(
        &sqlite,
        None,
        "alpha",
        "10.0.4.1",
        0,
        Some(ColorLabel::Blue),
    );
    let ssh_b = insert_ssh(
        &sqlite,
        None,
        "beta",
        "10.0.4.2",
        1,
        Some(ColorLabel::Purple),
    );
    let config_store = Arc::new(MemoryConfigStore::default());
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    let h = harness_from_parts(sqlite.clone(), config_store, provider, false, None);
    pump_ticks(1);

    // 1. Refusing Save from Home yields warning toast and keeps dialog closed.
    clear_toasts(&h.ui);
    activate_palette_by_label(&h.ui, "Save layout as\u{2026}");
    assert!(!h.ui.get_layout_name_open());
    let toasts = toast_messages(&h.ui);
    assert_eq!(toasts.len(), 1);
    assert_eq!(toasts[0].0, 2);

    // 2. Build a 2-pane split tab [alpha | beta] with ratio 0.35 and focus on beta (1).
    h.ui.invoke_row_activated(0); // alpha
    h.ui.invoke_connect_in_split_row(SharedString::from(ssh_b.get().to_string()));
    h.ui.invoke_pane_divider_moved(0, 0.35);
    h.ui.invoke_pane_focused(1);
    pump_ticks(1);

    // 3. Save layout via Tab menu callback -> LayoutNameDialog opens.
    let active_idx = h.ui.get_active_tab();
    h.ui.invoke_open_save_layout(active_idx);
    assert!(h.ui.get_layout_name_open());
    assert!(h.ui.get_blocking_modal_open());

    // Invalid empty name shows inline error and keeps dialog open.
    h.ui.invoke_commit_layout_name("   ".into(), false);
    assert!(h.ui.get_layout_name_open());
    assert!(!h.ui.get_layout_name_error().is_empty());

    // Valid name saves cleanly, closes dialog, clears EditableFocus, and appears on Home + Palette.
    h.ui.invoke_commit_layout_name("Prod Pair".into(), false);
    assert!(!h.ui.get_layout_name_open());
    assert!(!h.ui.get_editable_focus_active());
    assert_eq!(h.ui.get_launchpad_saved_layouts().row_count(), 1);
    let home_row = h.ui.get_launchpad_saved_layouts().row_data(0).unwrap();
    assert_eq!(home_row.name.as_str(), "Prod Pair");
    assert_eq!(home_row.meta.as_str(), "2 panes");

    // 4. Duplicate name triggers explicit overwrite confirmation before overwriting!
    h.ui.invoke_pane_divider_moved(0, 0.70);
    h.ui.invoke_open_save_layout(active_idx);
    h.ui.invoke_commit_layout_name("Prod Pair".into(), false);
    assert!(
        h.ui.get_layout_name_open(),
        "duplicate must stay open for overwrite confirmation"
    );
    assert!(h.ui.get_layout_name_overwrite_pending());
    assert_eq!(
        h.ui.get_layout_name_overwrite_message().as_str(),
        "Overwrite existing layout 'Prod Pair'?"
    );
    // Confirm overwrite!
    h.ui.invoke_commit_layout_name("Prod Pair".into(), true);
    assert!(!h.ui.get_layout_name_open());
    assert!(!h.ui.get_layout_name_overwrite_pending());

    // 5. Open layout from Command Palette -> opens a NEW tab (even while Settings is open!).
    h.ui.invoke_open_settings_page();
    assert!(h.ui.get_settings_page_open());
    let tabs_before = h.ui.get_tabs().row_count();
    activate_palette_by_label(&h.ui, "Open layout: Prod Pair");
    pump_ticks(1);
    assert!(
        !h.ui.get_settings_page_open(),
        "opening layout must dismiss Settings"
    );
    assert_eq!(
        h.ui.get_tabs().row_count(),
        tabs_before + 1,
        "must open a new tab"
    );
    let snap = h.tab_layouts_snapshot();
    let newest = snap.last().unwrap();
    assert_eq!(newest.2.len(), 2);
    assert_eq!(newest.1, 1);
    assert_eq!(newest.2[0].1, Some(ssh_a));
    assert_eq!(newest.2[1].1, Some(ssh_b));
    assert!(
        (newest.2[0].0.w - 0.70).abs() < 1e-3,
        "overwritten ratio 0.70 must be restored"
    );

    // 6. Open layout from Home callback -> opens another new tab.
    let tabs_before_home = h.ui.get_tabs().row_count();
    h.ui.invoke_open_saved_layout("Prod Pair".into());
    assert_eq!(h.ui.get_tabs().row_count(), tabs_before_home + 1);

    // 7. Rename layout via Command Palette.
    activate_palette_by_label(&h.ui, "Rename layout: Prod Pair");
    assert!(h.ui.get_layout_name_open());
    assert_eq!(h.ui.get_layout_name_text().as_str(), "Prod Pair");
    h.ui.invoke_commit_layout_name("Prod Renamed".into(), false);
    assert!(!h.ui.get_layout_name_open());
    assert_eq!(
        h.ui.get_launchpad_saved_layouts()
            .row_data(0)
            .unwrap()
            .name
            .as_str(),
        "Prod Renamed"
    );

    // 8. Delete layout via Command Palette -> removed immediately from Home & Palette.
    activate_palette_by_label(&h.ui, "Delete layout: Prod Renamed");
    assert_eq!(h.ui.get_launchpad_saved_layouts().row_count(), 0);
    h.ui.invoke_open_palette();
    assert!(
        !palette_labels(&h.ui)
            .iter()
            .any(|(_, l)| l == "Open layout: Prod Renamed")
    );
    h.ui.invoke_close_palette();

    // 9. Opening a layout whose connections were all deleted shows warning toast and opens 0 tabs.
    let ghost = insert_ssh(&sqlite, None, "ghost", "10.0.4.9", 2, None);
    AppStateService::new(sqlite.as_ref())
        .save_named_layout(
            NamedLayout {
                name: "Ghost Layout".to_owned(),
                tab: TabLayoutSnapshot {
                    panes: PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ghost)),
                    focused: 0,
                },
            },
            false,
        )
        .expect("save ghost layout");
    sqlite.delete_connection(ghost).expect("delete ghost");
    clear_toasts(&h.ui);
    let tabs_before_ghost = h.ui.get_tabs().row_count();
    h.ui.invoke_open_saved_layout("Ghost Layout".into());
    assert_eq!(h.ui.get_tabs().row_count(), tabs_before_ghost);
    let ghost_toasts = toast_messages(&h.ui);
    assert_eq!(ghost_toasts.len(), 1);
    assert_eq!(ghost_toasts[0].0, 2);

    // 10. Hitting MAX_NAMED_LAYOUTS (50) shows inline error on 51st new name.
    let svc = AppStateService::new(sqlite.as_ref());
    svc.delete_named_layout("Ghost Layout").unwrap();
    for i in 0..MAX_NAMED_LAYOUTS {
        svc.save_named_layout(
            NamedLayout {
                name: format!("Layout {i:02}"),
                tab: TabLayoutSnapshot {
                    panes: PaneTreeSnapshot::Leaf(SessionTabEntry::Local),
                    focused: 0,
                },
            },
            false,
        )
        .expect("fill 50 layouts");
    }
    h.ui.invoke_open_save_layout(active_idx);
    h.ui.invoke_commit_layout_name("Layout 51st".into(), false);
    assert!(h.ui.get_layout_name_open());
    assert!(
        h.ui.get_layout_name_error().contains("50"),
        "expected 50-layout limit error, got {:?}",
        h.ui.get_layout_name_error()
    );
    h.ui.invoke_cancel_layout_name();
    assert!(!h.ui.get_layout_name_open());
}

fn group_grid_open_all_in_split_for_0_1_6_7_13_excludes_subgroups_includes_rdp() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let secrets = Arc::new(MemoryCredentialStore::default());

    let g_empty = insert_group(&sqlite, None, "Empty", 0, None);
    let g_one = insert_group(&sqlite, None, "One", 1, None);
    let _c_one = insert_ssh(&sqlite, Some(g_one), "one-1", "10.1.0.1", 0, None);

    // Group with 6 direct connections (5 SSH + 1 RDP) + a nested subgroup with 2 connections
    // (subgroup connections MUST be excluded!).
    let g_six = insert_group(&sqlite, None, "Six", 2, None);
    let sub_of_six = insert_group(&sqlite, Some(g_six), "Nested", 0, None);
    let _sub_c1 = insert_ssh(&sqlite, Some(sub_of_six), "sub-1", "10.1.9.1", 0, None);
    let _sub_c2 = insert_ssh(&sqlite, Some(sub_of_six), "sub-2", "10.1.9.2", 1, None);
    let mut six_ids = Vec::new();
    for i in 0..5 {
        six_ids.push(insert_ssh(
            &sqlite,
            Some(g_six),
            &format!("six-ssh-{i}"),
            &format!("10.1.6.{i}"),
            i,
            None,
        ));
    }
    six_ids.push(insert_rdp(
        &sqlite,
        secrets.as_ref(),
        Some(g_six),
        "six-rdp",
        "10.1.6.99",
        5,
        None,
    ));

    let g_seven = insert_group(&sqlite, None, "Seven", 3, None);
    for i in 0..7 {
        insert_ssh(
            &sqlite,
            Some(g_seven),
            &format!("seven-{i}"),
            &format!("10.1.7.{i}"),
            i,
            None,
        );
    }

    let g_thirteen = insert_group(&sqlite, None, "Thirteen", 4, None);
    for i in 0..13 {
        insert_ssh(
            &sqlite,
            Some(g_thirteen),
            &format!("thirteen-{i}"),
            &format!("10.1.13.{i}"),
            i,
            None,
        );
    }

    let config_store = Arc::new(MemoryConfigStore::default());
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    let h = harness_from_parts_with_secrets(
        sqlite,
        config_store,
        provider.clone(),
        secrets,
        false,
        None,
    );
    pump_ticks(1);

    // Count == 0 -> warning toast, no confirmation, no new tab.
    clear_toasts(&h.ui);
    let base_tabs = h.ui.get_tabs().row_count();
    h.ui.invoke_open_group_in_split(SharedString::from(g_empty.get().to_string()));
    assert!(!h.ui.get_group_grid_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), base_tabs);
    assert_eq!(toast_messages(&h.ui).len(), 1);
    assert_eq!(toast_messages(&h.ui)[0].0, 2);

    // Count == 1 -> opens directly without confirmation -> 1 tab, 1 pane.
    let before_1 = h.ui.get_tabs().row_count();
    h.ui.invoke_open_group_in_split(SharedString::from(g_one.get().to_string()));
    assert!(!h.ui.get_group_grid_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), before_1 + 1);
    assert_eq!(h.tab_layouts_snapshot().last().unwrap().2.len(), 1);

    // Count == 6 -> opens directly without confirmation -> 1 tab, 6 panes (excludes subgroup, includes RDP!).
    let before_6 = h.ui.get_tabs().row_count();
    let rdp_before = provider.rdp_connect_count();
    h.ui.invoke_open_group_in_split(SharedString::from(g_six.get().to_string()));
    assert!(!h.ui.get_group_grid_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), before_6 + 1);
    let tab6 = h.tab_layouts_snapshot().last().unwrap().clone();
    assert_eq!(
        tab6.2.len(),
        6,
        "must open 6 direct children, excluding subgroup's 2"
    );
    let opened_ids: Vec<_> = tab6.2.iter().filter_map(|(_, origin, _)| *origin).collect();
    assert_eq!(
        opened_ids, six_ids,
        "must preserve exact tree order and include RDP"
    );
    assert_eq!(
        provider.rdp_connect_count(),
        rdp_before + 1,
        "RDP pane must be connected"
    );

    // Count == 7 -> shows confirmation "Open 7 connections in 2 tabs?"; cancel opens 0 tabs; accept opens 2 tabs (6 + 1).
    let before_7 = h.ui.get_tabs().row_count();
    h.ui.invoke_open_group_in_split(SharedString::from(g_seven.get().to_string()));
    assert!(h.ui.get_group_grid_confirm_open());
    assert!(h.ui.get_blocking_modal_open());
    assert_eq!(
        h.ui.get_group_grid_confirm_title().as_str(),
        "Open 7 connections in 2 tabs?"
    );
    assert_eq!(h.ui.get_tabs().row_count(), before_7);
    h.ui.invoke_group_grid_confirm_cancel();
    assert!(!h.ui.get_group_grid_confirm_open());
    assert_eq!(h.ui.get_tabs().row_count(), before_7);

    // Re-trigger and confirm -> 2 tabs with pane counts [6, 1].
    h.ui.invoke_open_group_in_split(SharedString::from(g_seven.get().to_string()));
    assert!(h.ui.get_group_grid_confirm_open());
    h.ui.invoke_group_grid_confirm_accept();
    assert!(!h.ui.get_group_grid_confirm_open());
    let snap_after_7 = h.tab_layouts_snapshot();
    assert_eq!(snap_after_7.len(), before_7 + 2);
    let counts_7: Vec<usize> = snap_after_7[before_7..]
        .iter()
        .map(|(_, _, p)| p.len())
        .collect();
    assert_eq!(counts_7, vec![6, 1]);

    // Count == 13 -> shows confirmation "Open 13 connections in 3 tabs?"; accept opens 3 tabs (6 + 6 + 1).
    let before_13 = h.ui.get_tabs().row_count();
    h.ui.invoke_open_group_in_split(SharedString::from(g_thirteen.get().to_string()));
    assert!(h.ui.get_group_grid_confirm_open());
    assert_eq!(
        h.ui.get_group_grid_confirm_title().as_str(),
        "Open 13 connections in 3 tabs?"
    );
    h.ui.invoke_group_grid_confirm_accept();
    assert!(!h.ui.get_group_grid_confirm_open());
    let snap_after_13 = h.tab_layouts_snapshot();
    assert_eq!(snap_after_13.len(), before_13 + 3);
    let counts_13: Vec<usize> = snap_after_13[before_13..]
        .iter()
        .map(|(_, _, p)| p.len())
        .collect();
    assert_eq!(counts_13, vec![6, 6, 1]);
}

fn execute_gate_refusal_produces_zero_panes_and_one_toast_per_action() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let group = insert_group(&sqlite, None, "BlockedGroup", 0, None);
    let c1 = insert_ssh(&sqlite, Some(group), "g1", "10.2.0.1", 0, None);
    let c2 = insert_ssh(&sqlite, Some(group), "g2", "10.2.0.2", 1, None);
    let c3 = insert_ssh(&sqlite, Some(group), "g3", "10.2.0.3", 2, None);

    let three_pane_tab = TabLayoutSnapshot {
        panes: PaneTreeSnapshot::Split {
            dir: SplitDir::Right,
            ratio: 0.5,
            first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(c1))),
            second: Box::new(PaneTreeSnapshot::Split {
                dir: SplitDir::Down,
                ratio: 0.5,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(c2))),
                second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Local)),
            }),
        },
        focused: 0,
    };

    let svc = AppStateService::new(sqlite.as_ref());
    svc.save_session_tabs_v2(&cm_core::SessionTabSnapshotV2 {
        tabs: vec![three_pane_tab.clone(), three_pane_tab.clone()],
        active: 0,
    })
    .expect("save restore v2");
    svc.save_named_layout(
        NamedLayout {
            name: "BlockedLayout".to_owned(),
            tab: three_pane_tab,
        },
        false,
    )
    .expect("save blocked layout");

    // Agent mode active (in-flight write call) WITHOUT execute scope!
    let blocked_agent = Some(agent_mode_fixture(1, true, true, false));
    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());

    // 1. Restore-last under execute block: 0 real panes opened, 0 provider calls, exactly 1 toast!
    let h = harness_from_parts(sqlite, config_store, provider.clone(), false, blocked_agent);
    pump_ticks(1);
    assert_eq!(provider.ssh_connect_count(), 0);
    assert_eq!(provider.local_spawn_count(), 0);
    let restore_tabs = h.tab_layouts_snapshot();
    assert_eq!(restore_tabs.len(), 1);
    assert!(
        restore_tabs[0].0,
        "restore refusal must fall back to Home with 0 real panes"
    );
    let restore_toasts = toast_messages(&h.ui);
    assert_eq!(
        restore_toasts.len(),
        1,
        "restore refusal must emit exactly 1 toast, got {restore_toasts:?}"
    );
    assert!(restore_toasts[0].1.contains("execute scope not granted"));

    // 2. Open Named Layout under execute block (Home callback & Palette):
    //    0 new tabs/panes, 0 provider calls, exactly 1 toast per action!
    clear_toasts(&h.ui);
    let tabs_before_layout = h.ui.get_tabs().row_count();
    h.ui.invoke_open_saved_layout("BlockedLayout".into());
    assert_eq!(h.ui.get_tabs().row_count(), tabs_before_layout);
    assert_eq!(provider.ssh_connect_count(), 0);
    assert_eq!(provider.local_spawn_count(), 0);
    let layout_toasts = toast_messages(&h.ui);
    assert_eq!(
        layout_toasts.len(),
        1,
        "layout open refusal must emit exactly 1 toast, got {layout_toasts:?}"
    );
    assert!(layout_toasts[0].1.contains("execute scope not granted"));

    clear_toasts(&h.ui);
    activate_palette_by_label(&h.ui, "Open layout: BlockedLayout");
    assert_eq!(h.ui.get_tabs().row_count(), tabs_before_layout);
    assert_eq!(provider.ssh_connect_count(), 0);
    assert_eq!(provider.local_spawn_count(), 0);
    let palette_layout_toasts = toast_messages(&h.ui);
    assert_eq!(
        palette_layout_toasts.len(),
        1,
        "palette layout open refusal must emit exactly 1 toast, got {palette_layout_toasts:?}"
    );
    assert!(
        palette_layout_toasts[0]
            .1
            .contains("execute scope not granted")
    );

    // 3. Open Group as Grid (3 connections) under execute block: 0 new tabs/panes, 0 provider calls, 1 toast!
    clear_toasts(&h.ui);
    let tabs_before_group = h.ui.get_tabs().row_count();
    h.ui.invoke_open_group_in_split(SharedString::from(group.get().to_string()));
    assert_eq!(h.ui.get_tabs().row_count(), tabs_before_group);
    assert_eq!(provider.ssh_connect_count(), 0);
    assert_eq!(provider.local_spawn_count(), 0);
    let group_toasts = toast_messages(&h.ui);
    assert_eq!(
        group_toasts.len(),
        1,
        "group grid refusal must emit exactly 1 toast, got {group_toasts:?}"
    );
    assert!(group_toasts[0].1.contains("execute scope not granted"));
    let _ = c3;
    drop(h);

    // 4. >= 7 group-grid initiation under execute block: MUST refuse BEFORE opening confirmation dialog
    //    (0 modals, 0 panes, 0 provider calls, 1 toast), AND post-confirm execute revocation must also refuse!
    let sqlite_big = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let big_group = insert_group(&sqlite_big, None, "BigBlocked", 0, None);
    for i in 0..7 {
        insert_ssh(
            &sqlite_big,
            Some(big_group),
            &format!("big-{i}"),
            &format!("10.2.7.{i}"),
            i,
            None,
        );
    }
    let agent = agent_mode_fixture(1, true, true, false);
    let scopes_handle = agent.scopes.clone();
    let provider_big = MockSessionProvider::new(test_terminal_staging_budget());
    let h_big = harness_from_parts(
        sqlite_big,
        Arc::new(MemoryConfigStore::default()),
        provider_big.clone(),
        false,
        Some(agent),
    );
    pump_ticks(1);
    clear_toasts(&h_big.ui);
    let base_big_tabs = h_big.ui.get_tabs().row_count();
    h_big
        .ui
        .invoke_open_group_in_split(SharedString::from(big_group.get().to_string()));
    assert!(
        !h_big.ui.get_group_grid_confirm_open(),
        "execute-blocked >=7 group grid must NOT open confirmation modal"
    );
    assert_eq!(h_big.ui.get_tabs().row_count(), base_big_tabs);
    assert_eq!(provider_big.ssh_connect_count(), 0);
    let pre_confirm_toasts = toast_messages(&h_big.ui);
    assert_eq!(pre_confirm_toasts.len(), 1);
    assert!(
        pre_confirm_toasts[0]
            .1
            .contains("execute scope not granted")
    );

    // Grant execute -> confirmation dialog opens -> revoke execute before clicking Open ->
    // post-confirm accept opens 0 panes, closes modal, and emits 1 toast!
    scopes_handle.write().unwrap().execute = true;
    clear_toasts(&h_big.ui);
    h_big
        .ui
        .invoke_open_group_in_split(SharedString::from(big_group.get().to_string()));
    assert!(h_big.ui.get_group_grid_confirm_open());
    scopes_handle.write().unwrap().execute = false;
    h_big.ui.invoke_group_grid_confirm_accept();
    assert!(!h_big.ui.get_group_grid_confirm_open());
    assert_eq!(h_big.ui.get_tabs().row_count(), base_big_tabs);
    assert_eq!(provider_big.ssh_connect_count(), 0);
    let post_confirm_toasts = toast_messages(&h_big.ui);
    assert_eq!(post_confirm_toasts.len(), 1);
    assert!(
        post_confirm_toasts[0]
            .1
            .contains("execute scope not granted")
    );
}

fn failed_connect_on_one_pane_leaves_remaining_panes_alive_with_failure_presentation() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let good_a = insert_ssh(&sqlite, None, "good-a", "10.3.0.1", 0, None);
    let bad_b = insert_ssh(&sqlite, None, "bad-b", "10.3.0.2", 1, None);
    let good_c = insert_ssh(&sqlite, None, "good-c", "10.3.0.3", 2, None);

    // Tab 0: 3-pane split where non-primary pane 1 (`bad-b`) fails -> tick surfaces
    // the canonical error toast and collapses pane 1, leaving `good-a` and `good-c` alive.
    let tab_non_primary_fail = TabLayoutSnapshot {
        panes: PaneTreeSnapshot::Split {
            dir: SplitDir::Right,
            ratio: 0.4,
            first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(good_a))),
            second: Box::new(PaneTreeSnapshot::Split {
                dir: SplitDir::Down,
                ratio: 0.5,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(bad_b))),
                second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(good_c))),
            }),
        },
        focused: 2,
    };
    // Tab 1: 2-pane split where primary pane 0 (`bad-b`) fails -> pane 0 stays with
    // `"error"` status + error toast while sibling `good-c` stays alive and connected.
    let tab_primary_fail = TabLayoutSnapshot {
        panes: PaneTreeSnapshot::Split {
            dir: SplitDir::Right,
            ratio: 0.5,
            first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(bad_b))),
            second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(good_c))),
        },
        focused: 1,
    };
    // Tab 2: single-pane failing tab -> ErrorOverlay presentation when selected.
    let tab_single_fail = TabLayoutSnapshot {
        panes: PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(bad_b)),
        focused: 0,
    };

    AppStateService::new(sqlite.as_ref())
        .save_session_tabs_v2(&cm_core::SessionTabSnapshotV2 {
            tabs: vec![tab_non_primary_fail, tab_primary_fail, tab_single_fail],
            active: 0,
        })
        .expect("save v2");

    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    provider.script_fail_ssh_host("10.3.0.2", "connection refused");

    let h = harness_from_parts(sqlite, config_store, provider, false, None);
    pump_ticks(1);

    let restored = h.tab_layouts_snapshot();
    assert_eq!(
        restored.len(),
        3,
        "restore must not abort on per-pane failures"
    );

    // Tab 0: non-primary failed pane auto-collapsed with toast; `good-a` & `good-c` stay alive.
    assert_eq!(restored[0].2.len(), 2);
    assert_eq!(restored[0].2[0].1, Some(good_a));
    assert_eq!(restored[0].2[0].2, "connected");
    assert_eq!(restored[0].2[1].1, Some(good_c));
    assert_eq!(restored[0].2[1].2, "connected");

    // Tab 1: primary failed pane shows `"error"` status while sibling `good-c` stays connected.
    assert_eq!(restored[1].2.len(), 2);
    assert_eq!(restored[1].2[0].1, Some(bad_b));
    assert_eq!(restored[1].2[0].2, "error");
    assert_eq!(restored[1].2[1].1, Some(good_c));
    assert_eq!(restored[1].2[1].2, "connected");

    // Error toasts surfaced for both split failures (no silent drop, no duplicates).
    let toasts = toast_messages(&h.ui);
    let bad_b_toasts: Vec<_> = toasts
        .iter()
        .filter(|(kind, msg)| {
            *kind == 3 && msg.contains("bad-b") && msg.contains("connection refused")
        })
        .collect();
    assert_eq!(
        bad_b_toasts.len(),
        2,
        "expected exactly 1 toast per failing split tab, got {toasts:?}"
    );

    // Tab 2: selecting the single-pane failed tab shows the existing ErrorOverlay.
    h.ui.invoke_select_tab(2);
    pump_ticks(1);
    assert!(h.ui.get_overlay_error());
    assert!(h.ui.get_error_reason().contains("connection refused"));
}

fn startup_restore_preserves_80x24_terminal_and_saved_rdp_resolution_before_layout() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let secrets = Arc::new(MemoryCredentialStore::default());
    let ssh_id = insert_ssh(&sqlite, None, "term-ssh", "10.4.0.1", 0, None);

    // Save an RDP profile with a distinct 1600x900 resolution so any 200x200
    // clamp bug during startup restore (when surface_w/h == 0.0) fails loudly.
    let rdp_conn = Connection::new(
        ConnectionId::UNSAVED,
        None,
        "rdp-1600".to_owned(),
        ConnectionKind::Rdp,
        ConnectionSettings::Rdp(RdpSettings {
            host: "10.4.0.2".to_owned(),
            port: 3389,
            username: Some("admin".to_owned()),
            domain: None,
            width: 1600,
            height: 900,
            color_depth: 32,
        }),
        Some(CredentialSource::Inline {
            username: "admin".to_owned(),
            domain: None,
            has_secret: true,
        }),
        1,
        0,
        0,
    )
    .expect("valid RDP connection");
    let rdp_id = sqlite.upsert_connection(&rdp_conn).expect("upsert RDP");
    secrets
        .store(
            &CredentialRef::for_connection(rdp_id, CredentialPurpose::Password),
            &Secret::from_string("rdp-pass".to_owned()),
        )
        .expect("store RDP password");

    let snap = cm_core::SessionTabSnapshotV2 {
        tabs: vec![TabLayoutSnapshot {
            panes: PaneTreeSnapshot::Split {
                dir: SplitDir::Right,
                ratio: 0.5,
                first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Local)),
                second: Box::new(PaneTreeSnapshot::Split {
                    dir: SplitDir::Down,
                    ratio: 0.5,
                    first: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(ssh_id))),
                    second: Box::new(PaneTreeSnapshot::Leaf(SessionTabEntry::Connection(rdp_id))),
                }),
            },
            focused: 0,
        }],
        active: 0,
    };
    AppStateService::new(sqlite.as_ref())
        .save_session_tabs_v2(&snap)
        .expect("save v2");

    let config_store = new_restore_config_store();
    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    // Startup restore runs inside `build_for_test` while `surface_w/h == 0.0`!
    let _h = harness_from_parts_with_secrets(
        sqlite,
        config_store,
        provider.clone(),
        secrets,
        false,
        None,
    );

    let local_sizes = provider.local_spawn_sizes();
    assert_eq!(local_sizes.len(), 1);
    assert_eq!(
        (local_sizes[0].cols, local_sizes[0].rows),
        (80, 24),
        "startup-restored local pane must spawn at 80x24 INITIAL_SIZE, not 1x1"
    );
    let ssh_sizes = provider.ssh_connect_sizes();
    assert_eq!(ssh_sizes.len(), 1);
    assert_eq!(
        (ssh_sizes[0].cols, ssh_sizes[0].rows),
        (80, 24),
        "startup-restored SSH pane must spawn at 80x24 INITIAL_SIZE, not 1x1"
    );
    let rdp_res = provider.rdp_connect_resolutions();
    assert_eq!(
        rdp_res,
        vec![(1600, 900)],
        "startup-restored RDP pane must preserve saved 1600x900 profile resolution when viewport is 0x0"
    );
}

fn single_pane_local_spawn_failure_toasts_and_clears_stale_remote_error_overlay() {
    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("sqlite"));
    let bad_ssh = insert_ssh(&sqlite, None, "broken-ssh", "10.5.0.1", 0, None);
    let svc = AppStateService::new(sqlite.as_ref());
    svc.save_named_layout(
        NamedLayout {
            name: "SingleLocal".to_owned(),
            tab: TabLayoutSnapshot {
                panes: PaneTreeSnapshot::Leaf(SessionTabEntry::Local),
                focused: 0,
            },
        },
        false,
    )
    .expect("save single-local layout");

    let provider = MockSessionProvider::new(test_terminal_staging_budget());
    provider.script_fail_ssh_host("10.5.0.1", "remote unreachable");
    let h = harness_from_parts(
        sqlite,
        Arc::new(MemoryConfigStore::default()),
        provider.clone(),
        false,
        None,
    );
    pump_ticks(1);

    // 1. Open failing remote SSH tab so `overlay_error == true`.
    h.ui.invoke_row_activated(0);
    pump_ticks(1);
    assert!(h.ui.get_overlay_error());
    assert!(h.ui.get_error_reason().contains("remote unreachable"));
    let _ = bad_ssh;

    // 2. Now make local spawn fail synchronously and open the single-pane Local layout.
    clear_toasts(&h.ui);
    provider.script_fail_local_spawn(Some("shell binary not found".to_owned()));
    h.ui.invoke_open_saved_layout("SingleLocal".into());
    pump_ticks(1);

    assert!(
        !h.ui.get_overlay_error(),
        "stale remote ErrorOverlay must NOT bleed onto the new Local tab"
    );
    assert!(!h.ui.get_overlay_connecting());
    assert!(!h.ui.get_launchpad_open());
    let toasts = toast_messages(&h.ui);
    assert!(
        toasts
            .iter()
            .any(|(kind, msg)| *kind == 3 && msg.contains("shell binary not found")),
        "single-pane Local spawn failure must surface an error toast, got {toasts:?}"
    );
}
