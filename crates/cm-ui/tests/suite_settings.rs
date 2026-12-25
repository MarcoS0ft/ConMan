//! Settings: theme dark/light toggle, density compact/cosy toggle, and
//! accent-preset selection. Covers the Linux J3 / Windows W3 journey and
//! opens the Settings panel directly because the other suites do not cover it.
//!
//! Scope note: this suite
//! asserts the MODEL -- `Theme.dark-mode`/`Theme.density`/`Theme.accent-index`
//! aliased onto `AppWindow` (`ui.get_dark_mode()`/`get_density()`/
//! `get_accent_index()`), and that the real `SegmentedControl`/swatch elements
//! drive them via their real `accessible-action-default`. It does NOT assert
//! that a dark-mode toggle visually recolors already-open chrome/grids pixel-
//! for-pixel; pixel-level recoloring is outside this layer's reach because the
//! testing backend provides no rendered pixels.

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::ElementHandle;
use slint::{ComponentHandle, Model};
use support::{find_by_id, find_descendant_by_label, find_singleton, harness, pump_ticks};

#[test]
fn settings_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    open_settings_panel();
    theme_dark_light_toggle_updates_dark_mode();
    density_compact_cosy_toggle();
    accent_preset_selection();
    stale_font_family_uses_effective_default();
    platform_shell_placeholders_are_truthful();
    font_family_selection_persists();
    settings_body_scrolls_beneath_fixed_header();
    settings_content_does_not_scroll_horizontally();
    render_backend_toggle_persists();
    terminal_and_confirmation_preferences_persist_and_reload();
    security_identity_preferences_are_secure_by_default_and_reload_live();
    build_identity_is_exposed();
    #[cfg(feature = "agent-mode")]
    agent_mode_section_toggles_persist();
    settings_overlay_open_close_and_navigation_mutual_exclusion();
    legacy_active_panel_2_migrates_to_connections_plus_settings_page();
    settings_search_filters_rows_clears_and_section_anchors_jump();
    palette_settings_deep_links_and_quick_theme_toggles_apply_and_persist();
    settings_editable_focus_teardown_and_palette_escape_over_settings();
    terminal_and_rdp_ctrl_comma_and_escape_have_zero_key_leakage();
    palette_reattach_and_pane_move_over_settings_dismiss_settings_and_untrap_focus();
    palette_over_settings_hides_occluded_session_and_pane_actions();
    shortcut_pills_fit_four_modifier_chords_without_truncation();
}

fn platform_shell_placeholders_are_truthful() {
    let (h, _repo, _provider) = harness();
    assert_eq!(
        h.ui.get_settings_shell_args_placeholder().as_str(),
        "No arguments"
    );
    #[cfg(windows)]
    {
        assert_eq!(
            h.ui.get_settings_shell_path_placeholder().as_str(),
            "cmd.exe"
        );
        assert_eq!(
            h.ui.get_settings_shell_cwd_placeholder().as_str(),
            "%USERPROFILE%"
        );
        assert!(!h.ui.get_settings_shell_path_hint().contains("/bin/bash"));
    }
    #[cfg(not(windows))]
    {
        assert_eq!(
            h.ui.get_settings_shell_path_placeholder().as_str(),
            "$SHELL"
        );
        assert_eq!(h.ui.get_settings_shell_cwd_placeholder().as_str(), "~");
    }
}

fn font_family_selection_persists() {
    use cm_core::{DEFAULT_TERMINAL_FONT_FAMILY, SettingsService};

    let (h, _repo, _provider) = harness();
    open_settings(&h);
    let panel = find_singleton(&h.ui, "SettingsPanel");
    let combo = find_descendant_by_label(&panel, "Terminal font family");
    let families = h.ui.get_settings_font_families();

    assert_eq!(
        h.ui.get_settings_font_family().as_str(),
        DEFAULT_TERMINAL_FONT_FAMILY,
        "the selector must present the effective default family"
    );
    assert_eq!(
        combo.accessible_value().as_deref(),
        Some(DEFAULT_TERMINAL_FONT_FAMILY),
        "the default family must be selected in the ComboBox"
    );
    assert!(
        families.row_count() >= 1,
        "the usable family list must not be empty"
    );
    assert_eq!(
        families.row_data(0).as_deref(),
        Some(DEFAULT_TERMINAL_FONT_FAMILY),
        "the bundled default must be the first deterministic option"
    );

    let selected_index = usize::from(families.row_count() > 1);
    let selected_family = families
        .row_data(selected_index)
        .expect("selected usable family must exist");

    combo.invoke_accessible_expand_action();
    pump_ticks(1);
    ElementHandle::find_by_accessible_label(&h.ui, selected_family.as_str())
        .next()
        .expect("owner-enumerated family must be present in the expanded ComboBox");
    // The testing backend exposes ComboBox expansion/options but no public
    // semantic "select item" action. Drive the same Slint bridge values that
    // ComboBox::selected writes and verify the real controller callback.
    h.ui.set_settings_font_family_index(selected_index as i32);
    h.ui.set_settings_font_family(selected_family.clone());
    h.ui.invoke_settings_font_family_changed(selected_family.clone());
    pump_ticks(1);

    assert_eq!(h.ui.get_settings_font_family(), selected_family);
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load settings")
            .font_family,
        selected_family.as_str(),
        "selecting a family must persist the backend-reported effective family"
    );
}

fn stale_font_family_uses_effective_default() {
    use std::sync::Arc;

    use cm_core::{
        AppConfigStore, AppStateRepository, ConnectionRepository, DEFAULT_TERMINAL_FONT_FAMILY,
        SettingKey,
    };
    use cm_storage::SqliteRepository;
    use support::{MemoryConfigStore, MockSessionProvider, NullCredentialStore};

    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("open in-memory repository"));
    let repo: Arc<dyn ConnectionRepository> = sqlite.clone();
    let import_repo: Arc<dyn cm_storage::AtomicImportRepository> = sqlite.clone();
    let app_state: Arc<dyn AppStateRepository> = sqlite;
    let config_store: Arc<dyn AppConfigStore> = Arc::new(MemoryConfigStore::default());
    config_store
        .set_value(SettingKey::FontFamily.as_str(), "Definitely Missing Font")
        .expect("seed stale family");
    let provider = MockSessionProvider::new(support::test_terminal_staging_budget());
    let h = cm_ui::build_for_test(cm_ui::AppConfig {
        repo,
        import_repo,
        config_store,
        preloaded_settings: None,
        config_path: std::path::PathBuf::from("conman.ini"),
        app_state,
        build_identity: cm_ui::BuildIdentity::default(),
        secrets: Arc::new(NullCredentialStore),
        session_provider: provider,
        secure_clipboard_root: None,
        activation_rx: None,
        first_launch: true,
        agent_mode: None,
        update: None,
    });
    h.ui.window()
        .set_size(slint::LogicalSize::new(1600.0, 1200.0));

    assert_eq!(
        h.ui.get_settings_font_family().as_str(),
        DEFAULT_TERMINAL_FONT_FAMILY,
        "a stale stored family must present the backend's effective default"
    );
    assert_eq!(h.ui.get_settings_font_family_index(), 0);
    assert_eq!(
        h.ui.get_settings_font_families().row_data(0).as_deref(),
        Some(DEFAULT_TERMINAL_FONT_FAMILY)
    );
}

fn settings_body_scrolls_beneath_fixed_header() {
    for sidebar_width in [252, 180] {
        let (h, _repo, _provider) = harness();
        h.ui.window()
            .set_size(slint::LogicalSize::new(900.0, 420.0));
        h.ui.set_sidebar_width(sidebar_width);
        open_settings(&h);
        pump_ticks(1);

        let header = find_by_id(&h.ui, "SettingsPanel::settings-header");
        let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
        let header_position = header.absolute_position();
        assert!(
            scroll.absolute_position().y >= header_position.y + header.size().height,
            "the scrolling viewport must begin beneath the fixed header at {sidebar_width}px"
        );
        assert!(
            scroll.size().height > 0.0 && scroll.size().height < 420.0,
            "the settings body must receive a bounded viewport at {sidebar_width}px"
        );

        // Reach the bottom with the real wheel route, then capture the specific
        // final shortcut. A generic "some ShortcutRow exists" assertion can pass
        // even when the bottom content never becomes reachable.
        scroll.scroll(0.0, -10_000.0);
        pump_ticks(1);
        let bottom_row = find_by_id(&h.ui, "SettingsPanel::global-ctrl-k-shortcut");
        let bottom_row_before = bottom_row.absolute_position();

        // Move slightly back toward the top. The content must translate downward
        // while Ctrl K remains inside the viewport (the bottom padding provides a
        // stable margin for this constrained-height check).
        scroll.scroll(0.0, 8.0);
        pump_ticks(1);

        let header_after = find_by_id(&h.ui, "SettingsPanel::settings-header");
        assert_eq!(
            header_after.absolute_position(),
            header_position,
            "scrolling settings content must not move the header at {sidebar_width}px"
        );
        let bottom_row_after = find_by_id(&h.ui, "SettingsPanel::global-ctrl-k-shortcut");
        let bottom_row_after_position = bottom_row_after.absolute_position();
        assert!(
            bottom_row_after_position.y > bottom_row_before.y,
            "scrolling toward the top must move the bottom shortcut downward at \
             {sidebar_width}px"
        );
        let viewport_top = scroll.absolute_position().y;
        let viewport_bottom = viewport_top + scroll.size().height;
        let row_top = bottom_row_after_position.y;
        let row_bottom = row_top + bottom_row_after.size().height;
        assert!(
            row_top >= viewport_top && row_bottom <= viewport_bottom,
            "Ctrl K bounds ({row_top}..{row_bottom}) must fit the Settings viewport \
             ({viewport_top}..{viewport_bottom}) after scrolling at {sidebar_width}px"
        );
    }
}

/// The Settings `ScrollView` is vertical-only across both standard (`1280x760`
/// two-column rail) and compact (`520x400` single-column, sidebar collapsed and
/// expanded) window geometries. This drives its real wheel route in both
/// horizontal directions and verifies zero horizontal overflow.
fn settings_content_does_not_scroll_horizontally() {
    let cases = [
        (1280.0_f32, 760.0_f32, 252, false, true, "wide"),
        (520.0_f32, 400.0_f32, 252, true, false, "wide"),
        (520.0_f32, 400.0_f32, 252, false, false, "narrow"),
    ];
    for (win_w, win_h, sidebar_width, sidebar_collapsed, expect_rail, control_suffix) in cases {
        let (h, _repo, _provider) = harness();
        h.ui.window()
            .set_size(slint::LogicalSize::new(win_w, win_h));
        h.ui.set_sidebar_width(sidebar_width);
        h.ui.set_sidebar_collapsed(sidebar_collapsed);
        open_settings(&h);
        pump_ticks(1);

        let panel = find_singleton(&h.ui, "SettingsPanel");
        let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
        let has_rail =
            ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-section-rail")
                .next()
                .is_some();
        assert_eq!(
            has_rail, expect_rail,
            "section rail visibility mismatch at {win_w}x{win_h} (collapsed={sidebar_collapsed})"
        );
        assert!(
            panel.size().width > 0.0 && panel.size().width <= win_w,
            "SettingsPanel must fill session-area at {win_w}x{win_h}, got {}",
            panel.size().width
        );

        let scroll_to_find = |id: &str| -> ElementHandle {
            for _ in 0..10 {
                if let Some(found) = ElementHandle::find_by_element_id(&h.ui, id).next() {
                    return found;
                }
                scroll.scroll(0.0, -120.0);
                pump_ticks(1);
            }
            panic!("{id} must be vertically reachable at {win_w}x{win_h}");
        };

        for id in [
            format!("SettingsPanel::settings-theme-control-{control_suffix}"),
            "SettingsPanel::settings-accent-picker".to_owned(),
            format!("SettingsPanel::settings-density-control-{control_suffix}"),
            "SettingsPanel::terminal-font-family-combo".to_owned(),
        ] {
            let element = scroll_to_find(&id);
            assert_horizontally_contained(&element, &scroll, sidebar_width, &id);
        }

        scroll.scroll(0.0, 10_000.0);
        pump_ticks(1);
        let anchor = find_by_id(&h.ui, "SettingsPanel::settings-accent-picker");
        let initial_x = anchor.absolute_position().x;
        scroll.scroll(-10_000.0, 0.0);
        pump_ticks(1);
        let after_right = find_by_id(&h.ui, "SettingsPanel::settings-accent-picker")
            .absolute_position()
            .x;
        scroll.scroll(20_000.0, 0.0);
        pump_ticks(1);
        let after_left = find_by_id(&h.ui, "SettingsPanel::settings-accent-picker")
            .absolute_position()
            .x;
        assert_eq!(
            [initial_x, after_right, after_left],
            [initial_x; 3],
            "real horizontal scrolling must not move Settings content at {win_w}x{win_h}"
        );

        scroll.scroll(0.0, -10_000.0);
        pump_ticks(1);
        let ctrl_k = find_by_id(&h.ui, "SettingsPanel::global-ctrl-k-shortcut");
        assert_horizontally_contained(
            &ctrl_k,
            &scroll,
            sidebar_width,
            "SettingsPanel::global-ctrl-k-shortcut",
        );
        for id in [
            format!("ShortcutRow::shortcut-key-badge-{control_suffix}"),
            format!("ShortcutRow::shortcut-action-{control_suffix}"),
        ] {
            let elements: Vec<_> = ElementHandle::find_by_element_id(&h.ui, &id).collect();
            assert!(
                !elements.is_empty(),
                "at least one {id} must be viewport-resident at {win_w}x{win_h}"
            );
            for element in elements {
                assert_horizontally_contained(&element, &scroll, sidebar_width, &id);
            }
        }
        let global_hdr = (0..6)
            .find_map(|_| {
                let found = ElementHandle::find_by_element_id(
                    &h.ui,
                    "SettingsPanel::settings-global-shortcuts-header",
                )
                .next();
                if found.is_none() {
                    scroll.scroll(0.0, 100.0);
                    pump_ticks(1);
                }
                found
            })
            .expect("settings-global-shortcuts-header must be reachable");
        assert_horizontally_contained(
            &global_hdr,
            &scroll,
            sidebar_width,
            "SettingsPanel::settings-global-shortcuts-header",
        );
    }
}

fn assert_horizontally_contained(
    inner: &ElementHandle,
    outer: &ElementHandle,
    sidebar_width: i32,
    description: &str,
) {
    let inner_left = inner.absolute_position().x;
    let inner_right = inner_left + inner.size().width;
    let outer_left = outer.absolute_position().x;
    let outer_right = outer_left + outer.size().width;
    assert!(
        inner_left >= outer_left - 0.5 && inner_right <= outer_right + 0.5,
        "{description} bounds ({inner_left}..{inner_right}) must fit the Settings viewport \
         ({outer_left}..{outer_right}) at {sidebar_width}px"
    );
}

/// Opens Settings via the real command-palette flow (mirrors
/// `suite_shell.rs::palette_open_filter_dispatch`) and returns nothing --
/// each scenario below re-opens it on its own fresh harness so scenarios
/// never see each other's Settings state.
fn open_settings(h: &cm_ui::TestHarness) {
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    let input = find_by_id(&h.ui, "CommandPalette::input");
    input.set_accessible_value("open settings");
    let palette = find_singleton(&h.ui, "CommandPalette");
    let row = find_descendant_by_label(&palette, "Open Settings");
    row.invoke_accessible_default_action();
}

/// Proves the palette route opens the full-page Settings overlay while
/// keeping the side panel on Connections (`active-panel == 0`).
fn open_settings_panel() {
    let (h, _repo, _provider) = harness();
    open_settings(&h);
    assert!(
        h.ui.get_settings_page_open(),
        "palette must open the Settings page overlay"
    );
    assert_eq!(
        h.ui.get_active_panel(),
        0,
        "opening Settings must leave the side panel on Connections"
    );
    find_singleton(&h.ui, "SettingsPanel");
}

/// J3/W3: clicking the Theme segmented control's "Light"/"Dark" options
/// (real `SegmentedControl` elements, not property pokes) must flip
/// `Theme.dark-mode` (aliased as `AppWindow::dark-mode`) -- the same
/// `ui.get_dark_mode()` read the terminal-repaint handler depends on.
fn theme_dark_light_toggle_updates_dark_mode() {
    let (h, _repo, _provider) = harness();
    open_settings(&h);
    let panel = find_singleton(&h.ui, "SettingsPanel");

    find_descendant_by_label(&panel, "Light").invoke_accessible_default_action();
    pump_ticks(1);
    assert!(!h.ui.get_dark_mode(), "Light must clear dark-mode");

    find_descendant_by_label(&panel, "Dark").invoke_accessible_default_action();
    pump_ticks(1);
    assert!(h.ui.get_dark_mode(), "Dark must set dark-mode");
}

/// J3/W3's density half: Compact/Cosy is index 0/1 on `Theme.density`
/// (aliased `AppWindow::density`).
fn density_compact_cosy_toggle() {
    let (h, _repo, _provider) = harness();
    open_settings(&h);
    let panel = find_singleton(&h.ui, "SettingsPanel");

    find_descendant_by_label(&panel, "Cosy").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_density(), 1, "Cosy must select density index 1");

    find_descendant_by_label(&panel, "Compact").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_density(), 0, "Compact must select density index 0");
}

/// Accent swatches (`Accent preset N`, 1-indexed per the a11y contract's
/// "honest ordinal, no fabricated color name" note) are a radio group:
/// selecting one updates `accent-index` and its own `accessible-checked`
/// flips to `true` while the previously-selected swatch's flips to `false`.
fn accent_preset_selection() {
    let (h, _repo, _provider) = harness();
    open_settings(&h);
    let panel = find_singleton(&h.ui, "SettingsPanel");

    assert_eq!(
        h.ui.get_accent_index(),
        0,
        "accent defaults to preset 1 (index 0)"
    );
    let preset1 = find_descendant_by_label(&panel, "Accent preset 1");
    assert_eq!(preset1.accessible_checked(), Some(true));

    find_descendant_by_label(&panel, "Accent preset 2").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(
        h.ui.get_accent_index(),
        1,
        "selecting preset 2 must update accent-index"
    );

    let panel = find_singleton(&h.ui, "SettingsPanel");
    assert_eq!(
        find_descendant_by_label(&panel, "Accent preset 2").accessible_checked(),
        Some(true),
        "preset 2 must now read checked"
    );
    assert_eq!(
        find_descendant_by_label(&panel, "Accent preset 1").accessible_checked(),
        Some(false),
        "preset 1 must no longer read checked"
    );
}

/// The Rendering segmented control (Auto/Software/Hardware) drives
/// `render-backend` (aliased `AppWindow::render-backend`) AND persists the
/// mapped `render.backend` string ("auto"/"software"/"accelerated") via the
/// real controller handler. The renderer only switches on next launch, so this
/// asserts the model + persistence, not a live renderer swap.
fn render_backend_toggle_persists() {
    use cm_core::SettingsService;

    let (h, _repo, _provider) = harness();
    open_settings(&h);
    let panel = find_singleton(&h.ui, "SettingsPanel");

    assert_eq!(
        h.ui.get_render_backend(),
        0,
        "renderer defaults to Auto (index 0)"
    );

    let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
    let mut software = None;
    for _ in 0..8 {
        software = ElementHandle::find_by_accessible_label(&h.ui, "Software").next();
        if software.is_some() {
            break;
        }
        scroll.scroll(0.0, -240.0);
        pump_ticks(1);
    }
    software
        .expect("Rendering section must be vertically reachable")
        .invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_render_backend(), 1, "Software selects index 1");
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .unwrap()
            .renderer_backend,
        cm_core::RendererBackend::Software,
        "Software must persist render.backend=software"
    );

    find_descendant_by_label(&panel, "Hardware").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_render_backend(), 2, "Hardware selects index 2");
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .unwrap()
            .renderer_backend,
        cm_core::RendererBackend::Accelerated,
        "Hardware must persist render.backend=accelerated"
    );

    find_descendant_by_label(&panel, "Auto").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_render_backend(), 0, "Auto selects index 0");
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .unwrap()
            .renderer_backend,
        cm_core::RendererBackend::Auto,
        "Auto must persist the auto preference"
    );
}

fn terminal_and_confirmation_preferences_persist_and_reload() {
    use cm_core::{SettingKey, SettingsService, TerminalTheme};

    let (h, _repo, _provider) = harness();
    h.ui.invoke_settings_terminal_theme_changed(1);
    h.ui.invoke_settings_scrollback_limit_changed("25000".into());
    assert!(h.ui.get_settings_always_show_scrollbar());
    h.ui.invoke_settings_always_show_scrollbar_changed(false);
    assert!(!h.ui.get_settings_always_show_scrollbar());
    h.ui.invoke_settings_plain_copy_paste_changed(false);
    h.ui.invoke_settings_copy_on_select_changed(true);
    h.ui.invoke_settings_confirm_close_active_tab_changed(false);
    h.ui.invoke_settings_confirm_quit_active_connections_changed(false);

    let saved = SettingsService::new(h.config_store.as_ref())
        .load()
        .expect("load persisted settings");
    assert_eq!(saved.terminal_theme, TerminalTheme::Light);
    assert_eq!(saved.scrollback_limit, 25_000);
    assert!(!saved.always_show_scrollbar);
    assert!(!saved.plain_copy_paste_shortcuts);
    assert!(saved.copy_on_select);
    assert!(!saved.confirm_close_active_tab);
    assert!(!saved.confirm_quit_active_connections);

    h.config_store
        .set_values(&[
            (SettingKey::TerminalTheme.as_str(), "dark"),
            (SettingKey::ScrollbackLimit.as_str(), "7000"),
            (SettingKey::AlwaysShowScrollbar.as_str(), "true"),
            (SettingKey::PlainCopyPasteShortcuts.as_str(), "true"),
        ])
        .expect("edit config externally");
    h.ui.invoke_settings_reload_config();
    assert_eq!(h.ui.get_settings_terminal_theme(), 0);
    assert_eq!(h.ui.get_settings_scrollback_limit().as_str(), "7000");
    assert!(h.ui.get_settings_always_show_scrollbar());
    assert!(h.ui.get_settings_plain_copy_paste());

    h.ui.invoke_settings_scrollback_limit_changed(
        (cm_core::MAX_SCROLLBACK_LIMIT + 1).to_string().into(),
    );
    assert_eq!(
        h.ui.get_settings_scrollback_limit().as_str(),
        "7000",
        "invalid UI edits must be rejected and normalized"
    );
}

fn security_identity_preferences_are_secure_by_default_and_reload_live() {
    use cm_core::rdp::{CertDecision, CertInfo, CertSituation};
    use cm_core::ssh::{HostKeyDecision, HostKeyInfo, HostKeySituation};
    use cm_core::{SettingKey, SettingsService};

    let (h, _repo, _provider) = harness();
    assert!(!h.ui.get_settings_auto_accept_ssh_host_keys());
    assert!(!h.ui.get_settings_auto_accept_rdp_certificates());

    h.ui.invoke_settings_auto_accept_ssh_host_keys_changed(true);
    h.ui.invoke_settings_auto_accept_rdp_certificates_changed(true);
    let saved = SettingsService::new(h.config_store.as_ref())
        .load()
        .expect("load security settings");
    assert!(saved.auto_accept_ssh_host_keys);
    assert!(saved.auto_accept_rdp_certificates);

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(0);
    h.ui.set_qc_host("lab-ssh.example.invalid".into());
    h.ui.set_qc_username("operator".into());
    h.ui.set_qc_auth_method(2); // Agent; no secret required by the mock.
    h.ui.invoke_qc_connect();
    assert_eq!(
        _provider.latest_ssh_verifier().decide(&HostKeyInfo {
            host: "lab-ssh.example.invalid".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:test".into(),
            situation: HostKeySituation::Mismatch {
                stored_fingerprint: "SHA256:old".into(),
                source: cm_core::ssh::KnownHostSource::ConManStore,
            },
        }),
        HostKeyDecision::Accept
    );

    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("lab-rdp.example.invalid".into());
    h.ui.set_qc_username("operator".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    assert_eq!(
        _provider.latest_rdp_verifier().decide(&CertInfo {
            host: "lab-rdp.example.invalid".into(),
            port: 3389,
            fingerprint: "SHA256:test".into(),
            subject: "CN=lab-rdp".into(),
            situation: CertSituation::Mismatch {
                stored_fingerprint: "SHA256:old".into(),
                source: cm_core::rdp::KnownCertSource::ConManStore,
            },
        }),
        CertDecision::AcceptAndRemember
    );

    h.config_store
        .set_values(&[
            (SettingKey::AutoAcceptSshHostKeys.as_str(), "false"),
            (SettingKey::AutoAcceptRdpCertificates.as_str(), "false"),
        ])
        .expect("edit security config externally");
    h.ui.invoke_settings_reload_config();
    assert!(!h.ui.get_settings_auto_accept_ssh_host_keys());
    assert!(!h.ui.get_settings_auto_accept_rdp_certificates());
}

fn build_identity_is_exposed() {
    let (h, _repo, _provider) = harness();
    assert_eq!(h.ui.get_settings_build_version().as_str(), "0.1.0-dev.test");
    assert!(h.ui.get_settings_build_details().contains("Target: test"));
    open_settings(&h);
    let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
    scroll.scroll(0.0, -10_000.0);
    pump_ticks(1);
    assert!(
        ElementHandle::find_by_accessible_label(&h.ui, "Copy build details")
            .next()
            .is_some(),
        "About copy action must be reachable in the scrolling settings panel"
    );
}

/// This is only compiled/run when this binary was built with BOTH
/// `ui-introspection` and `agent-mode` -- `agent-mode-available` (and hence
/// the whole Automation section) is otherwise `false` and nothing below
/// would exist in the tree at all (see `AgentModeConfig`'s doc comment for
/// why the section's *markup* still ships either way, just inert). No
/// harness scenario starts a real agent-mode proxy (that is `conman`'s own
/// process, out of scope for this in-process harness) -- this only exercises
/// the Settings UI's persistence, matching `render_backend_toggle_persists`'s
/// shape.
#[cfg(feature = "agent-mode")]
fn agent_mode_section_toggles_persist() {
    use cm_core::SettingsService;

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 420.0));
    open_settings(&h);
    pump_ticks(1);

    // Traverse the real constrained-height viewport until each control is
    // resident. Settings rows above Automation can grow as features are
    // added, so a fixed number of wheel steps is not a reachability contract.
    let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
    let enable_check =
        scroll_until_element(&h.ui, &scroll, "SettingsPanel::agent-mode-enable-check");

    assert!(!h.ui.get_agent_mode_enabled(), "agent mode defaults to off");
    assert!(
        !SettingsService::new(h.config_store.as_ref())
            .load_automation()
            .unwrap()
            .enabled,
        "automation.enabled defaults to off"
    );

    enable_check.invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        h.ui.get_agent_mode_enabled(),
        "toggling the checkbox must flip the model"
    );
    assert!(
        SettingsService::new(h.config_store.as_ref())
            .load_automation()
            .unwrap()
            .enabled,
        "toggling must persist automation.enabled=true"
    );

    let read_check = scroll_until_element(&h.ui, &scroll, "SettingsPanel::agent-mode-read-check");
    assert_eq!(read_check.accessible_label().as_deref(), Some("Read"));
    read_check.invoke_accessible_default_action();
    pump_ticks(1);
    let persisted = SettingsService::new(h.config_store.as_ref())
        .load_automation()
        .unwrap()
        .scopes;
    assert!(
        persisted.read,
        "Read checkbox must persist to automation.scopes"
    );
    assert!(!persisted.write, "Write must stay ungranted");
    assert!(!persisted.execute, "Execute must stay ungranted");
}

#[cfg(feature = "agent-mode")]
fn scroll_until_element(
    ui: &cm_ui::AppWindow,
    scroll: &ElementHandle,
    element_id: &str,
) -> ElementHandle {
    for _ in 0..64 {
        if let Some(element) = ElementHandle::find_by_element_id(ui, element_id).next() {
            return element;
        }
        scroll.scroll(0.0, -120.0);
        pump_ticks(1);
    }
    panic!("{element_id} must be reachable through the Settings scroll viewport");
}

fn dispatch_ctrl_comma(ui: &cm_ui::AppWindow) {
    use slint::platform::{Key, WindowEvent};
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: ",".into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: ",".into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}

fn dispatch_key_pair(ui: &cm_ui::AppWindow, key: slint::platform::Key) {
    use slint::platform::WindowEvent;
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
}

fn settings_overlay_open_close_and_navigation_mutual_exclusion() {
    // 1. Opening Settings over Home keeps Launchpad underneath and preserves
    // active-panel; closing via gear, Esc, Ctrl+, or Close button reveals Home.
    let (h, _repo, _provider) = support::harness_with(false);
    assert!(h.ui.get_launchpad_open());
    assert!(!h.ui.get_settings_page_open());

    // Switch side panel to Credentials (1), then toggle Settings via gear.
    find_by_id(&h.ui, "AppWindow::keys-panel-btn").invoke_accessible_default_action();
    assert_eq!(h.ui.get_active_panel(), 1);
    find_by_id(&h.ui, "AppWindow::settings-panel-btn").invoke_accessible_default_action();
    assert!(h.ui.get_settings_page_open());
    assert!(
        h.ui.get_launchpad_open(),
        "Home must stay mounted underneath"
    );
    assert_eq!(
        h.ui.get_active_panel(),
        1,
        "side panel must remain Credentials"
    );

    // Close via Close settings button.
    find_by_id(&h.ui, "SettingsPanel::settings-close-btn").invoke_accessible_default_action();
    assert!(!h.ui.get_settings_page_open());
    assert!(h.ui.get_launchpad_open());

    // Open via global Ctrl+, and close via Esc.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    dispatch_key_pair(&h.ui, slint::platform::Key::Escape);
    assert!(!h.ui.get_settings_page_open());
    assert!(h.ui.get_launchpad_open());

    // Open via Ctrl+, and toggle off via Ctrl+,.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    dispatch_ctrl_comma(&h.ui);
    assert!(!h.ui.get_settings_page_open());

    // 2. Switching tabs, opening Home, or spawning a new tab dismisses Settings.
    let (h2, _repo2, _provider2) = harness();
    h2.ui.invoke_new_tab();
    assert_eq!(h2.ui.get_tabs().row_count(), 2);
    dispatch_ctrl_comma(&h2.ui);
    assert!(h2.ui.get_settings_page_open());
    h2.ui.invoke_request_tab_select(0);
    assert!(
        !h2.ui.get_settings_page_open(),
        "selecting a tab must dismiss Settings"
    );

    dispatch_ctrl_comma(&h2.ui);
    assert!(h2.ui.get_settings_page_open());
    h2.ui.invoke_open_home_tab();
    assert!(
        !h2.ui.get_settings_page_open(),
        "opening Home must dismiss Settings"
    );
    assert!(h2.ui.get_launchpad_open());

    dispatch_ctrl_comma(&h2.ui);
    assert!(h2.ui.get_settings_page_open());
    h2.ui.invoke_new_tab();
    assert!(
        !h2.ui.get_settings_page_open(),
        "spawning a new tab must dismiss Settings"
    );

    // 3. Agent-mode status badge jumps directly to Agent mode section (7).
    h2.ui.set_agent_mode_available(true);
    h2.ui.set_agent_mode_enabled(true);
    h2.ui
        .set_agent_mode_connection_details("127.0.0.1:4242".into());
    pump_ticks(1);
    find_by_id(&h2.ui, "AppWindow::agent-mode-badge-btn").invoke_accessible_default_action();
    assert!(h2.ui.get_settings_page_open());
    assert_eq!(h2.ui.get_settings_active_section(), 7);
}

fn legacy_active_panel_2_migrates_to_connections_plus_settings_page() {
    use std::sync::Arc;

    use cm_core::{AppConfigStore, AppStateRepository, AppStateService, ConnectionRepository};
    use cm_storage::SqliteRepository;
    use support::{MemoryConfigStore, MockSessionProvider, NullCredentialStore};

    let sqlite = Arc::new(SqliteRepository::open_in_memory().expect("open in-memory repository"));
    let app_state: Arc<dyn AppStateRepository> = sqlite.clone();
    AppStateService::new(app_state.as_ref())
        .save_active_panel(2)
        .expect("seed legacy active_panel=2");

    let repo: Arc<dyn ConnectionRepository> = sqlite.clone();
    let import_repo: Arc<dyn cm_storage::AtomicImportRepository> = sqlite;
    let config_store: Arc<dyn AppConfigStore> = Arc::new(MemoryConfigStore::default());
    let provider = MockSessionProvider::new(support::test_terminal_staging_budget());

    let h = cm_ui::build_for_test(cm_ui::AppConfig {
        repo,
        import_repo,
        config_store,
        preloaded_settings: None,
        config_path: std::path::PathBuf::from("conman.ini"),
        app_state: app_state.clone(),
        build_identity: cm_ui::BuildIdentity::default(),
        secrets: Arc::new(NullCredentialStore),
        session_provider: provider,
        secure_clipboard_root: None,
        activation_rx: None,
        first_launch: true,
        agent_mode: None,
        update: None,
    });
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    pump_ticks(1);

    assert_eq!(
        h.ui.get_active_panel(),
        0,
        "legacy active_panel=2 must migrate side panel to Connections (0)"
    );
    assert!(
        h.ui.get_settings_page_open(),
        "legacy active_panel=2 must open the Settings page overlay on startup"
    );
    assert_eq!(
        AppStateService::new(app_state.as_ref())
            .load()
            .expect("load migrated app state")
            .active_panel,
        0,
        "migrated active_panel=0 must be persisted so later reloads do not reopen Settings"
    );

    // Closing Settings and reloading config must keep Settings closed.
    h.ui.invoke_close_settings_page();
    assert!(!h.ui.get_settings_page_open());
    h.ui.invoke_settings_reload_config();
    assert!(!h.ui.get_settings_page_open());
}

fn settings_search_filters_rows_clears_and_section_anchors_jump() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));
    open_settings(&h);
    pump_ticks(1);

    let search = find_by_id(&h.ui, "SettingsPanel::settings-search-input");
    // Filter by helper/label keywords: "host key" hides Appearance and shows Security.
    search.set_accessible_value("host key");
    h.ui.invoke_settings_search_edited("host key".into());
    pump_ticks(1);
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-theme-control-wide")
            .next()
            .is_none(),
        "Appearance theme row must be filtered out for 'host key'"
    );
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-auto-accept-ssh-check")
            .next()
            .is_some(),
        "Security SSH host key checkbox must match 'host key'"
    );

    // Native builds expose detach and broadcast shortcuts in search.
    h.ui.invoke_settings_search_edited("detach".into());
    pump_ticks(1);
    assert!(
        h.ui.get_settings_filter().row_shortcuts && h.ui.get_settings_filter().any_match,
        "native settings search must match 'detach' in Shortcuts"
    );
    h.ui.invoke_settings_search_edited("broadcast".into());
    pump_ticks(1);
    assert!(
        h.ui.get_settings_filter().row_shortcuts && h.ui.get_settings_filter().any_match,
        "native settings search must match 'broadcast' in Shortcuts"
    );

    // Unmatched query renders the EmptyState.
    search.set_accessible_value("zzzz-no-match");
    h.ui.invoke_settings_search_edited("zzzz-no-match".into());
    pump_ticks(1);
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-empty-state")
            .next()
            .is_some(),
        "unmatched search must display empty state"
    );

    // Clear button restores controls.
    find_by_id(&h.ui, "SettingsPanel::settings-search-clear-btn")
        .invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_settings_search_query().as_str(), "");
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-theme-control-wide")
            .next()
            .is_some()
    );

    // Clicking a left-rail section anchor clears any active search and jumps to that section.
    h.ui.set_settings_search_query("padding".into());
    h.ui.invoke_settings_search_edited("padding".into());
    pump_ticks(1);
    let panel = find_singleton(&h.ui, "SettingsPanel");
    find_descendant_by_label(&panel, "Section: Rendering").invoke_accessible_default_action();
    pump_ticks(2);
    assert_eq!(h.ui.get_settings_search_query().as_str(), "");
    assert_eq!(h.ui.get_settings_active_section(), 6);
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-renderer-control-wide")
            .next()
            .is_some(),
        "jumping to Section: Rendering must scroll Rendering into the viewport"
    );
}

fn palette_settings_deep_links_and_quick_theme_toggles_apply_and_persist() {
    use cm_core::{SettingsService, TerminalTheme, ThemeMode};

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));

    // 1. Quick theme toggle: Theme: Light applies & persists without opening Settings.
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    let input = find_by_id(&h.ui, "CommandPalette::input");
    input.set_accessible_value("theme light");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(
        &palette,
        "Theme: Light — Switch application chrome to light mode",
    )
    .invoke_accessible_default_action();
    pump_ticks(1);
    assert!(!h.ui.get_dark_mode(), "Theme: Light must clear dark-mode");
    assert!(!h.ui.get_settings_page_open());
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load theme")
            .theme,
        ThemeMode::Light
    );

    // 2. Quick terminal theme toggle: Terminal theme: Light applies & persists.
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    let input = find_by_id(&h.ui, "CommandPalette::input");
    input.set_accessible_value("terminal theme light");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(
        &palette,
        "Terminal theme: Light — Use the light terminal palette across all terminals",
    )
    .invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_settings_terminal_theme(), 1);
    assert_eq!(
        SettingsService::new(h.config_store.as_ref())
            .load()
            .expect("load terminal theme")
            .terminal_theme,
        TerminalTheme::Light
    );

    // 3. SETTINGS deep-link by keyword ("settings host key") opens Settings at Security (5).
    find_by_id(&h.ui, "AppWindow::palette-badge-btn").invoke_accessible_default_action();
    let input = find_by_id(&h.ui, "CommandPalette::input");
    input.set_accessible_value("settings host key");
    let palette = find_singleton(&h.ui, "CommandPalette");
    find_descendant_by_label(
        &palette,
        "Settings: Security — SSH host key and RDP certificate trust policies",
    )
    .invoke_accessible_default_action();
    pump_ticks(2);
    assert!(h.ui.get_settings_page_open());
    assert_eq!(h.ui.get_settings_active_section(), 5);
}

fn settings_editable_focus_teardown_and_palette_escape_over_settings() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_tab();
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(h.ui.get_active_tab(), 1);

    // Open Settings and focus the Search LineEdit so EditableFocus is active.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    find_by_id(&h.ui, "SettingsPanel::settings-search-input")
        .mock_single_click(PointerEventButton::Left);
    assert!(
        h.ui.get_editable_focus_active(),
        "focusing Search settings must activate EditableFocus"
    );

    // Open Ctrl+K over Settings, then press Esc: closes ONLY Ctrl+K, Settings stays open.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: "k".into() });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: "k".into() });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    assert!(h.ui.get_palette_open());
    assert!(h.ui.get_settings_page_open());
    dispatch_key_pair(&h.ui, Key::Escape);
    assert!(!h.ui.get_palette_open());
    assert!(
        h.ui.get_settings_page_open(),
        "Esc inside Ctrl+K over Settings must close only Ctrl+K"
    );

    // Now close Settings via Esc: EditableFocus must cleanly return to false so
    // Ctrl+Tab still switches tabs afterward.
    dispatch_key_pair(&h.ui, Key::Escape);
    pump_ticks(2);
    assert!(!h.ui.get_settings_page_open());
    assert!(
        !h.ui.get_editable_focus_active(),
        "closing Settings must never strand EditableFocus.owner-count > 0"
    );

    // Ctrl+Tab switches tab cleanly proving EditableFocus is unstranded.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(2);
    assert_eq!(
        h.ui.get_active_tab(),
        0,
        "Ctrl+Tab must switch tabs cleanly"
    );
}

fn terminal_and_rdp_ctrl_comma_and_escape_have_zero_key_leakage() {
    use cm_core::RdpInputEvent;
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    const MOD_CTRL: i32 = 1;

    // ── Part A: Terminal surface direct callbacks + blocking modal guard ────
    let (h, _repo, provider) = harness();
    let before_term = provider.terminal_key_input_count();

    // Blocking modal suppresses Ctrl+, on both Terminal callback and global shortcuts.
    h.ui.set_host_key_open(true);
    assert!(h.ui.get_blocking_modal_open());
    h.ui.invoke_key_input(",".into(), 0, MOD_CTRL);
    dispatch_ctrl_comma(&h.ui);
    assert!(
        !h.ui.get_settings_page_open(),
        "blocking modal must suppress Ctrl+,"
    );
    assert_eq!(provider.terminal_key_input_count(), before_term);
    h.ui.set_host_key_open(false);
    assert!(!h.ui.get_blocking_modal_open());

    // Direct Terminal Ctrl+, opens Settings and emits 0 terminal bytes.
    h.ui.invoke_key_input(",".into(), 0, MOD_CTRL);
    assert!(h.ui.get_settings_page_open());
    assert_eq!(provider.terminal_key_input_count(), before_term);

    // Printable keys while Settings is open emit 0 terminal bytes.
    h.ui.invoke_key_input("x".into(), 0, 0);
    assert_eq!(provider.terminal_key_input_count(), before_term);

    // Direct Escape closes Settings and emits 0 terminal bytes.
    h.ui.invoke_key_input("".into(), 4, 0);
    assert!(!h.ui.get_settings_page_open());
    assert_eq!(provider.terminal_key_input_count(), before_term);

    // ── Part B: RDP surface direct callbacks + 3-latch window key release ───
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("rdp-settings-leak.example.invalid".into());
    h.ui.set_qc_username("operator".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);
    assert_eq!(provider.rdp_connect_count(), 1);

    // Direct RDP path: hold Ctrl, then press Ctrl+, -> releases held Ctrl,
    // opens Settings, emits ZERO 0x33 KeyDown or KeyUp PDUs.
    h.ui.invoke_rdp_key_down("".into(), 29, MOD_CTRL);
    let rdp_before_comma = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_down(",".into(), 0, MOD_CTRL);
    assert!(h.ui.get_settings_page_open());
    let after_open = provider.rdp_keyboard_events();
    assert!(
        after_open[rdp_before_comma..].iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyUp {
                scancode: 0x1D,
                extended: false
            }
        )),
        "Ctrl+, from RDP must release held Ctrl modifier"
    );
    assert!(
        !after_open[rdp_before_comma..].iter().any(|ev| matches!(
            ev,
            RdpInputEvent::KeyDown { scancode: 0x33, .. }
                | RdpInputEvent::KeyUp { scancode: 0x33, .. }
        )),
        "Ctrl+, must never emit comma (0x33) KeyDown/KeyUp PDUs to RDP"
    );

    // Comma KeyUp after opening Settings must be suppressed (zero 0x33 KeyUp).
    let rdp_before_comma_up = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_up(",".into(), 0, MOD_CTRL);
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_comma_up,
        "comma KeyUp after Ctrl+, must be suppressed"
    );

    // Direct Escape closes Settings; even after pumping past the 1ms focus-return
    // timer, Escape KeyUp must emit ZERO 0x01 KeyUp PDUs to RDP.
    let rdp_before_esc = provider.rdp_keyboard_events().len();
    h.ui.invoke_rdp_key_down("".into(), 4, 0);
    assert!(!h.ui.get_settings_page_open());
    pump_ticks(2); // Past 1ms defer_focus_active_session timer!
    h.ui.invoke_rdp_key_up("".into(), 4, 0);
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_esc,
        "Escape KeyDown and delayed KeyUp must emit zero RDP PDUs"
    );

    // Window-level 3-latch test with focused RdpSurface across BOTH release orders:
    // Order 1: Ctrl+, opens -> Esc closes with delayed Esc KeyReleased after 1ms timer.
    find_by_id(&h.ui, "RdpSurface::rdp-ta").mock_single_click(PointerEventButton::Left);
    pump_ticks(1);
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    let rdp_before_win_esc = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Escape.into(),
    });
    assert!(!h.ui.get_settings_page_open());
    pump_ticks(2); // Focus returns to RdpSurface before finger lifts Escape!
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Escape.into(),
    });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_win_esc,
        "delayed Escape KeyReleased after focus handoff must not leak to RDP"
    );

    // Order 2: Open Settings, close with Ctrl+, and release Ctrl BEFORE comma after 1ms timer.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    let rdp_before_win_comma_close = provider.rdp_keyboard_events().len();
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: ",".into() });
    assert!(!h.ui.get_settings_page_open());
    pump_ticks(2); // Focus returns to RdpSurface while user still holds Ctrl and comma!
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    h.ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: ",".into() });
    assert_eq!(
        provider.rdp_keyboard_events().len(),
        rdp_before_win_comma_close,
        "Ctrl-then-comma release after Ctrl+, close must leak zero RDP KeyUp PDUs"
    );
}

fn dispatch_ctrl_k(ui: &cm_ui::AppWindow) {
    use slint::platform::{Key, WindowEvent};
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

/// Finding 1: reattaching a detached session via Ctrl+K (or moving a pane into
/// a split) while `settings-page-open == true` must dismiss Settings, activate
/// the target tab, and release keyboard focus from `settings-search-input`.
fn palette_reattach_and_pane_move_over_settings_dismiss_settings_and_untrap_focus() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));

    // Create a detached session so Ctrl+K offers "Reattach: ...".
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    h.ui.invoke_detach_session();
    pump_ticks(1);
    assert_eq!(h.ui.get_detached_count(), 1);
    assert_eq!(h.ui.get_tabs().row_count(), 1);

    // Open Settings and focus the Search LineEdit so EditableFocus is active.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    find_by_id(&h.ui, "SettingsPanel::settings-search-input")
        .mock_single_click(PointerEventButton::Left);
    assert!(
        h.ui.get_editable_focus_active(),
        "focusing Search settings must activate EditableFocus"
    );

    // Open Ctrl+K over Settings, filter for Reattach, and activate the entry.
    dispatch_ctrl_k(&h.ui);
    assert!(h.ui.get_palette_open());
    assert!(h.ui.get_settings_page_open());
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("Reattach");
    pump_ticks(1);

    let actions = h.ui.get_palette_actions();
    let reattach_labels: Vec<String> = (0..actions.row_count())
        .filter_map(|i| actions.row_data(i).map(|a| a.label.to_string()))
        .collect();
    assert_eq!(
        reattach_labels.len(),
        1,
        "only new-tab Reattach (not Reattach in split) must be listed over Settings: {reattach_labels:?}"
    );
    assert!(reattach_labels[0].starts_with("Reattach: "));

    let palette = find_singleton(&h.ui, "CommandPalette");
    let expected_row_label = format!(
        "{} \u{2014} Restore detached session to a new tab",
        reattach_labels[0]
    );
    find_descendant_by_label(&palette, &expected_row_label).invoke_accessible_default_action();
    pump_ticks(2); // Past 1ms defer_focus_active_session timer.

    assert!(
        !h.ui.get_settings_page_open(),
        "reattaching a detached session via Ctrl+K must dismiss Settings"
    );
    assert_eq!(h.ui.get_detached_count(), 0);
    assert_eq!(h.ui.get_tabs().row_count(), 2);
    assert_eq!(
        h.ui.get_active_tab(),
        1,
        "reattached session tab must become active"
    );
    assert!(
        !h.ui.get_editable_focus_active(),
        "focus must not remain trapped in settings-search-input after reattach"
    );
    assert!(
        ElementHandle::find_by_element_id(&h.ui, "SettingsPanel::settings-search-input")
            .next()
            .is_none(),
        "SettingsPanel must be unmounted after reattach dismisses Settings"
    );

    // Global Ctrl+Tab switches to tab 0 cleanly, confirming focus is unstranded.
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Tab.into(),
    });
    h.ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    pump_ticks(2);
    assert_eq!(
        h.ui.get_active_tab(),
        0,
        "Ctrl+Tab must switch tabs cleanly after reattach"
    );

    // Moving a pane across tabs via `finalize_pane_move_ui` while Settings is
    // open must also dismiss Settings and release EditableFocus.
    let tabs = h.ui.get_tabs();
    let src_tab_id = tabs.row_data(1).expect("tab 1").id;
    let dst_tab_id = tabs.row_data(0).expect("tab 0").id;
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    find_by_id(&h.ui, "SettingsPanel::settings-search-input")
        .mock_single_click(PointerEventButton::Left);
    assert!(h.ui.get_editable_focus_active());

    h.ui.invoke_tab_move_into_split(src_tab_id, dst_tab_id, 1);
    pump_ticks(2);
    assert!(
        !h.ui.get_settings_page_open(),
        "pane move across tabs must dismiss Settings"
    );
    assert!(
        !h.ui.get_editable_focus_active(),
        "pane move across tabs must release EditableFocus from settings-search-input"
    );
    assert_eq!(h.ui.get_tabs().row_count(), 1);
    assert_eq!(h.ui.get_pane_layout(), 1);
}

/// Finding 2: opening Ctrl+K while `settings-page-open == true` over a live
/// session (terminal or RDP) must expose ZERO occluded-session/pane actions
/// while still exposing SETTINGS deep-links, quick theme toggles, CONNECTIONS,
/// `Switch to:`, and `Reattach:`.
fn palette_over_settings_hides_occluded_session_and_pane_actions() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(1280.0, 760.0));

    // Seed a saved connection so CONNECTIONS ("Connect: ...") is populated.
    h.ui.invoke_new_connection("".into());
    let mut form = h.ui.get_profile_form();
    form.name = "prod-ssh".into();
    form.kind = 0; // SSH
    form.host = "10.42.0.10".into();
    form.username = "ops".into();
    form.auth_method = 2; // Agent
    h.ui.set_profile_form(form);
    h.ui.invoke_profile_save();

    // Seed a detached session AND a second live tab so Reattach, Switch to,
    // Join tab, Connect in split, Reattach in split, and split/session actions
    // would all normally be eligible on the active live terminal tab.
    h.ui.invoke_split_pane_h();
    pump_ticks(1);
    h.ui.invoke_detach_session();
    pump_ticks(1);
    assert_eq!(h.ui.get_detached_count(), 1);
    h.ui.invoke_new_tab();
    pump_ticks(1);
    assert_eq!(h.ui.get_tabs().row_count(), 2);

    let snapshot_palette = |ui: &cm_ui::AppWindow| -> Vec<(String, String)> {
        let actions = ui.get_palette_actions();
        (0..actions.row_count())
            .filter_map(|i| {
                actions
                    .row_data(i)
                    .map(|a| (a.category.to_string(), a.label.to_string()))
            })
            .collect()
    };

    // Baseline (Settings closed): occluded session & pane actions ARE present.
    h.ui.invoke_open_palette();
    let baseline = snapshot_palette(&h.ui);
    for expected in [
        "Find",
        "Split right",
        "Detach session",
        "Toggle broadcast",
        "Broadcast target\u{2026}",
        "Connect in split: prod-ssh",
    ] {
        assert!(
            baseline.iter().any(|(_, label)| label == expected),
            "baseline Ctrl+K over live terminal must include {expected:?}"
        );
    }
    // Keep the index of Split right and Find from the baseline payload table to
    // verify the defense-in-depth runtime guard in `dispatch_palette_action`.
    let split_idx = baseline
        .iter()
        .position(|(_, label)| label == "Split right")
        .expect("baseline Split right index");
    let find_idx = baseline
        .iter()
        .position(|(_, label)| label == "Find")
        .expect("baseline Find index");
    h.ui.invoke_close_palette();

    // Defense-in-depth check: even if stale occluded payloads are dispatched
    // while Settings is open, `dispatch_palette_action` must refuse them.
    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    assert_eq!(h.ui.get_pane_layout(), 0);
    assert!(!h.ui.get_terminal_search_open());
    h.ui.invoke_palette_activated(split_idx as i32);
    h.ui.invoke_palette_activated(find_idx as i32);
    pump_ticks(1);
    assert_eq!(
        h.ui.get_pane_layout(),
        0,
        "stale Split right dispatch must be a no-op while Settings is open"
    );
    assert!(
        !h.ui.get_terminal_search_open(),
        "stale Find dispatch must be a no-op while Settings is open"
    );

    // Open Ctrl+K while Settings is open over the live terminal tab.
    dispatch_ctrl_k(&h.ui);
    assert!(h.ui.get_palette_open());
    assert!(h.ui.get_settings_page_open());

    let assert_no_occluded = |entries: &[(String, String)], context: &str| {
        for (cat, label) in entries {
            assert_ne!(
                cat, "PANES",
                "{context}: unexpected PANES action {label:?} while Settings is open"
            );
            assert_ne!(
                cat, "SESSION",
                "{context}: unexpected SESSION action {label:?} while Settings is open"
            );
            assert!(
                !label.starts_with("Connect in split: ")
                    && !label.starts_with("Reattach in split: ")
                    && !label.starts_with("Join tab: "),
                "{context}: unexpected occluded split/join action {label:?} while Settings is open"
            );
        }
        for forbidden in [
            "Find",
            "Copy Selection",
            "Copy Visible Screen",
            "Copy All Scrollback",
            "Paste",
            "Split right",
            "Split down",
            "Split right with\u{2026}",
            "Split down with\u{2026}",
            "Close pane",
            "Detach session",
            "Toggle broadcast",
            "Broadcast target\u{2026}",
            "Zoom pane",
            "Equalize panes",
            "Move pane to new tab",
            "Send Ctrl+Alt+Delete",
            "Send Windows/Super",
            "Send Alt+Tab",
            "Release Modifiers",
        ] {
            assert!(
                !entries.iter().any(|(_, label)| label == forbidden),
                "{context}: forbidden occluded action {forbidden:?} appeared over Settings"
            );
        }
    };

    let over_settings_empty = snapshot_palette(&h.ui);
    assert_no_occluded(&over_settings_empty, "terminal empty query");

    // Verify allowed actions remain available over Settings.
    for required in [
        "Open Settings",
        "Settings: Appearance",
        "Settings: Security",
        "Theme: Light",
        "Terminal theme: Light",
        "Connect: prod-ssh",
        "New local tab",
        "Quick connect\u{2026}",
    ] {
        assert!(
            over_settings_empty
                .iter()
                .any(|(_, label)| label == required),
            "Ctrl+K over Settings must keep {required:?}"
        );
    }
    assert!(
        over_settings_empty
            .iter()
            .any(|(_, label)| label.starts_with("Switch to: ")),
        "Ctrl+K over Settings must keep Switch to: entries"
    );
    assert!(
        over_settings_empty
            .iter()
            .any(|(_, label)| label.starts_with("Reattach: ")),
        "Ctrl+K over Settings must keep Reattach: entries"
    );

    // Editing the query (`wire_palette_edited`) must also keep occluded actions hidden.
    let input = find_by_id(&h.ui, "CommandPalette::input");
    for query in [
        "find",
        "split",
        "detach",
        "broadcast",
        "join",
        "reattach",
        "connect",
    ] {
        input.set_accessible_value(query);
        pump_ticks(1);
        let filtered = snapshot_palette(&h.ui);
        assert_no_occluded(&filtered, &format!("terminal query {query:?}"));
    }
    h.ui.invoke_close_palette();
    h.ui.invoke_close_settings_page();

    // Repeat over a live RDP session to verify RDP-specific actions
    // (`Send Ctrl+Alt+Delete`, etc.) are also suppressed behind Settings.
    h.ui.invoke_quick_connect();
    h.ui.set_qc_kind(1); // RDP
    h.ui.set_qc_host("rdp-palette-guard.example.invalid".into());
    h.ui.set_qc_username("operator".into());
    h.ui.set_qc_secret("synthetic-password".into());
    h.ui.invoke_qc_connect();
    pump_ticks(1);

    dispatch_ctrl_comma(&h.ui);
    assert!(h.ui.get_settings_page_open());
    dispatch_ctrl_k(&h.ui);
    assert!(h.ui.get_palette_open());
    let rdp_over_settings = snapshot_palette(&h.ui);
    assert_no_occluded(&rdp_over_settings, "RDP empty query");
    find_by_id(&h.ui, "CommandPalette::input").set_accessible_value("ctrl");
    pump_ticks(1);
    let rdp_filtered = snapshot_palette(&h.ui);
    assert_no_occluded(&rdp_filtered, "RDP query \"ctrl\"");
}

fn shortcut_pills_fit_four_modifier_chords_without_truncation() {
    let target_chords = [
        "Ctrl+Shift+Alt+Down",
        "Ctrl+Shift+Alt+Right",
        "Ctrl+Shift+Alt+Left",
        "Ctrl+Shift+Alt+Up",
        "Ctrl+Shift+Enter",
    ];
    let cases = [
        (1280.0_f32, 760.0_f32, 252, false, "wide"),
        (520.0_f32, 400.0_f32, 252, false, "narrow"),
        (520.0_f32, 400.0_f32, 252, true, "wide"),
    ];

    // (a) Verify both editable native mode and read-only browser mode across all 5 chords.
    for shortcuts_editable in [true, false] {
        for (win_w, win_h, sidebar_width, sidebar_collapsed, control_suffix) in cases {
            let (h, _repo, _provider) = harness();
            h.ui.window()
                .set_size(slint::LogicalSize::new(win_w, win_h));
            h.ui.set_sidebar_width(sidebar_width);
            h.ui.set_sidebar_collapsed(sidebar_collapsed);
            h.ui.set_shortcuts_editable(shortcuts_editable);
            open_settings(&h);
            pump_ticks(1);

            let scroll = find_by_id(&h.ui, "SettingsPanel::settings-scroll");
            let controls = find_by_id(&h.ui, "SettingsPanel::controls-col");
            let scroll_left = scroll.absolute_position().x;
            let scroll_right = scroll_left + scroll.size().width;
            let controls_left = controls.absolute_position().x;
            let controls_right = controls_left + controls.size().width;

            let search = find_by_id(&h.ui, "SettingsPanel::settings-search-input");
            let badge_id = format!("ShortcutRow::shortcut-key-badge-{control_suffix}");
            let text_id = format!("ShortcutRow::pill-text-{control_suffix}");

            let mut seen = Vec::new();
            for query in ["resize pane", "zoom focused pane"] {
                search.set_accessible_value(query);
                pump_ticks(1);
                let badges: Vec<_> = ElementHandle::find_by_element_id(&h.ui, &badge_id).collect();
                let texts: Vec<_> = ElementHandle::find_by_element_id(&h.ui, &text_id).collect();
                assert_eq!(
                    badges.len(),
                    texts.len(),
                    "badge/text count mismatch for {query:?} (editable={shortcuts_editable}) at {win_w}x{win_h}"
                );
                assert!(
                    !badges.is_empty(),
                    "expected shortcut badges for {query:?} (editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed})"
                );
                for (badge, text_elem) in badges.iter().zip(texts.iter()) {
                    let chord = text_elem
                        .accessible_label()
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    let pos = badge.absolute_position();
                    let w = badge.size().width;
                    let text_w = text_elem.size().width;
                    assert!(
                        pos.x >= scroll_left - 0.5 && pos.x + w <= scroll_right + 0.5,
                        "shortcut badge {chord:?} ({:.2}..{:.2}) overflows Settings viewport ({scroll_left:.2}..{scroll_right:.2}) (editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed})",
                        pos.x,
                        pos.x + w
                    );
                    assert!(
                        pos.x >= controls_left - 0.5 && pos.x + w <= controls_right + 0.5,
                        "shortcut badge {chord:?} ({:.2}..{:.2}) overflows controls-col ({controls_left:.2}..{controls_right:.2}) (editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed})",
                        pos.x,
                        pos.x + w
                    );
                    if target_chords.contains(&chord.as_str()) {
                        seen.push((chord, w, text_w));
                    }
                }
            }
            assert!(
                seen.len() >= 5,
                "expected all 5 target chords (editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed}), got {seen:?}"
            );
            for (chord, badge_w, text_w) in &seen {
                let (min_badge, min_text) = if chord == "Ctrl+Shift+Alt+Right"
                    || chord == "Ctrl+Shift+Alt+Down"
                    || chord == "Ctrl+Shift+Alt+Left"
                {
                    (148.0, 132.0)
                } else {
                    (132.0, 120.0)
                };
                assert!(
                    *badge_w >= min_badge,
                    "shortcut badge {chord:?} width {badge_w:.2}px too narrow (need >= {min_badge:.1}px, editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed})"
                );
                assert!(
                    *text_w >= min_text,
                    "shortcut text {chord:?} inner width {text_w:.2}px too narrow (need >= {min_text:.1}px, editable={shortcuts_editable}) at {win_w}x{win_h} (collapsed={sidebar_collapsed})"
                );
            }
        }
    }

    // (b) Modified 20-char 4-modifier chord (Reset + Reset all visible) and
    // (c) recording states ("Press shortcut…" and "Ctrl+Shift+Alt+…") at 520x400
    // with sidebar both open (narrow) and collapsed (wide).
    let resize_right_id = cm_core::ShortcutId::ResizePaneRight.index();
    for (sidebar_collapsed, control_suffix) in [(false, "narrow"), (true, "wide")] {
        let (h, _repo, _provider) = harness();
        h.ui.window()
            .set_size(slint::LogicalSize::new(520.0, 400.0));
        h.ui.set_sidebar_width(252);
        h.ui.set_sidebar_collapsed(sidebar_collapsed);
        h.ui.set_shortcuts_editable(true);

        open_settings(&h);
        pump_ticks(1);

        let search = find_by_id(&h.ui, "SettingsPanel::settings-search-input");
        search.set_accessible_value("resize pane right");
        pump_ticks(1);

        // Clone filtered shortcut_items after search runs and mark ResizePaneRight
        // (20-char chord) as modified so Reset + Reset all remain mounted.
        let model = h.ui.get_shortcut_items();
        let mut items: Vec<_> = (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .collect();
        items[resize_right_id].keys = "Ctrl+Shift+Alt+Right".into();
        items[resize_right_id].is_modified = true;
        items[resize_right_id].visible = true;
        h.ui.set_shortcut_items(std::rc::Rc::new(slint::VecModel::from(items)).into());
        h.ui.set_any_shortcut_modified(true);
        pump_ticks(1);

        let controls = find_by_id(&h.ui, "SettingsPanel::controls-col");
        let controls_left = controls.absolute_position().x;
        let controls_right = controls_left + controls.size().width;

        let badge_id = format!("ShortcutRow::shortcut-key-badge-{control_suffix}");
        let text_id = format!("ShortcutRow::pill-text-{control_suffix}");
        let reset_id = format!("ShortcutRow::shortcut-reset-{control_suffix}");
        let reset_all_id = if control_suffix == "narrow" {
            "SettingsPanel::reset-all-shortcuts-btn-narrow"
        } else {
            "SettingsPanel::reset-all-shortcuts-btn"
        };

        let reset_all = find_by_id(&h.ui, reset_all_id);
        let ra_pos = reset_all.absolute_position();
        assert!(
            ra_pos.x >= controls_left - 0.5
                && ra_pos.x + reset_all.size().width <= controls_right + 0.5,
            "reset-all button ({:.2}..{:.2}) overflows controls-col ({controls_left:.2}..{controls_right:.2}) at 520x400 (collapsed={sidebar_collapsed})",
            ra_pos.x,
            ra_pos.x + reset_all.size().width
        );

        let states: [(i32, &str, &str); 3] = [
            (-1, "", "Ctrl+Shift+Alt+Right"),
            (resize_right_id as i32, "", "Press shortcut\u{2026}"),
            (
                resize_right_id as i32,
                "Ctrl+Shift+Alt+\u{2026}",
                "Ctrl+Shift+Alt+\u{2026}",
            ),
        ];

        for (rec_id, preview, expected_text) in states {
            h.ui.set_recording_shortcut_id(rec_id);
            h.ui.set_shortcut_recording_preview(preview.into());
            pump_ticks(1);

            let badge = find_by_id(&h.ui, &badge_id);
            let text_elem = find_by_id(&h.ui, &text_id);
            let reset_btn = find_by_id(&h.ui, &reset_id);
            let row = find_by_id(&h.ui, "SettingsPanel::settings-resize-pane-right-shortcut");

            let row_left = row.absolute_position().x;
            let row_right = row_left + row.size().width;
            let badge_left = badge.absolute_position().x;
            let badge_right = badge_left + badge.size().width;
            let reset_left = reset_btn.absolute_position().x;
            let reset_right = reset_left + reset_btn.size().width;
            let text_w = text_elem.size().width;

            assert_eq!(
                text_elem.accessible_label().as_deref(),
                Some(expected_text),
                "unexpected pill text for rec_id={rec_id} preview={preview:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
            assert!(
                badge_left >= controls_left - 0.5 && badge_right <= controls_right + 0.5,
                "modified badge ({badge_left:.2}..{badge_right:.2}) overflows controls-col ({controls_left:.2}..{controls_right:.2}) for {expected_text:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
            assert!(
                reset_left >= row_left - 0.5 && reset_right <= row_right + 0.5,
                "reset button ({reset_left:.2}..{reset_right:.2}) overflows ShortcutRow ({row_left:.2}..{row_right:.2}) for {expected_text:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
            assert!(
                reset_left >= controls_left - 0.5 && reset_right <= controls_right + 0.5,
                "reset button ({reset_left:.2}..{reset_right:.2}) overflows controls-col ({controls_left:.2}..{controls_right:.2}) for {expected_text:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
            assert!(
                reset_left >= badge_right - 0.5,
                "reset button left {reset_left:.2} overlaps badge right {badge_right:.2} for {expected_text:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
            let min_inner = if control_suffix == "narrow" {
                133.0
            } else {
                144.0
            };
            assert!(
                text_w >= min_inner,
                "inner text width {text_w:.2}px too narrow (need >= {min_inner:.1}px) for {expected_text:?} at 520x400 (collapsed={sidebar_collapsed})"
            );
        }

        h.ui.set_recording_shortcut_id(-1);
        h.ui.set_shortcut_recording_preview("".into());
    }
}
