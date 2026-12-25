//! Accessibility and element-identity contract audit.
//!
//! This test IS the maintenance rule from
//! The audit checks the accessibility contract:
//! any new interactive element or dialog must ship with an id + role + label
//! in the same change, or this test fails, naming exactly which element is
//! missing what.
//!
//! Requires the `ui-introspection` feature (compiles `ui/app.slint` with
//! Slint compiler debug info — see `build.rs`); without it, every
//! `ElementHandle` query below returns nothing
//! (`i_slint_backend_testing::search_api::warn_missing_debug_info`).
//!
//! Run with: `cargo test -p cm-ui --features ui-introspection`

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

use std::collections::HashSet;
use std::ops::ControlFlow;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};

/// Roles that must carry a non-empty `accessible-label`.
///
/// This is a superset of "interactive" in the strict widget sense: it also
/// includes `Groupbox`, because the contract's dialog convention (no Slint
/// 1.17 `dialog` role) is `accessible-role: groupbox` + `accessible-label:
/// "<Title> dialog"` — a dialog root is exactly the "... or dialog" half of
/// the maintenance rule ("any new interactive element or dialog").
///
/// Deliberately excluded (containers/landmarks/auto-labeled builtins that do
/// NOT need a label of their own — the audit would be noise otherwise):
/// `None`, `List`, `TabList`, `TabPanel`, `Table`, `Tree`, `Image`,
/// `ProgressIndicator`, `RadioGroup`, and the landmark roles (`Region`,
/// `Main`, `Navigation`, `Banner`, `Complementary`, `ContentInfo`, `Form`,
/// `Search`). `Text`/`TextInput` are excluded too: Slint's own compiler
/// auto-binds their role+label/value (`lower_accessibility.rs`), so an
/// unlabeled bare `Text` can't actually happen — and requiring it here would
/// flag every decorative caption in the app.
fn roles_requiring_label() -> HashSet<AccessibleRole> {
    [
        AccessibleRole::Button,
        AccessibleRole::Checkbox,
        AccessibleRole::Combobox,
        AccessibleRole::Slider,
        AccessibleRole::Spinbox,
        AccessibleRole::Switch,
        AccessibleRole::RadioButton,
        AccessibleRole::Tab,
        AccessibleRole::ListItem,
        AccessibleRole::Groupbox,
    ]
    .into_iter()
    .collect()
}

/// Shared components (`components.slint`) that are always click-driven and
/// MUST carry an `accessible-role` wherever they're used or inherited from.
/// This is rule (b) of the audit: a defensive net against a future component
/// declaring `inherits IconButton`-style reuse of one of these and losing the
/// role binding along the way. Nothing in the current tree actually
/// `inherits` these (they're all used by composition, not inheritance), so
/// this mostly guards against regressions in components.slint itself, caught
/// instead by the type-name check below.
fn known_shared_interactive_types() -> HashSet<&'static str> {
    [
        "IconButton",
        "PrimaryButton",
        "SecondaryButton",
        "ActivityBarButton",
    ]
    .into_iter()
    .collect()
}

/// Genuine, individually-justified exceptions. Every entry needs a comment —
/// this list is deliberately short; anything else the audit finds is a real
/// gap to fix, not a candidate for allowlisting.
fn allowlisted_ids() -> HashSet<&'static str> {
    HashSet::new()
}

#[test]
fn all_interactive_elements_and_dialogs_are_labeled() {
    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();

    let mut violations: Vec<String> = Vec::new();

    app.root_element().visit_descendants(|elem: ElementHandle| {
        let id = elem.id().map(|s| s.to_string());
        let id_str = id.as_deref().unwrap_or("<no id>");

        if allowlist.contains(id_str) {
            return ControlFlow::<()>::Continue(());
        }

        // Rule (a): an interactive role (or dialog groupbox) with no label.
        if let Some(role) = elem.accessible_role()
            && must_label.contains(&role)
        {
            let label_empty = match elem.accessible_label() {
                Some(l) => l.is_empty(),
                None => true,
            };
            if label_empty {
                violations.push(format!(
                    "unlabeled element: id={id_str} role={role:?} type={:?}",
                    elem.type_name().map(|t| t.to_string())
                ));
            }
        }

        // Rule (b): instantiates (or inherits from) a shared interactive
        // component but carries no accessible-role at all.
        let type_name = elem.type_name().map(|t| t.to_string());
        let inherits_shared = type_name
            .as_deref()
            .is_some_and(|t| shared_interactive.contains(t))
            || elem
                .bases()
                .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
        if inherits_shared && elem.accessible_role().is_none() {
            violations.push(format!(
                "shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
            ));
        }

        ControlFlow::Continue(())
    });

    assert!(
        violations.is_empty(),
        "Accessibility audit found {} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn settings_page_overlay_elements_are_labeled_at_standard_and_compact_sizes() {
    use slint::ComponentHandle;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_native_settings_available(true);
    app.set_agent_mode_available(true);
    app.set_settings_page_open(true);

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "Settings page must add zero a11y allowlist entries"
    );

    for (w, h, label) in [
        (1280.0_f32, 760.0_f32, "1280x760"),
        (520.0, 400.0, "520x400"),
    ] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        let mut violations: Vec<String> = Vec::new();
        let mut saw_settings_panel = false;

        app.root_element().visit_descendants(|elem: ElementHandle| {
            if elem.type_name().as_deref() == Some("SettingsPanel") {
                saw_settings_panel = true;
            }
            let id = elem.id().map(|s| s.to_string());
            let id_str = id.as_deref().unwrap_or("<no id>");

            if allowlist.contains(id_str) {
                return ControlFlow::<()>::Continue(());
            }

            if let Some(role) = elem.accessible_role()
                && must_label.contains(&role)
            {
                let label_empty = match elem.accessible_label() {
                    Some(l) => l.is_empty(),
                    None => true,
                };
                if label_empty {
                    violations.push(format!(
                        "[{label}] unlabeled element: id={id_str} role={role:?} type={:?}",
                        elem.type_name().map(|t| t.to_string())
                    ));
                }
            }

            let type_name = elem.type_name().map(|t| t.to_string());
            let inherits_shared = type_name
                .as_deref()
                .is_some_and(|t| shared_interactive.contains(t))
                || elem
                    .bases()
                    .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
            if inherits_shared && elem.accessible_role().is_none() {
                violations.push(format!(
                    "[{label}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                ));
            }

            ControlFlow::Continue(())
        });

        assert!(
            saw_settings_panel,
            "SettingsPanel must be mounted at {label}"
        );
        assert!(
            violations.is_empty(),
            "Settings page a11y audit found {} violation(s) at {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn settings_shortcut_recorder_elements_are_labeled_at_standard_and_compact_sizes() {
    use slint::{ComponentHandle, ModelRc, VecModel};
    use std::rc::Rc;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_native_settings_available(true);
    app.set_agent_mode_available(true);
    app.set_pane_detach_available(true);
    app.set_pane_broadcast_available(true);
    app.set_shortcuts_editable(true);
    app.set_any_shortcut_modified(true);
    app.set_settings_page_open(true);

    let mut keymap = cm_ui::shortcuts::Keymap::default();
    keymap
        .bind(
            cm_ui::shortcuts::ShortcutId::SplitRight,
            cm_ui::shortcuts::KeyChord::new(
                cm_ui::shortcuts::ModifierFlags::CTRL | cm_ui::shortcuts::ModifierFlags::SHIFT,
                cm_ui::shortcuts::KeyToken::R,
            ),
        )
        .unwrap();
    let items = cm_ui::shortcuts::settings_shortcut_items(
        &keymap,
        "split right",
        true,
        true,
        Some((
            cm_ui::shortcuts::ShortcutId::SplitRight,
            "Ctrl+Shift+W is already assigned to 'Close focused pane'",
        )),
    );
    let mask = cm_ui::settings_search::compute_settings_filter_with_keymap(
        "split right",
        true,
        true,
        true,
        true,
        &keymap,
    );
    app.set_settings_search_query("split right".into());
    app.set_settings_filter(mask);
    app.set_shortcut_items(ModelRc::from(Rc::new(VecModel::from(items))));
    app.set_recording_shortcut_id(cm_ui::shortcuts::ShortcutId::SplitRight.index() as i32);

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "Shortcut recorder must add zero a11y allowlist entries"
    );

    for (w, h, label) in [
        (1280.0_f32, 760.0_f32, "1280x760"),
        (520.0, 400.0, "520x400"),
    ] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        let mut violations: Vec<String> = Vec::new();
        let mut saw_shortcut_pill = false;
        let mut saw_reset_all = false;

        app.root_element().visit_descendants(|elem: ElementHandle| {
            let id = elem.id().map(|s| s.to_string());
            let id_str = id.as_deref().unwrap_or("<no id>");
            if elem
                .accessible_label()
                .is_some_and(|l| l.starts_with("Shortcut for Split right:"))
            {
                saw_shortcut_pill = true;
            }
            if id_str.contains("reset-all-shortcuts-btn") {
                saw_reset_all = true;
            }

            if let Some(role) = elem.accessible_role()
                && must_label.contains(&role)
            {
                let label_empty = match elem.accessible_label() {
                    Some(l) => l.is_empty(),
                    None => true,
                };
                if label_empty {
                    violations.push(format!(
                        "[{label}] unlabeled recorder element: id={id_str} role={role:?} type={:?}",
                        elem.type_name().map(|t| t.to_string())
                    ));
                }
            }

            let type_name = elem.type_name().map(|t| t.to_string());
            let inherits_shared = type_name
                .as_deref()
                .is_some_and(|t| shared_interactive.contains(t))
                || elem
                    .bases()
                    .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
            if inherits_shared && elem.accessible_role().is_none() {
                violations.push(format!(
                    "[{label}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                ));
            }

            ControlFlow::<()>::Continue(())
        });

        assert!(
            saw_shortcut_pill,
            "interactive shortcut recorder pill must be mounted at {label}"
        );
        assert!(
            saw_reset_all,
            "Reset all button must be mounted when any-shortcut-modified is true at {label}"
        );
        assert!(
            violations.is_empty(),
            "Shortcut recorder a11y audit found {} violation(s) at {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

/// Password `FormField`s must not leak cleartext through
/// `accessible-value` (or any sibling accessibility sink) to introspection.
///
/// The test sets a
/// sentinel secret into the quick-connect dialog's password field (`qc-secret`,
/// rendered by `qc-password-field := FormField { password: true; text <=>
/// root.secret; }` in `screens/dialogs.slint`) and a *different* sentinel into
/// a non-password field in the same dialog (`qc-host`, rendered by
/// `qc-host-field := FormField { text <=> root.host; }`), then walks the
/// whole element tree.
///
/// `qc-kind` defaults to 0 (SSH) and `qc-auth-method` defaults to 1
/// (Password) in `app.slint`, so `qc-password-field` and `qc-host-field` are
/// both present without opening the quick-connect `Modal` — `Modal` only
/// toggles `visible`, it does not conditionally instantiate its `@children`.
///
/// Two assertions, both load-bearing:
///  1. The secret sentinel never appears in any element's `accessible_value`
///     or `accessible_description`. This is the runtime proof that
///     `components.slint`'s password branch (a raw `TextInput`-based
///     `edit-secure` + accessible-carrier wrapper, NOT std `LineEdit`) never
///     surfaces the cleartext — see the long comment above `FormField`'s
///     password branch for why a direct `accessible-value` override on std
///     `LineEdit` does NOT work (its widget-internal `accessible-value <=>
///     text` two-way alias silently wins over any override attempted from
///     the instantiation site, confirmed empirically while building this
///     test). If the mechanism regressed back to routing the real secret
///     through a std `LineEdit`, this assertion fails with the secret
///     sentinel showing up verbatim.
///  2. The non-password sentinel DOES surface via some element's
///     `accessible_value`. This is the "teeth" check: it proves the
///     carve-out is targeted at password fields only, not a blanket disable
///     of `accessible-value` — a regression that blanked every `FormField`
///     (e.g. `accessible-value: ""` unconditionally) would satisfy assertion
///     1 but fail this one.
#[test]
fn password_fields_never_expose_cleartext_via_accessibility() {
    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");

    const SECRET_SENTINEL: &str = "SENTINEL-SECRET-XYZ";
    const PLAIN_SENTINEL: &str = "SENTINEL-PLAIN-ABC";

    // Open the quick-connect Modal: `visible: open` on `Modal` (dialogs.slint)
    // means invisible/clipped items may be excluded from the accessibility
    // tree by the backend, so open it to get a faithful walk of what a real
    // screen reader would see once the user opens quick-connect.
    app.set_quick_connect_open(true);
    app.set_qc_secret(SECRET_SENTINEL.into());
    app.set_qc_host(PLAIN_SENTINEL.into());

    // The masking-only contract: the real `text`/edit data path must be
    // untouched by the accessibility carve-out. `qc-password-field`'s
    // `text <=> root.secret` (dialogs.slint) still round-trips the actual
    // secret through `FormField.text` into `qc_secret` — only the
    // *accessible* surface is masked, not the model.
    assert_eq!(
        app.get_qc_secret().as_str(),
        SECRET_SENTINEL,
        "Password FormField's text/model path must be unaffected by the \
         accessibility carve-out — masking is accessible-surface-only"
    );

    let mut secret_leaks: Vec<String> = Vec::new();
    let mut plain_surfaced = false;

    app.root_element().visit_descendants(|elem: ElementHandle| {
        let id = elem.id().map(|s| s.to_string());
        let id_str = id.as_deref().unwrap_or("<no id>");

        if let Some(v) = elem.accessible_value()
            && v.contains(SECRET_SENTINEL)
        {
            secret_leaks.push(format!("accessible_value on id={id_str}: {v:?}"));
        }
        if let Some(d) = elem.accessible_description()
            && d.contains(SECRET_SENTINEL)
        {
            secret_leaks.push(format!("accessible_description on id={id_str}: {d:?}"));
        }
        if let Some(v) = elem.accessible_value()
            && v.contains(PLAIN_SENTINEL)
        {
            plain_surfaced = true;
        }

        ControlFlow::<()>::Continue(())
    });

    assert!(
        secret_leaks.is_empty(),
        "Password secret leaked through accessibility introspection:\n{}",
        secret_leaks.join("\n")
    );
    assert!(
        plain_surfaced,
        "Password test has no teeth: the non-password sentinel never surfaced via \
         accessible_value anywhere in the tree, so this test can't distinguish a \
         targeted carve-out from a blanket accessible-value disable"
    );
}

#[test]
fn dialogs_with_native_actions_are_labeled_with_zero_allowlist_entries() {
    use slint::ComponentHandle;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_qc_save_available(true);
    app.set_profile_save_and_connect_available(true);
    app.set_workspace_writable(true);

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "Dialog updates must add zero a11y allowlist entries"
    );

    for (open_qc, open_profile, open_group, w, h, label) in [
        (
            true,
            false,
            false,
            1280.0_f32,
            760.0_f32,
            "quick-connect-wide",
        ),
        (
            true,
            false,
            false,
            520.0_f32,
            400.0_f32,
            "quick-connect-compact",
        ),
        (
            false,
            true,
            false,
            1280.0_f32,
            760.0_f32,
            "profile-editor-wide",
        ),
        (
            false,
            true,
            false,
            520.0_f32,
            400.0_f32,
            "profile-editor-compact",
        ),
        (
            false,
            false,
            true,
            1280.0_f32,
            760.0_f32,
            "group-editor-wide",
        ),
        (
            false,
            false,
            true,
            520.0_f32,
            400.0_f32,
            "group-editor-compact",
        ),
    ] {
        app.set_quick_connect_open(open_qc);
        app.set_profile_editor_open(open_profile);
        app.set_group_editor_open(open_group);
        app.window().set_size(slint::LogicalSize::new(w, h));
        // Ensure repeaters (e.g. ColorSwatchPicker's 9 swatches) instantiate
        // before walking the element tree.
        let _ = app.root_element().size();
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

        let mut violations: Vec<String> = Vec::new();
        let mut saw_color_radios = 0usize;
        app.root_element().visit_descendants(|elem: ElementHandle| {
            let id = elem.id().map(|s| s.to_string());
            let id_str = id.as_deref().unwrap_or("<no id>");
            if allowlist.contains(id_str) {
                return ControlFlow::<()>::Continue(());
            }
            if elem.accessible_role() == Some(AccessibleRole::RadioButton)
                && elem
                    .accessible_label()
                    .is_some_and(|l| l.starts_with("Colour: "))
            {
                saw_color_radios += 1;
            }
            if let Some(role) = elem.accessible_role()
                && must_label.contains(&role)
            {
                let label_empty = elem.accessible_label().is_none_or(|l| l.is_empty());
                if label_empty {
                    violations.push(format!(
                        "[{label}] unlabeled element: id={id_str} role={role:?} type={:?}",
                        elem.type_name().map(|t| t.to_string())
                    ));
                }
            }
            let type_name = elem.type_name().map(|t| t.to_string());
            let inherits_shared = type_name
                .as_deref()
                .is_some_and(|t| shared_interactive.contains(t))
                || elem
                    .bases()
                    .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
            if inherits_shared && elem.accessible_role().is_none() {
                violations.push(format!(
                    "[{label}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                ));
            }
            ControlFlow::Continue(())
        });

        if open_profile || open_group {
            assert!(
                saw_color_radios >= 9,
                "[{label}] open editor must expose 9 colour radio buttons (saw {saw_color_radios})"
            );
        }
        assert!(
            violations.is_empty(),
            "Dialog a11y audit found {} violation(s) in {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn profile_editor_ssh_advanced_expanded_is_labeled_with_zero_allowlist_entries() {
    use slint::ComponentHandle;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_profile_save_and_connect_available(true);
    app.set_workspace_writable(true);
    app.set_profile_editor_open(true);
    app.set_profile_ssh_advanced_expanded(true);
    app.set_profile_ssh_keepalive_error(
        "Keep-alive interval must be 10–3600 seconds, or leave blank to disable.".into(),
    );
    app.set_profile_ssh_startup_command_error(
        "SSH startup command must be a single line without control characters".into(),
    );

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "SSH Advanced ProfileEditor must add zero a11y allowlist entries"
    );

    for (w, h, label) in [
        (
            1280.0_f32,
            760.0_f32,
            "profile-editor-ssh-advanced-1280x760",
        ),
        (520.0, 400.0, "profile-editor-ssh-advanced-520x400"),
    ] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        let _ = app.root_element().size();
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

        let mut violations: Vec<String> = Vec::new();
        let mut saw_advanced_toggle = false;
        let mut saw_keepalive_input = false;
        let mut saw_startup_command_input = false;

        // Audit across the full scroll range of ProfileEditor so every element
        // (including the Advanced toggle and both expanded inputs/errors on a
        // compact 520x400 viewport) is visited and checked with zero violations.
        let scroll =
            ElementHandle::find_by_element_id(&app, "ProfileEditor::profile-fields-scroll").next();
        if let Some(ref s) = scroll {
            for _ in 0..16 {
                s.scroll(0.0, 120.0);
                i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));
            }
        }
        for step in 0..=16 {
            if step > 0
                && let Some(ref s) = scroll
            {
                s.scroll(0.0, -80.0);
                i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));
            }

            app.root_element().visit_descendants(|elem: ElementHandle| {
                let id = elem.id().map(|s| s.to_string());
                let id_str = id.as_deref().unwrap_or("<no id>");
                if allowlist.contains(id_str) {
                    return ControlFlow::<()>::Continue(());
                }

                if id_str == "ProfileEditor::profile-ssh-advanced-toggle"
                    && elem.accessible_role() == Some(AccessibleRole::Button)
                    && elem.accessible_label().as_deref() == Some("Advanced")
                {
                    saw_advanced_toggle = true;
                }
                if elem.accessible_role() == Some(AccessibleRole::TextInput)
                    && elem.accessible_label().as_deref() == Some("Keep-alive interval (seconds)")
                {
                    saw_keepalive_input = true;
                }
                if elem.accessible_role() == Some(AccessibleRole::TextInput)
                    && elem.accessible_label().as_deref() == Some("Startup command")
                {
                    saw_startup_command_input = true;
                }

                if let Some(role) = elem.accessible_role()
                    && must_label.contains(&role)
                {
                    let label_empty = elem.accessible_label().is_none_or(|l| l.is_empty());
                    if label_empty {
                        violations.push(format!(
                            "[{label} step={step}] unlabeled element: id={id_str} role={role:?} type={:?}",
                            elem.type_name().map(|t| t.to_string())
                        ));
                    }
                }

                let type_name = elem.type_name().map(|t| t.to_string());
                let inherits_shared = type_name
                    .as_deref()
                    .is_some_and(|t| shared_interactive.contains(t))
                    || elem
                        .bases()
                        .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
                if inherits_shared && elem.accessible_role().is_none() {
                    violations.push(format!(
                        "[{label} step={step}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                    ));
                }

                ControlFlow::Continue(())
            });
        }

        assert!(
            saw_advanced_toggle,
            "[{label}] must expose labeled Advanced disclosure button"
        );
        assert!(
            saw_keepalive_input,
            "[{label}] must expose labeled Keep-alive interval (seconds) input"
        );
        assert!(
            saw_startup_command_input,
            "[{label}] must expose labeled Startup command input"
        );
        assert!(
            violations.is_empty(),
            "SSH Advanced a11y audit found {} violation(s) in {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn layouts_home_and_dialogs_are_labeled_with_zero_allowlist_entries() {
    use slint::{ComponentHandle, ModelRc, VecModel};
    use std::rc::Rc;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_layouts_available(true);
    app.set_launchpad_open(true);
    app.set_launchpad_saved_layouts(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::SavedLayoutItem {
            name: "Prod Cluster".into(),
            meta: "3 panes".into(),
        },
        cm_ui::SavedLayoutItem {
            name: "Ops Grid".into(),
            meta: "6 panes".into(),
        },
    ]))));

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "Saved layouts UI must add zero a11y allowlist entries"
    );

    for (open_name_dlg, dialog_title, overwrite_pending, open_group_confirm, w, h, label) in [
        (
            false,
            "Save layout",
            false,
            false,
            1280.0_f32,
            760.0_f32,
            "home-layouts-1280x760",
        ),
        (
            false,
            "Save layout",
            false,
            false,
            520.0,
            400.0,
            "home-layouts-520x400",
        ),
        (
            true,
            "Save layout",
            false,
            false,
            1280.0,
            760.0,
            "layout-name-dialog-1280x760",
        ),
        (
            true,
            "Save layout",
            false,
            false,
            520.0,
            400.0,
            "layout-name-dialog-520x400",
        ),
        (
            true,
            "Rename layout",
            false,
            false,
            1280.0,
            760.0,
            "layout-rename-dialog-1280x760",
        ),
        (
            true,
            "Save layout",
            true,
            false,
            1280.0,
            760.0,
            "layout-overwrite-dialog-1280x760",
        ),
        (
            true,
            "Save layout",
            true,
            false,
            520.0,
            400.0,
            "layout-overwrite-dialog-520x400",
        ),
        (
            false,
            "Save layout",
            false,
            true,
            1280.0,
            760.0,
            "group-grid-confirm-1280x760",
        ),
        (
            false,
            "Save layout",
            false,
            true,
            520.0,
            400.0,
            "group-grid-confirm-520x400",
        ),
    ] {
        app.set_layout_name_title(dialog_title.into());
        app.set_layout_name_open(open_name_dlg);
        app.set_layout_name_overwrite_pending(overwrite_pending);
        app.set_layout_name_overwrite_message(if overwrite_pending {
            "Overwrite existing layout 'Prod Cluster'?".into()
        } else {
            "".into()
        });
        app.set_group_grid_confirm_open(open_group_confirm);
        app.set_group_grid_confirm_title("Open 7 connections in 2 tabs?".into());
        app.set_group_grid_confirm_message(
            "\"Prod\" has 7 direct connections. Opening all in split will create 2 tabs.".into(),
        );
        app.window().set_size(slint::LogicalSize::new(w, h));
        let _ = app.root_element().size();
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

        let expected_layout_dialog_label = format!("{dialog_title} dialog");
        let mut violations: Vec<String> = Vec::new();
        let mut saw_saved_layout_btn = false;
        let mut saw_layout_dialog = false;
        let mut saw_group_confirm_dialog = false;

        // Scroll Launchpad across its full range when auditing Home so compact
        // 520x400 viewports also expose and audit the Saved Layouts section.
        let scroll = if !open_name_dlg && !open_group_confirm {
            ElementHandle::find_by_element_id(&app, "Launchpad::launchpad-scroll").next()
        } else {
            None
        };
        if let Some(ref s) = scroll {
            for _ in 0..16 {
                s.scroll(0.0, 120.0);
                i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));
            }
        }
        let steps = if scroll.is_some() { 16 } else { 0 };
        for step in 0..=steps {
            if step > 0
                && let Some(ref s) = scroll
            {
                s.scroll(0.0, -80.0);
                i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));
            }

            app.root_element().visit_descendants(|elem: ElementHandle| {
                let id = elem.id().map(|s| s.to_string());
                let id_str = id.as_deref().unwrap_or("<no id>");
                if allowlist.contains(id_str) {
                    return ControlFlow::<()>::Continue(());
                }

                if elem.accessible_role() == Some(AccessibleRole::Button)
                    && elem
                        .accessible_label()
                        .is_some_and(|l| l.starts_with("Open layout: Prod Cluster"))
                {
                    saw_saved_layout_btn = true;
                }
                if elem.accessible_role() == Some(AccessibleRole::Groupbox)
                    && elem.accessible_label().as_deref()
                        == Some(expected_layout_dialog_label.as_str())
                {
                    saw_layout_dialog = true;
                }
                if elem.accessible_role() == Some(AccessibleRole::Groupbox)
                    && elem.accessible_label().as_deref()
                        == Some("Open group in split confirmation dialog")
                {
                    saw_group_confirm_dialog = true;
                }

                if let Some(role) = elem.accessible_role()
                    && must_label.contains(&role)
                {
                    let label_empty = elem.accessible_label().is_none_or(|l| l.is_empty());
                    if label_empty {
                        violations.push(format!(
                            "[{label} step={step}] unlabeled element: id={id_str} role={role:?} type={:?}",
                            elem.type_name().map(|t| t.to_string())
                        ));
                    }
                }

                let type_name = elem.type_name().map(|t| t.to_string());
                let inherits_shared = type_name
                    .as_deref()
                    .is_some_and(|t| shared_interactive.contains(t))
                    || elem
                        .bases()
                        .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
                if inherits_shared && elem.accessible_role().is_none() {
                    violations.push(format!(
                        "[{label} step={step}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                    ));
                }

                ControlFlow::Continue(())
            });
        }

        if !open_name_dlg && !open_group_confirm {
            assert!(
                saw_saved_layout_btn,
                "[{label}] Home Launchpad must expose labeled saved layout button"
            );
        }
        if open_name_dlg {
            assert!(
                saw_layout_dialog,
                "[{label}] LayoutNameDialog must expose labeled groupbox ({expected_layout_dialog_label:?})"
            );
        }
        if open_group_confirm {
            assert!(
                saw_group_confirm_dialog,
                "[{label}] GroupGridConfirmDialog must expose labeled groupbox"
            );
        }
        assert!(
            violations.is_empty(),
            "Layouts a11y audit found {} violation(s) in {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn command_palette_inline_controls_are_labeled_with_zero_allowlist_entries() {
    use slint::{ComponentHandle, ModelRc, VecModel};
    use std::rc::Rc;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");
    app.set_palette_actions(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::PaletteAction {
            category: "QUICK SETTINGS".into(),
            first_in_group: true,
            label: "UI theme".into(),
            glyph: "\u{F0493}".into(),
            control_kind: 2,
            control_value: "Dark".into(),
            can_decrement: true,
            can_increment: true,
            ..Default::default()
        },
        cm_ui::PaletteAction {
            category: "QUICK SETTINGS".into(),
            first_in_group: false,
            label: "Font size".into(),
            glyph: "\u{F0493}".into(),
            control_kind: 3,
            control_value: "14 pt".into(),
            can_decrement: true,
            can_increment: true,
            ..Default::default()
        },
        cm_ui::PaletteAction {
            category: "QUICK SETTINGS".into(),
            first_in_group: false,
            label: "Always show scrollbar".into(),
            glyph: "\u{F0493}".into(),
            control_kind: 1,
            toggle_checked: true,
            ..Default::default()
        },
    ]))));
    app.set_palette_open(true);

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "CommandPalette inline controls must add zero a11y allowlist entries"
    );

    for (w, h, label) in [
        (1280.0_f32, 760.0_f32, "palette-inline-1280x760"),
        (520.0, 400.0, "palette-inline-520x400"),
    ] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        let _ = app.root_element().size();
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

        let mut violations: Vec<String> = Vec::new();
        let mut saw_switch = false;
        let mut saw_dec_btn = false;
        let mut saw_inc_btn = false;

        app.root_element().visit_descendants(|elem: ElementHandle| {
            let id = elem.id().map(|s| s.to_string());
            let id_str = id.as_deref().unwrap_or("<no id>");
            if allowlist.contains(id_str) {
                return ControlFlow::<()>::Continue(());
            }

            if id_str == "CommandPalette::palette-toggle-pill"
                && elem.accessible_role() == Some(AccessibleRole::Switch)
                && elem.accessible_label().as_deref() == Some("Always show scrollbar")
            {
                saw_switch = true;
            }
            if id_str == "CommandPalette::palette-step-dec"
                && elem.accessible_role() == Some(AccessibleRole::Button)
                && elem.accessible_label().as_deref() == Some("Decrease Font size")
            {
                saw_dec_btn = true;
            }
            if id_str == "CommandPalette::palette-step-inc"
                && elem.accessible_role() == Some(AccessibleRole::Button)
                && elem.accessible_label().as_deref() == Some("Increase Font size")
            {
                saw_inc_btn = true;
            }

            if let Some(role) = elem.accessible_role()
                && must_label.contains(&role)
            {
                let label_empty = elem.accessible_label().is_none_or(|l| l.is_empty());
                if label_empty {
                    violations.push(format!(
                        "[{label}] unlabeled element: id={id_str} role={role:?} type={:?}",
                        elem.type_name().map(|t| t.to_string())
                    ));
                }
            }

            let type_name = elem.type_name().map(|t| t.to_string());
            let inherits_shared = type_name
                .as_deref()
                .is_some_and(|t| shared_interactive.contains(t))
                || elem
                    .bases()
                    .is_some_and(|mut bases| bases.any(|b| shared_interactive.contains(b.as_str())));
            if inherits_shared && elem.accessible_role().is_none() {
                violations.push(format!(
                    "[{label}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                ));
            }

            ControlFlow::Continue(())
        });

        assert!(
            saw_switch,
            "[{label}] must expose labeled Switch for Always show scrollbar"
        );
        assert!(
            saw_dec_btn,
            "[{label}] must expose labeled Decrease Font size button"
        );
        assert!(
            saw_inc_btn,
            "[{label}] must expose labeled Increase Font size button"
        );
        assert!(
            violations.is_empty(),
            "CommandPalette inline controls a11y audit found {} violation(s) in {label}:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn searchable_overlays_are_labeled_with_zero_allowlist_entries() {
    use slint::{ComponentHandle, ModelRc, VecModel};
    use std::rc::Rc;

    i_slint_backend_testing::init_no_event_loop();

    let app = cm_ui::AppWindow::new().expect("AppWindow::new() failed");
    app.show().expect("AppWindow::show() failed");

    let must_label = roles_requiring_label();
    let shared_interactive = known_shared_interactive_types();
    let allowlist = allowlisted_ids();
    assert!(
        allowlist.is_empty(),
        "Searchable overlays must add zero a11y allowlist entries"
    );

    // Populate both overlays directly so we audit the exact rendered rows + search boxes.
    app.set_session_actions_terminal(true);
    app.set_pane_split_available(true);
    app.set_pane_broadcast_available(true);
    app.set_session_actions_entries(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::SessionActionEntry {
            id: 0,
            label: "Copy Selection".into(),
            shortcut: "Ctrl+Shift+C".into(),
            enabled: false,
            divider_before: false,
        },
        cm_ui::SessionActionEntry {
            id: 11,
            label: "Split pane".into(),
            shortcut: "".into(),
            enabled: true,
            divider_before: true,
        },
    ]))));
    app.set_session_actions_has_divider(true);
    app.set_tab_list_entries(ModelRc::from(Rc::new(VecModel::from(vec![
        cm_ui::TabListEntry {
            tab_idx: 0,
            title: "Home".into(),
            is_home: true,
            is_active: true,
            pane_count: 1,
            ..Default::default()
        },
        cm_ui::TabListEntry {
            tab_idx: 4,
            title: "prod-db-01".into(),
            status: "connected".into(),
            pane_count: 2,
            ..Default::default()
        },
    ]))));

    for (open_session, open_tabs, name) in
        [(true, false, "session-actions"), (false, true, "tab-list")]
    {
        app.set_session_actions_open(open_session);
        app.set_tab_list_open(open_tabs);

        for (w, h) in [(1280.0_f32, 760.0_f32), (520.0, 400.0)] {
            let label = format!("{name}-{w:.0}x{h:.0}");
            app.window().set_size(slint::LogicalSize::new(w, h));
            let _ = app.root_element().size();
            i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));

            let mut violations: Vec<String> = Vec::new();
            let mut saw_search_input = false;
            let mut saw_row = false;

            app.root_element().visit_descendants(|elem: ElementHandle| {
                let id = elem.id().map(|s| s.to_string());
                let id_str = id.as_deref().unwrap_or("<no id>");
                if allowlist.contains(id_str) {
                    return ControlFlow::<()>::Continue(());
                }

                if open_session
                    && id_str == "SessionActionsMenu::session-actions-search-input"
                    && elem.accessible_label().as_deref() == Some("Search session actions")
                {
                    saw_search_input = true;
                }
                if open_session
                    && elem.accessible_role() == Some(AccessibleRole::Button)
                    && elem.accessible_label().as_deref() == Some("Split pane")
                {
                    saw_row = true;
                }
                if open_tabs
                    && id_str == "TabListMenu::tab-list-search-input"
                    && elem.accessible_label().as_deref() == Some("Search tabs")
                {
                    saw_search_input = true;
                }
                if open_tabs
                    && id_str == "TabListMenu::tab-list-row"
                    && elem.accessible_role() == Some(AccessibleRole::ListItem)
                    && elem.accessible_label().as_deref() == Some("prod-db-01")
                {
                    saw_row = true;
                }

                if let Some(role) = elem.accessible_role()
                    && must_label.contains(&role)
                {
                    let label_empty = elem.accessible_label().is_none_or(|l| l.is_empty());
                    if label_empty {
                        violations.push(format!(
                            "[{label}] unlabeled element: id={id_str} role={role:?} type={:?}",
                            elem.type_name().map(|t| t.to_string())
                        ));
                    }
                }

                let type_name = elem.type_name().map(|t| t.to_string());
                let inherits_shared = type_name
                    .as_deref()
                    .is_some_and(|t| shared_interactive.contains(t))
                    || elem.bases().is_some_and(|mut bases| {
                        bases.any(|b| shared_interactive.contains(b.as_str()))
                    });
                if inherits_shared && elem.accessible_role().is_none() {
                    violations.push(format!(
                        "[{label}] shared interactive component with no accessible-role: id={id_str} type={type_name:?}"
                    ));
                }

                ControlFlow::Continue(())
            });

            assert!(
                saw_search_input,
                "[{label}] must expose labeled search LineEdit"
            );
            assert!(
                saw_row,
                "[{label}] must expose labeled filtered row (note: check element id)"
            );
            assert!(
                violations.is_empty(),
                "Searchable overlays a11y audit found {} violation(s) in {label}:\n{}",
                violations.len(),
                violations.join("\n")
            );
        }
    }
}
