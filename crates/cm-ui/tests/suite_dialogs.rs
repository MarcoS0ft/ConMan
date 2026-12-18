//! Dialog tests cover quick-connect and profile-editor field manifests per
//! kind, kind-switch port defaults, Save/Cancel persistence, and dialog/button
//! geometry. They cover the "New connection" / "Edit connection" / "Quick
//! connect" journeys, including RDP port and Domain/Resolution fields.
//!
//! Every scenario below actively DRIVES the dialog open and switches its kind
//! before asserting field presence -- `visit_descendants`/`find_by_*` only
//! ever walk the *resting* tree, and per-kind fields are behind real `if`
//! conditions in `.slint` (conditionally instantiated, not just hidden), so a
//! field that isn't the current kind's genuinely does not exist in the tree
//! yet. Checking presence/absence without first switching to that kind would
//! silently pass on the wrong state and prove nothing.
//!
//! One process, one `#[test]`, scenarios run sequentially (each builds its
//! own fresh [`support::harness`] -- a fresh in-memory repo + a fresh
//! `AppWindow` -- so scenarios never see each other's state).

#![cfg(all(feature = "ui-introspection", not(target_arch = "wasm32")))]

mod support;

use i_slint_backend_testing::{ElementHandle, ElementRoot};
use slint::{ComponentHandle, Model};

slint::slint! {
    import { Theme } from "../ui/theme.slint";

    export component ThemeProbe inherits Window {
        in-out property <bool> dark-mode <=> Theme.dark-mode;
        out property <color> overlay: Theme.color-overlay;
        out property <color> card: Theme.color-card;
        out property <color> elevated: Theme.color-elevated;
        out property <color> base: Theme.color-base;
        out property <color> connecting-foreground: Theme.color-connecting-foreground;
        out property <color> error-foreground: Theme.color-error-foreground;
    }
}

use support::{
    agent_mode_fixture, find_by_id, find_by_id_opt, find_descendant_by_label,
    find_descendant_by_label_opt, find_singleton, harness, harness_with_agent_mode,
    harness_with_recording_secrets, nth_by_id, pump_ticks,
};

#[test]
fn dialogs_suite() {
    i_slint_backend_testing::init_integration_test_with_mock_time();

    quick_connect_ssh_default_manifest();
    quick_connect_rdp_manifest_and_kind_switch();
    quick_connect_telnet_manifest_warning_and_port_rules();
    quick_connect_local_manifest();
    quick_connect_host_and_port_never_overlap();
    profile_editor_new_ssh_default_manifest();
    profile_editor_kind_switch_updates_port_and_manifest();
    profile_editor_local_manifest_and_sentence_case_titles();
    profile_editor_host_and_port_layout_at_wide_and_narrow_widths();
    profile_editor_telnet_clears_credentials_and_saves_prompt();
    profile_editor_new_connection_username_is_editable_with_no_credential();
    profile_editor_inline_mode_shows_password_hides_credential_picker();
    profile_editor_credential_mode_selector_has_no_prompt_option();
    profile_editor_reference_mode_with_named_credential_is_read_only();
    profile_editor_save_persists_and_cancel_discards();
    profile_editor_save_and_connect_new_edit_validation_and_gate();
    quick_connect_save_as_connection_gating_secrets_hygiene_and_origin();
    profile_editor_cancel_clears_the_transient_inline_password();
    profile_editor_fields_stay_packed_and_scroll_clear_of_footer();
    semantic_foregrounds_meet_normal_text_contrast();
    dialog_and_button_bounds();
    cred_row_activate_and_a11y_survive_the_content_cell_restructure();
}

// ── Quick-connect (screens/dialogs.slint::QuickConnectForm) ────────────────

/// SSH is the dialog's default kind (`qc-kind: 0`): Host, Port=22, Username
/// present; RDP-only (Domain/Resolution) and Local-only (Program/Args/Cwd)
/// fields absent.
fn quick_connect_ssh_default_manifest() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_quick_connect();
    pump_ticks(1);
    assert!(h.ui.get_quick_connect_open(), "quick-connect did not open");
    assert_eq!(
        h.ui.get_qc_kind(),
        0,
        "quick-connect defaults to SSH (kind 0)"
    );
    let qc = find_singleton(&h.ui, "QuickConnectForm");
    assert_eq!(
        qc.accessible_label().as_deref(),
        Some("Quick connect — SSH dialog")
    );
    find_descendant_by_label(&qc, "Quick connect — SSH");

    find_by_id(&h.ui, "QuickConnectForm::qc-host-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-username-field");
    assert_eq!(h.ui.get_qc_port().as_str(), "22", "SSH default port");
    // Sentence-case labels for SSH fields & section headers.
    find_descendant_by_label(&qc, "Type");
    find_descendant_by_label(&qc, "Host");
    find_descendant_by_label(&qc, "Port");
    find_descendant_by_label(&qc, "Username");
    find_descendant_by_label(&qc, "Auth method");
    find_descendant_by_label(&qc, "Password");
    for legacy in [
        "TYPE",
        "HOST",
        "PORT",
        "USERNAME",
        "AUTH METHOD",
        "PASSWORD",
    ] {
        assert!(
            find_descendant_by_label_opt(&qc, legacy).is_none(),
            "legacy uppercase label {legacy:?} must not appear in QuickConnectForm"
        );
    }
    // Switching SSH auth method to Public key surfaces sentence-case Private key / Passphrase.
    find_descendant_by_label(&qc, "Public key").invoke_accessible_default_action();
    pump_ticks(1);
    find_descendant_by_label(&qc, "Private key");
    find_descendant_by_label(&qc, "Passphrase");
    assert!(find_descendant_by_label_opt(&qc, "PRIVATE KEY").is_none());
    assert!(find_descendant_by_label_opt(&qc, "PASSPHRASE").is_none());

    for absent in [
        "QuickConnectForm::qc-rdp-domain-field",
        "QuickConnectForm::qc-rdp-resolution-field",
        "QuickConnectForm::qc-rdp-password-field",
        "QuickConnectForm::qc-local-program-field",
        "QuickConnectForm::qc-local-args-field",
        "QuickConnectForm::qc-local-cwd-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} must not exist for SSH kind"
        );
    }
}

/// Switching the kind selector to RDP (via the real `SegmentedControl`
/// element, not a raw property poke) must both update the port default
/// (22 -> 3389, the `changed kind` handler in `screens/dialogs.slint`) and
/// swap in the RDP-only fields (Domain, Resolution, password) while removing
/// the SSH-only auth-method fields.
fn quick_connect_rdp_manifest_and_kind_switch() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_quick_connect();
    pump_ticks(1);

    let qc = find_singleton(&h.ui, "QuickConnectForm");
    let rdp_tab = find_descendant_by_label(&qc, "RDP");
    rdp_tab.invoke_accessible_default_action();
    // The `changed kind => {...}` port-default side effect (and the newly
    // (in)stantiated per-kind `if` fields) are only flushed by the property
    // change-tracker / repeater-instantiation pass `mock_elapsed_time` runs
    // (see `i_slint_backend_testing::testing_backend::mock_elapsed_time`) --
    // a bare property/callback write alone does not settle them.
    pump_ticks(1);

    assert_eq!(h.ui.get_qc_kind(), 1, "kind switch to RDP did not take");
    assert_eq!(
        qc.accessible_label().as_deref(),
        Some("Quick connect — RDP dialog")
    );
    find_descendant_by_label(&qc, "Quick connect — RDP");
    assert_eq!(
        h.ui.get_qc_port().as_str(),
        "3389",
        "kind switch to RDP must update the untouched port default (22 -> 3389)"
    );

    find_by_id(&h.ui, "QuickConnectForm::qc-host-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-username-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-rdp-domain-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-rdp-resolution-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-rdp-password-field");
    find_descendant_by_label(&qc, "Host");
    find_descendant_by_label(&qc, "Port");
    find_descendant_by_label(&qc, "Username");
    find_descendant_by_label(&qc, "Domain");
    find_descendant_by_label(&qc, "Resolution");
    find_descendant_by_label(&qc, "Password");
    for legacy in ["DOMAIN", "RESOLUTION", "PASSWORD"] {
        assert!(
            find_descendant_by_label_opt(&qc, legacy).is_none(),
            "legacy uppercase label {legacy:?} must not appear in QuickConnectForm RDP"
        );
    }

    for absent in [
        "QuickConnectForm::qc-secret-field",
        "QuickConnectForm::qc-passphrase-field",
        "QuickConnectForm::qc-password-field",
        "QuickConnectForm::qc-local-program-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} (SSH/Local-only) must not exist for RDP kind"
        );
    }
}

fn quick_connect_telnet_manifest_warning_and_port_rules() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_quick_connect();
    pump_ticks(1);

    let qc = find_singleton(&h.ui, "QuickConnectForm");
    find_descendant_by_label(&qc, "Telnet").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_qc_kind(), 2);
    assert_eq!(
        qc.accessible_label().as_deref(),
        Some("Quick connect — Telnet dialog")
    );
    find_descendant_by_label(&qc, "Quick connect — Telnet");
    assert_eq!(h.ui.get_qc_port().as_str(), "23");
    find_by_id(&h.ui, "QuickConnectForm::qc-host-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-port-field");
    let warning = find_by_id(&h.ui, "QuickConnectForm::qc-telnet-warning");
    assert_eq!(
        warning.accessible_label().as_deref(),
        Some("Telnet is unencrypted. Credentials and session data are sent in clear text.")
    );
    for absent in [
        "QuickConnectForm::qc-username-field",
        "QuickConnectForm::qc-secret-field",
        "QuickConnectForm::qc-passphrase-field",
        "QuickConnectForm::qc-password-field",
        "QuickConnectForm::qc-rdp-domain-field",
        "QuickConnectForm::qc-rdp-resolution-field",
        "QuickConnectForm::qc-rdp-password-field",
        "QuickConnectForm::qc-local-program-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} must not exist for Telnet"
        );
    }

    // A non-default typed port survives protocol switches.
    h.ui.set_qc_port("2323".into());
    find_descendant_by_label(&qc, "SSH").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_qc_port().as_str(), "2323");
    find_descendant_by_label(&qc, "Telnet").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_qc_port().as_str(), "2323");
}

/// Local has no host/port/username/auth at all -- just the program/args/cwd
/// trio.
fn quick_connect_local_manifest() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_quick_connect();
    pump_ticks(1);

    let qc = find_singleton(&h.ui, "QuickConnectForm");
    let local_tab = find_descendant_by_label(&qc, "Local");
    local_tab.invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_qc_kind(), 3);
    assert_eq!(
        qc.accessible_label().as_deref(),
        Some("Quick connect — Local shell dialog")
    );
    find_descendant_by_label(&qc, "Quick connect — Local shell");
    find_by_id(&h.ui, "QuickConnectForm::qc-local-program-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-local-args-field");
    find_by_id(&h.ui, "QuickConnectForm::qc-local-cwd-field");
    find_descendant_by_label(&qc, "Program");
    find_descendant_by_label(&qc, "Arguments");
    find_descendant_by_label(&qc, "Working directory");
    for legacy in ["PROGRAM", "ARGUMENTS", "WORKING DIRECTORY"] {
        assert!(
            find_descendant_by_label_opt(&qc, legacy).is_none(),
            "legacy uppercase label {legacy:?} must not appear in QuickConnectForm Local"
        );
    }

    for absent in [
        "QuickConnectForm::qc-host-field",
        "QuickConnectForm::qc-port-field",
        "QuickConnectForm::qc-username-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} must not exist for Local kind"
        );
    }
}

/// Exercise the real per-protocol form instances and nested inputs in
/// both responsive branches. The narrow case is deliberately below the old
/// fixed 520px dialog plus margins, so merely shrinking the outer window while
/// leaving the form untouched cannot satisfy these assertions.
fn quick_connect_host_and_port_never_overlap() {
    for (window_width, narrow) in [(1600.0, false), (480.0, true)] {
        for (kind, label) in [(0, "SSH"), (1, "RDP"), (2, "Telnet")] {
            let (h, _repo, _provider) = harness();
            h.ui.window()
                .set_size(slint::LogicalSize::new(window_width, 900.0));
            pump_ticks(1);
            h.ui.invoke_quick_connect();
            pump_ticks(1);

            let qc = find_singleton(&h.ui, "QuickConnectForm");
            find_descendant_by_label(&qc, label).invoke_accessible_default_action();
            pump_ticks(1);
            assert_eq!(h.ui.get_qc_kind(), kind);
            assert_within(&qc, &h.ui.root_element(), "QuickConnectForm", "window");
            assert!(
                qc.size().width <= window_width - 48.0 + 0.5,
                "{label} form must preserve 24px side margins at {window_width}px, got {:?}",
                qc.size()
            );
            if narrow {
                let form_left = qc.absolute_position().x;
                let form_right = form_left + qc.size().width;
                assert!(
                    form_left >= 23.5 && form_right <= window_width - 23.5,
                    "{label} narrow form margins are not centered/bounded: left={form_left}, right={form_right}"
                );
            }

            let (host, port, expected_port_width) = if narrow {
                assert!(find_by_id_opt(&h.ui, "QuickConnectForm::qc-host-port-row").is_none());
                find_by_id(&h.ui, "QuickConnectForm::qc-host-port-stack");
                (
                    find_by_id(&h.ui, "QuickConnectForm::qc-host-field-narrow"),
                    find_by_id(&h.ui, "QuickConnectForm::qc-port-field-narrow"),
                    120.0,
                )
            } else {
                assert!(find_by_id_opt(&h.ui, "QuickConnectForm::qc-host-port-stack").is_none());
                find_by_id(&h.ui, "QuickConnectForm::qc-host-port-row");
                (
                    find_by_id(&h.ui, "QuickConnectForm::qc-host-field"),
                    find_by_id(&h.ui, "QuickConnectForm::qc-port-field"),
                    100.0,
                )
            };

            let host_input = find_descendant_by_label(&host, "Host");
            let port_input = find_descendant_by_label(&port, "Port");
            assert_within(&host_input, &host, "Host input", "Host field");
            assert_within(&port_input, &port, "Port input", "Port field");
            assert!(
                (port.size().width - expected_port_width).abs() <= 0.5,
                "{label} Port width changed in narrow={narrow}: {:?}",
                port.size()
            );

            if narrow {
                let host_bottom = host.absolute_position().y + host.size().height;
                assert!(
                    host_bottom <= port.absolute_position().y + 0.5,
                    "{label} narrow Host must stack above Port"
                );
            } else {
                let host_right = host.absolute_position().x + host.size().width;
                assert!(
                    host_right <= port.absolute_position().x + 0.5,
                    "{label} wide Host overlaps Port"
                );
            }
        }
    }
}

// ── Profile editor (screens/profile_editor.slint::ProfileEditor) ───────────

/// A brand-new connection (`new_connection(0)`, the tree panel's "New
/// Connection" action) opens with the SSH default manifest: Host, Port=22,
/// Username present, no Domain/Resolution.
fn profile_editor_new_ssh_default_manifest() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);
    assert!(
        h.ui.get_profile_editor_open(),
        "profile editor did not open"
    );

    let form = h.ui.get_profile_form();
    assert_eq!(form.kind, 0, "new connection defaults to SSH");
    assert_eq!(form.port.as_str(), "22", "SSH default port");

    let editor = find_singleton(&h.ui, "ProfileEditor");
    assert_eq!(
        editor.accessible_label().as_deref(),
        Some("New connection dialog")
    );
    find_descendant_by_label(&editor, "New connection");
    assert!(
        find_descendant_by_label_opt(&editor, "New Connection").is_none(),
        "visible title must use sentence case"
    );
    find_descendant_by_label(&editor, "Name");
    find_descendant_by_label(&editor, "Type");
    find_descendant_by_label(&editor, "Host");
    find_descendant_by_label(&editor, "Port");
    find_descendant_by_label(&editor, "Username");
    find_descendant_by_label(&editor, "Auth method");
    find_descendant_by_label(&editor, "Public key");
    find_descendant_by_label(&editor, "Keyboard interactive");
    find_descendant_by_label(&editor, "Credential");
    assert!(find_descendant_by_label_opt(&editor, "Authentication").is_none());
    assert!(find_descendant_by_label_opt(&editor, "Public Key").is_none());
    assert!(find_descendant_by_label_opt(&editor, "Keyboard Interactive").is_none());

    find_by_id(&h.ui, "ProfileEditor::profile-host-field");
    find_by_id(&h.ui, "ProfileEditor::profile-username-field");
    assert!(find_by_id_opt(&h.ui, "ProfileEditor::profile-rdp-domain-field").is_none());
    assert!(find_by_id_opt(&h.ui, "ProfileEditor::profile-rdp-resolution-field").is_none());
}

/// RDP port-default regression scenario ("RDP port stuck at 22 / missing
/// Domain/Resolution"). Switching the profile
/// editor's kind selector to RDP must update the port default AND surface the
/// Domain/Resolution fields -- exactly the two symptoms of that defect.
///
/// The assertions cover the port update and RDP-only fields directly, so a
/// regression in either branch fails loudly.
fn profile_editor_kind_switch_updates_port_and_manifest() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    let rdp_tab = find_descendant_by_label(&editor, "RDP");
    rdp_tab.invoke_accessible_default_action();
    pump_ticks(1);

    let form = h.ui.get_profile_form();
    assert_eq!(form.kind, 1, "kind switch to RDP did not take");
    assert_eq!(
        form.port.as_str(),
        "3389",
        "kind switch to RDP must update the untouched port default (22 -> 3389)"
    );
    find_by_id(&h.ui, "ProfileEditor::profile-rdp-domain-field");
    find_by_id(&h.ui, "ProfileEditor::profile-rdp-resolution-field");
    find_by_id(&h.ui, "ProfileEditor::profile-host-field");
    find_by_id(&h.ui, "ProfileEditor::profile-username-field");
    find_descendant_by_label(&editor, "Domain");
    find_descendant_by_label(&editor, "Resolution");
}

/// Covers Local kind manifest in ProfileEditor and sentence-case titles for
/// both "New connection" and "Edit connection".
fn profile_editor_local_manifest_and_sentence_case_titles() {
    let (h, repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    find_descendant_by_label(&editor, "New connection");
    find_descendant_by_label(&editor, "Local").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(h.ui.get_profile_form().kind, 3);
    for absent in [
        "ProfileEditor::profile-host-port-row",
        "ProfileEditor::profile-host-port-stack",
        "ProfileEditor::profile-host-field",
        "ProfileEditor::profile-port-field",
        "ProfileEditor::profile-username-field",
        "ProfileEditor::profile-rdp-domain-field",
        "ProfileEditor::profile-rdp-resolution-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} must not exist for Local kind in ProfileEditor"
        );
    }

    // Save and reopen as Edit connection to assert sentence-case edit title.
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Local Shell".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);

    let saved = repo.list_connections().expect("list_connections");
    let conn_id = saved
        .iter()
        .find(|c| c.name == "Local Shell")
        .expect("saved Local connection")
        .id
        .get();
    h.ui.invoke_edit_conn(conn_id.to_string().into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    assert_eq!(
        editor.accessible_label().as_deref(),
        Some("Edit connection dialog")
    );
    find_descendant_by_label(&editor, "Edit connection");
    assert!(
        find_descendant_by_label_opt(&editor, "Edit Connection").is_none(),
        "visible edit title must use sentence case"
    );
}

/// Host/Port responsive layout parity with QuickConnectForm: side-by-side on
/// one row at dialog width >= 440px (Host stretches, Port fixed 100px) and
/// stacked vertically below 440px (Host above Port, Port fixed 120px) with
/// zero horizontal overflow or clipping at either width.
fn profile_editor_host_and_port_layout_at_wide_and_narrow_widths() {
    for (window_width, narrow) in [(1600.0, false), (480.0, true)] {
        for (kind, label) in [(0, "SSH"), (1, "RDP"), (2, "Telnet")] {
            let (h, _repo, _provider) = harness();
            h.ui.window()
                .set_size(slint::LogicalSize::new(window_width, 900.0));
            pump_ticks(1);
            h.ui.invoke_new_connection("".into());
            pump_ticks(1);

            let editor = find_singleton(&h.ui, "ProfileEditor");
            find_descendant_by_label(&editor, label).invoke_accessible_default_action();
            pump_ticks(1);
            assert_eq!(h.ui.get_profile_form().kind, kind);

            assert_within(&editor, &h.ui.root_element(), "ProfileEditor", "window");
            assert!(
                editor.size().width <= window_width - 48.0 + 0.5,
                "{label} ProfileEditor must preserve 24px side margins at {window_width}px, got {:?}",
                editor.size()
            );

            let (host, port, expected_port_width) = if narrow {
                assert!(
                    find_by_id_opt(&h.ui, "ProfileEditor::profile-host-port-row").is_none(),
                    "{label} narrow ProfileEditor must not use horizontal Host/Port row"
                );
                find_by_id(&h.ui, "ProfileEditor::profile-host-port-stack");
                (
                    find_by_id(&h.ui, "ProfileEditor::profile-host-field-narrow"),
                    find_by_id(&h.ui, "ProfileEditor::profile-port-field-narrow"),
                    120.0,
                )
            } else {
                assert!(
                    find_by_id_opt(&h.ui, "ProfileEditor::profile-host-port-stack").is_none(),
                    "{label} wide ProfileEditor must not use vertical Host/Port stack"
                );
                find_by_id(&h.ui, "ProfileEditor::profile-host-port-row");
                (
                    find_by_id(&h.ui, "ProfileEditor::profile-host-field"),
                    find_by_id(&h.ui, "ProfileEditor::profile-port-field"),
                    100.0,
                )
            };

            let host_input = find_descendant_by_label(&host, "Host");
            let port_input = find_descendant_by_label(&port, "Port");
            assert_within(&host, &editor, "Host field", "ProfileEditor");
            assert_within(&port, &editor, "Port field", "ProfileEditor");
            assert_within(&host_input, &host, "Host input", "Host field");
            assert_within(&port_input, &port, "Port input", "Port field");
            assert!(
                (port.size().width - expected_port_width).abs() <= 0.5,
                "{label} ProfileEditor Port width changed in narrow={narrow}: {:?}",
                port.size()
            );

            if narrow {
                let host_bottom = host.absolute_position().y + host.size().height;
                assert!(
                    host_bottom <= port.absolute_position().y + 0.5,
                    "{label} narrow ProfileEditor Host must stack above Port"
                );
            } else {
                let host_right = host.absolute_position().x + host.size().width;
                assert!(
                    host_right <= port.absolute_position().x + 0.5,
                    "{label} wide ProfileEditor Host must sit left of Port without overlap"
                );
                assert!(
                    (host.absolute_position().y - port.absolute_position().y).abs() <= 1.0,
                    "{label} wide ProfileEditor Host and Port must share one row"
                );
            }

            // Footer buttons must all fit inside the dialog without overflow at both widths.
            for (btn_name, btn_id) in [
                ("Cancel", "ProfileEditor::profile-cancel-btn"),
                ("Save", "ProfileEditor::profile-save-btn"),
                (
                    "Save and connect",
                    "ProfileEditor::profile-save-and-connect-btn",
                ),
            ] {
                let btn = find_by_id(&h.ui, btn_id);
                assert_within(&btn, &editor, btn_name, "ProfileEditor");
            }
        }
    }
}

fn profile_editor_telnet_clears_credentials_and_saves_prompt() {
    let (h, repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    // Seed stale SSH credential form state, then drive the real kind selector.
    let mut form = h.ui.get_profile_form();
    form.name = "Lab Telnet".into();
    form.host = "lab-switch".into();
    form.selected_cred_idx = 7;
    form.effective_cred_name = "stale credential".into();
    form.effective_cred_username = "stale-user".into();
    form.effective_inherited = true;
    form.cred_mode = 1;
    form.inline_password = "stale-secret".into();
    form.inline_has_secret = true;
    h.ui.set_profile_form(form);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    find_descendant_by_label(&editor, "Telnet").invoke_accessible_default_action();
    pump_ticks(1);

    let form = h.ui.get_profile_form();
    assert_eq!(form.kind, 2);
    assert_eq!(form.port.as_str(), "23");
    assert_eq!(form.cred_mode, 2, "Telnet must force Prompt");
    assert_eq!(form.selected_cred_idx, 0);
    assert_eq!(form.effective_cred_name.as_str(), "");
    assert_eq!(form.effective_cred_username.as_str(), "");
    assert!(!form.effective_inherited);
    assert_eq!(form.inline_password.as_str(), "");
    assert!(!form.inline_has_secret);
    assert_eq!(form.username.as_str(), "");

    find_by_id(&h.ui, "ProfileEditor::profile-host-field");
    find_by_id(&h.ui, "ProfileEditor::profile-port-field");
    let warning = find_by_id(&h.ui, "ProfileEditor::profile-telnet-warning");
    assert_eq!(
        warning.accessible_label().as_deref(),
        Some("Telnet is unencrypted. Credentials and session data are sent in clear text.")
    );
    for absent in [
        "ProfileEditor::profile-username-field",
        "ProfileEditor::profile-username-readonly-field",
        "ProfileEditor::profile-cred-combo",
        "ProfileEditor::profile-inline-password-field",
        "ProfileEditor::profile-rdp-domain-field",
        "ProfileEditor::profile-rdp-resolution-field",
    ] {
        assert!(
            find_by_id_opt(&h.ui, absent).is_none(),
            "{absent} must not exist for Telnet"
        );
    }

    // Leaving Telnet starts from SSH's normal credential/default-port state.
    find_descendant_by_label(&editor, "SSH").invoke_accessible_default_action();
    pump_ticks(1);
    let away = h.ui.get_profile_form();
    assert_eq!(away.port.as_str(), "22");
    assert_eq!(away.cred_mode, 0);
    assert_eq!(away.selected_cred_idx, 0);

    // Return to Telnet, prove a typed non-default port is preserved, and save.
    h.ui.set_profile_form({
        let mut f = h.ui.get_profile_form();
        f.port = "2323".into();
        f
    });
    find_descendant_by_label(&editor, "Telnet").invoke_accessible_default_action();
    pump_ticks(1);
    assert_eq!(h.ui.get_profile_form().port.as_str(), "2323");
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    let saved = repo.list_connections().expect("list_connections");
    let conn = saved
        .iter()
        .find(|c| c.name == "Lab Telnet")
        .expect("saved Telnet profile");
    assert!(matches!(conn.kind, cm_core::ConnectionKind::Telnet));
    assert!(matches!(
        conn.credential_source,
        Some(cm_core::CredentialSource::Prompt)
    ));
    match &conn.settings {
        cm_core::ConnectionSettings::Telnet(s) => {
            assert_eq!(s.host, "lab-switch");
            assert_eq!(s.port, 2323);
        }
        other => panic!("expected Telnet settings, got {other:?}"),
    }
}

/// A brand-new connection has no credential
/// assigned at all (`cred-mode` defaults to Reference/index-0-"Inherit",
/// `effective-cred-username` empty) -- the ordinary EDITABLE username field
/// must be present (it's the actual fallback that gets used), and the
/// read-only variant must not exist at all yet (behind a real `if`, not just
/// hidden).
fn profile_editor_new_connection_username_is_editable_with_no_credential() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let form = h.ui.get_profile_form();
    assert_eq!(form.cred_mode, 0, "new connection defaults to Reference");
    assert_eq!(
        form.effective_cred_username.as_str(),
        "",
        "no credential assigned yet"
    );
    find_by_id(&h.ui, "ProfileEditor::profile-username-field");
    assert!(find_by_id_opt(&h.ui, "ProfileEditor::profile-username-readonly-field").is_none());
}

/// Switching the mode selector to Inline swaps the credential picker for the
/// Inline password field; the ordinary editable username field stays (Inline
/// mode's own typed username is what's actually used).
fn profile_editor_inline_mode_shows_password_hides_credential_picker() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    find_descendant_by_label(&editor, "Inline").invoke_accessible_default_action();
    pump_ticks(1);

    let form = h.ui.get_profile_form();
    assert_eq!(form.cred_mode, 1, "mode switch to Inline did not take");
    find_by_id(&h.ui, "ProfileEditor::profile-username-field");
    find_by_id(&h.ui, "ProfileEditor::profile-inline-password-field");
    assert!(
        find_by_id_opt(&h.ui, "ProfileEditor::profile-cred-combo").is_none(),
        "Inline mode must hide the Reference-mode credential picker"
    );
}

/// "Prompt" must NOT be a selectable mode yet -- there
/// is no connect-time password-prompt UX to route into, so a Prompt
/// connection would surface a confusing "no credential assigned" error.
/// `CredentialSource::Prompt` stays in the model (harmless, unreachable);
/// this asserts the mode selector itself only ever offers Reference/Inline,
/// guarding against it being accidentally re-exposed.
fn profile_editor_credential_mode_selector_has_no_prompt_option() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    // Reference/Inline still exist and are switchable (exercised end to end
    // by the other mode-selector tests above); here just confirm Prompt
    // specifically does NOT exist in the tree at all -- not merely hidden.
    find_descendant_by_label(&editor, "Reference");
    find_descendant_by_label(&editor, "Inline");
    assert!(
        find_descendant_by_label_opt(&editor, "Prompt").is_none(),
        "Prompt must not be a selectable mode yet (no connect-time prompt UX exists)"
    );
}

/// A connection whose Reference credential HAS its own username
/// shows that username read-only (greyed) instead of the ordinary editable
/// field -- the credential's username is what's actually used
/// (`resolve_connection_auth`'s precedence), so editing the connection's own
/// field here would be misleading.
fn profile_editor_reference_mode_with_named_credential_is_read_only() {
    let (h, repo, _provider) = harness();

    // Create a credential with its own username via the real Keys-panel save
    // path (mirrors how a user would actually do this).
    h.ui.invoke_new_cred("".into());
    pump_ticks(1);
    {
        let mut cred_form = h.ui.get_cred_form();
        cred_form.name = "Ops Admin".into();
        cred_form.username = "opsadmin".into();
        h.ui.set_cred_form(cred_form);
    }
    h.ui.invoke_cred_save();
    pump_ticks(1);

    // New connection, assign that credential (index 1 -- the only one, index
    // 0 is "Inherit"), save it.
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Ops Box".into();
        form.host = "10.0.0.9".into();
        form.selected_cred_idx = 1;
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();
    pump_ticks(1);

    // Re-open it for edit: `wire_edit_conn` computes `effective-cred-username`
    // fresh from the reloaded connection (it isn't recomputed reactively as
    // the dropdown itself changes -- pre-existing behavior, unrelated to this
    // phase).
    let saved = repo.list_connections().expect("list_connections");
    let conn_id = saved
        .iter()
        .find(|c| c.name == "Ops Box")
        .expect("connection was saved")
        .id
        .get();
    h.ui.invoke_edit_conn(conn_id.to_string().into());
    pump_ticks(1);

    let form = h.ui.get_profile_form();
    assert_eq!(form.cred_mode, 0, "Reference mode (Object credential)");
    assert_eq!(form.effective_cred_username.as_str(), "opsadmin");
    find_by_id(&h.ui, "ProfileEditor::profile-username-readonly-field");
    assert!(
        find_by_id_opt(&h.ui, "ProfileEditor::profile-username-field").is_none(),
        "the editable username field must not exist while the read-only one does"
    );
}

/// Save persists the typed fields to the repo and closes the dialog; a
/// second connection, edited and then Cancelled, must never reach the repo.
fn profile_editor_save_persists_and_cancel_discards() {
    let (h, repo, _provider) = harness();

    // -- Save persists --------------------------------------------------
    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Test Save".into();
        form.host = "10.1.2.3".into();
        form.username = "ops".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-save-btn").invoke_accessible_default_action();

    assert!(
        !h.ui.get_profile_editor_open(),
        "Save must close the profile editor"
    );
    let saved = repo.list_connections().expect("list_connections");
    assert_eq!(saved.len(), 1, "Save must persist exactly one connection");
    assert_eq!(saved[0].name, "Test Save");

    // -- Cancel discards --------------------------------------------------
    h.ui.invoke_new_connection("".into());
    {
        let mut form = h.ui.get_profile_form();
        form.name = "Should Not Persist".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-cancel-btn").invoke_accessible_default_action();

    assert!(
        !h.ui.get_profile_editor_open(),
        "Cancel must close the profile editor"
    );
    let after_cancel = repo.list_connections().expect("list_connections");
    assert_eq!(
        after_cancel.len(),
        1,
        "Cancel must not persist a second connection"
    );
    assert!(after_cancel.iter().all(|c| c.name != "Should Not Persist"));
}

/// ProfileEditor "Save and connect":
/// - New connection: saves to repo, closes modal, dispatches `launch_saved_connection`
///   for the newly assigned `ConnectionId` (sets tab origin & recents).
/// - Existing connection (Edit): both "Save" and "Save and connect" are offered;
///   saving & connecting persists updates and launches the updated connection.
/// - Validation failure (Telnet with empty host): stays open showing the error,
///   persists nothing, and does not launch.
/// - Respects the `agent-mode` execute-scope gate.
/// - Respects the dual-consumer `profile-save-and-connect-available` gate (WASM safety).
fn profile_editor_save_and_connect_new_edit_validation_and_gate() {
    // 1. New connection + validation failure + Edit connection + WASM gate.
    {
        let (h, repo, provider) = harness();
        h.ui.invoke_new_connection("".into());
        pump_ticks(1);

        // Both Save and Save and connect are present on New connection.
        let save_btn = find_by_id(&h.ui, "ProfileEditor::profile-save-btn");
        let save_connect_btn = find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn");
        assert_eq!(save_btn.accessible_label().as_deref(), Some("Save"));
        assert_eq!(
            save_connect_btn.accessible_label().as_deref(),
            Some("Save and connect")
        );

        // Validation failure: Telnet with empty host stays open and does not connect.
        let editor = find_singleton(&h.ui, "ProfileEditor");
        find_descendant_by_label(&editor, "Telnet").invoke_accessible_default_action();
        pump_ticks(1);
        {
            let mut form = h.ui.get_profile_form();
            form.name = "Broken Telnet".into();
            form.host = "".into();
            h.ui.set_profile_form(form);
        }
        find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn")
            .invoke_accessible_default_action();
        pump_ticks(1);
        assert!(
            h.ui.get_profile_editor_open(),
            "validation failure must keep ProfileEditor open"
        );
        assert!(
            !h.ui.get_profile_save_error().is_empty(),
            "validation failure must surface profile-save-error"
        );
        assert!(
            repo.list_connections()
                .expect("list_connections")
                .is_empty(),
            "validation failure must not persist"
        );
        assert_eq!(
            provider.telnet_connect_count(),
            0,
            "validation failure must not dispatch a connect"
        );

        // Now provide a valid host and click Save and connect on New connection.
        {
            let mut form = h.ui.get_profile_form();
            form.name = "Core Switch".into();
            form.host = "switch-01.lab".into();
            form.port = "2323".into();
            h.ui.set_profile_form(form);
        }
        find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn")
            .invoke_accessible_default_action();
        pump_ticks(1);

        assert!(
            !h.ui.get_profile_editor_open(),
            "Save and connect must close ProfileEditor on success"
        );
        assert_eq!(
            provider.telnet_connect_count(),
            1,
            "Save and connect must dispatch launch_saved_connection"
        );
        let saved = repo.list_connections().expect("list_connections");
        assert_eq!(saved.len(), 1);
        let saved_id = saved[0].id;
        assert_eq!(saved[0].name, "Core Switch");

        // Verify the newly opened tab carries origin_connection_id == Some(saved_id)
        // and was recorded in recents.
        let active_tab = h.ui.get_active_tab() as usize;
        let tab_item = h.ui.get_tabs().row_data(active_tab).expect("active tab");
        assert!(tab_item.can_duplicate, "launched tab must be duplicable");
        assert_eq!(tab_item.title.as_str(), "Core Switch");
        let recents = repo.list_recents(10).expect("list_recents");
        assert!(
            recents.iter().any(|(id, _)| *id == saved_id),
            "Save and connect must record the saved connection in recents"
        );

        // Edit connection: both Save and Save and connect are offered; editing +
        // Save and connect updates the record and launches again.
        h.ui.invoke_edit_conn(saved_id.get().to_string().into());
        pump_ticks(1);
        find_by_id(&h.ui, "ProfileEditor::profile-save-btn");
        find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn");
        {
            let mut form = h.ui.get_profile_form();
            form.name = "Core Switch Updated".into();
            form.host = "switch-02.lab".into();
            h.ui.set_profile_form(form);
        }
        find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn")
            .invoke_accessible_default_action();
        pump_ticks(1);

        assert!(!h.ui.get_profile_editor_open());
        assert_eq!(
            provider.telnet_connect_count(),
            2,
            "Edit + Save and connect must dispatch a second launch"
        );
        let updated = repo.list_connections().expect("list_connections");
        assert_eq!(updated.len(), 1, "edit must update in place");
        assert_eq!(updated[0].id, saved_id);
        assert_eq!(updated[0].name, "Core Switch Updated");

        // Dual-consumer WASM gate: disabling save-and-connect hides the button.
        h.ui.set_profile_save_and_connect_available(false);
        h.ui.invoke_new_connection("".into());
        pump_ticks(1);
        find_by_id(&h.ui, "ProfileEditor::profile-save-btn");
        assert!(
            find_by_id_opt(&h.ui, "ProfileEditor::profile-save-and-connect-btn").is_none(),
            "Save and connect must be hidden when save-and-connect-available is false"
        );
    }

    // 2. Agent-mode execute-scope gate: active MCP interaction without execute scope
    //    must block the launch dispatched by Save and connect.
    {
        let agent = agent_mode_fixture(1, true, true, false);
        let (h, repo, provider) = harness_with_agent_mode(true, Some(agent));
        h.ui.invoke_new_connection("".into());
        pump_ticks(1);

        let editor = find_singleton(&h.ui, "ProfileEditor");
        find_descendant_by_label(&editor, "Telnet").invoke_accessible_default_action();
        pump_ticks(1);
        {
            let mut form = h.ui.get_profile_form();
            form.name = "Gated Telnet".into();
            form.host = "gated.lab".into();
            h.ui.set_profile_form(form);
        }
        find_by_id(&h.ui, "ProfileEditor::profile-save-and-connect-btn")
            .invoke_accessible_default_action();
        pump_ticks(1);

        assert!(
            !h.ui.get_profile_editor_open(),
            "Save succeeds under write scope; execute gate blocks the launch"
        );
        assert_eq!(
            repo.list_connections().expect("list_connections").len(),
            1,
            "connection must still be saved"
        );
        assert_eq!(
            provider.telnet_connect_count(),
            0,
            "execute-scope gate must prevent actual transport connect"
        );
        assert!(
            h.ui.get_error_reason()
                .as_str()
                .contains("execute scope not granted"),
            "failed tab must surface the execute-scope gate reason, got {:?}",
            h.ui.get_error_reason()
        );
    }
}

/// QuickConnectForm "Save as connection":
/// - Hidden when `!workspace-writable` or `!qc-save-available`.
/// - Helper text reads "Saves host, port and user — not the password."
/// - Does NOT save when validation fails.
/// - Saves to root group with `CredentialSource::Prompt` and ZERO writes to
///   `CredentialStore` / ZERO secret material in the persisted record.
/// - Associates the new tab with `origin_connection_id == Some(saved_id)` and
///   records recents so Duplicate / split-same / Launchpad recents work.
/// - Resets unchecked every time Quick Connect opens.
fn quick_connect_save_as_connection_gating_secrets_hygiene_and_origin() {
    let (h, repo, provider, secrets) = harness_with_recording_secrets();

    // 1. Gating: hidden when !workspace-writable or !qc-save-available.
    h.ui.invoke_quick_connect();
    pump_ticks(1);
    assert!(
        !h.ui.get_qc_save_as_connection(),
        "Save as connection starts unchecked"
    );
    let check = find_by_id(&h.ui, "QuickConnectForm::qc-save-as-connection-check");
    assert_eq!(
        check.accessible_label().as_deref(),
        Some("Save as connection")
    );
    let helper = find_by_id(&h.ui, "QuickConnectForm::qc-save-helper");
    assert_eq!(
        helper.accessible_label().as_deref(),
        Some("Saves host, port and user — not the password.")
    );

    h.ui.set_workspace_writable(false);
    pump_ticks(1);
    assert!(
        find_by_id_opt(&h.ui, "QuickConnectForm::qc-save-as-connection-check").is_none(),
        "Save as connection must hide when !workspace-writable"
    );
    h.ui.set_workspace_writable(true);
    h.ui.set_qc_save_available(false);
    pump_ticks(1);
    assert!(
        find_by_id_opt(&h.ui, "QuickConnectForm::qc-save-as-connection-check").is_none(),
        "Save as connection must hide when !qc-save-available"
    );
    h.ui.set_qc_save_available(true);
    pump_ticks(1);
    find_by_id(&h.ui, "QuickConnectForm::qc-save-as-connection-check");

    // 2. Validation failure (empty host) must NOT save anything even when checked.
    h.ui.set_qc_host("".into());
    h.ui.set_qc_username("ops".into());
    h.ui.set_qc_save_as_connection(true);
    find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn").invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        h.ui.get_quick_connect_open(),
        "invalid Quick Connect submit must keep dialog open"
    );
    assert!(
        repo.list_connections()
            .expect("list_connections")
            .is_empty(),
        "invalid submit must not save a connection"
    );
    assert_eq!(secrets.store_calls(), 0);

    // 3. SSH password submit with "Save as connection" checked.
    const SSH_SECRET: &str = "SUPER-SECRET-SSH-PW-98765";
    h.ui.set_qc_kind(0);
    h.ui.set_qc_auth_method(1); // Password
    h.ui.set_qc_host("web-prod-01.lab".into());
    h.ui.set_qc_port("2222".into());
    h.ui.set_qc_username("ops".into());
    h.ui.set_qc_secret(SSH_SECRET.into());
    h.ui.set_qc_save_as_connection(true);
    find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert!(!h.ui.get_quick_connect_open());
    assert_eq!(h.ui.get_qc_secret().as_str(), "");
    assert_eq!(provider.ssh_connect_count(), 1);
    assert_eq!(
        secrets.store_calls(),
        0,
        "Quick Connect Save as connection MUST NEVER write to CredentialStore"
    );
    assert_eq!(secrets.delete_calls(), 0);

    let saved = repo.list_connections().expect("list_connections");
    assert_eq!(saved.len(), 1);
    let ssh_conn = &saved[0];
    assert_eq!(ssh_conn.group_id, None, "must save into root group");
    assert_eq!(ssh_conn.name, "ops@web-prod-01.lab");
    assert_eq!(ssh_conn.kind, cm_core::ConnectionKind::Ssh);
    assert_eq!(
        ssh_conn.credential_source,
        Some(cm_core::CredentialSource::Prompt),
        "must persist prompt-style credential source with no stored secret"
    );
    match &ssh_conn.settings {
        cm_core::ConnectionSettings::Ssh(s) => {
            assert_eq!(s.host, "web-prod-01.lab");
            assert_eq!(s.port, 2222);
            assert_eq!(s.username, "ops");
        }
        other => panic!("expected SSH settings, got {other:?}"),
    }
    let serialized = serde_json::to_string(ssh_conn).expect("serialize saved connection");
    assert!(
        !serialized.contains(SSH_SECRET),
        "saved connection record must contain zero secret material"
    );

    // Sidebar connection tree refreshed cleanly.
    let conn_rows = h.ui.get_connections();
    assert!(
        (0..conn_rows.row_count()).any(|i| {
            conn_rows
                .row_data(i)
                .is_some_and(|r| r.id.as_str() == ssh_conn.id.get().to_string())
        }),
        "sidebar connection tree must contain the newly saved connection"
    );

    // Tab carries origin_connection_id == Some(saved_id) and recents recorded.
    let active_tab = h.ui.get_active_tab() as usize;
    let tab_item = h.ui.get_tabs().row_data(active_tab).expect("active tab");
    assert!(
        tab_item.can_duplicate,
        "Quick Connect tab saved as connection must set origin_connection_id (can_duplicate)"
    );
    let recents = repo.list_recents(10).expect("list_recents");
    assert!(
        recents.iter().any(|(id, _)| *id == ssh_conn.id),
        "saved Quick Connect connection must be recorded in recents"
    );
    // Driving edit_failed_profile on the active tab resolves its origin_connection_id
    // directly into ProfileEditor, proving exact ConnectionId association.
    h.ui.invoke_edit_failed_profile();
    pump_ticks(1);
    assert!(h.ui.get_profile_editor_open());
    assert_eq!(
        h.ui.get_profile_form().id.as_str(),
        ssh_conn.id.get().to_string(),
        "active tab origin_connection_id must match the newly saved ConnectionId"
    );
    h.ui.set_profile_editor_open(false);

    // 4. Reopening Quick Connect resets checkbox to unchecked.
    h.ui.set_qc_save_as_connection(true);
    h.ui.invoke_quick_connect();
    pump_ticks(1);
    assert!(
        !h.ui.get_qc_save_as_connection(),
        "Save as connection checkbox must reset unchecked every time Quick Connect opens"
    );

    // 5. SSH Public key + passphrase submit with "Save as connection" checked:
    //    never persists key path or passphrase.
    const KEY_PATH_SENTINEL: &str = "/secret/path/id_ed25519_private";
    const PASSPHRASE_SENTINEL: &str = "TOP-SECRET-PASSPHRASE-4321";
    h.ui.set_qc_kind(0);
    h.ui.set_qc_auth_method(0); // Public key
    h.ui.set_qc_host("bastion.lab".into());
    h.ui.set_qc_port("22".into());
    h.ui.set_qc_username("admin".into());
    h.ui.set_qc_secret(KEY_PATH_SENTINEL.into());
    h.ui.set_qc_passphrase(PASSPHRASE_SENTINEL.into());
    h.ui.set_qc_save_as_connection(true);
    find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(secrets.store_calls(), 0);
    let saved_after_key = repo.list_connections().expect("list_connections");
    let key_conn = saved_after_key
        .iter()
        .find(|c| c.name == "admin@bastion.lab")
        .expect("saved SSH key connection");
    assert_eq!(
        key_conn.credential_source,
        Some(cm_core::CredentialSource::Prompt)
    );
    let key_json = serde_json::to_string(key_conn).expect("serialize key connection");
    assert!(!key_json.contains(KEY_PATH_SENTINEL));
    assert!(!key_json.contains(PASSPHRASE_SENTINEL));

    // 6. RDP submit with domain + resolution + password + "Save as connection" checked.
    const RDP_SECRET: &str = "SUPER-SECRET-RDP-PW-55555";
    h.ui.invoke_quick_connect();
    pump_ticks(1);
    assert!(!h.ui.get_qc_save_as_connection());
    h.ui.set_qc_kind(1);
    h.ui.set_qc_host("win-01.lab".into());
    h.ui.set_qc_port("3389".into());
    h.ui.set_qc_username("administrator".into());
    h.ui.set_qc_rdp_domain("CORP".into());
    h.ui.set_qc_rdp_resolution("1920x1080".into());
    h.ui.set_qc_secret(RDP_SECRET.into());
    h.ui.set_qc_save_as_connection(true);
    find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn").invoke_accessible_default_action();
    pump_ticks(1);

    assert_eq!(secrets.store_calls(), 0);
    let saved_after_rdp = repo.list_connections().expect("list_connections");
    let rdp_conn = saved_after_rdp
        .iter()
        .find(|c| c.name == "administrator@win-01.lab")
        .expect("saved RDP connection");
    assert_eq!(rdp_conn.group_id, None);
    assert_eq!(
        rdp_conn.credential_source,
        Some(cm_core::CredentialSource::Prompt)
    );
    match &rdp_conn.settings {
        cm_core::ConnectionSettings::Rdp(s) => {
            assert_eq!(s.host, "win-01.lab");
            assert_eq!(s.port, 3389);
            assert_eq!(s.username.as_deref(), Some("administrator"));
            assert_eq!(s.domain.as_deref(), Some("CORP"));
            assert_eq!((s.width, s.height), (1920, 1080));
        }
        other => panic!("expected RDP settings, got {other:?}"),
    }
    let rdp_json = serde_json::to_string(rdp_conn).expect("serialize RDP connection");
    assert!(!rdp_json.contains(RDP_SECRET));
}

/// Save and a fresh Open already
/// clear the transient Inline password (secrets hygiene) -- Cancel must too,
/// or a typed-then-cancelled password lingers in `profile-form` until the
/// next editor-open.
fn profile_editor_cancel_clears_the_transient_inline_password() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);
    {
        let mut form = h.ui.get_profile_form();
        form.inline_password = "hunter2".into();
        h.ui.set_profile_form(form);
    }
    find_by_id(&h.ui, "ProfileEditor::profile-cancel-btn").invoke_accessible_default_action();

    assert_eq!(
        h.ui.get_profile_form().inline_password.as_str(),
        "",
        "Cancel must clear the transient Inline password, not just Save/Open"
    );
}

// ── Geometry (dialog/button bounds) ─────────────────

/// A short Telnet form must consume only its preferred height, while a
/// long RDP form must be wheel-scrollable through its final control without
/// the fixed action footer covering it.
fn profile_editor_fields_stay_packed_and_scroll_clear_of_footer() {
    let (h, _repo, _provider) = harness();
    h.ui.window()
        .set_size(slint::LogicalSize::new(900.0, 600.0));
    h.ui.invoke_new_connection("".into());
    pump_ticks(1);

    let editor = find_singleton(&h.ui, "ProfileEditor");
    find_descendant_by_label(&editor, "Telnet").invoke_accessible_default_action();
    pump_ticks(1);

    let name = find_by_id(&h.ui, "ProfileEditor::profile-name-field");
    let host = find_by_id(&h.ui, "ProfileEditor::profile-host-field");
    let port = find_by_id(&h.ui, "ProfileEditor::profile-port-field");
    for (label, field) in [("Name", name), ("Host", host), ("Port", port)] {
        assert!(
            field.size().height <= 64.0,
            "Telnet {label} field stretched beyond the established control stack: {:?}",
            field.size()
        );
    }

    find_descendant_by_label(&editor, "RDP").invoke_accessible_default_action();
    pump_ticks(1);

    let scroll = find_by_id(&h.ui, "ProfileEditor::profile-fields-scroll");
    let footer = find_by_id(&h.ui, "ProfileEditor::profile-cancel-btn");
    let scroll_bottom = scroll.absolute_position().y + scroll.size().height;
    assert!(
        scroll_bottom <= footer.absolute_position().y + 0.5,
        "the field viewport must end above the fixed footer"
    );

    let mut resolution = find_by_id_opt(&h.ui, "ProfileEditor::profile-rdp-resolution-field");
    for _ in 0..12 {
        let fully_visible = resolution.as_ref().is_some_and(|field| {
            field.absolute_position().y >= scroll.absolute_position().y - 0.5
                && field.absolute_position().y + field.size().height <= scroll_bottom + 0.5
        });
        if fully_visible {
            break;
        }
        scroll.scroll(0.0, -80.0);
        pump_ticks(1);
        resolution = find_by_id_opt(&h.ui, "ProfileEditor::profile-rdp-resolution-field");
    }
    let resolution = resolution.expect("RDP Resolution must become visible by wheel-scrolling");
    assert!(
        resolution.size().height <= 64.0,
        "RDP Resolution field stretched beyond the established control stack: {:?}",
        resolution.size()
    );
    assert!(
        resolution.absolute_position().y + resolution.size().height <= scroll_bottom + 0.5,
        "RDP Resolution must scroll fully above the footer"
    );

    for _ in 0..12 {
        scroll.scroll(0.0, -160.0);
        pump_ticks(1);
    }
    let final_control = find_by_id(&h.ui, "ProfileEditor::profile-cred-combo");
    let gap = scroll_bottom - (final_control.absolute_position().y + final_control.size().height);
    assert!(
        gap >= 20.0,
        "long-form bottom padding must remain visible after the final control; gap={gap}"
    );
}

/// Deterministic WCAG contrast checks against the live Slint tokens.
fn semantic_foregrounds_meet_normal_text_contrast() {
    let probe = ThemeProbe::new().expect("construct ThemeProbe");
    for dark_mode in [false, true] {
        probe.set_dark_mode(dark_mode);
        let surfaces = [
            ("overlay", probe.get_overlay()),
            ("card", probe.get_card()),
            ("elevated", probe.get_elevated()),
            ("base", probe.get_base()),
        ];
        for (semantic, foreground) in [
            ("connecting", probe.get_connecting_foreground()),
            ("error", probe.get_error_foreground()),
        ] {
            for (surface_name, surface) in surfaces {
                let ratio = contrast_ratio(foreground, surface);
                assert!(
                    ratio >= 4.5,
                    "{semantic} foreground has only {ratio:.2}:1 contrast on {surface_name} (dark_mode={dark_mode})"
                );
            }
        }
    }
}

fn contrast_ratio(a: slint::Color, b: slint::Color) -> f64 {
    fn luminance(color: slint::Color) -> f64 {
        let rgba = color.to_argb_u8();
        let linear = |component: u8| {
            let value = f64::from(component) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(rgba.red) + 0.7152 * linear(rgba.green) + 0.0722 * linear(rgba.blue)
    }

    let a = luminance(a);
    let b = luminance(b);
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Save/Cancel sit within the dialog's own bounds, and the dialog sits
/// within the window's bounds -- logical-pixel assertions on
/// `absolute_position()` + `size()` ensure that a dialog cannot exceed its
/// parent window.
fn dialog_and_button_bounds() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_new_connection("".into());

    let window_size = h.ui.root_element().size();
    let dialog = find_singleton(&h.ui, "ProfileEditor");
    assert_within(
        &dialog,
        &h.ui.root_element(),
        "ProfileEditor dialog",
        "window",
    );
    assert!(
        dialog.size().width <= window_size.width && dialog.size().height <= window_size.height,
        "ProfileEditor dialog ({:?}) must not exceed the window ({window_size:?})",
        dialog.size()
    );

    let save_btn = find_by_id(&h.ui, "ProfileEditor::profile-save-btn");
    let cancel_btn = find_by_id(&h.ui, "ProfileEditor::profile-cancel-btn");
    assert_within(&save_btn, &dialog, "Save button", "ProfileEditor dialog");
    assert_within(
        &cancel_btn,
        &dialog,
        "Cancel button",
        "ProfileEditor dialog",
    );

    // Same check on the quick-connect dialog's Connect/Cancel (mirrors the
    // profile editor's; quick-connect had no separate historical defect but
    // the check costs nothing extra and covers the other dialog family).
    h.ui.set_profile_editor_open(false);
    h.ui.invoke_quick_connect();
    let qc = find_singleton(&h.ui, "QuickConnectForm");
    assert_within(
        &qc,
        &h.ui.root_element(),
        "QuickConnectForm dialog",
        "window",
    );
    let connect_btn = find_by_id(&h.ui, "QuickConnectForm::qc-connect-btn");
    let qc_cancel_btn = find_by_id(&h.ui, "QuickConnectForm::qc-cancel-btn");
    assert_within(
        &connect_btn,
        &qc,
        "Connect button",
        "QuickConnectForm dialog",
    );
    assert_within(
        &qc_cancel_btn,
        &qc,
        "Cancel button",
        "QuickConnectForm dialog",
    );
}

/// Geometry coverage for `CredTreeRow`, the Keys panel's hover-icon
/// click fix): after moving `touch` into its own `content` cell,
/// `ConnectionRow`'s `269a5e5` fix exactly), the row's activate path and its
/// accessible attributes -- which stayed on the `CredTreeRow` ROOT rather
/// than moving into `content`, per the port's own explicit instruction --
/// must be unchanged. The real-pointer hover-icon click this port actually
/// pointer-coordinate synthesis is unavailable in this harness; this proves
/// the structural
/// refactor didn't regress the one thing this suite CAN drive: the row's
/// own click/accessible-default-action activation and its a11y label/
/// selection state.
fn cred_row_activate_and_a11y_survive_the_content_cell_restructure() {
    let (h, _repo, _provider) = harness();
    h.ui.invoke_select_panel(1); // Keys panel
    pump_ticks(1);

    h.ui.invoke_new_cred("".into());
    pump_ticks(1);
    {
        let mut cred_form = h.ui.get_cred_form();
        cred_form.name = "Row Restructure Target".into();
        h.ui.set_cred_form(cred_form);
    }
    h.ui.invoke_cred_save();
    pump_ticks(1);

    let row = nth_by_id(&h.ui, "AppWindow::cred-row", 0);
    assert_eq!(
        row.accessible_label().as_deref(),
        Some("Row Restructure Target"),
        "the a11y label (kept on the CredTreeRow root, not moved into `content`) \
         must still expose the credential's name"
    );
    assert_eq!(
        row.accessible_item_selected(),
        Some(false),
        "a freshly-created row starts unselected"
    );

    assert!(
        !h.ui.get_cred_editor_open(),
        "seed: the credential editor is closed before activation"
    );
    row.invoke_accessible_default_action();
    pump_ticks(1);
    assert!(
        h.ui.get_cred_editor_open(),
        "the row's accessible-default-action (mirrors a real click on `touch`, \
         now scoped inside `content`) must still activate -- open the credential editor"
    );
}

/// Asserts `inner`'s bounding box is fully contained within `outer`'s, in
/// window-absolute logical-pixel coordinates.
fn assert_within(inner: &ElementHandle, outer: &ElementHandle, inner_name: &str, outer_name: &str) {
    let ip = inner.absolute_position();
    let is = inner.size();
    let op = outer.absolute_position();
    let os = outer.size();
    assert!(
        ip.x >= op.x - 0.5
            && ip.y >= op.y - 0.5
            && ip.x + is.width <= op.x + os.width + 0.5
            && ip.y + is.height <= op.y + os.height + 0.5,
        "{inner_name} (pos {ip:?}, size {is:?}) must sit within {outer_name} (pos {op:?}, size {os:?})"
    );
}
