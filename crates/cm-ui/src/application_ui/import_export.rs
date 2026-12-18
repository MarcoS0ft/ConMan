//! Browser-only import preview and secret-free export presentation.

use std::rc::Rc;

use cm_core::application::Capability;
use slint::ComponentHandle;

use super::{
    BrowserImportExportFailure, BrowserImportExportOperation, BrowserImportExportPort,
    BrowserImportExportUiObserver, BrowserImportExportUiState, SharedUiState,
};
use crate::AppWindow;

pub(super) struct Observer {
    pub(super) ui: slint::Weak<AppWindow>,
    pub(super) state: SharedUiState,
}

impl BrowserImportExportUiObserver for Observer {
    fn changed(&self, state: BrowserImportExportUiState) {
        if let BrowserImportExportUiState::ImportCommitted {
            filename,
            new_revision,
            ..
        } = &state
        {
            let key = (filename.clone(), *new_revision);
            let mut ui_state = self.state.borrow_mut();
            if ui_state.browser_import_refresh_last.as_ref() != Some(&key) {
                ui_state.browser_import_refresh_pending = Some(key.clone());
                ui_state.browser_import_refresh_last = Some(key);
            }
        }
        let Some(ui) = self.ui.upgrade() else {
            return;
        };
        present(&ui, state);
    }
}

pub(super) fn initialize(
    ui: &AppWindow,
    state: &SharedUiState,
    port: Option<&Rc<dyn BrowserImportExportPort>>,
) {
    if let Some(port) = port {
        port.set_observer(Rc::new(Observer {
            ui: ui.as_weak(),
            state: state.clone(),
        }));
        let import_port = port.clone();
        ui.on_browser_import_requested(move || {
            import_port.begin_import_from_user_activation();
        });
        let launchpad_import_port = port.clone();
        let launchpad_import_ui = ui.as_weak();
        ui.on_import_connections(move || {
            if launchpad_import_ui
                .upgrade()
                .is_some_and(|ui| ui.get_workspace_import_supported())
            {
                launchpad_import_port.begin_import_from_user_activation();
            }
        });
        let export_port = port.clone();
        ui.on_browser_export_requested(move || {
            export_port.begin_export_from_user_activation();
        });
        let commit_port = port.clone();
        ui.on_browser_import_commit(move |revision| {
            if let Ok(revision) = revision.parse::<u64>() {
                commit_port.commit_import(revision);
            } else {
                commit_port.cancel_import();
            }
        });
        let cancel_port = port.clone();
        let cancel_ui = ui.as_weak();
        ui.on_browser_import_cancel(move || {
            cancel_port.cancel_import();
            if let Some(ui) = cancel_ui.upgrade() {
                ui.set_browser_import_export_open(false);
            }
        });
        let download_port = port.clone();
        ui.on_browser_export_download(move || {
            download_port.download_export_from_user_activation();
        });
    }
    refresh_support(ui, state);
}

pub(super) fn refresh_support(ui: &AppWindow, state: &SharedUiState) {
    let state = state.borrow();
    let writable = state.control
        == Some(cm_core::application::ApplicationControl::ControlledByThisApplication)
        && !state.refresh_required
        && !state.authority_latched_closed;
    let capabilities = state
        .bootstrap
        .as_ref()
        .map(|bootstrap| bootstrap.capabilities.as_slice());
    ui.set_workspace_import_supported(
        writable
            && capabilities.is_some_and(|values| values.contains(&Capability::Import))
            && state.browser_import_export.is_some(),
    );
    ui.set_workspace_export_supported(
        writable
            && capabilities.is_some_and(|values| values.contains(&Capability::Export))
            && state.browser_import_export.is_some(),
    );
}

fn present(ui: &AppWindow, state: BrowserImportExportUiState) {
    let mut open = true;
    let mut phase = String::new();
    let mut filename = String::new();
    let mut summary = String::new();
    let mut revision = String::new();
    let mut expected_revision = String::new();
    let mut details = String::new();
    let mut error = String::new();
    let mut can_commit = false;
    let mut export_ready = false;

    match state {
        BrowserImportExportUiState::Idle => open = false,
        BrowserImportExportUiState::Selecting => {
            phase = "selecting".into();
            summary = "Choose a ConMan JSON export file.".into();
        }
        BrowserImportExportUiState::Uploading {
            filename: selected,
            sent_bytes,
            total_bytes,
        } => {
            phase = "uploading".into();
            filename = selected;
            summary = format!("Uploading {sent_bytes} of {total_bytes} bytes for preview.");
        }
        BrowserImportExportUiState::Preview {
            filename: selected,
            value,
            base_revision,
            current_revision,
            can_commit: allowed,
        } => {
            phase = "preview".into();
            filename = selected;
            summary = format!(
                "{} connections, {} groups, {} credentials, {} credential folders.",
                value.profile_counts.connections,
                value.profile_counts.groups,
                value.profile_counts.credentials,
                value.profile_counts.credential_folders,
            );
            revision = format!(
                "Workspace revision: {current_revision}. Preview revision: {}.",
                value.revision,
            );
            expected_revision = current_revision.to_string();
            details = format!(
                "{}; {} warning(s). Preview was prepared at workspace revision {base_revision}.",
                if value.contains_secrets {
                    "The file contains secrets"
                } else {
                    "The file contains no secrets"
                },
                value
                    .warnings
                    .iter()
                    .map(|warning| warning.count)
                    .sum::<u32>(),
            );
            let warning_text = value
                .warnings
                .iter()
                .map(|warning| {
                    let label = match warning.code {
                        cm_core::application::ImportWarningCode::UnsupportedCredential => {
                            "unsupported credential"
                        }
                        cm_core::application::ImportWarningCode::InvalidEntry => "invalid entry",
                        cm_core::application::ImportWarningCode::DuplicateEntry => {
                            "duplicate entry"
                        }
                    };
                    format!("{label}: {}", warning.count)
                })
                .collect::<Vec<_>>()
                .join("; ");
            if !warning_text.is_empty() {
                details.push_str(" Warnings: ");
                details.push_str(&warning_text);
            }
            can_commit = allowed && base_revision == current_revision;
            if !can_commit {
                error = "Workspace changed since this preview. Refresh and preview the file again."
                    .into();
            }
        }
        BrowserImportExportUiState::Committing {
            filename: selected,
            preview,
            expected_revision: current,
        } => {
            phase = "committing".into();
            filename = selected;
            summary = format!(
                "Committing {} connections and {} groups.",
                preview.profile_counts.connections, preview.profile_counts.groups,
            );
            revision = format!("Commit requires workspace revision {current}.");
        }
        BrowserImportExportUiState::ImportCommitted {
            filename: selected,
            preview,
            secrets_imported,
            new_revision,
        } => {
            phase = "import_committed".into();
            filename = selected;
            summary = format!(
                "Imported {} connections, {} groups, {} credentials, and {} credential folders.",
                preview.profile_counts.connections,
                preview.profile_counts.groups,
                preview.profile_counts.credentials,
                preview.profile_counts.credential_folders,
            );
            details = format!("Imported secrets: {secrets_imported}.");
            revision = format!("Workspace revision: {new_revision}.");
        }
        BrowserImportExportUiState::Exporting => {
            phase = "exporting".into();
            summary = "Preparing a secret-free workspace export.".into();
        }
        BrowserImportExportUiState::ExportReady {
            filename: selected,
            content_type,
            byte_count,
        } => {
            phase = "export_ready".into();
            filename = selected;
            summary = format!("Secret-free export, {byte_count} bytes ({content_type}).");
            export_ready = true;
        }
        BrowserImportExportUiState::Failed { operation, failure } => {
            phase = match operation {
                BrowserImportExportOperation::Import => "failed_import",
                BrowserImportExportOperation::Export => "failed_export",
            }
            .into();
            error = failure_message(failure).into();
        }
    }

    ui.set_browser_import_export_open(open);
    ui.set_browser_import_export_phase(phase.into());
    ui.set_browser_import_export_file_name(filename.into());
    ui.set_browser_import_export_summary(summary.into());
    ui.set_browser_import_export_revision(revision.into());
    ui.set_browser_import_export_expected_revision(expected_revision.into());
    ui.set_browser_import_export_details(details.into());
    ui.set_browser_import_export_error(error.into());
    ui.set_browser_import_export_can_commit(can_commit);
    ui.set_browser_export_ready(export_ready);
}

fn failure_message(failure: BrowserImportExportFailure) -> &'static str {
    match failure {
        BrowserImportExportFailure::PermissionDenied => {
            "The browser denied access to the selected file."
        }
        BrowserImportExportFailure::Unavailable => "The browser file operation is unavailable.",
        BrowserImportExportFailure::TooLarge => {
            "The selected file exceeds the 16 MiB import limit."
        }
        BrowserImportExportFailure::InvalidFile => "The selected file could not be previewed.",
        BrowserImportExportFailure::PreviewExpired => {
            "The import preview expired. Choose the file again."
        }
        BrowserImportExportFailure::RevisionConflict => {
            "The workspace changed. Refresh and preview the file again."
        }
        BrowserImportExportFailure::NotController => {
            "This browser no longer has workspace write control."
        }
        BrowserImportExportFailure::ResourceLimit => {
            "The import/export staging limit is currently full."
        }
        BrowserImportExportFailure::Transport => {
            "The gateway connection ended before the operation completed."
        }
        BrowserImportExportFailure::OperationFailed => "The import/export operation failed.",
        BrowserImportExportFailure::OutcomeUncertain => {
            "The gateway could not confirm whether the import completed. Refresh the workspace before retrying."
        }
        BrowserImportExportFailure::NeedsReconcile => {
            "Import needs recovery. Refresh the workspace and replace, clear, or delete affected credentials before retrying."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciliation_failure_gives_recovery_steps_without_exposing_details() {
        assert_eq!(
            failure_message(BrowserImportExportFailure::NeedsReconcile),
            "Import needs recovery. Refresh the workspace and replace, clear, or delete affected credentials before retrying."
        );
    }
}
