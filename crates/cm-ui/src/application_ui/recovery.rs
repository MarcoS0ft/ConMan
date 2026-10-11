//! Presentation and explicit orphan cleanup for authoritative secret-recovery
//! references. The UI never reads journals or secret stores directly.

use cm_core::{
    CredentialPurpose,
    application::{SecretRefId, WorkspaceDto},
};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;

use crate::generated_ui::RecoveryRow;

pub(super) fn wire_recovery(ui: &crate::AppWindow, shared: &super::SharedUiState) {
    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_recovery_edit_owner(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let Some((id, revision)) = recovery_target(&state, index) else {
            refresh_after_stale_action(&ui, &state);
            return;
        };
        let current = state.borrow();
        let valid = current.revision == Some(revision)
            && current
                .workspace
                .as_ref()
                .is_some_and(|workspace| edit_owner_matches_reference(workspace, id));
        drop(current);
        if !valid {
            refresh_after_stale_action(&ui, &state);
            return;
        }
        match id {
            SecretRefId::Connection {
                id,
                purpose: CredentialPurpose::Password,
            } => {
                ui.invoke_edit_conn(crate::domain_ui_id::connection_id_text(id));
            }
            SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            } => {
                ui.invoke_edit_cred(crate::domain_ui_id::credential_id_text(id));
            }
            _ => {}
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_recovery_delete_present_owner(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let Some((reference, revision)) = recovery_target(&state, index) else {
            refresh_after_stale_action(&ui, &state);
            return;
        };
        if !purpose_supported(reference) {
            return;
        }
        let current = state.borrow();
        if current.revision != Some(revision)
            || !current
                .workspace
                .as_ref()
                .is_some_and(|workspace| present_owner_matches_reference(workspace, reference))
        {
            drop(current);
            refresh_after_stale_action(&ui, &state);
            return;
        }
        drop(current);
        let mutation = match reference {
            SecretRefId::Connection { id, .. } => {
                cm_core::application::WorkspaceMutation::DeleteConnection { id }
            }
            SecretRefId::Credential { id, .. } => {
                cm_core::application::WorkspaceMutation::DeleteCredential { id }
            }
        };
        super::workspace::submit_mutation(&ui, &state, mutation);
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_recovery_confirm_orphan_delete(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let Some((reference, revision)) = recovery_target(&state, index) else {
            refresh_after_stale_action(&ui, &state);
            return;
        };
        if !purpose_supported(reference) {
            return;
        }
        let current = state.borrow();
        let valid = current.revision == Some(revision)
            && current.workspace.as_ref().is_some_and(|workspace| {
                workspace.recovery_required.contains(&reference)
                    && !owner_present_in(workspace, reference)
            });
        drop(current);
        if !valid {
            refresh_after_stale_action(&ui, &state);
            return;
        }
        state.borrow_mut().recovery_confirmation = Some((reference, revision));
        ui.set_recovery_confirm_text(confirmation_text(reference).into());
        ui.set_recovery_confirm_open(true);
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_recovery_cancel_delete(move || {
        if let Some(ui) = weak.upgrade() {
            state.borrow_mut().recovery_confirmation = None;
            ui.set_recovery_confirm_open(false);
        }
    });

    let weak = ui.as_weak();
    let state = shared.clone();
    ui.on_recovery_delete_confirmed(move || {
        let Some(ui) = weak.upgrade() else { return };
        let target = state.borrow_mut().recovery_confirmation.take();
        ui.set_recovery_confirm_open(false);
        let Some((reference, revision)) = target else {
            return;
        };
        let current = state.borrow();
        if !purpose_supported(reference) {
            drop(current);
            refresh_after_stale_action(&ui, &state);
            return;
        }
        if !current.workspace.as_ref().is_some_and(|workspace| {
            confirmation_is_current(workspace, current.revision, reference, revision)
        }) {
            drop(current);
            refresh_after_stale_action(&ui, &state);
            return;
        }
        drop(current);
        let mutation = match reference {
            SecretRefId::Credential { id, .. } => {
                cm_core::application::WorkspaceMutation::DeleteCredential { id }
            }
            SecretRefId::Connection { id, .. } => {
                cm_core::application::WorkspaceMutation::DeleteConnection { id }
            }
        };
        super::workspace::submit_mutation(&ui, &state, mutation);
    });
}

fn refresh_after_stale_action(ui: &crate::AppWindow, shared: &super::SharedUiState) {
    super::events::require_refresh(ui, shared);
    let refresh_pending = shared
        .borrow()
        .pending
        .values()
        .any(|action| matches!(action, super::PendingUiAction::RefreshWorkspace));
    if !refresh_pending {
        super::events::submit_refresh(ui, shared);
    }
    super::push_toast(
        ui,
        shared,
        "Recovery state changed. The workspace is being refreshed.",
    );
}

pub(super) fn install(ui: &crate::AppWindow, workspace: &WorkspaceDto) {
    let rows = rows_for_workspace(workspace);
    ui.set_recovery_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    ui.set_recovery_count(workspace.recovery_required.len() as i32);
}

fn rows_for_workspace(workspace: &WorkspaceDto) -> Vec<RecoveryRow> {
    let mut rows = Vec::with_capacity(workspace.recovery_required.len());
    for reference in workspace.recovery_required.iter().copied() {
        let (owner_kind, owner_id, owner_name, present, can_edit) = match reference {
            SecretRefId::Connection { id, purpose } => {
                let row = workspace.connections.iter().find(|row| row.id == id);
                let supported = purpose == CredentialPurpose::Password
                    && row.is_some_and(|row| {
                        matches!(
                            &row.credential_source,
                            Some(cm_core::CredentialSource::Inline { .. })
                        )
                    });
                (
                    "Connection",
                    id.get(),
                    row.map(|row| row.name.as_str())
                        .unwrap_or("Missing connection"),
                    row.is_some(),
                    supported,
                )
            }
            SecretRefId::Credential { id, purpose } => {
                let row = workspace.credentials.iter().find(|row| row.id == id);
                let supported = purpose == CredentialPurpose::Password
                    && row.is_some_and(|row| row.kind == cm_core::CredentialKind::Password);
                (
                    "Credential",
                    id.get(),
                    row.map(|row| row.name.as_str())
                        .unwrap_or("Missing credential"),
                    row.is_some(),
                    supported,
                )
            }
        };
        let orphan = !present;
        let can_delete = purpose_supported(reference);
        rows.push(RecoveryRow {
            owner_kind: owner_kind.into(),
            owner_id: owner_id.to_string().into(),
            owner_name: owner_name.into(),
            purpose: reference_purpose(reference).into(),
            action: "Edit owner".into(),
            can_edit: can_edit && !orphan,
            can_delete,
            orphan,
        });
    }
    rows
}

fn recovery_target(
    shared: &super::SharedUiState,
    index: i32,
) -> Option<(SecretRefId, cm_core::application::WorkspaceRevision)> {
    let state = shared.borrow();
    let workspace = state.workspace.as_ref()?;
    let revision = state.revision?;
    let reference = *workspace
        .recovery_required
        .get(usize::try_from(index).ok()?)?;
    Some((reference, revision))
}

fn owner_present_in(workspace: &WorkspaceDto, reference: SecretRefId) -> bool {
    match reference {
        SecretRefId::Connection { id, .. } => workspace.connections.iter().any(|row| row.id == id),
        SecretRefId::Credential { id, .. } => workspace.credentials.iter().any(|row| row.id == id),
    }
}

fn present_owner_matches_reference(workspace: &WorkspaceDto, reference: SecretRefId) -> bool {
    if !workspace.recovery_required.contains(&reference) {
        return false;
    }
    match reference {
        SecretRefId::Connection { id, purpose } => {
            purpose == CredentialPurpose::Password
                && workspace.connections.iter().any(|row| row.id == id)
        }
        SecretRefId::Credential { id, purpose } => workspace
            .credentials
            .iter()
            .find(|row| row.id == id)
            .is_some_and(|row| match purpose {
                CredentialPurpose::Password => row.kind == cm_core::CredentialKind::Password,
                CredentialPurpose::SshKey => row.kind == cm_core::CredentialKind::SshKey,
                CredentialPurpose::SshPassphrase => {
                    row.kind == cm_core::CredentialKind::SshKeyWithPassphrase
                }
            }),
    }
}

fn edit_owner_matches_reference(workspace: &WorkspaceDto, reference: SecretRefId) -> bool {
    if !workspace.recovery_required.contains(&reference) {
        return false;
    }
    match reference {
        SecretRefId::Connection { id, purpose } => {
            purpose == CredentialPurpose::Password
                && workspace.connections.iter().any(|row| {
                    row.id == id
                        && matches!(
                            &row.credential_source,
                            Some(cm_core::CredentialSource::Inline { .. })
                        )
                })
        }
        SecretRefId::Credential { id, purpose } => {
            purpose == CredentialPurpose::Password
                && workspace
                    .credentials
                    .iter()
                    .any(|row| row.id == id && row.kind == cm_core::CredentialKind::Password)
        }
    }
}

fn confirmation_is_current(
    workspace: &WorkspaceDto,
    revision: Option<cm_core::application::WorkspaceRevision>,
    reference: SecretRefId,
    captured_revision: cm_core::application::WorkspaceRevision,
) -> bool {
    revision == Some(captured_revision)
        && workspace.recovery_required.contains(&reference)
        && !owner_present_in(workspace, reference)
}

fn reference_purpose(reference: SecretRefId) -> &'static str {
    match reference {
        SecretRefId::Connection { purpose, .. } | SecretRefId::Credential { purpose, .. } => {
            purpose.as_str()
        }
    }
}

fn purpose_supported(reference: SecretRefId) -> bool {
    match reference {
        SecretRefId::Connection { purpose, .. } => purpose == CredentialPurpose::Password,
        SecretRefId::Credential { purpose, .. } => matches!(
            purpose,
            CredentialPurpose::Password
                | CredentialPurpose::SshKey
                | CredentialPurpose::SshPassphrase
        ),
    }
}

fn confirmation_text(reference: SecretRefId) -> String {
    match reference {
        SecretRefId::Credential { id, purpose } => format!(
            "Delete credential {} to resolve its {} recovery entry?",
            id.get(),
            purpose.as_str()
        ),
        SecretRefId::Connection { id, purpose } => format!(
            "Delete connection {} to resolve its {} recovery entry?",
            id.get(),
            purpose.as_str()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::{
        CredentialId,
        application::{MAX_WORKSPACE_RECOVERY_REFS, WorkspaceRevision},
    };

    fn workspace(recovery_required: Box<[SecretRefId]>) -> WorkspaceDto {
        WorkspaceDto {
            revision: WorkspaceRevision(4),
            connections: Vec::new(),
            groups: Vec::new(),
            credentials: Vec::new(),
            credential_folders: Vec::new(),
            recovery_required,
        }
    }

    #[test]
    fn summary_model_carries_the_entire_authoritative_limit_without_truncation() {
        let refs: Box<[_]> = (1..=MAX_WORKSPACE_RECOVERY_REFS)
            .map(|id| SecretRefId::Credential {
                id: CredentialId::new(i64::try_from(id).unwrap()),
                purpose: CredentialPurpose::Password,
            })
            .collect();
        let rows = rows_for_workspace(&workspace(refs));
        assert_eq!(rows.len(), MAX_WORKSPACE_RECOVERY_REFS);
        assert!(
            rows.iter()
                .all(|row| row.orphan && !row.can_edit && row.can_delete)
        );
        assert_eq!(rows.first().unwrap().owner_id.to_string(), "1");
        assert_eq!(
            rows.last().unwrap().owner_id.to_string(),
            MAX_WORKSPACE_RECOVERY_REFS.to_string()
        );
    }

    #[test]
    fn unsupported_orphan_purpose_stays_visible_without_an_action() {
        let ws = workspace(Box::new([SecretRefId::Connection {
            id: cm_core::ConnectionId::new(9),
            purpose: CredentialPurpose::SshKey,
        }]));
        let rows = rows_for_workspace(&ws);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].orphan);
        assert!(!rows[0].can_edit && !rows[0].can_delete);
        assert_eq!(rows[0].purpose.to_string(), "ssh-key");
    }

    #[test]
    fn present_password_credential_keeps_its_existing_editor_action() {
        let id = CredentialId::new(22);
        let mut ws = workspace(Box::new([SecretRefId::Credential {
            id,
            purpose: CredentialPurpose::Password,
        }]));
        ws.credentials.push(cm_core::Credential {
            id,
            name: "Build account".into(),
            kind: cm_core::CredentialKind::Password,
            folder_id: None,
            username: Some("builder".into()),
        });
        let rows = rows_for_workspace(&ws);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].orphan);
        assert!(rows[0].can_edit && rows[0].can_delete);
        assert_eq!(rows[0].action.to_string(), "Edit owner");
    }

    #[test]
    fn present_known_ssh_key_and_passphrase_recovery_are_delete_only() {
        let key_id = CredentialId::new(23);
        let passphrase_id = CredentialId::new(24);
        let mut ws = workspace(Box::new([
            SecretRefId::Credential {
                id: key_id,
                purpose: CredentialPurpose::SshKey,
            },
            SecretRefId::Credential {
                id: passphrase_id,
                purpose: CredentialPurpose::SshPassphrase,
            },
        ]));
        ws.credentials.push(cm_core::Credential {
            id: key_id,
            name: "SSH account".into(),
            kind: cm_core::CredentialKind::SshKey,
            folder_id: None,
            username: Some("operator".into()),
        });
        ws.credentials.push(cm_core::Credential {
            id: passphrase_id,
            name: "SSH account with passphrase".into(),
            kind: cm_core::CredentialKind::SshKeyWithPassphrase,
            folder_id: None,
            username: Some("operator".into()),
        });
        let rows = rows_for_workspace(&ws);
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| !row.orphan && !row.can_edit && row.can_delete)
        );
    }

    #[test]
    fn orphan_delete_confirmation_rechecks_typed_reference_and_revision() {
        let reference = SecretRefId::Credential {
            id: CredentialId::new(12),
            purpose: CredentialPurpose::Password,
        };
        let workspace = workspace(Box::new([reference]));
        assert!(confirmation_is_current(
            &workspace,
            Some(WorkspaceRevision(4)),
            reference,
            WorkspaceRevision(4),
        ));
        assert!(!confirmation_is_current(
            &workspace,
            Some(WorkspaceRevision(5)),
            reference,
            WorkspaceRevision(4),
        ));
        assert!(!confirmation_is_current(
            &workspace,
            Some(WorkspaceRevision(4)),
            SecretRefId::Credential {
                id: CredentialId::new(12),
                purpose: CredentialPurpose::SshKey,
            },
            WorkspaceRevision(4),
        ));
    }
}
