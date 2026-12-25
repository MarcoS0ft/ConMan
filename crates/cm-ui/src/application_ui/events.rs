use cm_core::application::{
    AppCommand, AppError, AppEvent, AppNotification, AppResult, ApplicationControl,
    MutationOutcome, MutationResult, RequestId, WorkspaceDto,
};
use slint::Model;

use super::PendingUiAction;

pub(super) const MAX_EVENTS_PER_TICK: usize = 64;

#[cfg(test)]
pub(super) fn drain_events(
    application: &dyn cm_core::application::Application,
    state: &super::SharedUiState,
    weak: &slint::Weak<crate::AppWindow>,
) {
    drain_events_with_observer(application, state, weak, None);
}

pub(super) fn drain_events_with_observer(
    application: &dyn cm_core::application::Application,
    state: &super::SharedUiState,
    weak: &slint::Weak<crate::AppWindow>,
    preferences_observer: Option<&dyn Fn(&cm_core::application::GatewayPreferences)>,
) {
    let Some(ui) = weak.upgrade() else { return };
    for _ in 0..MAX_EVENTS_PER_TICK {
        let Some(event) = application.try_recv() else {
            break;
        };
        match event {
            AppEvent::Completed { request_id, result } => {
                handle_completion(&ui, state, request_id, result, preferences_observer);
            }
            AppEvent::Notification(notification) => handle_notification(&ui, state, notification),
        }
    }
    if state.borrow().sessions.batch_rdp_inputs {
        super::sessions::flush_rdp_inputs(&ui, state);
    }
}

pub(super) fn handle_completion(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    result: Result<AppResult, AppError>,
    preferences_observer: Option<&dyn Fn(&cm_core::application::GatewayPreferences)>,
) {
    if super::sessions::handle_completion(ui, shared, request_id, &result) {
        return;
    }
    let action = shared.borrow_mut().pending.remove(&request_id);
    let Some(action) = action else { return };
    // Keep the query wrapper until its result is classified. It carries the
    // original ID needed to settle the request, and a query failure must not
    // be mistaken for another transport failure of the original operation.
    handle_action(ui, shared, request_id, action, result, preferences_observer);
}

fn handle_action(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    action: PendingUiAction,
    result: Result<AppResult, AppError>,
    preferences_observer: Option<&dyn Fn(&cm_core::application::GatewayPreferences)>,
) {
    if matches!(&action, PendingUiAction::RequestControl)
        && shared.borrow().control_request != Some(request_id)
    {
        return;
    }
    if let Err(error) = &result {
        revoke_control_for_error(ui, shared, error);
    }
    update_control_request_availability(ui, shared);
    match (action, result) {
        (PendingUiAction::Bootstrap, Ok(AppResult::Bootstrap(value))) => {
            shared.borrow_mut().bootstrap_completed_request = Some(request_id);
            install_bootstrap(ui, shared, value, preferences_observer);
        }
        (PendingUiAction::RequestControl, result) => {
            settle_control_request(ui, shared, request_id, result);
        }
        (PendingUiAction::RefreshWorkspace, Ok(AppResult::Workspace(value))) => {
            install_workspace(ui, shared, value);
        }
        (PendingUiAction::RefreshWorkspace, Err(error)) => {
            ui.set_workspace_loading(false);
            ui.set_workspace_refresh_pending(false);
            ui.set_workspace_refresh_required(true);
            ui.set_workspace_load_error(
                format!("Workspace refresh failed: {}", describe_error(&error)).into(),
            );
            shared.borrow_mut().refresh_required = true;
            update_control_request_availability(ui, shared);
            release_committed_editor_after_refresh_failure(ui, shared, &error);
        }
        (PendingUiAction::Bootstrap, Err(error)) => {
            ui.set_workspace_loading(false);
            ui.set_workspace_load_error(
                format!("Workspace load failed: {}", describe_error(&error)).into(),
            );
            require_refresh(ui, shared);
            super::push_toast(ui, shared, "Workspace could not be loaded. Retry refresh.");
        }
        (
            PendingUiAction::Mutation { editor },
            Ok(AppResult::MutationCommitted { revision, result }),
        ) => {
            commit_mutation(ui, shared, request_id, editor, revision, result);
        }
        (
            PendingUiAction::Mutation { editor },
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed { revision, result })),
        ) => {
            commit_mutation(ui, shared, request_id, editor, revision, result);
        }
        (
            PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            },
            Ok(AppResult::MutationCommitted { revision, .. }),
        )
        | (
            PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            },
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed { revision, .. })),
        ) => {
            let next = {
                let mut state = shared.borrow_mut();
                state.revision = Some(revision);
                state
                    .ordering_plan
                    .as_ref()
                    .filter(|p| p.generation == plan_generation && p.next_index == step_index + 1)
                    .map(|_| ())
            };
            if next.is_some() {
                super::workspace::submit_next_order_plan_step(
                    ui,
                    shared,
                    plan_generation,
                    revision,
                );
            } else {
                super::workspace::stop_order_plan(ui, shared);
            }
        }
        (
            PendingUiAction::MoveOrderedItem { .. },
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision,
                error,
            })),
        ) => {
            revoke_control_for_error(ui, shared, &error);
            shared.borrow_mut().revision = Some(current_revision);
            require_refresh(ui, shared);
            super::workspace::stop_order_plan(ui, shared);
            super::push_toast(
                ui,
                shared,
                &format!("Workspace ordering stopped: {}", describe_error(&error)),
            );
        }
        (
            PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            },
            Ok(AppResult::MutationOutcome(MutationOutcome::InProgress)),
        ) => {
            query_outcome(
                ui,
                shared,
                request_id,
                PendingUiAction::MoveOrderedItem {
                    plan_generation,
                    step_index,
                },
            );
        }
        (
            PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            },
            Err(AppError::TransportUncertain {
                request_id: original,
            }),
        ) => {
            query_outcome(
                ui,
                shared,
                original,
                PendingUiAction::MoveOrderedItem {
                    plan_generation,
                    step_index,
                },
            );
        }
        (PendingUiAction::MoveOrderedItem { .. }, result) => {
            require_refresh(ui, shared);
            super::workspace::stop_order_plan(ui, shared);
            super::push_toast(
                ui,
                shared,
                &format!("Workspace ordering stopped: {result:?}"),
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Ok(AppResult::MutationCommitted { revision, result }),
        ) => {
            settle_preferences(
                ui,
                shared,
                request_id,
                generation,
                Ok(result),
                Some(revision),
                preferences_observer,
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed { revision, result })),
        ) => {
            settle_preferences(
                ui,
                shared,
                request_id,
                generation,
                Ok(result),
                Some(revision),
                preferences_observer,
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision,
                error,
            })),
        ) => {
            revoke_control_for_error(ui, shared, &error);
            if matches!(
                error,
                AppError::RevisionConflict { .. } | AppError::PartialRequiresReconcile { .. }
            ) {
                require_refresh(ui, shared);
            }
            settle_preferences(
                ui,
                shared,
                request_id,
                generation,
                Err(error),
                Some(current_revision),
                preferences_observer,
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Ok(AppResult::MutationOutcome(MutationOutcome::InProgress)),
        ) => {
            query_outcome(
                ui,
                shared,
                request_id,
                PendingUiAction::SetPreferences { generation },
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Ok(AppResult::MutationOutcome(MutationOutcome::Unknown { .. })),
        ) => {
            require_refresh(ui, shared);
            settle_preferences(
                ui,
                shared,
                request_id,
                generation,
                Err(AppError::TransportUncertain { request_id }),
                None,
                preferences_observer,
            );
        }
        (
            PendingUiAction::SetPreferences { generation },
            Err(AppError::TransportUncertain {
                request_id: original,
            }),
        ) => {
            query_outcome(
                ui,
                shared,
                original,
                PendingUiAction::SetPreferences { generation },
            );
        }
        (PendingUiAction::SetPreferences { generation }, Err(error)) => {
            if matches!(
                error,
                AppError::RevisionConflict { .. } | AppError::PartialRequiresReconcile { .. }
            ) {
                require_refresh(ui, shared);
            }
            settle_preferences(
                ui,
                shared,
                request_id,
                generation,
                Err(error),
                None,
                preferences_observer,
            );
        }
        (
            PendingUiAction::Mutation { editor },
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision,
                error,
            })),
        ) => {
            revoke_control_for_error(ui, shared, &error);
            shared.borrow_mut().revision = Some(current_revision);
            if matches!(
                error,
                AppError::RevisionConflict { .. } | AppError::PartialRequiresReconcile { .. }
            ) {
                require_refresh(ui, shared);
            }
            settle_editor_failure(
                ui,
                shared,
                request_id,
                editor,
                &format!("Workspace change failed: {}", describe_error(&error)),
            );
        }
        (
            PendingUiAction::Mutation { editor },
            Ok(AppResult::MutationOutcome(MutationOutcome::Unknown { .. })),
        ) => {
            require_refresh(ui, shared);
            settle_editor_failure(
                ui,
                shared,
                request_id,
                editor,
                "The result is uncertain. Refresh the workspace before retrying.",
            );
        }
        (
            PendingUiAction::Mutation { editor },
            Ok(AppResult::MutationOutcome(MutationOutcome::InProgress)),
        ) => {
            query_outcome(ui, shared, request_id, PendingUiAction::Mutation { editor });
        }
        (
            PendingUiAction::Mutation { editor },
            Err(AppError::TransportUncertain {
                request_id: original,
            }),
        ) => {
            query_outcome(ui, shared, original, PendingUiAction::Mutation { editor });
        }
        (PendingUiAction::Mutation { editor }, Err(error)) => {
            if matches!(
                error,
                AppError::RevisionConflict { .. } | AppError::PartialRequiresReconcile { .. }
            ) {
                require_refresh(ui, shared);
            }
            settle_editor_failure(
                ui,
                shared,
                request_id,
                editor,
                &format!("Workspace change failed: {}", describe_error(&error)),
            );
        }
        (
            PendingUiAction::QueryOutcome { original, action },
            Ok(AppResult::MutationOutcome(MutationOutcome::InProgress)),
        ) => {
            query_outcome(ui, shared, original, *action);
        }
        (
            PendingUiAction::QueryOutcome { original, action },
            Ok(AppResult::MutationOutcome(MutationOutcome::Unknown {
                current_revision, ..
            })),
        ) => {
            shared.borrow_mut().revision = Some(current_revision);
            settle_uncertain_action(
                ui,
                shared,
                original,
                *action,
                "The mutation result is unknown. Refresh before retrying.",
            );
        }
        (PendingUiAction::QueryOutcome { original, action }, result) => match result {
            Ok(AppResult::MutationCommitted { .. })
            | Ok(AppResult::MutationOutcome(MutationOutcome::Committed { .. }))
            | Ok(AppResult::MutationOutcome(MutationOutcome::Failed { .. })) => {
                handle_action(ui, shared, original, *action, result, preferences_observer);
            }
            _ => settle_uncertain_action(
                ui,
                shared,
                original,
                *action,
                "The mutation outcome could not be confirmed. Refresh before retrying.",
            ),
        },
        (_, Ok(_)) => {
            super::push_toast(ui, shared, "The application returned an unexpected result.")
        }
    }
}

fn commit_mutation(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    editor: Option<super::state::EditorCorrelation>,
    revision: cm_core::application::WorkspaceRevision,
    result: MutationResult,
) {
    {
        let mut state = shared.borrow_mut();
        state.revision = Some(revision);
        if let Some(ticket) = editor {
            state.committed_editors.insert(
                request_id,
                super::CommittedEditor {
                    request_id,
                    ticket: Some(ticket),
                    result,
                    connect_after_save: ticket.connect_after_save,
                },
            );
        }
    }
    // A mutation result supplies identity, not the full authoritative DTO.
    // Gate subsequent mutations until the accepted refresh reconciles it.
    require_refresh(ui, shared);
    submit_refresh(ui, shared);
}

/// Reconcile an accepted request before allowing another write. If the
/// service cannot accept the outcome query, keep the uncertainty visible and
/// release transient editor state so refresh remains available.
fn query_outcome(
    ui: &crate::AppWindow,
    shared: &super::SharedUiState,
    original: RequestId,
    action: PendingUiAction,
) {
    let query = super::submit(
        ui,
        shared,
        AppCommand::QueryOutcome {
            original_request_id: original,
        },
        PendingUiAction::QueryOutcome {
            original,
            action: Box::new(action.clone()),
        },
    );
    if query.is_some() {
        return;
    }
    settle_uncertain_action(
        ui,
        shared,
        original,
        action,
        "The result is uncertain and could not be queried. Refresh before retrying.",
    );
}

fn settle_uncertain_action(
    ui: &crate::AppWindow,
    shared: &super::SharedUiState,
    original: RequestId,
    action: PendingUiAction,
    message: &str,
) {
    require_refresh(ui, shared);
    match action {
        PendingUiAction::Mutation { editor } => {
            settle_editor_failure(ui, shared, original, editor, message)
        }
        PendingUiAction::MoveOrderedItem { .. } => {
            super::workspace::stop_order_plan(ui, shared);
        }
        PendingUiAction::SetPreferences { generation } => {
            let _ = super::preferences::settled(
                ui,
                shared,
                original,
                generation,
                Err(AppError::TransportUncertain {
                    request_id: original,
                }),
                None,
            );
        }
        PendingUiAction::Bootstrap
        | PendingUiAction::RefreshWorkspace
        | PendingUiAction::RequestControl => {
            super::push_toast(ui, shared, message);
        }
        PendingUiAction::QueryOutcome { .. } => unreachable!("nested outcome query"),
    }
}

fn settle_editor_failure(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    ticket: Option<super::state::EditorCorrelation>,
    message: &str,
) {
    let Some(ticket) = ticket else {
        super::push_toast(ui, shared, message);
        return;
    };
    let current_generation = {
        let mut state = shared.borrow_mut();
        match state.editor_mut(ticket.kind).as_mut() {
            Some(active)
                if active.instance == ticket.instance && active.pending == Some(request_id) =>
            {
                active.pending = None;
                active.connect_after_save = false;
                Some(active.edit_generation)
            }
            _ => None,
        }
    };
    let Some(current_generation) = current_generation else {
        super::push_toast(ui, shared, message);
        return;
    };
    super::set_editor_pending(ui, ticket.kind, false);
    let message = if ticket.kind == super::state::EditorKind::Credential
        && ui.get_shared_browser_credential_mode()
    {
        format!("{message} If you were changing a password, enter it again before retrying.")
    } else {
        message.to_owned()
    };
    if current_generation == ticket.edit_generation {
        super::set_editor_error(ui, ticket.kind, &message);
    } else {
        super::push_toast(ui, shared, &message);
    }
}

fn close_editor(ui: &crate::AppWindow, kind: super::state::EditorKind) {
    match kind {
        super::state::EditorKind::Profile => {
            let mut form = ui.get_profile_form();
            form.inline_password = "".into();
            ui.set_profile_form(form);
            ui.set_profile_ssh_advanced_expanded(false);
            ui.set_profile_ssh_keepalive_error("".into());
            ui.set_profile_ssh_startup_command_error("".into());
            ui.set_profile_editor_open(false);
        }
        super::state::EditorKind::Group => ui.set_group_editor_open(false),
        super::state::EditorKind::Credential => {
            let mut form = ui.get_cred_form();
            form.secret = "".into();
            form.passphrase = "".into();
            form.clear_secret = false;
            ui.set_cred_form(form);
            ui.set_cred_editor_open(false);
        }
        super::state::EditorKind::CredentialFolder => ui.set_cred_folder_editor_open(false),
    }
}

fn install_bootstrap(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    value: cm_core::application::BootstrapDto,
    preferences_observer: Option<&dyn Fn(&cm_core::application::GatewayPreferences)>,
) {
    let workspace = value.workspace.clone();
    let preferences = value.preferences.clone();
    let control_transfer_supported = value
        .capabilities
        .contains(&cm_core::application::Capability::ControlTransfer);
    let saved_credentials_supported = value
        .capabilities
        .contains(&cm_core::application::Capability::SavedCredentials);
    let secret_store_supported = value
        .capabilities
        .contains(&cm_core::application::Capability::SecretStore);
    let local_terminal_available = shared.borrow().native_local_terminal_available
        || value
            .capabilities
            .contains(&cm_core::application::Capability::GatewayTerminal);
    let (was_writable, writable);
    {
        let mut state = shared.borrow_mut();
        was_writable = !state.authority_latched_closed
            && state.control == Some(ApplicationControl::ControlledByThisApplication);
        state.revision = Some(workspace.revision);
        state.workspace = Some(workspace.clone());
        let live_ids: std::collections::HashSet<cm_core::ConnectionId> =
            workspace.connections.iter().map(|c| c.id).collect();
        state
            .session_recents
            .retain(|(id, _)| live_ids.contains(id));
        state.preferences = Some(value.preferences.clone());
        if !state.authority_observed && !state.authority_latched_closed {
            state.control = Some(value.control);
        }
        state.bootstrap = Some(value);
        state.refresh_required = false;
        writable = !state.authority_latched_closed
            && state.control == Some(ApplicationControl::ControlledByThisApplication);
    }
    ui.set_workspace_control_transfer_supported(control_transfer_supported);
    ui.set_workspace_saved_credentials_supported(saved_credentials_supported);
    ui.set_workspace_secret_store_supported(secret_store_supported);
    ui.set_local_terminal_available(local_terminal_available);
    ui.set_workspace_writable(writable);
    if writable && !was_writable {
        super::sessions::resample_rdp_surface(ui);
    }
    super::workspace::install_workspace_models(ui, shared, &workspace);
    super::sessions::refresh_recents(ui, shared);
    super::preferences::install_preferences(ui, &preferences, shared);
    if let Some(observer) = preferences_observer {
        observer(&preferences);
    }
    ui.set_workspace_loading(false);
    ui.set_workspace_load_error("".into());
    ui.set_workspace_refresh_required(false);
    ui.set_workspace_refresh_pending(false);
    update_control_request_availability(ui, shared);
    super::preferences::after_workspace_refresh(ui, shared);
    super::sessions::refresh_session_actions(ui, shared);
}

fn settle_control_request(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    result: Result<AppResult, AppError>,
) {
    if shared.borrow().control_request != Some(request_id) {
        return;
    }
    match result {
        Ok(AppResult::ControlTransferRequested) => {
            super::push_toast(
                ui,
                shared,
                "Control request accepted. Waiting for an authority update.",
            );
        }
        Err(error) => {
            shared.borrow_mut().control_request = None;
            ui.set_workspace_control_request_pending(false);
            super::push_toast(
                ui,
                shared,
                &format!("Control request failed: {}", describe_error(&error)),
            );
        }
        Ok(_) => {
            shared.borrow_mut().control_request = None;
            ui.set_workspace_control_request_pending(false);
            super::push_toast(
                ui,
                shared,
                "Control request returned an unexpected response.",
            );
        }
    }
}

fn settle_preferences(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    request_id: RequestId,
    generation: u64,
    result: Result<MutationResult, AppError>,
    revision: Option<cm_core::application::WorkspaceRevision>,
    preferences_observer: Option<&dyn Fn(&cm_core::application::GatewayPreferences)>,
) {
    if let Some(value) =
        super::preferences::settled(ui, shared, request_id, generation, result, revision)
        && let Some(observer) = preferences_observer
    {
        observer(&value);
    }
}

pub(super) fn install_workspace(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    value: WorkspaceDto,
) {
    {
        let mut state = shared.borrow_mut();
        state.revision = Some(value.revision);
        state.workspace = Some(value.clone());
        let live_ids: std::collections::HashSet<cm_core::ConnectionId> =
            value.connections.iter().map(|c| c.id).collect();
        state
            .session_recents
            .retain(|(id, _)| live_ids.contains(id));
        state.refresh_required = false;
    }
    super::workspace::install_workspace_models(ui, shared, &value);
    super::sessions::refresh_session_colors(ui, shared);
    super::sessions::refresh_tab_can_duplicate(ui, shared);
    super::sessions::refresh_recents(ui, shared);
    reconcile_committed_editor(ui, shared);
    ui.set_workspace_loading(false);
    ui.set_workspace_refresh_required(false);
    ui.set_workspace_refresh_pending(false);
    ui.set_workspace_load_error("".into());
    update_control_request_availability(ui, shared);
    super::preferences::after_workspace_refresh(ui, shared);
}

fn reconcile_committed_editor(ui: &crate::AppWindow, shared: &super::state::SharedUiState) {
    let committed = std::mem::take(&mut shared.borrow_mut().committed_editors);
    for committed in committed.into_values() {
        reconcile_one_committed_editor(ui, shared, committed);
    }
}

fn reconcile_one_committed_editor(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    committed: super::CommittedEditor,
) {
    let Some(ticket) = committed.ticket else {
        return;
    };
    let mut state = shared.borrow_mut();
    let Some(active) = state.editor_mut(ticket.kind).as_mut() else {
        return;
    };
    if active.instance != ticket.instance
        || active.pending.is_some_and(|id| id != committed.request_id)
    {
        return;
    }
    active.pending = None;
    super::set_editor_pending(ui, ticket.kind, false);
    let identity_matches = apply_committed_identity(ui, ticket.kind, &committed.result);
    if identity_matches && active.edit_generation == ticket.edit_generation {
        let active_connect_after_save = active.connect_after_save;
        let can_connect = !state.authority_latched_closed
            && state.control == Some(ApplicationControl::ControlledByThisApplication);
        let connect_id = if can_connect
            && committed.connect_after_save
            && active_connect_after_save
            && ticket.kind == super::state::EditorKind::Profile
        {
            match committed.result {
                MutationResult::ConnectionId(id) => Some(id),
                _ => None,
            }
        } else {
            None
        };
        if ticket.kind == super::state::EditorKind::Profile {
            state.profile_duplicate_settings = None;
        }
        *state.editor_mut(ticket.kind) = None;
        close_editor(ui, ticket.kind);
        drop(state);
        if let Some(saved_id) = connect_id {
            super::sessions::open_saved_connection_new_tab(ui, shared, saved_id);
        }
    } else if !identity_matches {
        super::set_editor_error(
            ui,
            ticket.kind,
            "The application returned an unexpected saved identity. Refresh and retry.",
        );
        drop(state);
        super::push_toast(
            ui,
            shared,
            "The application returned an unexpected saved identity.",
        );
    }
}

fn apply_committed_identity(
    ui: &crate::AppWindow,
    kind: super::state::EditorKind,
    result: &MutationResult,
) -> bool {
    let id = match (kind, result) {
        (super::state::EditorKind::Profile, MutationResult::ConnectionId(id)) => {
            Some(crate::domain_ui_id::connection_id_text(*id))
        }
        (super::state::EditorKind::Group, MutationResult::GroupId(id)) => {
            Some(crate::domain_ui_id::group_id_text(*id))
        }
        (super::state::EditorKind::Credential, MutationResult::CredentialId(id)) => {
            Some(crate::domain_ui_id::credential_id_text(*id))
        }
        (super::state::EditorKind::CredentialFolder, MutationResult::CredentialFolderId(id)) => {
            Some(crate::domain_ui_id::credential_folder_id_text(*id))
        }
        _ => None,
    };
    let Some(id) = id else { return false };
    match kind {
        super::state::EditorKind::Profile => {
            let mut form = ui.get_profile_form();
            form.id = id.clone();
            ui.set_profile_form(form);
        }
        super::state::EditorKind::Group => {
            let mut form = ui.get_group_form();
            form.id = id.clone();
            ui.set_group_form(form);
        }
        super::state::EditorKind::Credential => {
            let mut form = ui.get_cred_form();
            form.id = id.clone();
            ui.set_cred_form(form);
        }
        super::state::EditorKind::CredentialFolder => {
            let mut form = ui.get_cred_folder_form();
            form.id = id;
            ui.set_cred_folder_form(form);
        }
    }
    true
}

fn release_committed_editor_after_refresh_failure(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    error: &AppError,
) {
    let committed = shared
        .borrow()
        .committed_editors
        .values()
        .cloned()
        .collect::<Vec<_>>();
    for committed in committed {
        let Some(ticket) = committed.ticket else {
            continue;
        };
        let mut state = shared.borrow_mut();
        if let Some(active) = state.editor_mut(ticket.kind).as_mut()
            && active.instance == ticket.instance
            && active.pending == Some(committed.request_id)
        {
            active.pending = None;
            super::set_editor_pending(ui, ticket.kind, false);
            super::set_editor_error(
                ui,
                ticket.kind,
                &format!("Saved, but workspace refresh failed: {error:?}. Retry refresh."),
            );
        }
    }
}

pub(super) fn require_refresh(ui: &crate::AppWindow, shared: &super::state::SharedUiState) {
    shared.borrow_mut().refresh_required = true;
    ui.set_workspace_refresh_required(true);
    update_control_request_availability(ui, shared);
}

fn clear_profile_connect_after_save(state: &mut super::state::UiState) {
    if let Some(editor) = state.profile_editor.as_mut() {
        editor.connect_after_save = false;
    }
    for committed in state.committed_editors.values_mut() {
        committed.connect_after_save = false;
    }
}

pub(super) fn revoke_control_for_error(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
    error: &AppError,
) {
    match error {
        AppError::NotController => {
            let mut state = shared.borrow_mut();
            state.authority_observed = true;
            if !state.authority_latched_closed {
                state.control = Some(ApplicationControl::ReadOnlyOtherApplication);
            }
            clear_profile_connect_after_save(&mut state);
            state.sessions.clear_rdp_input();
            ui.set_workspace_writable(false);
            drop(state);
            super::sessions::invalidate_rdp_geometry(shared);
            update_control_request_availability(ui, shared);
            super::sessions::refresh_session_actions(ui, shared);
            super::palette::refresh_open_normal_palette(ui, shared);
        }
        AppError::StaleEpoch => {
            let mut state = shared.borrow_mut();
            state.authority_observed = true;
            state.authority_latched_closed = true;
            state.control = None;
            clear_profile_connect_after_save(&mut state);
            state.sessions.clear_rdp_input();
            ui.set_workspace_writable(false);
            drop(state);
            super::sessions::invalidate_rdp_geometry(shared);
            update_control_request_availability(ui, shared);
            super::sessions::refresh_session_actions(ui, shared);
            super::palette::refresh_open_normal_palette(ui, shared);
        }
        _ => {}
    }
}

fn update_control_request_availability(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
) {
    let available = {
        let state = shared.borrow();
        state.bootstrap.as_ref().is_some_and(|bootstrap| {
            bootstrap
                .capabilities
                .contains(&cm_core::application::Capability::ControlTransfer)
        }) && state.control == Some(ApplicationControl::ReadOnlyOtherApplication)
            && !state.authority_latched_closed
            && !state.refresh_required
            && state.workspace.is_some()
            && state.revision.is_some()
    };
    ui.set_workspace_control_request_available(available);
}

pub(super) fn submit_refresh(ui: &crate::AppWindow, shared: &super::state::SharedUiState) {
    ui.set_workspace_refresh_pending(true);
    if super::submit(
        ui,
        shared,
        AppCommand::ListWorkspace,
        PendingUiAction::RefreshWorkspace,
    )
    .is_none()
    {
        ui.set_workspace_refresh_pending(false);
        require_refresh(ui, shared);
    }
}

/// Consume a browser-import completion after event draining, outside any
/// BrowserApplication callback borrow, and reconcile through the normal path.
pub(super) fn consume_browser_import_refresh(
    ui: &crate::AppWindow,
    shared: &super::state::SharedUiState,
) {
    let pending = shared.borrow_mut().browser_import_refresh_pending.take();
    if pending.is_some() {
        require_refresh(ui, shared);
        submit_refresh(ui, shared);
    }
}

fn handle_notification(
    ui: &crate::AppWindow,
    shared: &super::SharedUiState,
    notification: AppNotification,
) {
    if super::sessions::handle_notification(ui, shared, &notification) {
        return;
    }
    match notification {
        AppNotification::ControlChanged { control } => {
            let (was_writable, writable, request_satisfied) = {
                let mut state = shared.borrow_mut();
                let was_writable = !state.authority_latched_closed
                    && state.control == Some(ApplicationControl::ControlledByThisApplication);
                state.authority_observed = true;
                let request_satisfied = control == ApplicationControl::ControlledByThisApplication
                    && state.control_request.take().is_some();
                if !state.authority_latched_closed {
                    state.control = Some(control);
                }
                if control != ApplicationControl::ControlledByThisApplication {
                    clear_profile_connect_after_save(&mut state);
                    state.sessions.clear_rdp_input();
                }
                (
                    was_writable,
                    !state.authority_latched_closed
                        && state.control == Some(ApplicationControl::ControlledByThisApplication),
                    request_satisfied,
                )
            };
            ui.set_workspace_writable(writable);
            if !writable {
                super::sessions::invalidate_rdp_geometry(shared);
            }
            super::sessions::refresh_session_actions(ui, shared);
            super::palette::refresh_open_normal_palette(ui, shared);
            if writable && !was_writable {
                super::sessions::resample_rdp_surface(ui);
            }
            if request_satisfied {
                ui.set_workspace_control_request_pending(false);
                dismiss_control_request_toast(ui, shared);
            }
            update_control_request_availability(ui, shared);
            if !writable {
                discard_order_plan(shared, ui);
                super::push_toast(
                    ui,
                    shared,
                    "Workspace control changed. This browser is now read-only.",
                );
            }
        }
        AppNotification::ApplicationFailure { reason } => {
            {
                let mut state = shared.borrow_mut();
                state.authority_observed = true;
                state.authority_latched_closed = true;
                state.control = None;
                state.control_request = None;
                clear_profile_connect_after_save(&mut state);
                state.sessions.clear_rdp_input();
            }
            super::sessions::invalidate_rdp_geometry(shared);
            ui.set_workspace_writable(false);
            super::sessions::refresh_session_actions(ui, shared);
            super::palette::refresh_open_normal_palette(ui, shared);
            ui.set_workspace_control_request_pending(false);
            update_control_request_availability(ui, shared);
            discard_order_plan(shared, ui);
            super::push_toast(
                ui,
                shared,
                &format!("Application state is uncertain ({reason:?}); reconnect before editing."),
            );
        }
        _ => {}
    }
}

fn dismiss_control_request_toast(ui: &crate::AppWindow, shared: &super::SharedUiState) {
    const MESSAGE: &str = "Control request accepted. Waiting for an authority update.";

    let model = shared.borrow().toast_model.clone();
    for index in (0..model.row_count()).rev() {
        if model
            .row_data(index)
            .is_some_and(|toast| toast.message.as_str() == MESSAGE)
        {
            model.remove(index);
        }
    }
    ui.set_toasts(slint::ModelRc::from(model));
}

fn discard_order_plan(shared: &super::state::SharedUiState, ui: &crate::AppWindow) {
    let plan = shared.borrow_mut().ordering_plan.take();
    if plan.is_some_and(|plan| plan.kind == super::state::OrderKind::CredentialFolders) {
        ui.set_cred_folder_reorder_pending(false);
    }
}

fn describe_error(error: &AppError) -> String {
    match error {
        AppError::NotController => "this browser does not hold workspace control".into(),
        AppError::StaleEpoch => "the gateway restarted; reconnect before editing".into(),
        AppError::StaleSession => "the session is no longer active".into(),
        _ => format!("{error:?}"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    use cm_core::application::{
        AppCommand, AppError, AppEvent, AppNotification, AppResult, Application,
        ApplicationControl, ApplicationFailureKind, ApplicationMailbox, Capability,
        GatewayPreferences, MutationMeta, MutationOutcome, MutationResult, RequestId, ResultClass,
        SubmitError, WorkspaceDto, WorkspaceMutation, WorkspaceRevision,
    };
    use cm_core::{AccentColor, Density, TerminalTheme, ThemeMode};
    use slint::VecModel;
    use slint::{ComponentHandle, Model};

    use super::*;
    use crate::{
        ToastEntry,
        application_ui::{
            BrowserImportExportUiObserver, PendingUiAction,
            state::{EditorKind, UiState},
        },
    };

    thread_local! {
        static BACKEND_READY: Cell<bool> = const { Cell::new(false) };
    }

    #[derive(Default)]
    struct TestApplication {
        mailbox: RefCell<ApplicationMailbox>,
        reject_next: Cell<bool>,
    }

    impl Application for TestApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            if self.reject_next.replace(false) {
                return Err(SubmitError::QueueFull);
            }
            let mut mailbox = self.mailbox.borrow_mut();
            let result_class = if matches!(
                &command,
                AppCommand::Bootstrap | AppCommand::ListWorkspace | AppCommand::QueryOutcome { .. }
            ) {
                ResultClass::Workspace
            } else {
                ResultClass::Standard
            };
            let id = mailbox.accept(command)?;
            mailbox.reserve_result(id, result_class)?;
            Ok(id)
        }

        fn try_recv(&self) -> Option<AppEvent> {
            self.mailbox.borrow_mut().try_recv()
        }
    }

    fn setup() -> (
        crate::AppWindow,
        Rc<TestApplication>,
        super::super::SharedUiState,
    ) {
        BACKEND_READY.with(|ready| {
            if !ready.get() {
                i_slint_backend_testing::init_no_event_loop();
                ready.set(true);
            }
        });
        let ui = crate::AppWindow::new().expect("AppWindow::new");
        let app = Rc::new(TestApplication::default());
        let toast = Rc::new(VecModel::from(Vec::<ToastEntry>::new()));
        let shared = Rc::new(RefCell::new(UiState::new(
            app.clone(),
            toast,
            Rc::new(super::super::state::NoopTerminalPresentationObserver),
            cm_core::StreamStagingBudget::with_limit(1024 * 1024),
        )));
        shared.borrow_mut().revision = Some(WorkspaceRevision(1));
        shared.borrow_mut().control = Some(ApplicationControl::ControlledByThisApplication);
        ui.set_workspace_writable(true);
        (ui, app, shared)
    }

    #[test]
    fn local_terminal_availability_tracks_bootstrap_capability_and_native_source() {
        let (ui, _app, shared) = setup();
        shared.borrow_mut().native_local_terminal_available = false;
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ControlledByThisApplication,
                vec![],
            ),
            None,
        );
        assert!(!ui.get_local_terminal_available());

        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ControlledByThisApplication,
                vec![Capability::GatewayTerminal],
            ),
            None,
        );
        assert!(ui.get_local_terminal_available());

        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ControlledByThisApplication,
                vec![],
            ),
            None,
        );
        assert!(!ui.get_local_terminal_available());

        shared.borrow_mut().native_local_terminal_available = true;
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ControlledByThisApplication,
                vec![],
            ),
            None,
        );
        assert!(ui.get_local_terminal_available());
    }

    #[test]
    fn browser_import_commit_queues_one_deferred_authoritative_refresh() {
        let (ui, app, shared) = setup();
        let observer = super::super::import_export::Observer {
            ui: ui.as_weak(),
            state: shared.clone(),
        };
        let committed = super::super::BrowserImportExportUiState::ImportCommitted {
            filename: "workspace.json".into(),
            preview: cm_core::application::ImportPreviewDto {
                preview_id: cm_core::application::PreviewId(1),
                revision: 7,
                format: cm_core::application::ImportFormat::ConManJson,
                profile_counts: cm_core::application::ImportCounts {
                    connections: 1,
                    groups: 0,
                    credentials: 0,
                    credential_folders: 0,
                },
                warnings: vec![],
                contains_secrets: false,
            },
            secrets_imported: 0,
            new_revision: 8,
        };

        // The observer only queues UI state; it does not submit while the
        // BrowserApplication may still be notifying under its shared borrow.
        observer.changed(committed.clone());
        observer.changed(committed);
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
        assert!(shared.borrow().browser_import_refresh_pending.is_some());

        consume_browser_import_refresh(&ui, &shared);
        assert!(shared.borrow().browser_import_refresh_pending.is_none());
        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
        let (refresh, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));

        // The authoritative response, not the import completion metadata,
        // updates the UI's visible workspace revision and model.
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(8),
                connections: vec![crate::tree::new_local_connection("Imported", None, 0)],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );
        assert_eq!(shared.borrow().revision, Some(WorkspaceRevision(8)));
        assert_eq!(
            shared.borrow().workspace.as_ref().unwrap().revision,
            WorkspaceRevision(8)
        );
        assert_eq!(
            shared.borrow().workspace.as_ref().unwrap().connections[0].name,
            "Imported"
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);

        // Re-presenting the same commit cannot submit another refresh.
        observer.changed(super::super::BrowserImportExportUiState::ImportCommitted {
            filename: "workspace.json".into(),
            preview: cm_core::application::ImportPreviewDto {
                preview_id: cm_core::application::PreviewId(1),
                revision: 7,
                format: cm_core::application::ImportFormat::ConManJson,
                profile_counts: cm_core::application::ImportCounts {
                    connections: 1,
                    groups: 0,
                    credentials: 0,
                    credential_folders: 0,
                },
                warnings: vec![],
                contains_secrets: false,
            },
            secrets_imported: 0,
            new_revision: 8,
        });
        consume_browser_import_refresh(&ui, &shared);
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
    }

    fn recovery_workspace(
        revision: WorkspaceRevision,
        recovery_required: Box<[cm_core::application::SecretRefId]>,
    ) -> WorkspaceDto {
        WorkspaceDto {
            revision,
            connections: vec![],
            groups: vec![],
            credentials: vec![],
            credential_folders: vec![],
            recovery_required,
        }
    }

    #[test]
    fn orphan_recovery_cancel_is_inert_and_confirmation_submits_typed_delete_once() {
        let (ui, app, shared) = setup();
        let reference = cm_core::application::SecretRefId::Credential {
            id: cm_core::CredentialId::new(31),
            purpose: cm_core::CredentialPurpose::Password,
        };
        shared.borrow_mut().workspace = Some(recovery_workspace(
            WorkspaceRevision(7),
            Box::new([reference]),
        ));
        shared.borrow_mut().revision = Some(WorkspaceRevision(7));
        super::super::recovery::install(&ui, shared.borrow().workspace.as_ref().unwrap());
        super::super::recovery::wire_recovery(&ui, &shared);

        ui.invoke_recovery_confirm_orphan_delete(0);
        assert!(ui.get_recovery_confirm_open());
        assert_eq!(
            shared.borrow().recovery_confirmation,
            Some((reference, WorkspaceRevision(7)))
        );
        ui.invoke_recovery_cancel_delete();
        assert!(!ui.get_recovery_confirm_open());
        assert_eq!(shared.borrow().recovery_confirmation, None);
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
        assert_eq!(ui.get_recovery_rows().row_count(), 1);

        ui.invoke_recovery_confirm_orphan_delete(0);
        ui.invoke_recovery_delete_confirmed();
        let (request, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(
            command,
            AppCommand::Mutate {
                meta: MutationMeta { expected_revision: WorkspaceRevision(7) },
                operation: WorkspaceMutation::DeleteCredential { id }
            } if id == cm_core::CredentialId::new(31)
        ));
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(8),
                result: MutationResult::Deleted,
            }),
        );
        // A commit acknowledgement does not retire the card. Only the
        // authoritative workspace response does.
        assert_eq!(ui.get_recovery_rows().row_count(), 1);
        let (refresh, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(recovery_workspace(
                WorkspaceRevision(8),
                Box::new([]),
            ))),
        );
        assert_eq!(ui.get_recovery_rows().row_count(), 0);
    }

    #[test]
    fn stale_or_removed_orphan_confirmation_submits_no_mutation() {
        let (ui, app, shared) = setup();
        let reference = cm_core::application::SecretRefId::Connection {
            id: cm_core::ConnectionId::new(41),
            purpose: cm_core::CredentialPurpose::Password,
        };
        shared.borrow_mut().workspace = Some(recovery_workspace(
            WorkspaceRevision(3),
            Box::new([reference]),
        ));
        shared.borrow_mut().revision = Some(WorkspaceRevision(3));
        super::super::recovery::wire_recovery(&ui, &shared);
        ui.invoke_recovery_confirm_orphan_delete(0);
        shared.borrow_mut().revision = Some(WorkspaceRevision(4));
        ui.invoke_recovery_delete_confirmed();
        let (refresh, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(recovery_workspace(
                WorkspaceRevision(4),
                Box::new([reference]),
            ))),
        );

        ui.invoke_recovery_confirm_orphan_delete(0);
        shared
            .borrow_mut()
            .workspace
            .as_mut()
            .unwrap()
            .recovery_required = Box::new([]);
        ui.invoke_recovery_delete_confirmed();
        let (refresh, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(recovery_workspace(
                WorkspaceRevision(4),
                Box::new([]),
            ))),
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
        assert_eq!(ui.get_recovery_rows().row_count(), 0);
    }

    #[test]
    fn orphan_connection_confirmation_uses_existing_connection_delete_command() {
        let (ui, app, shared) = setup();
        let reference = cm_core::application::SecretRefId::Connection {
            id: cm_core::ConnectionId::new(42),
            purpose: cm_core::CredentialPurpose::Password,
        };
        shared.borrow_mut().workspace = Some(recovery_workspace(
            WorkspaceRevision(9),
            Box::new([reference]),
        ));
        shared.borrow_mut().revision = Some(WorkspaceRevision(9));
        super::super::recovery::install(&ui, shared.borrow().workspace.as_ref().unwrap());
        super::super::recovery::wire_recovery(&ui, &shared);
        ui.invoke_recovery_confirm_orphan_delete(0);
        ui.invoke_recovery_delete_confirmed();
        let (_, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(
            command,
            AppCommand::Mutate {
                meta: MutationMeta { expected_revision: WorkspaceRevision(9) },
                operation: WorkspaceMutation::DeleteConnection { id }
            } if id == cm_core::ConnectionId::new(42)
        ));
    }

    #[test]
    fn present_recovery_owner_opens_existing_credential_editor() {
        let (ui, _app, shared) = setup();
        let id = cm_core::CredentialId::new(43);
        let reference = cm_core::application::SecretRefId::Credential {
            id,
            purpose: cm_core::CredentialPurpose::Password,
        };
        let mut workspace = recovery_workspace(WorkspaceRevision(10), Box::new([reference]));
        workspace.credentials.push(cm_core::Credential {
            id,
            name: "Present account".into(),
            kind: cm_core::CredentialKind::Password,
            folder_id: None,
            username: Some("operator".into()),
        });
        shared.borrow_mut().workspace = Some(workspace);
        shared.borrow_mut().revision = Some(WorkspaceRevision(10));
        super::super::workspace::wire_workspace(&ui, &shared);
        super::super::recovery::install(&ui, shared.borrow().workspace.as_ref().unwrap());
        super::super::recovery::wire_recovery(&ui, &shared);
        ui.invoke_recovery_edit_owner(0);
        assert!(ui.get_cred_editor_open());
        assert_eq!(ui.get_cred_form().id.to_string(), "43");
        assert_eq!(ui.get_recovery_rows().row_count(), 1);
    }

    #[test]
    fn present_ssh_recovery_deletes_submit_from_browser_recovery_action() {
        let (ui, app, shared) = setup();
        ui.set_shared_browser_credential_mode(true);
        ui.set_workspace_saved_credentials_supported(false);
        ui.set_workspace_secret_store_supported(false);
        let key_id = cm_core::CredentialId::new(61);
        let passphrase_id = cm_core::CredentialId::new(62);
        let references = Box::new([
            cm_core::application::SecretRefId::Credential {
                id: key_id,
                purpose: cm_core::CredentialPurpose::SshKey,
            },
            cm_core::application::SecretRefId::Credential {
                id: passphrase_id,
                purpose: cm_core::CredentialPurpose::SshPassphrase,
            },
        ]);
        let mut workspace = recovery_workspace(WorkspaceRevision(11), references);
        workspace.credentials = vec![
            cm_core::Credential {
                id: key_id,
                name: "SSH key".into(),
                kind: cm_core::CredentialKind::SshKey,
                folder_id: None,
                username: Some("operator".into()),
            },
            cm_core::Credential {
                id: passphrase_id,
                name: "SSH key with passphrase".into(),
                kind: cm_core::CredentialKind::SshKeyWithPassphrase,
                folder_id: None,
                username: Some("operator".into()),
            },
        ];
        shared.borrow_mut().workspace = Some(workspace);
        shared.borrow_mut().revision = Some(WorkspaceRevision(11));
        super::super::recovery::install(&ui, shared.borrow().workspace.as_ref().unwrap());
        super::super::recovery::wire_recovery(&ui, &shared);

        for (index, expected) in [(0, key_id), (1, passphrase_id)] {
            ui.invoke_recovery_delete_present_owner(index);
            let (_, command) = app.mailbox.borrow_mut().take_command().unwrap();
            assert!(matches!(
                command,
                AppCommand::Mutate {
                    meta: MutationMeta { expected_revision: WorkspaceRevision(11) },
                    operation: WorkspaceMutation::DeleteCredential { id }
                } if id == expected
            ));
        }
    }

    #[test]
    fn present_recovery_edit_rejects_password_reference_with_wrong_owner_kind() {
        let (ui, app, shared) = setup();
        let id = cm_core::CredentialId::new(64);
        let reference = cm_core::application::SecretRefId::Credential {
            id,
            purpose: cm_core::CredentialPurpose::Password,
        };
        let mut workspace = recovery_workspace(WorkspaceRevision(13), Box::new([reference]));
        workspace.credentials.push(cm_core::Credential {
            id,
            name: "SSH key".into(),
            kind: cm_core::CredentialKind::SshKey,
            folder_id: None,
            username: Some("operator".into()),
        });
        shared.borrow_mut().workspace = Some(workspace);
        shared.borrow_mut().revision = Some(WorkspaceRevision(13));
        super::super::recovery::wire_recovery(&ui, &shared);

        ui.invoke_recovery_edit_owner(0);
        assert!(!ui.get_cred_editor_open());
        let (_, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
    }

    #[test]
    fn present_recovery_delete_rejects_reference_with_wrong_owner_kind() {
        let (ui, app, shared) = setup();
        let id = cm_core::CredentialId::new(63);
        let reference = cm_core::application::SecretRefId::Credential {
            id,
            purpose: cm_core::CredentialPurpose::SshPassphrase,
        };
        let mut workspace = recovery_workspace(WorkspaceRevision(12), Box::new([reference]));
        workspace.credentials.push(cm_core::Credential {
            id,
            name: "SSH key".into(),
            kind: cm_core::CredentialKind::SshKey,
            folder_id: None,
            username: Some("operator".into()),
        });
        shared.borrow_mut().workspace = Some(workspace);
        shared.borrow_mut().revision = Some(WorkspaceRevision(12));
        super::super::recovery::wire_recovery(&ui, &shared);

        ui.invoke_recovery_delete_present_owner(0);
        let (_, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
    }

    #[test]
    fn failed_and_uncertain_orphan_deletes_retain_card_and_query_only_original_request() {
        let (ui, app, shared) = setup();
        let reference = cm_core::application::SecretRefId::Credential {
            id: cm_core::CredentialId::new(51),
            purpose: cm_core::CredentialPurpose::Password,
        };
        shared.borrow_mut().workspace = Some(recovery_workspace(
            WorkspaceRevision(5),
            Box::new([reference]),
        ));
        shared.borrow_mut().revision = Some(WorkspaceRevision(5));
        super::super::recovery::install(&ui, shared.borrow().workspace.as_ref().unwrap());
        super::super::recovery::wire_recovery(&ui, &shared);
        super::super::workspace::wire_refresh(&ui, &shared);

        ui.invoke_recovery_confirm_orphan_delete(0);
        ui.invoke_recovery_delete_confirmed();
        let (failed, _) = app.mailbox.borrow_mut().take_command().unwrap();
        deliver(&app, &ui, &shared, failed, Err(AppError::PersistenceFailed));
        assert_eq!(ui.get_recovery_rows().row_count(), 1);

        ui.invoke_recovery_confirm_orphan_delete(0);
        ui.invoke_recovery_delete_confirmed();
        let (original, _) = app.mailbox.borrow_mut().take_command().unwrap();
        deliver(
            &app,
            &ui,
            &shared,
            original,
            Err(AppError::TransportUncertain {
                request_id: original,
            }),
        );
        let (query, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(
            matches!(command, AppCommand::QueryOutcome { original_request_id } if original_request_id == original)
        );
        deliver(
            &app,
            &ui,
            &shared,
            query,
            Ok(AppResult::MutationOutcome(MutationOutcome::Unknown {
                current_revision: WorkspaceRevision(5),
                reason: cm_core::application::UnknownOutcomeReason::NotRetained,
            })),
        );
        assert_eq!(ui.get_recovery_rows().row_count(), 1);
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
        ui.invoke_retry_workspace_refresh();
        let (refresh, command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(command, AppCommand::ListWorkspace));
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(recovery_workspace(
                WorkspaceRevision(5),
                Box::new([reference]),
            ))),
        );
        assert_eq!(ui.get_recovery_rows().row_count(), 1);
    }

    fn prefs() -> GatewayPreferences {
        GatewayPreferences {
            theme: ThemeMode::Dark,
            accent_color: AccentColor::Blue,
            density: Density::Compact,
            terminal_theme: TerminalTheme::Dark,
            bundled_font: cm_core::application::BundledFont::JetBrainsMonoNerdFontMono,
            font_size: 14,
            scrollback_limit: 10_000,
            always_show_scrollbar: false,
            plain_copy_paste_shortcuts: false,
            copy_on_select: false,
            confirm_close_active_tab: true,
        }
    }

    #[test]
    fn browser_workspace_writes_require_explicit_controller_authority() {
        let (ui, app, shared) = setup();
        shared.borrow_mut().control = None;
        ui.set_workspace_writable(false);
        let command = AppCommand::Mutate {
            meta: MutationMeta {
                expected_revision: WorkspaceRevision(1),
            },
            operation: WorkspaceMutation::SetPreferences { value: prefs() },
        };
        assert!(
            super::super::submit(
                &ui,
                &shared,
                command,
                PendingUiAction::SetPreferences { generation: 1 },
            )
            .is_none()
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);

        shared.borrow_mut().control = Some(ApplicationControl::Available);
        assert!(
            super::super::submit(
                &ui,
                &shared,
                AppCommand::Mutate {
                    meta: MutationMeta {
                        expected_revision: WorkspaceRevision(1),
                    },
                    operation: WorkspaceMutation::SetPreferences { value: prefs() },
                },
                PendingUiAction::SetPreferences { generation: 2 },
            )
            .is_none()
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);

        shared.borrow_mut().control = Some(ApplicationControl::ControlledByThisApplication);
        assert!(
            super::super::submit(
                &ui,
                &shared,
                AppCommand::Mutate {
                    meta: MutationMeta {
                        expected_revision: WorkspaceRevision(1),
                    },
                    operation: WorkspaceMutation::SetPreferences { value: prefs() },
                },
                PendingUiAction::SetPreferences { generation: 3 },
            )
            .is_some()
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
    }

    #[test]
    fn control_notifications_gate_writes_and_overflow_clears_authority() {
        let (ui, _app, shared) = setup();
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ControlledByThisApplication,
            },
        );
        assert!(ui.get_workspace_writable());
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            },
        );
        assert!(!ui.get_workspace_writable());
        assert_eq!(
            shared.borrow().control,
            Some(ApplicationControl::ReadOnlyOtherApplication)
        );
        handle_notification(
            &ui,
            &shared,
            AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::NotificationOverflow,
            },
        );
        assert!(!ui.get_workspace_writable());
        assert_eq!(shared.borrow().control, None);
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ControlledByThisApplication,
            },
        );
        assert!(!ui.get_workspace_writable());
        assert_eq!(shared.borrow().control, None);
    }

    #[cfg(feature = "ui-introspection")]
    #[test]
    fn request_control_button_submits_once_and_waits_for_authoritative_notification() {
        use i_slint_backend_testing::ElementHandle;
        use slint::LogicalSize;
        use slint::platform::WindowEvent;

        let (ui, app, shared) = setup();
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ReadOnlyOtherApplication,
                vec![Capability::ControlTransfer],
            ),
            None,
        );
        super::super::workspace::wire_workspace(&ui, &shared);
        assert!(ui.get_workspace_control_transfer_supported());
        assert!(ui.get_workspace_control_request_available());
        assert!(!ui.get_workspace_writable());

        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(1280.0, 800.0),
        });
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(1));
        let request_button =
            ElementHandle::find_by_element_id(&ui, "AppWindow::request-control-connections-btn")
                .next()
                .expect("capable read-only workspace shows the recovery button");
        assert!(request_button.size().width > 0.0 && request_button.size().height > 0.0);
        request_button.mock_single_click(slint::platform::PointerEventButton::Left);

        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
        assert!(ui.get_workspace_control_request_pending());
        let (request_id, command) = app
            .mailbox
            .borrow_mut()
            .take_command()
            .expect("trusted button click submits RequestControl");
        assert!(matches!(command, AppCommand::RequestControl));

        // A disabled duplicate click and a direct duplicate callback are both
        // inert while the exact accepted request is pending.
        request_button.mock_single_click(slint::platform::PointerEventButton::Left);
        ui.invoke_request_workspace_control();
        assert_eq!(app.mailbox.borrow().accepted_count(), 1);

        deliver(
            &app,
            &ui,
            &shared,
            request_id,
            Ok(AppResult::ControlTransferRequested),
        );
        assert!(!ui.get_workspace_writable());
        assert!(ui.get_workspace_control_request_pending());
        assert!(ui.get_workspace_control_request_available());
        assert_eq!(shared.borrow().control_request, Some(request_id));
        assert_eq!(
            shared.borrow().control,
            Some(ApplicationControl::ReadOnlyOtherApplication)
        );
        let toast_model = shared.borrow().toast_model.clone();
        assert!((0..toast_model.row_count()).any(|index| {
            toast_model.row_data(index).is_some_and(|toast| {
                toast.message.as_str()
                    == "Control request accepted. Waiting for an authority update."
            })
        }));
        ui.invoke_request_workspace_control();
        request_button.mock_single_click(slint::platform::PointerEventButton::Left);
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
        assert!(app.mailbox.borrow_mut().take_command().is_none());
        assert_eq!(shared.borrow().control_request, Some(request_id));
        assert!(ui.get_workspace_control_request_pending());

        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ControlledByThisApplication,
            },
        );
        assert!(ui.get_workspace_writable());
        assert!(!ui.get_workspace_control_request_pending());
        assert!(!ui.get_workspace_control_request_available());
        let toast_model = shared.borrow().toast_model.clone();
        assert!(!(0..toast_model.row_count()).any(|index| {
            toast_model.row_data(index).is_some_and(|toast| {
                toast.message.as_str()
                    == "Control request accepted. Waiting for an authority update."
            })
        }));
    }

    #[test]
    fn request_control_requires_capability_and_ignores_stale_completion() {
        let (ui, app, shared) = setup();
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ReadOnlyOtherApplication,
                vec![],
            ),
            None,
        );
        super::super::workspace::wire_workspace(&ui, &shared);
        assert!(!ui.get_workspace_control_transfer_supported());
        assert!(!ui.get_workspace_control_request_available());
        ui.invoke_request_workspace_control();
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);

        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ReadOnlyOtherApplication,
                vec![Capability::ControlTransfer],
            ),
            None,
        );
        assert!(ui.get_workspace_control_request_available());
        ui.invoke_request_workspace_control();
        let (first_id, first_command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(first_command, AppCommand::RequestControl));
        deliver(
            &app,
            &ui,
            &shared,
            first_id,
            Err(AppError::PersistenceFailed),
        );
        assert!(!ui.get_workspace_writable());
        assert!(!ui.get_workspace_control_request_pending());
        assert!(ui.get_workspace_control_request_available());

        ui.invoke_request_workspace_control();
        let (second_id, second_command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(second_command, AppCommand::RequestControl));
        assert_ne!(first_id, second_id);
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ControlledByThisApplication,
            },
        );
        assert!(ui.get_workspace_writable());
        assert!(!ui.get_workspace_control_request_pending());
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            },
        );
        assert!(ui.get_workspace_control_request_available());
        ui.invoke_request_workspace_control();
        let (third_id, third_command) = app.mailbox.borrow_mut().take_command().unwrap();
        assert!(matches!(third_command, AppCommand::RequestControl));
        assert_ne!(second_id, third_id);
        let toast_count_before_stale_result = shared.borrow().toast_next_id;
        assert_eq!(app.mailbox.borrow().accepted_count(), 2);
        handle_completion(
            &ui,
            &shared,
            second_id,
            Ok(AppResult::ControlTransferRequested),
            None,
        );
        assert_eq!(shared.borrow().control_request, Some(third_id));
        assert!(ui.get_workspace_control_request_pending());
        assert_eq!(
            shared.borrow().toast_next_id,
            toast_count_before_stale_result
        );
        assert_eq!(
            app.mailbox.borrow().accepted_count(),
            2,
            "the stale request and current request remain outstanding"
        );
        assert!(
            app.mailbox.borrow_mut().take_command().is_none(),
            "a stale completion must not enqueue another request"
        );

        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            },
        );
        assert_eq!(shared.borrow().control_request, Some(third_id));
        assert!(ui.get_workspace_control_request_pending());
        handle_completion(
            &ui,
            &shared,
            third_id,
            Ok(AppResult::ControlTransferRequested),
            None,
        );
        assert_eq!(shared.borrow().control_request, Some(third_id));
        assert!(ui.get_workspace_control_request_pending());

        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ControlledByThisApplication,
            },
        );
        assert!(!ui.get_workspace_control_request_pending());
        assert!(!ui.get_workspace_control_request_available());
        handle_completion(
            &ui,
            &shared,
            third_id,
            Ok(AppResult::ControlTransferRequested),
            None,
        );
        assert_eq!(app.mailbox.borrow().accepted_count(), 2);
        assert!(ui.get_workspace_writable());
    }

    #[test]
    fn request_control_is_hidden_after_authority_is_latched_closed() {
        let (ui, app, shared) = setup();
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ReadOnlyOtherApplication,
                vec![Capability::ControlTransfer],
            ),
            None,
        );
        super::super::workspace::wire_workspace(&ui, &shared);
        assert!(ui.get_workspace_control_request_available());
        handle_notification(
            &ui,
            &shared,
            AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::NotificationOverflow,
            },
        );
        assert!(!ui.get_workspace_control_request_available());
        ui.invoke_request_workspace_control();
        assert_eq!(app.mailbox.borrow().accepted_count(), 0);
    }

    #[cfg(feature = "ui-introspection")]
    #[test]
    fn request_control_button_is_not_rendered_without_bootstrap_capability() {
        use i_slint_backend_testing::ElementHandle;
        use slint::LogicalSize;
        use slint::platform::WindowEvent;

        let (ui, _app, shared) = setup();
        super::install_bootstrap(
            &ui,
            &shared,
            bootstrap_with(
                prefs(),
                ApplicationControl::ReadOnlyOtherApplication,
                vec![],
            ),
            None,
        );
        super::super::workspace::wire_workspace(&ui, &shared);
        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(1280.0, 800.0),
        });
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(1));
        assert!(
            ElementHandle::find_by_element_id(&ui, "AppWindow::request-control-connections-btn")
                .next()
                .is_none()
        );
        assert!(!ui.get_workspace_control_request_available());
    }

    #[test]
    fn pending_bootstrap_cannot_reopen_authority_after_read_only_or_failure() {
        let (ui, app, shared) = setup();
        let request = submit_action(&app, &shared, PendingUiAction::Bootstrap);
        handle_notification(
            &ui,
            &shared,
            AppNotification::ControlChanged {
                control: ApplicationControl::ReadOnlyOtherApplication,
            },
        );
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::Bootstrap(bootstrap(prefs()))),
        );
        assert!(!ui.get_workspace_writable());
        assert_eq!(
            shared.borrow().control,
            Some(ApplicationControl::ReadOnlyOtherApplication)
        );

        let (ui, app, shared) = setup();
        let request = submit_action(&app, &shared, PendingUiAction::Bootstrap);
        handle_notification(
            &ui,
            &shared,
            AppNotification::ApplicationFailure {
                reason: ApplicationFailureKind::NotificationOverflow,
            },
        );
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::Bootstrap(bootstrap(prefs()))),
        );
        assert!(!ui.get_workspace_writable());
        assert_eq!(shared.borrow().control, None);
    }

    fn bootstrap(preferences: GatewayPreferences) -> cm_core::application::BootstrapDto {
        bootstrap_with(
            preferences,
            ApplicationControl::ControlledByThisApplication,
            vec![],
        )
    }

    fn bootstrap_with(
        preferences: GatewayPreferences,
        control: ApplicationControl,
        capabilities: Vec<Capability>,
    ) -> cm_core::application::BootstrapDto {
        cm_core::application::BootstrapDto {
            workspace_revision: WorkspaceRevision(3),
            control,
            capabilities,
            workspace: WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(3),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            },
            preferences,
            sessions: vec![],
            limits: cm_core::application::EffectiveLimits {
                max_sessions: 8,
                max_rdp_sessions: 2,
                max_rdp_width: 4096,
                max_rdp_height: 2160,
                max_rdp_aggregate_pixels: 32_000_000,
                max_terminal_cols: 400,
                max_terminal_rows: 200,
                max_terminal_history_bytes: 1_000_000,
                max_import_bytes: 1_000_000,
                max_clipboard_bytes: 1_000_000,
                max_secret_bytes: 64_000,
            },
        }
    }

    #[cfg(feature = "ui-introspection")]
    #[test]
    fn profile_save_button_pointer_click_submits_workspace_mutation() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::{PointerEventButton, WindowEvent};
        use slint::{ComponentHandle, LogicalSize};

        let (ui, app, shared) = setup();
        let workspace = WorkspaceDto {
            recovery_required: Box::new([]),
            revision: WorkspaceRevision(1),
            connections: vec![],
            groups: vec![],
            credentials: vec![],
            credential_folders: vec![],
        };
        shared.borrow_mut().workspace = Some(workspace);
        super::super::workspace::wire_workspace(&ui, &shared);

        // Use the production open path so the editor instance/correlation
        // state exists before the rendered button is clicked.
        ui.invoke_new_connection("".into());
        let mut form = ui.get_profile_form();
        form.id = "".into();
        form.name = "Agent profile".into();
        form.kind = 0;
        form.host = "127.0.0.1".into();
        form.port = "54181".into();
        form.username = "msaraiva".into();
        form.auth_method = 2;
        form.selected_cred_idx = 0;
        form.selected_group_idx = 0;
        form.cred_mode = 0;
        ui.set_profile_form(form);
        ui.window().dispatch_event(WindowEvent::Resized {
            size: LogicalSize::new(1280.0, 800.0),
        });
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(1));

        let save = ElementHandle::find_by_element_id(&ui, "ProfileEditor::profile-save-btn")
            .next()
            .expect("visible profile Save button");
        assert!(save.size().width > 0.0 && save.size().height > 0.0);
        let position = save.absolute_position();
        eprintln!(
            "rendered Save geometry: x={} y={} w={} h={}",
            position.x,
            position.y,
            save.size().width,
            save.size().height
        );
        save.mock_single_click(PointerEventButton::Left);

        assert_eq!(app.mailbox.borrow().accepted_count(), 1);
        assert!(ui.get_profile_save_pending());
        let (_, command) = app
            .mailbox
            .borrow_mut()
            .take_command()
            .expect("pointer click submits an application command");
        assert!(matches!(
            command,
            AppCommand::Mutate {
                operation: WorkspaceMutation::UpsertConnection { .. },
                ..
            }
        ));
    }

    fn submit_action(
        app: &TestApplication,
        state: &super::super::SharedUiState,
        action: PendingUiAction,
    ) -> RequestId {
        let command = match &action {
            PendingUiAction::Bootstrap => AppCommand::Bootstrap,
            PendingUiAction::RequestControl => AppCommand::RequestControl,
            PendingUiAction::RefreshWorkspace => AppCommand::ListWorkspace,
            PendingUiAction::QueryOutcome { original, .. } => AppCommand::QueryOutcome {
                original_request_id: *original,
            },
            PendingUiAction::SetPreferences { .. } => AppCommand::Mutate {
                meta: MutationMeta {
                    expected_revision: state.borrow().revision.unwrap_or(WorkspaceRevision(0)),
                },
                operation: WorkspaceMutation::SetPreferences { value: prefs() },
            },
            PendingUiAction::MoveOrderedItem {
                plan_generation,
                step_index,
            } => {
                let change = state
                    .borrow()
                    .ordering_plan
                    .as_ref()
                    .filter(|plan| plan.generation == *plan_generation)
                    .and_then(|plan| plan.changes.get(*step_index).copied())
                    .expect("order plan step exists");
                AppCommand::Mutate {
                    meta: MutationMeta {
                        expected_revision: state.borrow().revision.unwrap_or(WorkspaceRevision(0)),
                    },
                    operation: change.into_mutation(),
                }
            }
            PendingUiAction::Mutation { .. } => AppCommand::Mutate {
                meta: MutationMeta {
                    expected_revision: state.borrow().revision.unwrap_or(WorkspaceRevision(0)),
                },
                operation: WorkspaceMutation::MoveGroup {
                    id: cm_core::GroupId::new(1),
                    parent_id: None,
                    sort: 0,
                },
            },
        };
        let id = app.submit(command).unwrap();
        let _ = app.mailbox.borrow_mut().take_command();
        if let PendingUiAction::Mutation {
            editor: Some(ticket),
        } = &action
            && let Some(editor) = state.borrow_mut().editor_mut(ticket.kind).as_mut()
            && editor.instance == ticket.instance
        {
            editor.pending = Some(id);
        }
        state.borrow_mut().pending.insert(id, action);
        id
    }

    fn deliver(
        app: &TestApplication,
        ui: &crate::AppWindow,
        state: &super::super::SharedUiState,
        request: RequestId,
        result: Result<AppResult, AppError>,
    ) {
        app.mailbox
            .borrow_mut()
            .enqueue_completion(request, result)
            .unwrap();
        drain_events(app, state, &ui.as_weak());
    }

    fn deliver_with_observer(
        app: &TestApplication,
        ui: &crate::AppWindow,
        state: &super::super::SharedUiState,
        request: RequestId,
        result: Result<AppResult, AppError>,
        observer: &dyn Fn(&GatewayPreferences),
    ) {
        app.mailbox
            .borrow_mut()
            .enqueue_completion(request, result)
            .unwrap();
        drain_events_with_observer(app, state, &ui.as_weak(), Some(observer));
    }

    #[test]
    fn shared_credential_failure_requires_password_reentry() {
        let (ui, app, state) = setup();
        ui.set_shared_browser_credential_mode(true);
        let request = app.submit(AppCommand::Bootstrap).unwrap();
        let _ = app.mailbox.borrow_mut().take_command();
        let ticket = state.borrow_mut().open_editor(EditorKind::Credential);
        state
            .borrow_mut()
            .editor_mut(EditorKind::Credential)
            .as_mut()
            .unwrap()
            .pending = Some(request);
        settle_editor_failure(
            &ui,
            &state,
            request,
            Some(ticket),
            "Workspace change failed.",
        );
        assert!(
            ui.get_cred_save_error()
                .to_string()
                .contains("enter it again before retrying")
        );
    }

    #[test]
    fn failed_editor_save_preserves_newer_draft_and_stale_reopen_isolated() {
        let (ui, app, shared) = setup();
        for kind in [
            EditorKind::Profile,
            EditorKind::Group,
            EditorKind::Credential,
            EditorKind::CredentialFolder,
        ] {
            let ticket = shared.borrow_mut().open_editor(kind);
            let request = submit_action(
                &app,
                &shared,
                PendingUiAction::Mutation {
                    editor: Some(ticket),
                },
            );
            shared
                .borrow_mut()
                .editor_mut(kind)
                .as_mut()
                .unwrap()
                .edit_generation += 1;
            deliver(
                &app,
                &ui,
                &shared,
                request,
                Err(AppError::PersistenceFailed),
            );
            let active = shared.borrow().editor(kind).unwrap();
            assert_eq!(active.instance, ticket.instance);
            assert_eq!(active.edit_generation, ticket.edit_generation + 1);
            assert_eq!(active.pending, None);
        }

        let stale = shared.borrow_mut().open_editor(EditorKind::Profile);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(stale),
            },
        );
        shared.borrow_mut().profile_editor = None;
        let reopened = shared.borrow_mut().open_editor(EditorKind::Profile);
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::Deleted,
            })),
        );
        assert_eq!(
            shared.borrow().profile_editor.unwrap().instance,
            reopened.instance
        );
        assert!(shared.borrow().refresh_required);
    }

    #[test]
    fn partial_secret_failure_gates_editor_and_latest_preferences_until_refresh() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        shared
            .borrow_mut()
            .editor_mut(EditorKind::Profile)
            .as_mut()
            .unwrap()
            .edit_generation += 1;
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision: WorkspaceRevision(8),
                error: AppError::PartialRequiresReconcile {
                    metadata_committed: true,
                    current_revision: WorkspaceRevision(8),
                    affected: Box::new([]),
                    affected_total: 0,
                    affected_truncated: false,
                },
            })),
        );
        assert!(shared.borrow().refresh_required);
        assert_eq!(shared.borrow().profile_editor.unwrap().pending, None);

        let preference_request = submit_action(
            &app,
            &shared,
            PendingUiAction::SetPreferences { generation: 9 },
        );
        {
            let mut state = shared.borrow_mut();
            state.preferences = Some(prefs());
            state.desired_preferences = Some(prefs());
            state.preference_generation = 9;
            state.preferences_in_flight = Some((preference_request, 9));
        }
        deliver(
            &app,
            &ui,
            &shared,
            preference_request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision: WorkspaceRevision(8),
                error: AppError::PartialRequiresReconcile {
                    metadata_committed: true,
                    current_revision: WorkspaceRevision(8),
                    affected: Box::new([]),
                    affected_total: 0,
                    affected_truncated: false,
                },
            })),
        );
        assert!(shared.borrow().refresh_required);
        assert!(shared.borrow().desired_preferences.is_some());
        assert_eq!(shared.borrow().preferences_in_flight, None);
    }

    #[test]
    fn successful_editor_result_updates_new_draft_identity_after_refresh() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        shared
            .borrow_mut()
            .editor_mut(EditorKind::Profile)
            .as_mut()
            .unwrap()
            .edit_generation += 1;
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::ConnectionId(cm_core::ConnectionId::new(42)),
            })),
        );
        assert_eq!(
            shared.borrow().profile_editor.unwrap().pending,
            Some(request)
        );
        assert!(shared.borrow().refresh_required);

        let refresh = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(request, action)| {
                matches!(action, PendingUiAction::RefreshWorkspace).then_some(*request)
            })
            .expect("commit queues a workspace refresh");
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(2),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );
        assert_eq!(ui.get_profile_form().id.as_str(), "42");
        let active = shared.borrow().profile_editor.unwrap();
        assert_eq!(active.instance, ticket.instance);
        assert_eq!(active.pending, None);
        assert!(!shared.borrow().refresh_required);
    }

    #[test]
    fn failed_reconciliation_refresh_retains_committed_identity_for_retry() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        shared
            .borrow_mut()
            .editor_mut(EditorKind::Profile)
            .as_mut()
            .unwrap()
            .edit_generation += 1;
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::ConnectionId(cm_core::ConnectionId::new(77)),
            })),
        );
        let first_refresh = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(request, action)| {
                matches!(action, PendingUiAction::RefreshWorkspace).then_some(*request)
            })
            .expect("commit queues a workspace refresh");
        deliver(
            &app,
            &ui,
            &shared,
            first_refresh,
            Err(AppError::PersistenceFailed),
        );
        assert_eq!(shared.borrow().committed_editors.len(), 1);
        assert_eq!(shared.borrow().profile_editor.unwrap().pending, None);
        assert!(ui.get_workspace_refresh_required());

        submit_refresh(&ui, &shared);
        let retry = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(request, action)| {
                matches!(action, PendingUiAction::RefreshWorkspace).then_some(*request)
            })
            .expect("manual retry queues a workspace refresh");
        deliver(
            &app,
            &ui,
            &shared,
            retry,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(2),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );
        assert_eq!(ui.get_profile_form().id.as_str(), "77");
        assert_eq!(shared.borrow().profile_editor.unwrap().edit_generation, 1);
        assert!(shared.borrow().committed_editors.is_empty());
        assert!(!shared.borrow().refresh_required);
    }

    #[test]
    fn two_editor_commits_waiting_on_refresh_keep_both_results() {
        let (ui, app, shared) = setup();
        let profile = shared.borrow_mut().open_editor(EditorKind::Profile);
        let group = shared.borrow_mut().open_editor(EditorKind::Group);
        let profile_request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(profile),
            },
        );
        let group_request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(group),
            },
        );
        shared
            .borrow_mut()
            .editor_mut(EditorKind::Group)
            .as_mut()
            .unwrap()
            .edit_generation += 1;

        deliver(
            &app,
            &ui,
            &shared,
            profile_request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::ConnectionId(cm_core::ConnectionId::new(101)),
            })),
        );
        deliver(
            &app,
            &ui,
            &shared,
            group_request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(3),
                result: MutationResult::GroupId(cm_core::GroupId::new(202)),
            })),
        );
        assert_eq!(shared.borrow().committed_editors.len(), 2);

        let refresh = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(request, action)| {
                matches!(action, PendingUiAction::RefreshWorkspace).then_some(*request)
            })
            .expect("commits queue workspace refreshes");
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(3),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );

        assert!(shared.borrow().committed_editors.is_empty());
        assert_eq!(ui.get_profile_form().id.as_str(), "101");
        assert_eq!(ui.get_group_form().id.as_str(), "202");
        assert!(shared.borrow().profile_editor.is_none());
        assert_eq!(
            shared.borrow().group_editor.unwrap().instance,
            group.instance
        );
        assert_eq!(shared.borrow().group_editor.unwrap().edit_generation, 1);
    }

    #[test]
    fn wrong_saved_identity_survives_as_visible_editor_error() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        ui.set_profile_editor_open(true);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::CredentialId(cm_core::CredentialId::new(303)),
            })),
        );
        let refresh = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(request, action)| {
                matches!(action, PendingUiAction::RefreshWorkspace).then_some(*request)
            })
            .expect("commit queues a workspace refresh");
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(2),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );
        assert_eq!(
            shared.borrow().profile_editor.unwrap().instance,
            ticket.instance
        );
        assert_eq!(shared.borrow().profile_editor.unwrap().pending, None);
        assert!(
            ui.get_profile_save_error()
                .contains("unexpected saved identity")
        );
        assert!(ui.get_profile_editor_open());
    }

    #[test]
    fn controller_rejects_a_second_save_while_editor_request_is_pending() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let _request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        let pending_count = shared.borrow().pending.len();
        let accepted = super::super::workspace::submit_editor_mutation(
            &ui,
            &shared,
            WorkspaceMutation::DeleteConnection {
                id: cm_core::ConnectionId::new(404),
            },
            Some(ticket),
        );
        assert_eq!(accepted, None);
        assert_eq!(shared.borrow().pending.len(), pending_count);
    }

    #[test]
    fn failed_workspace_refresh_preserves_draft_and_allows_retry() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let request = submit_action(&app, &shared, PendingUiAction::RefreshWorkspace);
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Err(AppError::PersistenceFailed),
        );
        assert_eq!(
            shared.borrow().profile_editor.unwrap().instance,
            ticket.instance
        );
        assert!(shared.borrow().refresh_required);
        submit_refresh(&ui, &shared);
        assert!(ui.get_workspace_refresh_pending());
    }

    #[test]
    fn preference_conflict_replays_latest_value_only_after_workspace_refresh() {
        let (ui, app, shared) = setup();
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::SetPreferences { generation: 4 },
        );
        {
            let mut state = shared.borrow_mut();
            state.preferences = Some(prefs());
            state.desired_preferences = Some(prefs());
            state.preference_generation = 4;
            state.preferences_in_flight = Some((request, 4));
        }
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision: WorkspaceRevision(7),
                error: AppError::RevisionConflict {
                    current_revision: WorkspaceRevision(7),
                },
            })),
        );
        assert!(shared.borrow().refresh_required);
        assert!(shared.borrow().desired_preferences.is_some());
        assert_eq!(shared.borrow().preferences_in_flight, None);

        let refresh = submit_action(&app, &shared, PendingUiAction::RefreshWorkspace);
        deliver(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(7),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
        );
        assert!(!shared.borrow().refresh_required);
        assert!(shared.borrow().preferences_in_flight.is_some());
    }

    #[test]
    fn stale_preference_success_never_replaces_newer_generation() {
        let (ui, app, shared) = setup();
        let first = submit_action(
            &app,
            &shared,
            PendingUiAction::SetPreferences { generation: 1 },
        );
        let mut older = prefs();
        older.font_size = 12;
        let mut latest = prefs();
        latest.font_size = 18;
        {
            let mut state = shared.borrow_mut();
            state.preferences = Some(older.clone());
            state.desired_preferences = Some(latest.clone());
            state.preference_generation = 2;
            state.preferences_in_flight = Some((first, 1));
        }
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observed_values = observed.clone();
        let state_for_observer = shared.clone();
        let observer = move |value: &GatewayPreferences| {
            assert!(state_for_observer.try_borrow_mut().is_ok());
            observed_values.borrow_mut().push(value.clone());
        };
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            first,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::Preferences(older),
            })),
            &observer,
        );
        let state = shared.borrow();
        assert_eq!(state.preferences.as_ref().unwrap().font_size, 12);
        assert_eq!(state.preferences_in_flight.unwrap().1, 2);
        assert_eq!(state.desired_preferences.as_ref().unwrap().font_size, 18);
        assert!(
            state
                .pending
                .values()
                .any(|action| matches!(action, PendingUiAction::SetPreferences { generation: 2 }))
        );
        drop(state);
        assert_eq!(observed.borrow().len(), 1);
        assert_eq!(observed.borrow()[0].font_size, 12);
    }

    #[test]
    fn preference_observer_ignores_failures_and_workspace_refreshes() {
        let (ui, app, shared) = setup();
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observed_values = observed.clone();
        let observer = move |value: &GatewayPreferences| {
            observed_values.borrow_mut().push(value.clone());
        };
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::SetPreferences { generation: 1 },
        );
        {
            let mut state = shared.borrow_mut();
            state.preferences = Some(prefs());
            state.desired_preferences = Some(prefs());
            state.preference_generation = 1;
            state.preferences_in_flight = Some((request, 1));
        }
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            request,
            Err(AppError::PersistenceFailed),
            &observer,
        );
        let refresh = submit_action(&app, &shared, PendingUiAction::RefreshWorkspace);
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            refresh,
            Ok(AppResult::Workspace(WorkspaceDto {
                recovery_required: Box::new([]),
                revision: WorkspaceRevision(2),
                connections: vec![],
                groups: vec![],
                credentials: vec![],
                credential_folders: vec![],
            })),
            &observer,
        );
        assert!(observed.borrow().is_empty());
    }

    #[test]
    fn preference_observer_receives_bootstrap_after_state_borrow_ends() {
        let (ui, app, shared) = setup();
        let request = submit_action(&app, &shared, PendingUiAction::Bootstrap);
        let expected = prefs();
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observed_values = observed.clone();
        let state_for_observer = shared.clone();
        let observer = move |value: &GatewayPreferences| {
            assert!(state_for_observer.try_borrow_mut().is_ok());
            observed_values.borrow_mut().push(value.clone());
        };
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::Bootstrap(bootstrap(expected.clone()))),
            &observer,
        );
        assert_eq!(observed.borrow().as_slice(), &[expected]);
    }

    #[test]
    fn preference_observer_runs_for_query_confirmed_committed_value() {
        let (ui, app, shared) = setup();
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::SetPreferences { generation: 1 },
        );
        let mut submitted = prefs();
        submitted.font_size = 12;
        let mut newer_draft = prefs();
        newer_draft.font_size = 19;
        {
            let mut state = shared.borrow_mut();
            state.preferences = Some(prefs());
            state.desired_preferences = Some(newer_draft.clone());
            state.preference_generation = 2;
            state.preferences_in_flight = Some((request, 1));
        }
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observed_values = observed.clone();
        let state_for_observer = shared.clone();
        let observer = move |value: &GatewayPreferences| {
            assert!(state_for_observer.try_borrow_mut().is_ok());
            observed_values.borrow_mut().push(value.clone());
        };
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            request,
            Err(AppError::TransportUncertain {
                request_id: request,
            }),
            &observer,
        );
        let query = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(id, action)| {
                matches!(action, PendingUiAction::QueryOutcome { original, .. } if *original == request)
                    .then_some(*id)
            })
            .unwrap();
        deliver_with_observer(
            &app,
            &ui,
            &shared,
            query,
            Ok(AppResult::MutationOutcome(MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::Preferences(submitted.clone()),
            })),
            &observer,
        );
        assert_eq!(observed.borrow().as_slice(), &[submitted.clone()]);
        assert_eq!(shared.borrow().preferences, Some(submitted));
        assert_eq!(shared.borrow().desired_preferences, Some(newer_draft));
        assert_eq!(shared.borrow().preferences_in_flight.unwrap().1, 2);
    }

    #[test]
    fn failed_outcome_query_releases_editor_and_keeps_refresh_gate() {
        let (ui, app, shared) = setup();
        let ticket = shared.borrow_mut().open_editor(EditorKind::Credential);
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        app.reject_next.set(true);
        query_outcome(
            &ui,
            &shared,
            request,
            PendingUiAction::Mutation {
                editor: Some(ticket),
            },
        );
        assert_eq!(shared.borrow().credential_editor.unwrap().pending, None);
        assert!(shared.borrow().refresh_required);
        assert!(ui.get_workspace_refresh_required());

        // An accepted query that itself fails must terminate uncertainty
        // rather than recursively issuing outcome queries forever.
        shared.borrow_mut().refresh_required = false;
        ui.set_workspace_refresh_required(false);
        let next_ticket = shared.borrow_mut().open_editor(EditorKind::Profile);
        let original = submit_action(
            &app,
            &shared,
            PendingUiAction::Mutation {
                editor: Some(next_ticket),
            },
        );
        deliver(
            &app,
            &ui,
            &shared,
            original,
            Err(AppError::TransportUncertain {
                request_id: original,
            }),
        );
        let query = shared
            .borrow()
            .pending
            .iter()
            .find_map(|(id, action)| matches!(action, PendingUiAction::QueryOutcome { original: id0, .. } if *id0 == original).then_some(*id))
            .expect("accepted query is tracked");
        deliver(&app, &ui, &shared, query, Err(AppError::PersistenceFailed));
        assert_eq!(shared.borrow().profile_editor.unwrap().pending, None);
        assert!(shared.borrow().refresh_required);
    }

    #[test]
    fn folder_order_partial_failure_never_replays_remaining_moves() {
        let (ui, app, shared) = setup();
        shared.borrow_mut().ordering_plan = Some(super::super::state::WorkspaceReorderPlan {
            generation: 44,
            kind: super::super::state::OrderKind::CredentialFolders,
            changes: vec![
                super::super::state::OrderedMove::CredentialFolder {
                    id: cm_core::CredentialFolderId::new(2),
                    parent_id: None,
                    sort: 0,
                },
                super::super::state::OrderedMove::CredentialFolder {
                    id: cm_core::CredentialFolderId::new(3),
                    parent_id: None,
                    sort: 1,
                },
            ],
            next_index: 1,
        });
        let request = submit_action(
            &app,
            &shared,
            PendingUiAction::MoveOrderedItem {
                plan_generation: 44,
                step_index: 0,
            },
        );
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision: WorkspaceRevision(9),
                error: AppError::PersistenceFailed,
            })),
        );
        assert_eq!(shared.borrow().revision, Some(WorkspaceRevision(9)));
        assert!(shared.borrow().ordering_plan.is_none());
        let commands: Vec<_> = std::iter::from_fn(|| app.mailbox.borrow_mut().take_command())
            .map(|(_, command)| command)
            .collect();
        assert!(
            commands
                .iter()
                .all(|command| matches!(command, AppCommand::ListWorkspace))
        );
    }

    #[test]
    fn revoke_control_for_error_clears_tab_can_duplicate_immediately() {
        let (ui, app, shared) = setup();
        let conn = cm_core::Connection::new(
            cm_core::ConnectionId::new(501),
            None,
            "Prod SSH".into(),
            cm_core::ConnectionKind::Ssh,
            cm_core::ConnectionSettings::Ssh(cm_core::SshSettings::new(
                "prod.example",
                22,
                "ops",
                cm_core::SshAuthMethod::Password,
            )),
            None,
            0,
            0,
            0,
        )
        .unwrap();
        let mut dto = bootstrap_with(
            prefs(),
            ApplicationControl::ControlledByThisApplication,
            vec![Capability::ControlTransfer],
        );
        dto.workspace.connections.push(conn);
        let session = cm_core::application::SessionDto {
            id: cm_core::application::SessionId(501),
            generation: 1,
            kind: cm_core::ConnectionKind::Ssh,
            status: cm_core::application::ApplicationSessionStatus::Connected,
            saved_connection_id: Some(cm_core::ConnectionId::new(501)),
            rdp_resize_ready: false,
        };
        dto.sessions.push(session.clone());
        install_bootstrap(&ui, &shared, dto, None);
        super::super::sessions::reconcile_bootstrap_roster(&ui, &shared, &[session]);
        assert_eq!(ui.get_tabs().row_count(), 1);
        assert!(ui.get_tabs().row_data(0).unwrap().can_duplicate);

        // 1. Direct NotController revocation immediately clears TabItem.can_duplicate.
        revoke_control_for_error(&ui, &shared, &AppError::NotController);
        assert!(!ui.get_workspace_writable());
        assert!(!ui.get_tabs().row_data(0).unwrap().can_duplicate);

        // Restore live control and verify can_duplicate returns to true.
        shared.borrow_mut().control = Some(ApplicationControl::ControlledByThisApplication);
        ui.set_workspace_writable(true);
        super::super::sessions::refresh_session_actions(&ui, &shared);
        assert!(ui.get_tabs().row_data(0).unwrap().can_duplicate);

        // 2. MutationOutcome::Failed with StaleEpoch revokes control and clears can_duplicate.
        let request = submit_action(&app, &shared, PendingUiAction::Mutation { editor: None });
        deliver(
            &app,
            &ui,
            &shared,
            request,
            Ok(AppResult::MutationOutcome(MutationOutcome::Failed {
                current_revision: WorkspaceRevision(2),
                error: AppError::StaleEpoch,
            })),
        );
        assert!(shared.borrow().authority_latched_closed);
        assert!(!ui.get_workspace_writable());
        assert!(!ui.get_tabs().row_data(0).unwrap().can_duplicate);
    }
}
