//! Prepared, private G2c-A backend for bounded workspace access and the
//! reviewed metadata/preferences subset.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cm_core::application::{
    AppCommand, AppError, AppField, AppNotification, AppResult, ApplicationControl, BundledFont,
    Capability, CredentialSecretIntent, GatewayPreferences, InlineSecretIntent,
    LocalSettingsIntent, MutationMeta, MutationOutcome, MutationResult, RequestId, SessionTarget,
    WorkspaceDto, WorkspaceMutation, WorkspaceRevision,
};
use cm_core::{
    AppConfigError, AppConfigStore, AppSettings, Connection, ConnectionKind, ConnectionRepository,
    ConnectionSettings, Credential, CredentialKind, CredentialSource, DEFAULT_TERMINAL_FONT_FAMILY,
    DomainError, Group, GroupId, RepositoryError, SettingKey, SettingsService,
    WorkspaceResultOverhead,
};
use cm_storage::{SqliteRepository, WorkspaceSnapshotError};

use crate::{BackendInitError, NativeCommandBackend};

const OUTCOME_CAPACITY: usize = 1_024;
const OUTCOME_RETENTION: Duration = Duration::from_secs(10 * 60);

struct RetainedOutcome {
    request_id: RequestId,
    completed_at: Instant,
    outcome: MutationOutcome,
}

struct WorkspaceCommandBackend {
    repository: SqliteRepository,
    config: Arc<dyn AppConfigStore>,
    preferences: GatewayPreferences,
    revision: WorkspaceRevision,
    outcomes: VecDeque<RetainedOutcome>,
}

/// Prepares the shared native workspace backend from already-open dependencies.
/// The caller must acquire the workspace guard before opening the repository or
/// starting the service worker.
pub fn prepare_workspace_backend(
    repository: SqliteRepository,
    config: Arc<dyn AppConfigStore>,
) -> Result<Box<dyn NativeCommandBackend>, BackendInitError> {
    Ok(Box::new(WorkspaceCommandBackend::prepare(
        repository, config,
    )?))
}

impl WorkspaceCommandBackend {
    fn prepare(
        repository: SqliteRepository,
        config: Arc<dyn AppConfigStore>,
    ) -> Result<Self, BackendInitError> {
        let settings = SettingsService::new(config.as_ref())
            .load()
            .map_err(|_| BackendInitError::new("failed to load portable preferences"))?;
        let preferences = preferences_from_settings(settings)?;

        let mut outcomes = VecDeque::new();
        outcomes
            .try_reserve_exact(OUTCOME_CAPACITY)
            .map_err(|_| BackendInitError::new("failed to reserve mutation outcome capacity"))?;
        if outcomes.capacity() != OUTCOME_CAPACITY {
            return Err(BackendInitError::new(
                "failed to reserve mutation outcome capacity",
            ));
        }

        Ok(WorkspaceCommandBackend {
            repository,
            config,
            preferences,
            revision: WorkspaceRevision(0),
            outcomes,
        })
    }
}

fn preferences_from_settings(
    settings: AppSettings,
) -> Result<GatewayPreferences, BackendInitError> {
    Ok(GatewayPreferences {
        theme: settings.theme,
        accent_color: settings.accent_color,
        density: settings.density,
        terminal_theme: settings.terminal_theme,
        bundled_font: BundledFont::JetBrainsMonoNerdFontMono,
        font_size: u8::try_from(settings.font_size)
            .map_err(|_| BackendInitError::new("configured font size is unsupported"))?,
        scrollback_limit: u32::try_from(settings.scrollback_limit)
            .map_err(|_| BackendInitError::new("configured scrollback limit is unsupported"))?,
        always_show_scrollbar: settings.always_show_scrollbar,
        plain_copy_paste_shortcuts: settings.plain_copy_paste_shortcuts,
        copy_on_select: settings.copy_on_select,
        confirm_close_active_tab: settings.confirm_close_active_tab,
    })
}

impl NativeCommandBackend for WorkspaceCommandBackend {
    fn execute(
        &mut self,
        request_id: RequestId,
        session: Option<crate::NativeSessionAllocation>,
        command: AppCommand,
    ) -> Result<AppResult, AppError> {
        if matches!(&command, AppCommand::OpenSession { .. }) != session.is_some() {
            return Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            });
        }
        match command {
            AppCommand::Bootstrap => self.bootstrap().map(AppResult::Bootstrap),
            AppCommand::ListWorkspace => self
                .load_workspace(WorkspaceResultOverhead::Workspace)
                .map(AppResult::Workspace),
            AppCommand::QueryOutcome {
                original_request_id,
            } => Ok(AppResult::MutationOutcome(
                self.query_outcome(original_request_id),
            )),
            AppCommand::RequestControl => Err(unavailable(Capability::ControlTransfer)),
            AppCommand::Mutate { meta, operation } => {
                self.reserve_outcome(request_id);
                let result = self.mutate(meta, operation);
                let outcome = match &result {
                    Ok((value, _changed)) => MutationOutcome::Committed {
                        revision: self.revision,
                        result: value.clone(),
                    },
                    Err(error) => MutationOutcome::Failed {
                        current_revision: self.revision,
                        error: error.clone(),
                    },
                };
                self.complete_outcome(request_id, outcome);
                result.map(|(value, _changed)| AppResult::MutationCommitted {
                    revision: self.revision,
                    result: value,
                })
            }
            AppCommand::ImportPreview { .. } => Err(unavailable(Capability::Import)),
            AppCommand::ExportSecretFree => Err(unavailable(Capability::Export)),
            AppCommand::OpenSession { target, .. } => self.open_session_unavailable(target),
            AppCommand::CloseSession { .. }
            | AppCommand::DetachSession { .. }
            | AppCommand::AttachSession { .. }
            | AppCommand::SessionInput { .. }
            | AppCommand::ResizeSession { .. }
            | AppCommand::SetViewport { .. } => Err(AppError::NotFound),
            AppCommand::SearchTerminal { .. } => Err(unavailable(Capability::Search)),
            AppCommand::ClipboardPasteText { .. } => Err(unavailable(Capability::TextClipboard)),
            AppCommand::RespondChallenge { .. } => Err(AppError::NotFound),
        }
    }

    fn try_recv_notification(&mut self) -> Option<AppNotification> {
        None
    }

    fn try_recv_retired_session(&mut self) -> Option<crate::NativeSessionAllocation> {
        None
    }

    fn handle_notification_overflow(&mut self, _overflow: cm_core::application::CriticalOverflow) {}

    fn fail_closed_notification_overflow(&mut self) {
        // G2c-A has no live session or challenge provider to cancel.
    }
}

impl WorkspaceCommandBackend {
    fn reserve_outcome(&mut self, request_id: RequestId) {
        self.expire_outcomes(Instant::now());
        if self.outcomes.len() == OUTCOME_CAPACITY {
            self.outcomes.pop_front();
        }
        debug_assert!(self.outcomes.len() < self.outcomes.capacity());
        debug_assert!(
            !self
                .outcomes
                .iter()
                .any(|entry| entry.request_id == request_id)
        );
    }

    fn complete_outcome(&mut self, request_id: RequestId, outcome: MutationOutcome) {
        debug_assert!(self.outcomes.len() < self.outcomes.capacity());
        self.outcomes.push_back(RetainedOutcome {
            request_id,
            completed_at: Instant::now(),
            outcome,
        });
    }

    fn expire_outcomes(&mut self, now: Instant) {
        while self
            .outcomes
            .front()
            .is_some_and(|entry| now.duration_since(entry.completed_at) >= OUTCOME_RETENTION)
        {
            self.outcomes.pop_front();
        }
    }

    fn query_outcome(&mut self, request_id: RequestId) -> MutationOutcome {
        let now = Instant::now();
        let expired = self.outcomes.iter().any(|entry| {
            entry.request_id == request_id
                && now.duration_since(entry.completed_at) >= OUTCOME_RETENTION
        });
        self.expire_outcomes(now);
        if expired {
            return MutationOutcome::Unknown {
                current_revision: self.revision,
                reason: cm_core::application::UnknownOutcomeReason::CacheExpired,
            };
        }
        self.outcomes
            .iter()
            .find(|entry| entry.request_id == request_id)
            .map(|entry| entry.outcome.clone())
            .unwrap_or(MutationOutcome::Unknown {
                current_revision: self.revision,
                reason: cm_core::application::UnknownOutcomeReason::NotRetained,
            })
    }

    fn bootstrap(&self) -> Result<cm_core::application::BootstrapDto, AppError> {
        let capabilities = Vec::new();
        let sessions = Vec::new();
        let workspace = self.load_workspace(WorkspaceResultOverhead::Bootstrap {
            capabilities: &capabilities,
            sessions: &sessions,
        })?;
        Ok(cm_core::application::BootstrapDto {
            workspace_revision: self.revision,
            control: ApplicationControl::ControlledByThisApplication,
            capabilities,
            workspace,
            preferences: self.preferences.clone(),
            sessions,
            limits: cm_core::application::EffectiveLimits {
                max_sessions: 0,
                max_rdp_sessions: 0,
                max_rdp_width: 0,
                max_rdp_height: 0,
                max_rdp_aggregate_pixels: 0,
                max_terminal_cols: 0,
                max_terminal_rows: 0,
                max_terminal_history_bytes: 0,
                max_import_bytes: 0,
                max_clipboard_bytes: 0,
                max_secret_bytes: 0,
            },
        })
    }

    fn load_workspace(
        &self,
        overhead: WorkspaceResultOverhead<'_>,
    ) -> Result<WorkspaceDto, AppError> {
        self.repository
            .load_workspace_snapshot(self.revision, overhead)
            .map_err(map_snapshot_error)
    }

    fn mutate(
        &mut self,
        meta: MutationMeta,
        operation: WorkspaceMutation,
    ) -> Result<(MutationResult, bool), AppError> {
        if meta.expected_revision != self.revision {
            return Err(AppError::RevisionConflict {
                current_revision: self.revision,
            });
        }
        if let WorkspaceMutation::SetPreferences { value } = &operation {
            return self.set_preferences(value.clone());
        }

        let snapshot = self.load_workspace(WorkspaceResultOverhead::Workspace)?;
        match operation {
            WorkspaceMutation::UpsertConnection {
                value,
                secret_intent,
                local_settings_intent,
            } => self.upsert_connection(&snapshot, value, secret_intent, local_settings_intent),
            WorkspaceMutation::DeleteConnection { id } => {
                if !snapshot.connections.iter().any(|value| value.id == id) {
                    return Err(AppError::NotFound);
                }
                Err(unavailable(Capability::SecretStore))
            }
            WorkspaceMutation::MoveConnection { id, group_id, sort } => {
                if !snapshot.connections.iter().any(|value| value.id == id) {
                    return Err(AppError::NotFound);
                }
                if group_id
                    .is_some_and(|target| !snapshot.groups.iter().any(|group| group.id == target))
                {
                    return Err(AppError::NotFound);
                }
                let current = snapshot
                    .connections
                    .iter()
                    .find(|value| value.id == id)
                    .expect("existence checked");
                if current.group_id == group_id && current.sort == sort {
                    return Ok((MutationResult::ConnectionId(id), false));
                }
                self.ensure_revision_room()?;
                self.repository
                    .move_connection(id, group_id, sort)
                    .map_err(map_repository_error)?;
                self.bump_revision();
                Ok((MutationResult::ConnectionId(id), true))
            }
            WorkspaceMutation::UpsertGroup { value } => self.upsert_group(&snapshot, value),
            WorkspaceMutation::DeleteGroup { id } => {
                let Some(group) = snapshot.groups.iter().find(|group| group.id == id) else {
                    return Err(AppError::NotFound);
                };
                let _ = group;
                if !group_forest_is_valid(&snapshot) {
                    return Err(AppError::PersistenceFailed);
                }
                if snapshot.connections.iter().any(|connection| {
                    connection
                        .group_id
                        .is_some_and(|group_id| group_in_subtree(&snapshot, group_id, id))
                }) {
                    return Err(unavailable(Capability::SecretStore));
                }
                self.ensure_revision_room()?;
                self.repository
                    .delete_group(id)
                    .map_err(map_repository_error)?;
                self.bump_revision();
                Ok((MutationResult::Deleted, true))
            }
            WorkspaceMutation::MoveGroup {
                id,
                parent_id,
                sort,
            } => {
                let Some(current) = snapshot.groups.iter().find(|group| group.id == id) else {
                    return Err(AppError::NotFound);
                };
                if parent_id
                    .is_some_and(|parent| !snapshot.groups.iter().any(|group| group.id == parent))
                {
                    return Err(AppError::NotFound);
                }
                if current.parent_id == parent_id && current.sort == sort {
                    return Ok((MutationResult::GroupId(id), false));
                }
                self.ensure_revision_room()?;
                self.repository
                    .move_group(id, parent_id, sort)
                    .map_err(|error| map_conflict(error, AppField::Group))?;
                self.bump_revision();
                Ok((MutationResult::GroupId(id), true))
            }
            WorkspaceMutation::UpsertCredential {
                value,
                secret_intent,
            } => self.upsert_credential(&snapshot, value, secret_intent),
            WorkspaceMutation::DeleteCredential { id } => {
                if !snapshot.credentials.iter().any(|value| value.id == id) {
                    return Err(AppError::NotFound);
                }
                Err(unavailable(Capability::SecretStore))
            }
            WorkspaceMutation::UpsertCredentialFolder { value } => {
                if value.parent_id.is_some_and(|parent| {
                    !snapshot
                        .credential_folders
                        .iter()
                        .any(|folder| folder.id == parent)
                }) {
                    return Err(AppError::NotFound);
                }
                if !value.id.is_unsaved() {
                    let Some(current) = snapshot
                        .credential_folders
                        .iter()
                        .find(|folder| folder.id == value.id)
                    else {
                        return Err(AppError::NotFound);
                    };
                    if current == &value {
                        return Ok((MutationResult::CredentialFolderId(value.id), false));
                    }
                }
                self.ensure_revision_room()?;
                let id = self
                    .repository
                    .upsert_credential_folder(&value)
                    .map_err(|error| map_conflict(error, AppField::Credential))?;
                self.bump_revision();
                Ok((MutationResult::CredentialFolderId(id), true))
            }
            WorkspaceMutation::DeleteCredentialFolder { id } => {
                if !snapshot
                    .credential_folders
                    .iter()
                    .any(|folder| folder.id == id)
                {
                    return Err(AppError::NotFound);
                }
                self.ensure_revision_room()?;
                self.repository
                    .delete_credential_folder(id)
                    .map_err(|error| map_conflict(error, AppField::Credential))?;
                self.bump_revision();
                Ok((MutationResult::Deleted, true))
            }
            WorkspaceMutation::MoveCredentialFolder {
                id,
                parent_id,
                sort,
            } => {
                let Some(current) = snapshot
                    .credential_folders
                    .iter()
                    .find(|folder| folder.id == id)
                else {
                    return Err(AppError::NotFound);
                };
                if parent_id.is_some_and(|parent| {
                    !snapshot
                        .credential_folders
                        .iter()
                        .any(|folder| folder.id == parent)
                }) {
                    return Err(AppError::NotFound);
                }
                if current.parent_id == parent_id && current.sort == sort {
                    return Ok((MutationResult::CredentialFolderId(id), false));
                }
                self.ensure_revision_room()?;
                self.repository
                    .move_credential_folder(id, parent_id, sort)
                    .map_err(|error| map_conflict(error, AppField::Credential))?;
                self.bump_revision();
                Ok((MutationResult::CredentialFolderId(id), true))
            }
            WorkspaceMutation::SetPreferences { .. } => unreachable!("handled above"),
            WorkspaceMutation::ImportCommit { .. } => Err(unavailable(Capability::Import)),
        }
    }

    fn upsert_connection(
        &mut self,
        snapshot: &WorkspaceDto,
        mut value: Connection,
        secret_intent: InlineSecretIntent,
        local_settings_intent: LocalSettingsIntent,
    ) -> Result<(MutationResult, bool), AppError> {
        let existing = if value.id.is_unsaved() {
            None
        } else {
            Some(
                snapshot
                    .connections
                    .iter()
                    .find(|current| current.id == value.id)
                    .ok_or(AppError::NotFound)?,
            )
        };
        match (value.kind, local_settings_intent) {
            (ConnectionKind::LocalTerminal, LocalSettingsIntent::Preserve) => {
                let settings = existing
                    .filter(|current| current.kind == ConnectionKind::LocalTerminal)
                    .map(|current| match &current.settings {
                        ConnectionSettings::Local(settings) => Ok(settings.clone()),
                        _ => Err(AppError::PersistenceFailed),
                    })
                    .transpose()?
                    .unwrap_or_default();
                value.settings = ConnectionSettings::Local(settings);
            }
            (_, LocalSettingsIntent::Preserve) => {
                return Err(AppError::Validation {
                    field: AppField::Settings,
                });
            }
            (_, LocalSettingsIntent::Replace) => {}
        }
        value.validate().map_err(map_connection_validation)?;
        if value
            .group_id
            .is_some_and(|group_id| !snapshot.groups.iter().any(|group| group.id == group_id))
        {
            return Err(AppError::NotFound);
        }
        if let Some(CredentialSource::Object(id)) = &value.credential_source
            && !snapshot
                .credentials
                .iter()
                .any(|credential| credential.id == *id)
        {
            return Err(AppError::NotFound);
        }
        let InlineSecretIntent::Keep = secret_intent else {
            return Err(unavailable(Capability::SecretStore));
        };
        if matches!(
            &value.credential_source,
            Some(CredentialSource::Inline { .. })
        ) || existing.is_some_and(|current| {
            matches!(
                &current.credential_source,
                Some(CredentialSource::Inline { .. })
            )
        }) {
            return Err(unavailable(Capability::SecretStore));
        }
        if existing.is_some_and(|current| current == &value) {
            return Ok((MutationResult::ConnectionId(value.id), false));
        }
        self.ensure_revision_room()?;
        let id = self
            .repository
            .upsert_connection(&value)
            .map_err(map_repository_error)?;
        self.bump_revision();
        Ok((MutationResult::ConnectionId(id), true))
    }

    fn upsert_group(
        &mut self,
        snapshot: &WorkspaceDto,
        value: Group,
    ) -> Result<(MutationResult, bool), AppError> {
        if value
            .parent_id
            .is_some_and(|parent| !snapshot.groups.iter().any(|group| group.id == parent))
        {
            return Err(AppError::NotFound);
        }
        if value.default_credential.is_some_and(|credential| {
            !snapshot
                .credentials
                .iter()
                .any(|stored| stored.id == credential)
        }) {
            return Err(AppError::NotFound);
        }
        if !value.id.is_unsaved() {
            let Some(current) = snapshot.groups.iter().find(|group| group.id == value.id) else {
                return Err(AppError::NotFound);
            };
            if current == &value {
                return Ok((MutationResult::GroupId(value.id), false));
            }
        }
        self.ensure_revision_room()?;
        let id = self
            .repository
            .upsert_group(&value)
            .map_err(|error| map_conflict(error, AppField::Group))?;
        self.bump_revision();
        Ok((MutationResult::GroupId(id), true))
    }

    fn upsert_credential(
        &mut self,
        snapshot: &WorkspaceDto,
        value: Credential,
        secret_intent: CredentialSecretIntent,
    ) -> Result<(MutationResult, bool), AppError> {
        if value.folder_id.is_some_and(|folder_id| {
            !snapshot
                .credential_folders
                .iter()
                .any(|folder| folder.id == folder_id)
        }) {
            return Err(AppError::NotFound);
        }
        let existing = if value.id.is_unsaved() {
            None
        } else {
            Some(
                snapshot
                    .credentials
                    .iter()
                    .find(|current| current.id == value.id)
                    .ok_or(AppError::NotFound)?,
            )
        };
        validate_credential_intent(
            &value,
            &secret_intent,
            existing.map(|credential| credential.kind),
        )?;
        let metadata_only = match existing {
            None => intent_is_clear(&secret_intent),
            Some(current) if current.kind == value.kind => {
                intent_keeps_supported(&value, &secret_intent)
            }
            Some(_) => false,
        };
        if !metadata_only {
            return Err(unavailable(Capability::SecretStore));
        }
        if existing.is_some_and(|current| current == &value) {
            return Ok((MutationResult::CredentialId(value.id), false));
        }
        self.ensure_revision_room()?;
        let id = self
            .repository
            .upsert_credential(&value)
            .map_err(map_repository_error)?;
        self.bump_revision();
        Ok((MutationResult::CredentialId(id), true))
    }

    fn set_preferences(
        &mut self,
        value: GatewayPreferences,
    ) -> Result<(MutationResult, bool), AppError> {
        let values = preference_values(&value);
        for (key, raw) in &values {
            key.validate_value(raw).map_err(map_config_validation)?;
        }
        if value == self.preferences {
            return Ok((MutationResult::Preferences(value), false));
        }
        self.ensure_revision_room()?;
        let assignments: Vec<(&str, &str)> = values
            .iter()
            .map(|(key, raw)| (key.as_str(), raw.as_str()))
            .collect();
        self.config
            .set_values(&assignments)
            .map_err(|_| AppError::PersistenceFailed)?;
        self.preferences = value.clone();
        self.bump_revision();
        Ok((MutationResult::Preferences(value), true))
    }

    fn ensure_revision_room(&self) -> Result<(), AppError> {
        if self.revision.0 == u64::MAX {
            Err(AppError::RevisionExhausted)
        } else {
            Ok(())
        }
    }

    fn bump_revision(&mut self) {
        self.revision.0 += 1;
    }

    fn open_session_unavailable(&self, target: SessionTarget) -> Result<AppResult, AppError> {
        let kind = match target {
            SessionTarget::Saved(id) => self
                .repository
                .get_connection_kind(id)
                .map_err(map_repository_error)?
                .ok_or(AppError::NotFound)?,
            SessionTarget::QuickConnect(connection) => {
                connection.validate().map_err(map_connection_validation)?;
                connection.kind
            }
            SessionTarget::GatewayTerminal => ConnectionKind::LocalTerminal,
        };
        let capability = capability_for_kind(kind);
        Err(unavailable(capability))
    }
}

fn map_snapshot_error(error: WorkspaceSnapshotError) -> AppError {
    match error {
        WorkspaceSnapshotError::ResourceLimit => AppError::ResourceLimit,
        WorkspaceSnapshotError::Persistence(_) => AppError::PersistenceFailed,
    }
}

fn map_repository_error(error: RepositoryError) -> AppError {
    match error {
        RepositoryError::NotFound => AppError::NotFound,
        RepositoryError::Conflict(_) | RepositoryError::Backend(_) => AppError::PersistenceFailed,
        _ => AppError::PersistenceFailed,
    }
}

fn map_conflict(error: RepositoryError, field: AppField) -> AppError {
    match error {
        RepositoryError::NotFound => AppError::NotFound,
        RepositoryError::Conflict(_) => AppError::Validation { field },
        RepositoryError::Backend(_) => AppError::PersistenceFailed,
        _ => AppError::PersistenceFailed,
    }
}

fn map_connection_validation(error: DomainError) -> AppError {
    match error {
        DomainError::SettingsKindMismatch { .. } => AppError::Validation {
            field: AppField::Settings,
        },
        DomainError::TelnetHostEmpty => AppError::Validation {
            field: AppField::Host,
        },
        DomainError::TelnetCredentialSourceMustPrompt => AppError::Validation {
            field: AppField::Credential,
        },
        _ => AppError::Validation {
            field: AppField::Settings,
        },
    }
}

fn map_config_validation(error: AppConfigError) -> AppError {
    match error {
        AppConfigError::InvalidValue { .. } => AppError::Validation {
            field: AppField::Preference,
        },
        _ => AppError::PersistenceFailed,
    }
}

fn unavailable(capability: Capability) -> AppError {
    AppError::CapabilityUnavailable { capability }
}

fn capability_for_kind(kind: ConnectionKind) -> Capability {
    match kind {
        ConnectionKind::Rdp => Capability::Rdp,
        ConnectionKind::Ssh => Capability::Ssh,
        ConnectionKind::Telnet => Capability::Telnet,
        ConnectionKind::LocalTerminal => Capability::GatewayTerminal,
    }
}

fn group_in_subtree(snapshot: &WorkspaceDto, mut group_id: GroupId, root: GroupId) -> bool {
    for _ in 0..=snapshot.groups.len() {
        if group_id == root {
            return true;
        }
        let Some(group) = snapshot.groups.iter().find(|group| group.id == group_id) else {
            return false;
        };
        let Some(parent) = group.parent_id else {
            return false;
        };
        group_id = parent;
    }
    false
}

fn group_forest_is_valid(snapshot: &WorkspaceDto) -> bool {
    for start in &snapshot.groups {
        let mut current = Some(start.id);
        let mut steps = 0usize;
        while let Some(id) = current {
            if steps > snapshot.groups.len() {
                return false;
            }
            let Some(group) = snapshot.groups.iter().find(|group| group.id == id) else {
                return false;
            };
            current = group.parent_id;
            steps += 1;
        }
    }
    true
}

fn preference_values(value: &GatewayPreferences) -> Vec<(SettingKey, String)> {
    vec![
        (SettingKey::Theme, value.theme.to_string()),
        (SettingKey::AccentColor, value.accent_color.to_string()),
        (SettingKey::Density, value.density.to_string()),
        (SettingKey::TerminalTheme, value.terminal_theme.to_string()),
        (
            SettingKey::FontFamily,
            DEFAULT_TERMINAL_FONT_FAMILY.to_owned(),
        ),
        (SettingKey::FontSize, value.font_size.to_string()),
        (
            SettingKey::ScrollbackLimit,
            value.scrollback_limit.to_string(),
        ),
        (
            SettingKey::AlwaysShowScrollbar,
            value.always_show_scrollbar.to_string(),
        ),
        (
            SettingKey::PlainCopyPasteShortcuts,
            value.plain_copy_paste_shortcuts.to_string(),
        ),
        (SettingKey::CopyOnSelect, value.copy_on_select.to_string()),
        (
            SettingKey::ConfirmCloseActiveTab,
            value.confirm_close_active_tab.to_string(),
        ),
    ]
}

fn validate_credential_intent(
    value: &Credential,
    intent: &CredentialSecretIntent,
    previous_kind: Option<CredentialKind>,
) -> Result<(), AppError> {
    let (password, key, passphrase) = (&intent.password, &intent.ssh_key, &intent.ssh_passphrase);
    let unsupported_is_clear = match value.kind {
        CredentialKind::Password => is_clear(key) && is_clear(passphrase),
        CredentialKind::SshKey => is_clear(password) && is_clear(passphrase),
        CredentialKind::SshKeyWithPassphrase => is_clear(password),
    };
    if !unsupported_is_clear {
        return Err(AppError::Validation {
            field: AppField::Credential,
        });
    }
    if value.kind == CredentialKind::SshKeyWithPassphrase
        && previous_kind.is_none()
        && !(is_replace(key) && is_replace(passphrase))
    {
        return Err(AppError::Validation {
            field: AppField::Credential,
        });
    }
    if let Some(previous_kind) = previous_kind
        && previous_kind != value.kind
        && ((credential_kind_supports(previous_kind, cm_core::CredentialPurpose::Password)
            && !credential_kind_supports(value.kind, cm_core::CredentialPurpose::Password)
            && !is_clear(password))
            || (credential_kind_supports(previous_kind, cm_core::CredentialPurpose::SshKey)
                && !credential_kind_supports(value.kind, cm_core::CredentialPurpose::SshKey)
                && !is_clear(key))
            || (credential_kind_supports(previous_kind, cm_core::CredentialPurpose::SshPassphrase)
                && !credential_kind_supports(
                    value.kind,
                    cm_core::CredentialPurpose::SshPassphrase,
                )
                && !is_clear(passphrase)))
    {
        return Err(AppError::Validation {
            field: AppField::Credential,
        });
    }
    Ok(())
}

fn credential_kind_supports(kind: CredentialKind, purpose: cm_core::CredentialPurpose) -> bool {
    matches!(
        (kind, purpose),
        (
            CredentialKind::Password,
            cm_core::CredentialPurpose::Password
        ) | (CredentialKind::SshKey, cm_core::CredentialPurpose::SshKey)
            | (
                CredentialKind::SshKeyWithPassphrase,
                cm_core::CredentialPurpose::SshKey
            )
            | (
                CredentialKind::SshKeyWithPassphrase,
                cm_core::CredentialPurpose::SshPassphrase
            )
    )
}

fn intent_is_clear(intent: &CredentialSecretIntent) -> bool {
    is_clear(&intent.password) && is_clear(&intent.ssh_key) && is_clear(&intent.ssh_passphrase)
}

fn intent_keeps_supported(value: &Credential, intent: &CredentialSecretIntent) -> bool {
    match value.kind {
        CredentialKind::Password => {
            is_keep(&intent.password)
                && is_clear(&intent.ssh_key)
                && is_clear(&intent.ssh_passphrase)
        }
        CredentialKind::SshKey => {
            is_clear(&intent.password)
                && is_keep(&intent.ssh_key)
                && is_clear(&intent.ssh_passphrase)
        }
        CredentialKind::SshKeyWithPassphrase => {
            is_clear(&intent.password)
                && is_keep(&intent.ssh_key)
                && is_keep(&intent.ssh_passphrase)
        }
    }
}

fn is_clear(change: &cm_core::application::SecretChange) -> bool {
    matches!(change, cm_core::application::SecretChange::Clear)
}

fn is_keep(change: &cm_core::application::SecretChange) -> bool {
    matches!(change, cm_core::application::SecretChange::Keep)
}

fn is_replace(change: &cm_core::application::SecretChange) -> bool {
    matches!(change, cm_core::application::SecretChange::Replace(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cm_core::application::{ApplicationMailbox, SecretChange, UnknownOutcomeReason};
    use cm_core::{
        AccentColor, ConnectionId, ConnectionSettings, CredentialFolder, CredentialFolderId,
        CredentialId, Density, GroupId, LocalSettings, RdpSettings, SshAuthMethod, SshSettings,
        TelnetSettings, ThemeMode,
    };
    use cm_platform::TextConfigStore;

    static NEXT_PATH: AtomicUsize = AtomicUsize::new(0);

    fn config_path() -> PathBuf {
        let dir = std::env::current_dir()
            .expect("current directory")
            .join("target/g2c-workspace-backend-tests");
        fs::create_dir_all(&dir).expect("test directory");
        let index = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        dir.join(format!("prefs-{}-{index}.ini", std::process::id()))
    }

    fn config_store(path: &PathBuf, document: &str) -> Arc<TextConfigStore> {
        fs::write(path, document).expect("write test config");
        Arc::new(TextConfigStore::new(path))
    }

    fn backend_with(
        repository: SqliteRepository,
        config: Arc<TextConfigStore>,
    ) -> WorkspaceCommandBackend {
        WorkspaceCommandBackend::prepare(repository, config).expect("prepare backend")
    }

    fn backend() -> (WorkspaceCommandBackend, PathBuf, Arc<TextConfigStore>) {
        let path = config_path();
        let config = config_store(
            &path,
            "command=/usr/bin/fish\ncommand-args=--login\nworking-directory=/tmp\nunknown-key=keep\n",
        );
        (
            backend_with(
                SqliteRepository::open_in_memory().expect("open database"),
                Arc::clone(&config),
            ),
            path,
            config,
        )
    }

    fn request_ids(count: usize) -> Vec<RequestId> {
        let mut mailbox = ApplicationMailbox::default();
        (0..count)
            .map(|_| {
                let id = mailbox
                    .accept(AppCommand::Bootstrap)
                    .expect("accept test request");
                mailbox.take_command().expect("take accepted command");
                mailbox
                    .enqueue_completion(id, Err(AppError::PersistenceFailed))
                    .expect("complete accepted command");
                mailbox.try_recv().expect("consume test completion");
                id
            })
            .collect()
    }

    fn mutate(
        backend: &mut WorkspaceCommandBackend,
        request_id: RequestId,
        expected_revision: u64,
        operation: WorkspaceMutation,
    ) -> Result<AppResult, AppError> {
        backend.execute(
            request_id,
            None,
            AppCommand::Mutate {
                meta: MutationMeta {
                    expected_revision: WorkspaceRevision(expected_revision),
                },
                operation,
            },
        )
    }

    fn new_group(name: &str, parent_id: Option<GroupId>) -> Group {
        Group {
            id: GroupId::UNSAVED,
            parent_id,
            name: name.to_owned(),
            sort: 0,
            default_credential: None,
        }
    }

    fn new_connection(name: &str, group_id: Option<GroupId>) -> Connection {
        Connection {
            id: ConnectionId::UNSAVED,
            group_id,
            name: name.to_owned(),
            kind: ConnectionKind::Ssh,
            settings: ConnectionSettings::Ssh(SshSettings {
                host: "example.invalid".to_owned(),
                port: 22,
                username: "user".to_owned(),
                auth_method: SshAuthMethod::Password,
            }),
            credential_source: None,
            sort: 0,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn new_local_connection(name: &str, settings: LocalSettings) -> Connection {
        Connection {
            id: ConnectionId::UNSAVED,
            group_id: None,
            name: name.to_owned(),
            kind: ConnectionKind::LocalTerminal,
            settings: ConnectionSettings::Local(settings),
            credential_source: None,
            sort: 0,
            created_at: 1,
            updated_at: 1,
        }
    }

    trait WithConnectionId {
        fn with_id(self, id: ConnectionId) -> Self;
    }

    impl WithConnectionId for Connection {
        fn with_id(mut self, id: ConnectionId) -> Self {
            self.id = id;
            self
        }
    }

    fn query(backend: &mut WorkspaceCommandBackend, request_id: RequestId) -> MutationOutcome {
        match backend
            .execute(
                request_id,
                None,
                AppCommand::QueryOutcome {
                    original_request_id: request_id,
                },
            )
            .expect("query outcome")
        {
            AppResult::MutationOutcome(outcome) => outcome,
            other => panic!("unexpected query result: {other:?}"),
        }
    }

    fn remove_config(path: &PathBuf) {
        let _ = fs::remove_file(path);
        let lock = path.with_file_name(format!(
            ".{}.lock",
            path.file_name().unwrap().to_string_lossy()
        ));
        let _ = fs::remove_file(lock);
    }

    #[test]
    fn bootstrap_and_list_use_the_real_bounded_snapshot_and_zero_capabilities() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(2);
        let bootstrap = backend
            .execute(ids[0], None, AppCommand::Bootstrap)
            .unwrap();
        let AppResult::Bootstrap(bootstrap) = bootstrap else {
            panic!("expected bootstrap")
        };
        assert_eq!(bootstrap.workspace_revision, WorkspaceRevision(0));
        assert_eq!(
            bootstrap.control,
            ApplicationControl::ControlledByThisApplication
        );
        assert!(bootstrap.capabilities.is_empty());
        assert!(bootstrap.sessions.is_empty());
        assert_eq!(bootstrap.limits.max_sessions, 0);
        assert_eq!(bootstrap.workspace.revision, WorkspaceRevision(0));
        assert_eq!(
            bootstrap.preferences.bundled_font,
            BundledFont::JetBrainsMonoNerdFontMono
        );

        let workspace = backend
            .execute(ids[1], None, AppCommand::ListWorkspace)
            .unwrap();
        let AppResult::Workspace(workspace) = workspace else {
            panic!("expected workspace")
        };
        assert_eq!(workspace.revision, WorkspaceRevision(0));
        assert!(workspace.connections.is_empty());
        remove_config(&path);
    }

    #[test]
    fn metadata_upserts_return_assigned_ids_and_exact_noops_do_not_write_or_bump() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(4);
        let group = match mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertGroup {
                value: new_group("servers", None),
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                revision,
                result: MutationResult::GroupId(id),
            } => {
                assert_eq!(revision, WorkspaceRevision(1));
                id
            }
            other => panic!("unexpected upsert result: {other:?}"),
        };
        let existing_group = Group {
            id: group,
            ..new_group("servers", None)
        };
        let no_op = mutate(
            &mut backend,
            ids[1],
            1,
            WorkspaceMutation::UpsertGroup {
                value: existing_group,
            },
        )
        .unwrap();
        assert!(
            matches!(no_op, AppResult::MutationCommitted { revision: WorkspaceRevision(1), result: MutationResult::GroupId(id) } if id == group)
        );

        let mut connection = new_connection("node", Some(group));
        let connection_id = match mutate(
            &mut backend,
            ids[2],
            1,
            WorkspaceMutation::UpsertConnection {
                value: connection.clone(),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Replace,
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                revision,
                result: MutationResult::ConnectionId(id),
            } => {
                assert_eq!(revision, WorkspaceRevision(2));
                id
            }
            other => panic!("unexpected connection result: {other:?}"),
        };
        connection.id = connection_id;
        let no_op = mutate(
            &mut backend,
            ids[3],
            2,
            WorkspaceMutation::UpsertConnection {
                value: connection,
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Replace,
            },
        )
        .unwrap();
        assert!(
            matches!(no_op, AppResult::MutationCommitted { revision: WorkspaceRevision(2), result: MutationResult::ConnectionId(id) } if id == connection_id)
        );
        assert_eq!(backend.revision, WorkspaceRevision(2));
        remove_config(&path);
    }

    #[test]
    fn local_preserve_merges_authoritative_settings_before_noop_and_write() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(4);
        let settings = LocalSettings {
            program: Some("/opt/tools/diagnostic-shell".to_owned()),
            args: vec!["--profile".to_owned(), "production".to_owned()],
            working_dir: Some("/srv/workspace".to_owned()),
            env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
        };
        let mut stored = new_local_connection("original", settings.clone());
        stored.id = backend.repository.upsert_connection(&stored).unwrap();
        let connection_id = stored.id;

        let no_op = mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertConnection {
                value: new_local_connection("original", LocalSettings::default())
                    .with_id(connection_id),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Preserve,
            },
        )
        .unwrap();
        assert!(
            matches!(no_op, AppResult::MutationCommitted { revision: WorkspaceRevision(0), result: MutationResult::ConnectionId(id) } if id == connection_id)
        );
        assert_eq!(backend.revision, WorkspaceRevision(0));

        let updated = mutate(
            &mut backend,
            ids[1],
            0,
            WorkspaceMutation::UpsertConnection {
                value: new_local_connection("renamed", LocalSettings::default())
                    .with_id(connection_id),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Preserve,
            },
        )
        .unwrap();
        assert!(
            matches!(updated, AppResult::MutationCommitted { revision: WorkspaceRevision(1), result: MutationResult::ConnectionId(id) } if id == connection_id)
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(1), WorkspaceResultOverhead::Workspace)
            .unwrap();
        let persisted = snapshot
            .connections
            .iter()
            .find(|value| value.id == connection_id)
            .unwrap();
        assert_eq!(persisted.name, "renamed");
        assert_eq!(persisted.settings, ConnectionSettings::Local(settings));

        let replacement = LocalSettings {
            program: Some("/bin/sh".to_owned()),
            args: vec!["-l".to_owned()],
            working_dir: Some("/tmp".to_owned()),
            env: vec![("LANG".to_owned(), "C".to_owned())],
        };
        mutate(
            &mut backend,
            ids[2],
            1,
            WorkspaceMutation::UpsertConnection {
                value: new_local_connection("renamed", replacement.clone()).with_id(connection_id),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Replace,
            },
        )
        .unwrap();
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(2), WorkspaceResultOverhead::Workspace)
            .unwrap();
        assert_eq!(
            snapshot.connections[0].settings,
            ConnectionSettings::Local(replacement)
        );
        remove_config(&path);
    }

    #[test]
    fn local_preserve_defaults_for_new_and_kind_changed_records() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(3);
        let new_id = match mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertConnection {
                value: new_local_connection("new local", LocalSettings::default()),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Preserve,
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::ConnectionId(id),
            } => id,
            other => panic!("unexpected upsert result: {other:?}"),
        };
        let mut ssh = new_connection("ssh", None);
        ssh.id = backend.repository.upsert_connection(&ssh).unwrap();
        let changed_id = ssh.id;
        mutate(
            &mut backend,
            ids[1],
            1,
            WorkspaceMutation::UpsertConnection {
                value: new_local_connection("converted", LocalSettings::default())
                    .with_id(changed_id),
                secret_intent: InlineSecretIntent::Keep,
                local_settings_intent: LocalSettingsIntent::Preserve,
            },
        )
        .unwrap();
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(2), WorkspaceResultOverhead::Workspace)
            .unwrap();
        for id in [new_id, changed_id] {
            let local = snapshot
                .connections
                .iter()
                .find(|value| value.id == id)
                .unwrap();
            assert_eq!(local.kind, ConnectionKind::LocalTerminal);
            assert_eq!(
                local.settings,
                ConnectionSettings::Local(LocalSettings::default())
            );
        }
        remove_config(&path);
    }

    #[test]
    fn local_preserve_rejects_nonlocal_and_stale_revision_before_database_write() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(2);
        let settings = LocalSettings {
            program: Some("/opt/keep".to_owned()),
            args: vec!["--keep".to_owned()],
            working_dir: Some("/srv/keep".to_owned()),
            env: vec![("KEEP".to_owned(), "yes".to_owned())],
        };
        let mut stored = new_local_connection("stable", settings.clone());
        stored.id = backend.repository.upsert_connection(&stored).unwrap();
        let id = stored.id;
        assert_eq!(
            mutate(
                &mut backend,
                ids[0],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: new_connection("nonlocal", None),
                    secret_intent: InlineSecretIntent::Keep,
                    local_settings_intent: LocalSettingsIntent::Preserve,
                },
            ),
            Err(AppError::Validation {
                field: AppField::Settings,
            })
        );
        backend.revision = WorkspaceRevision(1);
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: new_local_connection("stale rename", LocalSettings::default())
                        .with_id(id),
                    secret_intent: InlineSecretIntent::Keep,
                    local_settings_intent: LocalSettingsIntent::Preserve,
                },
            ),
            Err(AppError::RevisionConflict {
                current_revision: WorkspaceRevision(1),
            })
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(1), WorkspaceResultOverhead::Workspace)
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].name, "stable");
        assert_eq!(
            snapshot.connections[0].settings,
            ConnectionSettings::Local(settings)
        );
        remove_config(&path);
    }

    #[test]
    fn revision_conflict_and_exhaustion_are_checked_before_sqlite_writes() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(3);
        let conflict = mutate(
            &mut backend,
            ids[0],
            1,
            WorkspaceMutation::UpsertGroup {
                value: new_group("not-written", None),
            },
        );
        assert_eq!(
            conflict,
            Err(AppError::RevisionConflict {
                current_revision: WorkspaceRevision(0)
            })
        );
        backend.revision = WorkspaceRevision(u64::MAX);
        let exhausted = mutate(
            &mut backend,
            ids[1],
            u64::MAX,
            WorkspaceMutation::UpsertGroup {
                value: new_group("not-written", None),
            },
        );
        assert_eq!(exhausted, Err(AppError::RevisionExhausted));
        let snapshot = backend
            .repository
            .load_workspace_snapshot(
                WorkspaceRevision(u64::MAX),
                WorkspaceResultOverhead::Workspace,
            )
            .unwrap();
        assert!(snapshot.groups.is_empty());
        assert!(matches!(
            query(&mut backend, ids[2]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn connection_validation_and_secret_guards_precede_database_mutation() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(5);
        let invalid = Connection {
            settings: ConnectionSettings::Local(LocalSettings::default()),
            ..new_connection("invalid", None)
        };
        assert_eq!(
            mutate(
                &mut backend,
                ids[0],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: invalid,
                    secret_intent: InlineSecretIntent::Keep,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Err(AppError::Validation {
                field: AppField::Settings
            })
        );

        let inline = Connection {
            credential_source: Some(CredentialSource::Inline {
                username: "user".to_owned(),
                domain: None,
                has_secret: false,
            }),
            ..new_connection("inline", None)
        };
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: inline,
                    secret_intent: InlineSecretIntent::Keep,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert!(
            backend
                .repository
                .load_workspace_snapshot(WorkspaceRevision(0), WorkspaceResultOverhead::Workspace)
                .unwrap()
                .connections
                .is_empty()
        );
        let mut stored_inline = Connection {
            credential_source: Some(CredentialSource::Inline {
                username: "user".to_owned(),
                domain: None,
                has_secret: false,
            }),
            ..new_connection("stored inline", None)
        };
        stored_inline.id = backend
            .repository
            .upsert_connection(&stored_inline)
            .unwrap();
        assert_eq!(
            mutate(
                &mut backend,
                ids[2],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: stored_inline,
                    secret_intent: InlineSecretIntent::Keep,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[3],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: new_connection("replace", None),
                    secret_intent: InlineSecretIntent::Replace(cm_core::Secret::from_string(
                        "secret".to_owned(),
                    )),
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert!(matches!(
            query(&mut backend, ids[4]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn delete_guards_and_recursive_group_guard_never_write_connection_rows() {
        let (mut backend, path, _) = backend();
        let now = request_ids(5);
        let group_id = backend
            .repository
            .upsert_group(&new_group("g", None))
            .unwrap();
        let child_id = backend
            .repository
            .upsert_group(&new_group("child", Some(group_id)))
            .unwrap();
        let connection_id = backend
            .repository
            .upsert_connection(&new_connection("node", Some(child_id)))
            .unwrap();
        let credential_id = backend
            .repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "cred".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: Some("user".to_owned()),
            })
            .unwrap();

        assert_eq!(
            mutate(
                &mut backend,
                now[0],
                0,
                WorkspaceMutation::DeleteConnection { id: connection_id },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert_eq!(
            mutate(
                &mut backend,
                now[1],
                0,
                WorkspaceMutation::DeleteCredential { id: credential_id },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert_eq!(
            mutate(
                &mut backend,
                now[2],
                0,
                WorkspaceMutation::DeleteGroup { id: group_id },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(0), WorkspaceResultOverhead::Workspace)
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.groups.len(), 2);
        assert_eq!(snapshot.credentials.len(), 1);

        assert_eq!(
            mutate(
                &mut backend,
                now[3],
                0,
                WorkspaceMutation::DeleteGroup {
                    id: GroupId::new(999)
                },
            ),
            Err(AppError::NotFound)
        );
        assert!(matches!(
            query(&mut backend, now[4]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn recursive_group_delete_without_connections_is_one_commit() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(3);
        let root = backend
            .repository
            .upsert_group(&new_group("root", None))
            .unwrap();
        let child = backend
            .repository
            .upsert_group(&new_group("child", Some(root)))
            .unwrap();
        assert_eq!(
            mutate(
                &mut backend,
                ids[0],
                0,
                WorkspaceMutation::DeleteGroup { id: root },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(WorkspaceRevision(1), WorkspaceResultOverhead::Workspace)
            .unwrap();
        assert!(snapshot.groups.is_empty());
        assert_eq!(backend.revision, WorkspaceRevision(1));
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                1,
                WorkspaceMutation::DeleteGroup { id: child },
            ),
            Err(AppError::NotFound)
        );
        assert!(matches!(
            query(&mut backend, ids[2]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn moves_preserve_repository_cycle_and_folder_conflict_semantics() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(8);
        let root = backend
            .repository
            .upsert_group(&new_group("root", None))
            .unwrap();
        let child = backend
            .repository
            .upsert_group(&new_group("child", Some(root)))
            .unwrap();
        let cycle = mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::MoveGroup {
                id: root,
                parent_id: Some(child),
                sort: 0,
            },
        );
        assert_eq!(
            cycle,
            Err(AppError::Validation {
                field: AppField::Group
            })
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[5],
                0,
                WorkspaceMutation::UpsertGroup {
                    value: Group {
                        id: root,
                        parent_id: Some(child),
                        name: "root".to_owned(),
                        sort: 0,
                        default_credential: None,
                    },
                },
            ),
            Err(AppError::Validation {
                field: AppField::Group
            })
        );

        let folder = backend
            .repository
            .upsert_credential_folder(&CredentialFolder {
                id: CredentialFolderId::UNSAVED,
                parent_id: None,
                name: "folder".to_owned(),
                sort: 0,
            })
            .unwrap();
        let child_folder = backend
            .repository
            .upsert_credential_folder(&CredentialFolder {
                id: CredentialFolderId::UNSAVED,
                parent_id: Some(folder),
                name: "child folder".to_owned(),
                sort: 0,
            })
            .unwrap();
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                0,
                WorkspaceMutation::MoveCredentialFolder {
                    id: folder,
                    parent_id: Some(child_folder),
                    sort: 0,
                },
            ),
            Err(AppError::Validation {
                field: AppField::Credential
            })
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[2],
                0,
                WorkspaceMutation::DeleteCredentialFolder { id: folder },
            ),
            Err(AppError::Validation {
                field: AppField::Credential
            })
        );
        assert_eq!(backend.revision, WorkspaceRevision(0));
        remove_config(&path);
    }

    #[test]
    fn credential_metadata_guard_allows_only_clear_new_or_keep_existing_metadata() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(5);
        let clear_password = CredentialSecretIntent {
            password: SecretChange::Clear,
            ssh_key: SecretChange::Clear,
            ssh_passphrase: SecretChange::Clear,
        };
        let id = match mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id: CredentialId::UNSAVED,
                    name: "credential".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                },
                secret_intent: clear_password,
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                result: MutationResult::CredentialId(id),
                revision: WorkspaceRevision(1),
            } => id,
            other => panic!("unexpected credential result: {other:?}"),
        };
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                1,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "renamed".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Keep,
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(2),
                result: MutationResult::CredentialId(id),
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[2],
                2,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "secret change".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Replace(cm_core::Secret::from_string(
                            "secret".to_owned(),
                        )),
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[4],
                2,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "renamed".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Keep,
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(2),
                result: MutationResult::CredentialId(id),
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[3],
                2,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id: CredentialId::UNSAVED,
                        name: "key with passphrase".to_owned(),
                        kind: CredentialKind::SshKeyWithPassphrase,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Clear,
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            ),
            Err(AppError::Validation {
                field: AppField::Credential
            })
        );
        assert!(matches!(
            query(&mut backend, ids[4]),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(2),
                result: MutationResult::CredentialId(outcome_id),
            } if outcome_id == id
        ));
        remove_config(&path);
    }

    #[test]
    fn preferences_use_one_atomic_batch_preserve_native_keys_and_reload_from_disk() {
        let path = config_path();
        let config = config_store(
            &path,
            "theme=system\nfont-family=JetBrainsMono Nerd Font Mono\ncommand=/bin/sh\ncommand-args=-l\nworking-directory=/native\nrenderer-backend=software\nunknown=preserved\n",
        );
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut backend = backend_with(repository, Arc::clone(&config));
        let request = request_ids(2);
        let mut preferences = backend.preferences.clone();
        preferences.theme = ThemeMode::Dark;
        preferences.accent_color = AccentColor::Teal;
        preferences.density = Density::Cosy;
        preferences.terminal_theme = cm_core::TerminalTheme::Light;
        preferences.font_size = 18;
        preferences.scrollback_limit = 1_234;
        preferences.always_show_scrollbar = false;
        preferences.plain_copy_paste_shortcuts = false;
        preferences.copy_on_select = true;
        preferences.confirm_close_active_tab = false;
        let result = mutate(
            &mut backend,
            request[0],
            0,
            WorkspaceMutation::SetPreferences {
                value: preferences.clone(),
            },
        )
        .unwrap();
        assert_eq!(
            result,
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Preferences(preferences.clone()),
            }
        );
        let document = config.document_text().unwrap();
        for preserved in [
            "command=/bin/sh",
            "command-args=-l",
            "working-directory=/native",
            "renderer-backend=software",
            "unknown=preserved",
        ] {
            assert!(
                document.contains(preserved),
                "missing preserved value: {preserved}"
            );
        }
        drop(backend);
        drop(config);

        let reopened = Arc::new(TextConfigStore::new(&path));
        let reloaded = backend_with(SqliteRepository::open_in_memory().unwrap(), reopened);
        assert_eq!(reloaded.preferences, preferences);
        assert_eq!(reloaded.revision, WorkspaceRevision(0));
        remove_config(&path);
    }

    #[test]
    fn failed_config_write_leaves_cache_and_revision_unchanged() {
        let (mut backend, path, _) = backend();
        let request = request_ids(2);
        let mut changed = backend.preferences.clone();
        changed.theme = ThemeMode::Dark;
        fs::remove_file(&path).expect("remove config file");
        fs::create_dir(&path).expect("replace config file with directory");
        assert_eq!(
            mutate(
                &mut backend,
                request[0],
                0,
                WorkspaceMutation::SetPreferences {
                    value: changed.clone(),
                },
            ),
            Err(AppError::PersistenceFailed)
        );
        assert_eq!(backend.preferences.theme, ThemeMode::System);
        assert_eq!(backend.revision, WorkspaceRevision(0));
        assert!(matches!(
            query(&mut backend, request[0]),
            MutationOutcome::Failed {
                current_revision: WorkspaceRevision(0),
                error: AppError::PersistenceFailed
            }
        ));
        fs::remove_dir(&path).expect("remove config directory");
        remove_config(&path);
        let _ = request[1];
    }

    #[test]
    fn invalid_preferences_fail_before_config_write() {
        let (mut backend, path, config) = backend();
        let request = request_ids(1)[0];
        let original = config.document_text().unwrap();
        let mut invalid = backend.preferences.clone();
        invalid.font_size = 100;
        assert_eq!(
            mutate(
                &mut backend,
                request,
                0,
                WorkspaceMutation::SetPreferences { value: invalid },
            ),
            Err(AppError::Validation {
                field: AppField::Preference
            })
        );
        assert_eq!(config.document_text().unwrap(), original);
        assert_eq!(backend.revision, WorkspaceRevision(0));
        remove_config(&path);
    }

    #[test]
    fn cache_is_preallocated_bounded_evicts_oldest_and_reports_expiration() {
        let (mut backend, path, _) = backend();
        assert_eq!(backend.outcomes.capacity(), OUTCOME_CAPACITY);
        let ids = request_ids(OUTCOME_CAPACITY + 2);
        let value = backend.preferences.clone();
        for id in &ids[..=OUTCOME_CAPACITY] {
            let result = mutate(
                &mut backend,
                *id,
                0,
                WorkspaceMutation::SetPreferences {
                    value: value.clone(),
                },
            )
            .unwrap();
            assert!(matches!(
                result,
                AppResult::MutationCommitted {
                    revision: WorkspaceRevision(0),
                    ..
                }
            ));
        }
        assert_eq!(backend.outcomes.len(), OUTCOME_CAPACITY);
        assert!(matches!(
            query(&mut backend, ids[0]),
            MutationOutcome::Unknown {
                reason: UnknownOutcomeReason::NotRetained,
                ..
            }
        ));
        assert!(matches!(
            query(&mut backend, ids[1]),
            MutationOutcome::Committed { .. }
        ));

        let retained = backend
            .outcomes
            .iter_mut()
            .find(|entry| entry.request_id == ids[1])
            .expect("retained first entry after oldest eviction");
        retained.completed_at = Instant::now() - OUTCOME_RETENTION - Duration::from_secs(1);
        assert!(matches!(
            query(&mut backend, ids[1]),
            MutationOutcome::Unknown {
                reason: UnknownOutcomeReason::CacheExpired,
                ..
            }
        ));
        assert_eq!(backend.outcomes.len(), OUTCOME_CAPACITY - 1);
        remove_config(&path);
    }

    #[test]
    fn unavailable_command_matrix_never_creates_placeholder_successes() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(8);
        assert_eq!(
            backend.execute(ids[0], None, AppCommand::RequestControl),
            Err(unavailable(Capability::ControlTransfer))
        );
        assert_eq!(
            backend.execute(
                ids[1],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "x.json".to_owned(),
                    bytes: vec![],
                }
            ),
            Err(unavailable(Capability::Import))
        );
        assert_eq!(
            backend.execute(ids[2], None, AppCommand::ExportSecretFree),
            Err(unavailable(Capability::Export))
        );
        assert_eq!(
            backend.execute(
                ids[3],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(1),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::GatewayTerminal,
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                }
            ),
            Err(unavailable(Capability::GatewayTerminal))
        );
        assert_eq!(
            backend.execute(
                ids[4],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(2),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(ConnectionId::new(999)),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                }
            ),
            Err(AppError::NotFound)
        );
        assert_eq!(
            backend.execute(
                ids[5],
                None,
                AppCommand::RespondChallenge {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    challenge_id: cm_core::ChallengeId(1),
                    response: cm_core::ChallengeResponse::Cancel,
                }
            ),
            Err(AppError::NotFound)
        );
        assert_eq!(
            backend.execute(
                ids[6],
                None,
                AppCommand::SearchTerminal {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    query: "x".to_owned(),
                    direction: cm_core::SearchDirection::Forward,
                    from: cm_core::SearchCursor {
                        row: 0,
                        column: 0,
                        surface_sequence: 0
                    },
                }
            ),
            Err(unavailable(Capability::Search))
        );
        assert_eq!(
            backend.execute(
                ids[7],
                None,
                AppCommand::ClipboardPasteText {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    text: "x".to_owned(),
                }
            ),
            Err(unavailable(Capability::TextClipboard))
        );

        let cases = [
            (
                ConnectionKind::Rdp,
                ConnectionSettings::Rdp(RdpSettings {
                    host: "rdp.example".to_owned(),
                    ..RdpSettings::default()
                }),
                None,
                Capability::Rdp,
            ),
            (
                ConnectionKind::Ssh,
                ConnectionSettings::Ssh(SshSettings {
                    host: "ssh.example".to_owned(),
                    port: 22,
                    username: "user".to_owned(),
                    auth_method: SshAuthMethod::Password,
                }),
                None,
                Capability::Ssh,
            ),
            (
                ConnectionKind::Telnet,
                ConnectionSettings::Telnet(TelnetSettings {
                    host: "telnet.example".to_owned(),
                    port: 23,
                }),
                Some(CredentialSource::Prompt),
                Capability::Telnet,
            ),
            (
                ConnectionKind::LocalTerminal,
                ConnectionSettings::Local(LocalSettings::default()),
                None,
                Capability::GatewayTerminal,
            ),
        ];
        for (kind, settings, credential_source, expected_capability) in cases {
            let mut connection = new_connection("saved", None);
            connection.kind = kind;
            connection.settings = settings;
            connection.credential_source = credential_source;
            let id = backend.repository.upsert_connection(&connection).unwrap();
            assert_eq!(
                backend.execute(
                    ids[0],
                    Some(crate::NativeSessionAllocation {
                        session_id: cm_core::SessionId(3),
                        generation: 1,
                    }),
                    AppCommand::OpenSession {
                        target: SessionTarget::Saved(id),
                        size: cm_core::TerminalSize { cols: 80, rows: 24 },
                    }
                ),
                Err(unavailable(expected_capability))
            );
        }
        assert_eq!(
            mutate(
                &mut backend,
                ids[0],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: cm_core::PreviewId(1),
                    preview_revision: 0,
                },
            ),
            Err(unavailable(Capability::Import))
        );
        assert_eq!(
            backend.execute(
                ids[0],
                None,
                AppCommand::SessionInput {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    input: cm_core::SessionInput::Key(cm_core::KeyEvent {
                        key: cm_core::Key::Enter,
                        mods: cm_core::KeyModifiers::default(),
                    }),
                }
            ),
            Err(AppError::NotFound)
        );
        remove_config(&path);
    }

    #[test]
    fn file_backed_sqlite_changes_survive_reopen() {
        let path = config_path();
        let db_path = path.with_extension("sqlite");
        let config = config_store(&path, "theme=system\n");
        let mut backend = backend_with(SqliteRepository::open(&db_path).unwrap(), config);
        let id = request_ids(1)[0];
        assert!(matches!(
            mutate(
                &mut backend,
                id,
                0,
                WorkspaceMutation::UpsertGroup {
                    value: new_group("persisted", None),
                }
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::GroupId(_),
            }
        ));
        drop(backend);
        let reopened = SqliteRepository::open(&db_path).unwrap();
        assert_eq!(
            reopened
                .load_workspace_snapshot(WorkspaceRevision(0), WorkspaceResultOverhead::Workspace)
                .unwrap()
                .groups
                .iter()
                .map(|group| group.name.as_str())
                .collect::<Vec<_>>(),
            vec!["persisted"]
        );
        let _ = fs::remove_file(db_path);
        remove_config(&path);
    }
}
