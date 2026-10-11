//! Owner-thread helpers for the bounded browser import/export commands.
//!
//! The parent module owns the service dispatch and mutation outcome cache.
//! This module owns only the one live prepared preview and the storage calls
//! that must remain serialized on that backend owner.

use std::io::{self, Write};
use std::mem::size_of;
use std::time::{Duration, Instant};

use cm_core::application::{
    AppError, AppEvent, AppField, AppResult, ExportDto, ImportPreviewDto, ImportStatsDto,
    MutationMeta, MutationResult, PreviewId, ResultClass, WorkspaceDto, WorkspaceRevision,
};
use cm_core::{
    Connection, ConnectionSettings, Credential, CredentialFolder, CredentialSource, Group,
    ImportFormat, MAX_WORKSPACE_RECORDS,
};
use cm_storage::{
    ExportOptions, ImportDatabaseOutcome, ImportPrepareError, ImportSecretCoordinator,
    PreparedImport, PreparedImportCommitError, commit_prepared_import, export, prepare_import,
};
use zeroize::Zeroizing;

const PREVIEW_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// One prepared value is retained, with a small tombstone so the last expired
/// token can be distinguished from an arbitrary token without retaining rows.
pub(super) struct ImportPreviewManager {
    next_id: Option<std::num::NonZeroU64>,
    active: Option<ImportPreviewState>,
    invalidated_id: Option<PreviewId>,
}

struct ImportPreviewState {
    id: PreviewId,
    revision: WorkspaceRevision,
    expires_at: Instant,
    prepared: PreparedImport,
}

impl Default for ImportPreviewManager {
    fn default() -> Self {
        Self {
            next_id: std::num::NonZeroU64::new(1),
            active: None,
            invalidated_id: None,
        }
    }
}

impl ImportPreviewManager {
    pub(super) fn expire(&mut self, now: Instant) {
        if self
            .active
            .as_ref()
            .is_some_and(|preview| now >= preview.expires_at)
        {
            self.invalidated_id = self.active.take().map(|preview| preview.id);
        }
    }

    fn prepare(
        &mut self,
        format: ImportFormat,
        bytes: Zeroizing<Vec<u8>>,
        revision: WorkspaceRevision,
        secret_store_available: bool,
        now: Instant,
    ) -> Result<ImportPreviewDto, AppError> {
        self.expire(now);
        let prepared = prepare_import(format, bytes).map_err(map_prepare_error)?;
        let summary = prepared.summary();
        if summary.contains_secrets && !secret_store_available {
            return Err(AppError::SecretStoreUnavailable);
        }
        let expires_at = now
            .checked_add(PREVIEW_TTL)
            .ok_or(AppError::ResourceLimit)?;
        let id = self.allocate_id()?;
        let warnings = summary.warnings.into_iter().flatten().collect();
        let dto = ImportPreviewDto {
            preview_id: id,
            revision: revision.0,
            format,
            profile_counts: summary.counts,
            warnings,
            contains_secrets: summary.contains_secrets,
        };
        self.invalidated_id = self.active.take().map(|preview| preview.id);
        self.active = Some(ImportPreviewState {
            id,
            revision,
            expires_at,
            prepared,
        });
        Ok(dto)
    }

    fn allocate_id(&mut self) -> Result<PreviewId, AppError> {
        let Some(id) = self.next_id else {
            return Err(AppError::ResourceLimit);
        };
        self.next_id = id.get().checked_add(1).and_then(std::num::NonZeroU64::new);
        Ok(PreviewId(id.get()))
    }

    fn validate_commit(
        &mut self,
        preview_id: PreviewId,
        preview_revision: u64,
        expected_revision: WorkspaceRevision,
        current_revision: WorkspaceRevision,
        now: Instant,
    ) -> Result<(), AppError> {
        self.expire(now);
        let Some(preview) = self.active.as_ref() else {
            return if self.invalidated_id == Some(preview_id) {
                Err(AppError::PreviewExpired)
            } else {
                Err(AppError::NotFound)
            };
        };
        if preview.id != preview_id {
            return if self.invalidated_id == Some(preview_id) {
                Err(AppError::PreviewExpired)
            } else {
                Err(AppError::NotFound)
            };
        }
        if preview_revision != preview.revision.0
            || expected_revision != preview.revision
            || current_revision != preview.revision
        {
            self.invalidate_active();
            return Err(AppError::RevisionConflict { current_revision });
        }
        Ok(())
    }

    fn invalidate_active(&mut self) {
        self.invalidated_id = self.active.take().map(|preview| preview.id);
    }

    fn active(&self, id: PreviewId) -> Result<&ImportPreviewState, AppError> {
        self.active
            .as_ref()
            .filter(|preview| preview.id == id)
            .ok_or(AppError::NotFound)
    }

    #[cfg(test)]
    pub(super) fn has_active(&self, id: PreviewId) -> bool {
        self.active.as_ref().is_some_and(|preview| preview.id == id)
    }

    fn consume(&mut self, id: PreviewId) -> Result<PreparedImport, AppError> {
        let Some(preview) = self.active.take() else {
            return Err(AppError::NotFound);
        };
        if preview.id != id {
            self.active = Some(preview);
            return Err(AppError::NotFound);
        }
        self.invalidated_id = Some(id);
        Ok(preview.prepared)
    }

    pub(super) fn invalidate_for_revision(&mut self, revision: WorkspaceRevision) {
        if self
            .active
            .as_ref()
            .is_some_and(|preview| preview.revision != revision)
        {
            self.invalidate_active();
        }
    }
}

impl super::WorkspaceCommandBackend {
    /// Takes the command's zeroizing byte allocation without cloning it. The
    /// transfer retention owner stays alive through parsing and is then
    /// released with the raw input allocation.
    pub(super) fn prepare_import_preview(
        &mut self,
        format: ImportFormat,
        _filename: String,
        bytes: cm_core::Secret,
    ) -> Result<AppResult, AppError> {
        let (bytes, retention) = bytes.into_transfer_parts();
        let secret_store_available = self.secret_access.import_coordinator().is_some();
        let result = self.import_previews.prepare(
            format,
            bytes,
            self.revision,
            secret_store_available,
            Instant::now(),
        );
        drop(retention);
        result.map(AppResult::ImportPreview)
    }

    /// The caller wraps this result in the existing request-id outcome cache.
    pub(super) fn commit_import(
        &mut self,
        request_id: cm_core::application::RequestId,
        meta: MutationMeta,
        preview_id: PreviewId,
        preview_revision: u64,
    ) -> Result<MutationResult, AppError> {
        self.import_previews.validate_commit(
            preview_id,
            preview_revision,
            meta.expected_revision,
            self.revision,
            Instant::now(),
        )?;
        let preview = self.import_previews.active(preview_id)?;
        let contains_secrets = preview.prepared.summary().contains_secrets;
        if contains_secrets {
            let recovery_required = self
                .secret_access
                .unresolved_recovery_refs()
                .map_err(|_| AppError::PersistenceFailed)?;
            if let Some((id, metadata_committed)) = self
                .secret_coordinator
                .as_ref()
                .and_then(|coordinator| coordinator.degraded())
            {
                let expected = [cm_core::application::SecretRefId::Credential {
                    id,
                    purpose: cm_core::CredentialPurpose::Password,
                }];
                if recovery_required.as_ref() != expected {
                    return Err(AppError::PersistenceFailed);
                }
                return Err(AppError::PartialRequiresReconcile {
                    metadata_committed,
                    current_revision: self.revision,
                    affected: recovery_required,
                    affected_total: 1,
                    affected_truncated: false,
                });
            }
        }
        let mut secret_coordinator = if contains_secrets {
            Some(
                self.secret_access
                    .import_coordinator()
                    .ok_or(AppError::SecretStoreUnavailable)?,
            )
        } else {
            None
        };
        if let Some(coordinator) = secret_coordinator.as_ref() {
            let unresolved = coordinator.unresolved_report(ImportDatabaseOutcome::Unknown);
            if unresolved.affected_total > 0 {
                return Err(AppError::PartialRequiresReconcile {
                    metadata_committed: true,
                    current_revision: self.revision,
                    affected: unresolved.affected,
                    affected_total: unresolved.affected_total,
                    affected_truncated: unresolved.affected_truncated,
                });
            }
        }
        let counts = preview.prepared.summary().counts;
        self.preflight_import_capacity(&preview.prepared)?;
        self.ensure_revision_room()?;
        let prepared = self.import_previews.consume(preview_id)?;
        let coordinator = secret_coordinator
            .as_mut()
            .map(|coordinator| coordinator as &mut dyn ImportSecretCoordinator);
        match commit_prepared_import(prepared, &self.repository, coordinator) {
            Ok(stats) => {
                // `prepare_import` caps each secret category at
                // `MAX_WORKSPACE_RECORDS`, so the exact total fits in u32.
                debug_assert!(stats.secrets_imported <= 2 * MAX_WORKSPACE_RECORDS);
                let result = ImportStatsDto {
                    counts,
                    secrets_imported: stats.secrets_imported as u32,
                };
                self.bump_revision();
                self.import_previews.invalidate_for_revision(self.revision);
                Ok(MutationResult::ImportCommitted(result))
            }
            Err(PreparedImportCommitError::DatabaseOutcomeUnknown) => {
                self.bump_revision();
                self.import_previews.invalidate_for_revision(self.revision);
                Err(AppError::TransportUncertain { request_id })
            }
            Err(PreparedImportCommitError::PartialRequiresReconcile(degraded)) => {
                self.bump_revision();
                self.import_previews.invalidate_for_revision(self.revision);
                Err(map_commit_error(
                    PreparedImportCommitError::PartialRequiresReconcile(degraded),
                    self.revision,
                    request_id,
                ))
            }
            Err(error) => Err(map_commit_error(error, self.revision, request_id)),
        }
    }

    fn preflight_import_capacity(&self, prepared: &PreparedImport) -> Result<(), AppError> {
        prepared
            .validate_workspace_snapshot_compatibility()
            .map_err(|_| AppError::ResourceLimit)?;
        let recovery_required = self
            .secret_access
            .unresolved_recovery_refs()
            .map_err(|_| AppError::PersistenceFailed)?;
        let workspace = self.load_workspace(cm_core::WorkspaceResultOverhead::Workspace {
            recovery_required: &recovery_required,
        })?;
        let counts = prepared.summary().counts;
        for (current, added) in [
            (workspace.connections.len(), counts.connections),
            (workspace.groups.len(), counts.groups),
            (workspace.credentials.len(), counts.credentials),
            (
                workspace.credential_folders.len(),
                counts.credential_folders,
            ),
        ] {
            if current
                .checked_add(added as usize)
                .is_none_or(|combined| combined > MAX_WORKSPACE_RECORDS)
            {
                return Err(AppError::ResourceLimit);
            }
        }
        let existing_bytes = workspace_capacity_estimate(&workspace)?;
        let combined = existing_bytes
            .checked_add(prepared.allocated_bytes())
            .ok_or(AppError::ResourceLimit)?;
        if combined > ResultClass::Workspace.limit() {
            return Err(AppError::ResourceLimit);
        }
        Ok(())
    }

    /// Exports through the existing envelope writer with secrets explicitly
    /// disabled and an output writer that never retains more than 16 MiB.
    pub(super) fn export_secret_free(&self) -> Result<AppResult, AppError> {
        let recovery_required = self
            .secret_access
            .unresolved_recovery_refs()
            .map_err(|_| AppError::PersistenceFailed)?;
        let workspace = self.load_workspace(cm_core::WorkspaceResultOverhead::Workspace {
            recovery_required: &recovery_required,
        })?;
        let _ = workspace_capacity_estimate(&workspace)?;
        drop(workspace);

        let filename = "conman-export.json".to_owned();
        let content_type = "application/json".to_owned();
        let fixed_capacity = size_of::<AppEvent>()
            .checked_add(filename.capacity())
            .and_then(|bytes| bytes.checked_add(content_type.capacity()))
            .ok_or(AppError::ResourceLimit)?;
        let writer_limit = MAX_EXPORT_BYTES
            .checked_sub(fixed_capacity)
            .ok_or(AppError::ResourceLimit)?;
        let outcome = export(&self.repository, &ExportOptions::default(), None)
            .map_err(|_| AppError::PersistenceFailed)?;
        let mut writer = CappedJsonWriter::new(writer_limit);
        if let Err(error) = serde_json::to_writer(&mut writer, &outcome.envelope) {
            return Err(if writer.limit_hit {
                AppError::ResourceLimit
            } else {
                let _ = error;
                AppError::PersistenceFailed
            });
        }
        let result_capacity = fixed_capacity
            .checked_add(writer.bytes.capacity())
            .ok_or(AppError::ResourceLimit)?;
        if result_capacity > MAX_EXPORT_BYTES {
            return Err(AppError::ResourceLimit);
        }
        Ok(AppResult::Export(ExportDto {
            filename,
            content_type,
            bytes: writer.bytes,
        }))
    }
}

fn map_prepare_error(error: ImportPrepareError) -> AppError {
    match error {
        ImportPrepareError::TooLarge => AppError::ResourceLimit,
        ImportPrepareError::Invalid | ImportPrepareError::UnsupportedFormat => {
            AppError::Validation {
                field: AppField::Import,
            }
        }
    }
}

fn map_commit_error(
    error: PreparedImportCommitError,
    revision: WorkspaceRevision,
    request_id: cm_core::application::RequestId,
) -> AppError {
    match error {
        PreparedImportCommitError::Persistence => AppError::PersistenceFailed,
        PreparedImportCommitError::DatabaseOutcomeUnknown => {
            AppError::TransportUncertain { request_id }
        }
        PreparedImportCommitError::SecretStoreUnavailable => AppError::SecretStoreUnavailable,
        PreparedImportCommitError::SecretStage(_) => AppError::PersistenceFailed,
        PreparedImportCommitError::PartialRequiresReconcile(degraded) => {
            let metadata_committed =
                degraded.database_outcome != ImportDatabaseOutcome::NotCommitted;
            AppError::PartialRequiresReconcile {
                metadata_committed,
                current_revision: revision,
                affected: degraded.affected,
                affected_total: degraded.affected_total,
                affected_truncated: degraded.affected_truncated,
            }
        }
    }
}

fn workspace_capacity_estimate(workspace: &WorkspaceDto) -> Result<usize, AppError> {
    let mut total = size_of::<AppEvent>()
        .checked_add(size_of::<AppResult>())
        .and_then(|n| n.checked_add(size_of::<WorkspaceDto>()))
        .ok_or(AppError::ResourceLimit)?;
    add_capacity(
        &mut total,
        workspace.connections.capacity(),
        size_of::<Connection>(),
    )?;
    add_capacity(&mut total, workspace.groups.capacity(), size_of::<Group>())?;
    add_capacity(
        &mut total,
        workspace.credentials.capacity(),
        size_of::<Credential>(),
    )?;
    add_capacity(
        &mut total,
        workspace.credential_folders.capacity(),
        size_of::<CredentialFolder>(),
    )?;
    for connection in &workspace.connections {
        add_string(&mut total, &connection.name)?;
        match &connection.settings {
            ConnectionSettings::Rdp(settings) => {
                add_string(&mut total, &settings.host)?;
                add_optional_string(&mut total, settings.domain.as_ref())?;
                add_optional_string(&mut total, settings.username.as_ref())?;
            }
            ConnectionSettings::Ssh(settings) => {
                add_string(&mut total, &settings.host)?;
                add_string(&mut total, &settings.username)?;
                if let cm_core::SshAuthMethod::PublicKey { key_ref } = &settings.auth_method {
                    add_bytes(&mut total, key_ref.allocated_bytes())?;
                }
            }
            ConnectionSettings::Telnet(settings) => add_string(&mut total, &settings.host)?,
            ConnectionSettings::Local(settings) => {
                add_optional_string(&mut total, settings.program.as_ref())?;
                add_capacity(&mut total, settings.args.capacity(), size_of::<String>())?;
                for arg in &settings.args {
                    add_string(&mut total, arg)?;
                }
                add_optional_string(&mut total, settings.working_dir.as_ref())?;
                add_capacity(
                    &mut total,
                    settings.env.capacity(),
                    size_of::<(String, String)>(),
                )?;
                for (key, value) in &settings.env {
                    add_string(&mut total, key)?;
                    add_string(&mut total, value)?;
                }
            }
        }
        if let Some(CredentialSource::Inline {
            username, domain, ..
        }) = &connection.credential_source
        {
            add_string(&mut total, username)?;
            add_optional_string(&mut total, domain.as_ref())?;
        }
    }
    for group in &workspace.groups {
        add_string(&mut total, &group.name)?;
    }
    for credential in &workspace.credentials {
        add_string(&mut total, &credential.name)?;
        add_optional_string(&mut total, credential.username.as_ref())?;
    }
    for folder in &workspace.credential_folders {
        add_string(&mut total, &folder.name)?;
    }
    if total > ResultClass::Workspace.limit() {
        return Err(AppError::ResourceLimit);
    }
    Ok(total)
}

fn add_capacity(total: &mut usize, count: usize, element_size: usize) -> Result<(), AppError> {
    add_bytes(
        total,
        count
            .checked_mul(element_size)
            .ok_or(AppError::ResourceLimit)?,
    )
}

fn add_string(total: &mut usize, value: &String) -> Result<(), AppError> {
    add_bytes(total, value.capacity())
}

fn add_optional_string(total: &mut usize, value: Option<&String>) -> Result<(), AppError> {
    if let Some(value) = value {
        add_string(total, value)?;
    }
    Ok(())
}

fn add_bytes(total: &mut usize, bytes: usize) -> Result<(), AppError> {
    *total = total.checked_add(bytes).ok_or(AppError::ResourceLimit)?;
    Ok(())
}

struct CappedJsonWriter {
    bytes: Vec<u8>,
    limit: usize,
    limit_hit: bool,
}

impl CappedJsonWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            limit_hit: false,
        }
    }
}

impl Write for CappedJsonWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(end) = self.bytes.len().checked_add(buf.len()) else {
            self.limit_hit = true;
            return Err(io::Error::new(io::ErrorKind::WriteZero, "export limit"));
        };
        if end > self.limit {
            self.limit_hit = true;
            return Err(io::Error::new(io::ErrorKind::WriteZero, "export limit"));
        }
        self.bytes
            .try_reserve_exact(buf.len())
            .map_err(|_| io::Error::other("export allocation failed"))?;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use cm_core::{ImportFormat, WorkspaceRevision};
    use zeroize::Zeroizing;

    use super::{ImportPreviewManager, MAX_EXPORT_BYTES, PREVIEW_TTL};

    fn valid_import() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            br#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_vec(),
        )
    }

    fn prepare(
        manager: &mut ImportPreviewManager,
        now: Instant,
    ) -> cm_core::application::ImportPreviewDto {
        manager
            .prepare(
                ImportFormat::ConManJson,
                valid_import(),
                WorkspaceRevision(4),
                false,
                now,
            )
            .expect("valid import")
    }

    #[test]
    fn preview_ids_are_nonzero_monotonic_and_only_one_value_is_live() {
        let now = Instant::now();
        let mut manager = ImportPreviewManager::default();
        let first = prepare(&mut manager, now);
        let second = prepare(&mut manager, now);
        assert_eq!(first.preview_id, cm_core::PreviewId(1));
        assert_eq!(second.preview_id, cm_core::PreviewId(2));
        assert!(manager.active(first.preview_id).is_err());
        assert!(manager.active(second.preview_id).is_ok());
    }

    #[test]
    fn expired_token_is_distinct_from_unknown_token_and_drops_prepared_rows() {
        let now = Instant::now();
        let mut manager = ImportPreviewManager::default();
        let preview = prepare(&mut manager, now);
        manager.expire(now + PREVIEW_TTL + Duration::from_nanos(1));
        assert!(manager.active.is_none());
        assert_eq!(
            manager.validate_commit(
                preview.preview_id,
                preview.revision,
                WorkspaceRevision(4),
                WorkspaceRevision(4),
                now + PREVIEW_TTL + Duration::from_nanos(1),
            ),
            Err(cm_core::application::AppError::PreviewExpired)
        );
        assert_eq!(
            manager.validate_commit(
                cm_core::PreviewId(99),
                preview.revision,
                WorkspaceRevision(4),
                WorkspaceRevision(4),
                now + PREVIEW_TTL + Duration::from_nanos(1),
            ),
            Err(cm_core::application::AppError::NotFound)
        );
    }

    #[test]
    fn wrong_token_does_not_consume_live_preview_and_stale_revision_does() {
        let now = Instant::now();
        let mut manager = ImportPreviewManager::default();
        let preview = prepare(&mut manager, now);
        assert_eq!(
            manager.validate_commit(
                cm_core::PreviewId(8),
                preview.revision,
                WorkspaceRevision(4),
                WorkspaceRevision(4),
                now,
            ),
            Err(cm_core::application::AppError::NotFound)
        );
        assert!(manager.active(preview.preview_id).is_ok());
        assert_eq!(
            manager.validate_commit(
                preview.preview_id,
                preview.revision,
                WorkspaceRevision(4),
                WorkspaceRevision(5),
                now,
            ),
            Err(cm_core::application::AppError::RevisionConflict {
                current_revision: WorkspaceRevision(5),
            })
        );
        assert!(manager.active.is_none());
    }

    #[test]
    fn export_writer_never_accepts_bytes_over_cap() {
        use std::io::Write as _;
        let mut writer = super::CappedJsonWriter::new(MAX_EXPORT_BYTES);
        assert!(writer.write_all(&vec![0; MAX_EXPORT_BYTES]).is_ok());
        assert!(writer.write_all(&[1]).is_err());
        assert!(writer.limit_hit);
        assert_eq!(writer.bytes.len(), MAX_EXPORT_BYTES);
    }
}
