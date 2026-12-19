//! Strict, bounded preparation for the browser ConMan JSON import path.
//!
//! This parser is deliberately separate from `json_io::import`: the browser
//! path rejects ambiguous topology and owns secret input only in zeroizing
//! buffers. It performs no repository or keychain I/O. Secret hex values must
//! be canonical, unescaped lowercase ASCII so serde_json can lend their bytes
//! directly to the zeroizing visitor instead of materializing parser scratch.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::marker::PhantomData;

use crate::json_io::ImportStats;
use crate::repository::{AtomicImportRepository, ImportDatabaseCommitError, ImportTransaction};
use cm_core::{
    ColorLabel, Connection, ConnectionId, ConnectionKind, ConnectionSettings, Credential,
    CredentialFolder, CredentialFolderId, CredentialId, CredentialKind, CredentialPurpose,
    CredentialRef, CredentialSource, Group, GroupId, ImportCounts, ImportFormat, ImportWarningDto,
    LocalSettings, RdpSettings, RepositoryError, Secret, SecretRefId, SshAuthMethod, SshSettings,
    TelnetSettings,
};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::{Zeroize, Zeroizing};

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MODEL_BYTES: usize = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 4096;
const MAX_STRING_BYTES: usize = 64 * 1024;
// Keep in step with the source bounds enforced by `snapshot.rs`.
const MAX_SNAPSHOT_TEXT_CELL_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_SETTINGS_JSON_BYTES: usize = 128 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_IMPORT_SECRET_TARGETS: usize = MAX_ITEMS * 2;
const MAX_RECONCILIATION_REFS: usize = 32;
const PREFLIGHT_FIXED_OVERHEAD: usize = 64 * 1024;

// Import rows can contain sensitive metadata and owned secrets; intentionally
// do not provide a Debug representation for this one-shot value.
#[allow(missing_debug_implementations)]
#[allow(dead_code)] // Private rows are consumed by the follow-up transaction owner.
pub struct PreparedImport {
    folders: Vec<CredentialFolder>,
    credentials: Vec<Credential>,
    groups: Vec<Group>,
    connections: Vec<Connection>,
    credential_secrets: Vec<PreparedCredentialSecret>,
    connection_secrets: Vec<PreparedConnectionSecret>,
    summary: PreparedImportSummary,
    allocated_bytes: usize,
}

#[allow(dead_code)]
struct PreparedCredentialSecret {
    credential_id: CredentialId,
    purpose: CredentialPurpose,
    value: Secret,
}

#[allow(dead_code)]
struct PreparedConnectionSecret {
    connection_id: ConnectionId,
    value: Secret,
}

#[derive(Debug, Clone, Copy)]
pub struct PreparedImportSummary {
    pub counts: ImportCounts,
    pub warnings: [Option<ImportWarningDto>; 3],
    pub contains_secrets: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportDatabaseOutcome {
    Committed,
    NotCommitted,
    Unknown,
}

#[derive(Debug)]
pub struct ImportDegraded {
    pub affected: Box<[SecretRefId]>,
    pub affected_total: u32,
    pub affected_truncated: bool,
    pub database_outcome: ImportDatabaseOutcome,
}

#[derive(Debug)]
pub enum ImportSecretResolution {
    Clean,
    NeedsReconcile(ImportDegraded),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSecretStageError {
    JournalUnavailable,
    StoreFailed,
}

pub trait ImportSecretCoordinator {
    fn begin(&mut self, targets: &[CredentialRef]) -> Result<(), ImportSecretStageError>;
    fn store(
        &mut self,
        target: CredentialRef,
        secret: Secret,
    ) -> Result<(), ImportSecretStageError>;
    fn resolve_database_outcome(
        &mut self,
        outcome: ImportDatabaseOutcome,
    ) -> ImportSecretResolution;
}

#[derive(Debug)]
pub enum PreparedImportCommitError {
    Persistence,
    DatabaseOutcomeUnknown,
    SecretStoreUnavailable,
    SecretStage(ImportSecretStageError),
    PartialRequiresReconcile(ImportDegraded),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPrepareError {
    TooLarge,
    Invalid,
    UnsupportedFormat,
}

impl PreparedImport {
    pub fn summary(&self) -> PreparedImportSummary {
        self.summary
    }

    pub fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    /// Checks that every imported connection can be read back by the bounded
    /// workspace snapshot reader. Settings are serialized into a counting
    /// writer one row at a time; no JSON strings or row-sized byte buffers are
    /// retained.
    pub fn validate_workspace_snapshot_compatibility(&self) -> Result<(), ImportPrepareError> {
        validate_snapshot_compatibility(&self.connections)
    }
}

struct StagedImportSecret {
    target: CredentialRef,
    affected: SecretRefId,
    value: Secret,
}

/// Commits a validated import and its secrets as one coordinated operation.
/// Secret data never enters repository methods or a loggable error.
pub fn commit_prepared_import(
    prepared: PreparedImport,
    repo: &dyn AtomicImportRepository,
    mut secret_coordinator: Option<&mut dyn ImportSecretCoordinator>,
) -> Result<ImportStats, PreparedImportCommitError> {
    let contains_secrets =
        !prepared.credential_secrets.is_empty() || !prepared.connection_secrets.is_empty();
    if contains_secrets && secret_coordinator.is_none() {
        return Err(PreparedImportCommitError::SecretStoreUnavailable);
    }

    let PreparedImport {
        folders,
        credentials,
        groups,
        connections,
        credential_secrets,
        connection_secrets,
        summary,
        ..
    } = prepared;
    let mut transaction = repo
        .begin_import()
        .map_err(|_| PreparedImportCommitError::Persistence)?;
    let remapped = match insert_remapped_rows(
        &folders,
        &credentials,
        &groups,
        &connections,
        transaction.as_mut(),
    ) {
        Ok(remapped) => remapped,
        Err(_) => {
            return match transaction.rollback() {
                Ok(()) => Err(PreparedImportCommitError::Persistence),
                Err(_) => Err(PreparedImportCommitError::DatabaseOutcomeUnknown),
            };
        }
    };
    let staged_secrets = match build_staged_secrets(
        credential_secrets,
        connection_secrets,
        &remapped.credential_ids,
        &remapped.connection_ids,
    ) {
        Ok(staged) => staged,
        Err(_) => {
            return match transaction.rollback() {
                Ok(()) => Err(PreparedImportCommitError::Persistence),
                Err(_) => Err(PreparedImportCommitError::DatabaseOutcomeUnknown),
            };
        }
    };
    let staged_secret_count = staged_secrets.len();
    let affected_refs: Vec<_> = staged_secrets.iter().map(|row| row.affected).collect();

    if contains_secrets {
        let coordinator = secret_coordinator
            .as_deref_mut()
            .expect("checked for secret-bearing import");
        let target_refs: Vec<_> = staged_secrets
            .iter()
            .map(|staged| staged.target.clone())
            .collect();
        if let Err(error) = coordinator.begin(&target_refs) {
            return resolve_stage_failure(transaction, coordinator, &staged_secrets, error);
        }
        for staged in staged_secrets {
            if let Err(error) = coordinator.store(staged.target, staged.value) {
                return resolve_stage_failure_from_store_error(
                    transaction,
                    coordinator,
                    &affected_refs,
                    error,
                );
            }
        }
    }

    match transaction.commit() {
        Ok(()) => {
            if contains_secrets {
                match secret_coordinator
                    .as_deref_mut()
                    .expect("checked for secret-bearing import")
                    .resolve_database_outcome(ImportDatabaseOutcome::Committed)
                {
                    ImportSecretResolution::Clean => {}
                    ImportSecretResolution::NeedsReconcile(degraded) => {
                        return Err(partial_reconcile_error(
                            degraded,
                            ImportDatabaseOutcome::Committed,
                            &affected_refs,
                        ));
                    }
                }
            }
            Ok(ImportStats {
                credential_folders_imported: summary.counts.credential_folders as usize,
                credentials_imported: summary.counts.credentials as usize,
                groups_imported: summary.counts.groups as usize,
                connections_imported: summary.counts.connections as usize,
                secrets_imported: staged_secret_count,
            })
        }
        Err(ImportDatabaseCommitError::NotCommitted(_)) => {
            if contains_secrets {
                match secret_coordinator
                    .as_deref_mut()
                    .expect("checked for secret-bearing import")
                    .resolve_database_outcome(ImportDatabaseOutcome::NotCommitted)
                {
                    ImportSecretResolution::Clean => Err(PreparedImportCommitError::Persistence),
                    ImportSecretResolution::NeedsReconcile(degraded) => {
                        Err(partial_reconcile_error(
                            degraded,
                            ImportDatabaseOutcome::NotCommitted,
                            &affected_refs,
                        ))
                    }
                }
            } else {
                Err(PreparedImportCommitError::Persistence)
            }
        }
        Err(ImportDatabaseCommitError::Unknown) => {
            if contains_secrets {
                match secret_coordinator
                    .expect("checked for secret-bearing import")
                    .resolve_database_outcome(ImportDatabaseOutcome::Unknown)
                {
                    ImportSecretResolution::NeedsReconcile(degraded) => {
                        Err(partial_reconcile_error(
                            degraded,
                            ImportDatabaseOutcome::Unknown,
                            &affected_refs,
                        ))
                    }
                    ImportSecretResolution::Clean => {
                        Err(PreparedImportCommitError::DatabaseOutcomeUnknown)
                    }
                }
            } else {
                Err(PreparedImportCommitError::DatabaseOutcomeUnknown)
            }
        }
    }
}

fn resolve_stage_failure(
    transaction: Box<dyn ImportTransaction + '_>,
    coordinator: &mut dyn ImportSecretCoordinator,
    staged: &[StagedImportSecret],
    error: ImportSecretStageError,
) -> Result<ImportStats, PreparedImportCommitError> {
    let affected: Vec<_> = staged.iter().map(|row| row.affected).collect();
    resolve_stage_failure_from_store_error(transaction, coordinator, &affected, error)
}

fn resolve_stage_failure_from_store_error(
    transaction: Box<dyn ImportTransaction + '_>,
    coordinator: &mut dyn ImportSecretCoordinator,
    affected: &[SecretRefId],
    error: ImportSecretStageError,
) -> Result<ImportStats, PreparedImportCommitError> {
    let outcome = if transaction.rollback().is_ok() {
        ImportDatabaseOutcome::NotCommitted
    } else {
        ImportDatabaseOutcome::Unknown
    };
    match coordinator.resolve_database_outcome(outcome) {
        ImportSecretResolution::Clean if outcome != ImportDatabaseOutcome::Unknown => {
            Err(PreparedImportCommitError::SecretStage(error))
        }
        ImportSecretResolution::Clean => Err(PreparedImportCommitError::DatabaseOutcomeUnknown),
        ImportSecretResolution::NeedsReconcile(degraded) => {
            Err(partial_reconcile_error(degraded, outcome, affected))
        }
    }
}

fn partial_reconcile_error(
    mut degraded: ImportDegraded,
    database_outcome: ImportDatabaseOutcome,
    requested: &[SecretRefId],
) -> PreparedImportCommitError {
    let requested_set: HashSet<_> = requested.iter().copied().collect();
    let reported_len = degraded.affected.len();
    let affected_total = degraded.affected_total as usize;
    if requested_set.len() > MAX_IMPORT_SECRET_TARGETS
        || reported_len > MAX_RECONCILIATION_REFS
        || reported_len > requested_set.len()
        || affected_total < reported_len
        || affected_total > requested_set.len()
        || (database_outcome == ImportDatabaseOutcome::Unknown
            && affected_total != requested_set.len())
    {
        return PreparedImportCommitError::DatabaseOutcomeUnknown;
    }
    let mut reported_set = HashSet::with_capacity(reported_len);
    if degraded
        .affected
        .iter()
        .any(|reference| !requested_set.contains(reference) || !reported_set.insert(*reference))
    {
        return PreparedImportCommitError::DatabaseOutcomeUnknown;
    }
    degraded.database_outcome = database_outcome;
    degraded.affected_truncated = reported_len < affected_total;
    PreparedImportCommitError::PartialRequiresReconcile(degraded)
}

struct RemappedImportIds {
    credential_ids: HashMap<CredentialId, CredentialId>,
    connection_ids: HashMap<ConnectionId, ConnectionId>,
}

fn insert_remapped_rows(
    folders: &[CredentialFolder],
    credentials: &[Credential],
    groups: &[Group],
    connections: &[Connection],
    transaction: &mut dyn ImportTransaction,
) -> Result<RemappedImportIds, RepositoryError> {
    let mut folder_ids = HashMap::with_capacity(folders.len());
    while folder_ids.len() < folders.len() {
        let before = folder_ids.len();
        for row in folders {
            if folder_ids.contains_key(&row.id) {
                continue;
            }
            let parent_id = match row.parent_id {
                Some(parent) => match folder_ids.get(&parent) {
                    Some(mapped) => Some(*mapped),
                    None => continue,
                },
                None => None,
            };
            let id = transaction.insert_credential_folder(&CredentialFolder {
                id: CredentialFolderId::UNSAVED,
                parent_id,
                name: row.name.clone(),
                sort: row.sort,
            })?;
            folder_ids.insert(row.id, id);
        }
        if folder_ids.len() == before {
            return Err(invalid_remap_error());
        }
    }

    let mut credential_ids = HashMap::with_capacity(credentials.len());
    for row in credentials {
        let folder_id = row
            .folder_id
            .map(|id| folder_ids.get(&id).copied().ok_or_else(invalid_remap_error))
            .transpose()?;
        let id = transaction.insert_credential(&Credential {
            id: CredentialId::UNSAVED,
            name: row.name.clone(),
            kind: row.kind,
            folder_id,
            username: row.username.clone(),
        })?;
        credential_ids.insert(row.id, id);
    }

    let mut group_ids = HashMap::with_capacity(groups.len());
    while group_ids.len() < groups.len() {
        let before = group_ids.len();
        for row in groups {
            if group_ids.contains_key(&row.id) {
                continue;
            }
            let parent_id = match row.parent_id {
                Some(parent) => match group_ids.get(&parent) {
                    Some(mapped) => Some(*mapped),
                    None => continue,
                },
                None => None,
            };
            let default_credential = row
                .default_credential
                .map(|id| {
                    credential_ids
                        .get(&id)
                        .copied()
                        .ok_or_else(invalid_remap_error)
                })
                .transpose()?;
            let id = transaction.insert_group(&Group {
                id: GroupId::UNSAVED,
                parent_id,
                name: row.name.clone(),
                sort: row.sort,
                default_credential,
                color: row.color,
            })?;
            group_ids.insert(row.id, id);
        }
        if group_ids.len() == before {
            return Err(invalid_remap_error());
        }
    }

    let mut connection_ids = HashMap::with_capacity(connections.len());
    for row in connections {
        let group_id = row
            .group_id
            .map(|id| group_ids.get(&id).copied().ok_or_else(invalid_remap_error))
            .transpose()?;
        let credential_source = match &row.credential_source {
            Some(CredentialSource::Object(old_id)) => Some(CredentialSource::Object(
                credential_ids
                    .get(old_id)
                    .copied()
                    .ok_or_else(invalid_remap_error)?,
            )),
            other => other.clone(),
        };
        let settings = remap_connection_settings(&row.settings, &credential_ids)?;
        let connection = Connection::new(
            ConnectionId::UNSAVED,
            group_id,
            row.name.clone(),
            row.kind,
            settings,
            credential_source,
            row.sort,
            row.created_at,
            row.updated_at,
        )
        .map(|connection| connection.with_color(row.color))
        .map_err(|_| invalid_remap_error())?;
        let id = transaction.insert_connection(&connection)?;
        connection_ids.insert(row.id, id);
    }

    Ok(RemappedImportIds {
        credential_ids,
        connection_ids,
    })
}

fn remap_connection_settings(
    settings: &ConnectionSettings,
    credential_ids: &HashMap<CredentialId, CredentialId>,
) -> Result<ConnectionSettings, RepositoryError> {
    let ConnectionSettings::Ssh(ssh) = settings else {
        return Ok(settings.clone());
    };
    let mut ssh = ssh.clone();
    if let SshAuthMethod::PublicKey { key_ref } = &ssh.auth_method {
        let old_id = parse_credential_ref(key_ref.account(), key_ref.service())
            .map_err(|_| invalid_remap_error())?;
        let new_id = credential_ids
            .get(&old_id)
            .copied()
            .ok_or_else(invalid_remap_error)?;
        ssh.auth_method = SshAuthMethod::PublicKey {
            key_ref: CredentialRef::new(new_id, CredentialPurpose::SshKey),
        };
    }
    Ok(ConnectionSettings::Ssh(ssh))
}

fn build_staged_secrets(
    credential_secrets: Vec<PreparedCredentialSecret>,
    connection_secrets: Vec<PreparedConnectionSecret>,
    credential_ids: &HashMap<CredentialId, CredentialId>,
    connection_ids: &HashMap<ConnectionId, ConnectionId>,
) -> Result<Vec<StagedImportSecret>, RepositoryError> {
    let mut staged = Vec::with_capacity(credential_secrets.len() + connection_secrets.len());
    for row in credential_secrets {
        let id = credential_ids
            .get(&row.credential_id)
            .copied()
            .ok_or_else(invalid_remap_error)?;
        staged.push(StagedImportSecret {
            target: CredentialRef::new(id, row.purpose),
            affected: SecretRefId::Credential {
                id,
                purpose: row.purpose,
            },
            value: row.value,
        });
    }
    for row in connection_secrets {
        let id = connection_ids
            .get(&row.connection_id)
            .copied()
            .ok_or_else(invalid_remap_error)?;
        staged.push(StagedImportSecret {
            target: CredentialRef::for_connection(id, CredentialPurpose::Password),
            affected: SecretRefId::Connection {
                id,
                purpose: CredentialPurpose::Password,
            },
            value: row.value,
        });
    }
    Ok(staged)
}

fn invalid_remap_error() -> RepositoryError {
    RepositoryError::Backend("invalid prepared import reference".to_owned())
}

pub fn prepare_import(
    format: ImportFormat,
    mut input: Zeroizing<Vec<u8>>,
) -> Result<PreparedImport, ImportPrepareError> {
    if format != ImportFormat::ConManJson {
        return Err(ImportPrepareError::UnsupportedFormat);
    }
    if input.is_empty() {
        return Err(ImportPrepareError::Invalid);
    }
    // Bound the owned input allocation as well as its logical contents: the
    // input remains live while serde builds the normalized model.
    if input.len() > MAX_INPUT_BYTES || input.capacity() > MAX_INPUT_BYTES {
        return Err(ImportPrepareError::TooLarge);
    }
    preflight_shape(&input)?;
    reject_noncanonical_secret_hex(&input)?;
    let envelope: StrictEnvelope =
        serde_json::from_slice(&input).map_err(|_| ImportPrepareError::Invalid)?;
    if envelope.conman_export_version != 1 {
        return Err(ImportPrepareError::Invalid);
    }
    if envelope.credential_folders.0.len() > MAX_ITEMS
        || envelope.credentials.0.len() > MAX_ITEMS
        || envelope.groups.0.len() > MAX_ITEMS
        || envelope.connections.0.len() > MAX_ITEMS
        || envelope.credential_secrets.0.len() > MAX_ITEMS
        || envelope.connection_secrets.0.len() > MAX_ITEMS
    {
        return Err(ImportPrepareError::Invalid);
    }

    let folders = envelope.credential_folders.0;
    let credentials = envelope.credentials.0;
    let groups = envelope.groups.0;
    let connections = envelope.connections.0;
    let mut folder_ids = HashSet::with_capacity(folders.len());
    let mut credential_ids = HashSet::with_capacity(credentials.len());
    let mut group_ids = HashSet::with_capacity(groups.len());
    let mut connection_ids = HashSet::with_capacity(connections.len());

    for row in &folders {
        if row.id.get() <= 0 || !folder_ids.insert(row.id.get()) {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for row in &credentials {
        if row.id.get() <= 0 || !credential_ids.insert(row.id.get()) {
            return Err(ImportPrepareError::Invalid);
        }
        if row.folder_id.is_some_and(|id| id.get() <= 0) {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for row in &groups {
        if row.id.get() <= 0 || !group_ids.insert(row.id.get()) {
            return Err(ImportPrepareError::Invalid);
        }
        if row.parent_id.is_some_and(|id| id.get() <= 0)
            || row.default_credential.is_some_and(|id| id.get() <= 0)
        {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for row in &connections {
        if row.id.get() <= 0 || !connection_ids.insert(row.id.get()) {
            return Err(ImportPrepareError::Invalid);
        }
        if row.group_id.is_some_and(|id| id.get() <= 0) {
            return Err(ImportPrepareError::Invalid);
        }
    }

    validate_references_and_cycles(
        &folders,
        &credentials,
        &groups,
        &connections,
        &credential_ids,
        &folder_ids,
        &group_ids,
    )?;
    let credential_secrets = envelope.credential_secrets.0;
    let connection_secrets = envelope.connection_secrets.0;
    let mut secret_targets = HashSet::new();
    for row in &credential_secrets {
        let Some(credential) = credentials.iter().find(|c| c.id == row.credential_id) else {
            return Err(ImportPrepareError::Invalid);
        };
        if !purpose_matches_kind(credential.kind, row.purpose)
            || !secret_targets.insert((0u8, row.credential_id.get(), row.purpose as u8))
        {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for row in &connection_secrets {
        let Some(connection) = connections.iter().find(|c| c.id == row.connection_id) else {
            return Err(ImportPrepareError::Invalid);
        };
        if !matches!(
            &connection.credential_source,
            Some(CredentialSource::Inline {
                has_secret: true,
                ..
            })
        ) || !secret_targets.insert((1u8, row.connection_id.get(), 0u8))
        {
            return Err(ImportPrepareError::Invalid);
        }
    }

    let counts = ImportCounts {
        connections: connections.len() as u32,
        groups: groups.len() as u32,
        credentials: credentials.len() as u32,
        credential_folders: folders.len() as u32,
    };
    let contains_secrets = !credential_secrets.is_empty() || !connection_secrets.is_empty();
    validate_snapshot_compatibility(&connections)?;
    let allocated_bytes = allocated_bytes(
        &folders,
        &credentials,
        &groups,
        &connections,
        &credential_secrets,
        &connection_secrets,
    );
    if allocated_bytes > MAX_MODEL_BYTES {
        return Err(ImportPrepareError::Invalid);
    }
    input.zeroize();
    drop(input);
    Ok(PreparedImport {
        folders,
        credentials,
        groups,
        connections,
        credential_secrets,
        connection_secrets,
        summary: PreparedImportSummary {
            counts,
            warnings: [None; 3],
            contains_secrets,
        },
        allocated_bytes,
    })
}

fn validate_snapshot_compatibility(connections: &[Connection]) -> Result<(), ImportPrepareError> {
    for connection in connections {
        if connection.name.len() > MAX_SNAPSHOT_TEXT_CELL_BYTES {
            return Err(ImportPrepareError::Invalid);
        }
        if let Some(CredentialSource::Inline {
            username, domain, ..
        }) = &connection.credential_source
            && (username.len() > MAX_SNAPSHOT_TEXT_CELL_BYTES
                || domain
                    .as_ref()
                    .is_some_and(|value| value.len() > MAX_SNAPSHOT_TEXT_CELL_BYTES))
        {
            return Err(ImportPrepareError::Invalid);
        }
        let mut writer = BoundedJsonSizer::new(MAX_SNAPSHOT_SETTINGS_JSON_BYTES);
        if serde_json::to_writer(&mut writer, &connection.settings).is_err() || writer.exceeded {
            return Err(ImportPrepareError::Invalid);
        }
    }
    Ok(())
}

/// Counts serializer output without retaining it. The bounded per-row writer
/// prevents one settings object from exceeding the snapshot decoder's limit.
struct BoundedJsonSizer {
    bytes: usize,
    limit: usize,
    exceeded: bool,
}

impl BoundedJsonSizer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: 0,
            limit,
            exceeded: false,
        }
    }
}

impl Write for BoundedJsonSizer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(next) = self.bytes.checked_add(bytes.len()) else {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "snapshot row limit",
            ));
        };
        if next > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "snapshot row limit",
            ));
        }
        self.bytes = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn parse_purpose(p: &str) -> Option<CredentialPurpose> {
    match p {
        "password" => Some(CredentialPurpose::Password),
        "ssh-key" => Some(CredentialPurpose::SshKey),
        "ssh-passphrase" => Some(CredentialPurpose::SshPassphrase),
        _ => None,
    }
}
fn purpose_matches_kind(kind: CredentialKind, purpose: CredentialPurpose) -> bool {
    match kind {
        CredentialKind::Password => purpose == CredentialPurpose::Password,
        CredentialKind::SshKey => purpose == CredentialPurpose::SshKey,
        CredentialKind::SshKeyWithPassphrase => matches!(
            purpose,
            CredentialPurpose::SshKey | CredentialPurpose::SshPassphrase
        ),
    }
}

fn decode_secret(mut hex: Zeroizing<String>) -> Result<Secret, ImportPrepareError> {
    if hex.is_empty()
        || !hex.len().is_multiple_of(2)
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(ImportPrepareError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(ImportPrepareError::Invalid)? as u8;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(ImportPrepareError::Invalid)? as u8;
        bytes.push((hi << 4) | lo);
    }
    hex.zeroize();
    Ok(Secret::new_with_retention(bytes, None))
}

fn validate_references_and_cycles(
    folders: &[CredentialFolder],
    credentials: &[Credential],
    groups: &[Group],
    connections: &[Connection],
    credential_ids: &HashSet<i64>,
    folder_ids: &HashSet<i64>,
    group_ids: &HashSet<i64>,
) -> Result<(), ImportPrepareError> {
    for f in folders {
        if f.parent_id
            .is_some_and(|id| !folder_ids.contains(&id.get()))
        {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for c in credentials {
        if c.folder_id
            .is_some_and(|id| !folder_ids.contains(&id.get()))
        {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for g in groups {
        if g.parent_id.is_some_and(|id| !group_ids.contains(&id.get()))
            || g.default_credential
                .is_some_and(|id| !credential_ids.contains(&id.get()))
        {
            return Err(ImportPrepareError::Invalid);
        }
    }
    for c in connections {
        if c.group_id.is_some_and(|id| !group_ids.contains(&id.get()))
            || matches!(&c.credential_source, Some(CredentialSource::Object(id)) if !credential_ids.contains(&id.get()))
        {
            return Err(ImportPrepareError::Invalid);
        }
        if let ConnectionSettings::Ssh(SshSettings {
            auth_method: SshAuthMethod::PublicKey { key_ref },
            ..
        }) = &c.settings
        {
            let id = parse_credential_ref(key_ref.account(), key_ref.service())?;
            if !credential_ids.contains(&id.get())
                || !credentials.iter().any(|credential| {
                    credential.id == id
                        && matches!(
                            credential.kind,
                            CredentialKind::SshKey | CredentialKind::SshKeyWithPassphrase
                        )
                })
            {
                return Err(ImportPrepareError::Invalid);
            }
        }
    }
    fn cycle<T: Copy + Eq + std::hash::Hash>(nodes: impl Iterator<Item = (T, Option<T>)>) -> bool {
        let map: HashMap<T, Option<T>> = nodes.collect();
        let mut state: HashMap<T, u8> = HashMap::with_capacity(map.len());
        let mut path = Vec::with_capacity(map.len());
        for start in map.keys().copied() {
            path.clear();
            let mut at = Some(start);
            while let Some(id) = at {
                match state.get(&id).copied() {
                    Some(1) => return true,
                    Some(2) => break,
                    _ => {}
                }
                state.insert(id, 1);
                path.push(id);
                at = map.get(&id).copied().flatten();
            }
            for id in path.drain(..) {
                state.insert(id, 2);
            }
        }
        false
    }
    if cycle(folders.iter().map(|f| (f.id, f.parent_id)))
        || cycle(groups.iter().map(|g| (g.id, g.parent_id)))
    {
        return Err(ImportPrepareError::Invalid);
    }
    Ok(())
}

fn allocated_bytes(
    folders: &Vec<CredentialFolder>,
    credentials: &Vec<Credential>,
    groups: &Vec<Group>,
    connections: &Vec<Connection>,
    cs: &Vec<PreparedCredentialSecret>,
    xs: &Vec<PreparedConnectionSecret>,
) -> usize {
    let base = folders.capacity() * std::mem::size_of::<CredentialFolder>()
        + credentials.capacity() * std::mem::size_of::<Credential>()
        + groups.capacity() * std::mem::size_of::<Group>()
        + connections.capacity() * std::mem::size_of::<Connection>()
        + cs.capacity() * std::mem::size_of::<PreparedCredentialSecret>()
        + xs.capacity() * std::mem::size_of::<PreparedConnectionSecret>();
    base.saturating_add(folders.iter().map(|x| x.name.capacity()).sum::<usize>())
        .saturating_add(
            credentials
                .iter()
                .map(|x| x.name.capacity() + x.username.as_ref().map_or(0, String::capacity))
                .sum::<usize>(),
        )
        .saturating_add(groups.iter().map(|x| x.name.capacity()).sum::<usize>())
        .saturating_add(
            connections
                .iter()
                .map(connection_string_capacity)
                .sum::<usize>(),
        )
        .saturating_add(cs.iter().map(|x| x.value.allocated_bytes()).sum::<usize>())
        .saturating_add(xs.iter().map(|x| x.value.allocated_bytes()).sum::<usize>())
}

fn connection_string_capacity(c: &Connection) -> usize {
    let mut total = c.name.capacity();
    match &c.settings {
        ConnectionSettings::Rdp(s) => {
            total += s.host.capacity()
                + s.domain.as_ref().map_or(0, String::capacity)
                + s.username.as_ref().map_or(0, String::capacity)
        }
        ConnectionSettings::Ssh(s) => {
            total += s.host.capacity()
                + s.username.capacity()
                + s.startup_command.as_ref().map_or(0, String::capacity);
            if let SshAuthMethod::PublicKey { key_ref } = &s.auth_method {
                total += key_ref.allocated_bytes();
            }
        }
        ConnectionSettings::Telnet(s) => total += s.host.capacity(),
        ConnectionSettings::Local(s) => {
            total += s.program.as_ref().map_or(0, String::capacity)
                + s.working_dir.as_ref().map_or(0, String::capacity);
            total += s.args.capacity() * std::mem::size_of::<String>()
                + s.args.iter().map(String::capacity).sum::<usize>();
            total += s.env.capacity() * std::mem::size_of::<(String, String)>()
                + s.env
                    .iter()
                    .map(|(k, v)| k.capacity() + v.capacity())
                    .sum::<usize>();
        }
    }
    if let Some(CredentialSource::Inline {
        username, domain, ..
    }) = &c.credential_source
    {
        total += username.capacity() + domain.as_ref().map_or(0, String::capacity);
    }
    total
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictEnvelope {
    conman_export_version: u32,
    #[serde(rename = "exported_at")]
    _exported_at: i64,
    credential_folders: StreamVec<CredentialFolder, StrictFolder>,
    credentials: StreamVec<Credential, StrictCredential>,
    groups: StreamVec<Group, StrictGroup>,
    connections: StreamVec<Connection, StrictConnection>,
    #[serde(default)]
    credential_secrets: StreamVec<PreparedCredentialSecret, StrictCredentialSecret>,
    #[serde(default)]
    connection_secrets: StreamVec<PreparedConnectionSecret, StrictConnectionSecret>,
}

/// Converts strict rows as each sequence element is deserialized, avoiding a
/// full DTO Vec beside the normalized PreparedImport Vec.
struct StreamVec<T, D>(Vec<T>, PhantomData<D>);
impl<T, D> Default for StreamVec<T, D> {
    fn default() -> Self {
        Self(Vec::new(), PhantomData)
    }
}
impl<'de, T, D> Deserialize<'de> for StreamVec<T, D>
where
    D: Deserialize<'de>,
    T: TryFrom<D>,
    T::Error: std::fmt::Display,
{
    fn deserialize<S: Deserializer<'de>>(deserializer: S) -> Result<Self, S::Error> {
        struct RowsVisitor<T, D>(PhantomData<(T, D)>);
        impl<'de, T, D> Visitor<'de> for RowsVisitor<T, D>
        where
            D: Deserialize<'de>,
            T: TryFrom<D>,
            T::Error: std::fmt::Display,
        {
            type Value = StreamVec<T, D>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded array of import records")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut rows = Vec::new();
                while let Some(dto) = seq.next_element::<D>()? {
                    let row = T::try_from(dto).map_err(de::Error::custom)?;
                    rows.push(row);
                }
                Ok(StreamVec(rows, PhantomData))
            }
        }
        deserializer.deserialize_seq(RowsVisitor::<T, D>(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictFolder {
    id: i64,
    parent_id: Option<i64>,
    name: String,
    sort: i64,
}
impl TryFrom<StrictFolder> for CredentialFolder {
    type Error = &'static str;
    fn try_from(row: StrictFolder) -> Result<Self, Self::Error> {
        if row.id <= 0 || row.parent_id.is_some_and(|id| id <= 0) {
            return Err("invalid folder row");
        }
        Ok(Self {
            id: CredentialFolderId::new(row.id),
            parent_id: row.parent_id.map(CredentialFolderId::new),
            name: row.name,
            sort: row.sort,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCredential {
    id: i64,
    name: String,
    kind: CredentialKind,
    folder_id: Option<i64>,
    username: Option<String>,
}
impl TryFrom<StrictCredential> for Credential {
    type Error = &'static str;
    fn try_from(row: StrictCredential) -> Result<Self, Self::Error> {
        if row.id <= 0 || row.folder_id.is_some_and(|id| id <= 0) {
            return Err("invalid credential row");
        }
        Ok(Self {
            id: CredentialId::new(row.id),
            name: row.name,
            kind: row.kind,
            folder_id: row.folder_id.map(CredentialFolderId::new),
            username: row.username,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictGroup {
    id: i64,
    parent_id: Option<i64>,
    name: String,
    sort: i64,
    default_credential: Option<i64>,
    #[serde(default)]
    color: Option<ColorLabel>,
}
impl TryFrom<StrictGroup> for Group {
    type Error = &'static str;
    fn try_from(row: StrictGroup) -> Result<Self, Self::Error> {
        if row.id <= 0
            || row.parent_id.is_some_and(|id| id <= 0)
            || row.default_credential.is_some_and(|id| id <= 0)
        {
            return Err("invalid group row");
        }
        Ok(Self {
            id: GroupId::new(row.id),
            parent_id: row.parent_id.map(GroupId::new),
            name: row.name,
            sort: row.sort,
            default_credential: row.default_credential.map(CredentialId::new),
            color: row.color,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictConnection {
    id: i64,
    group_id: Option<i64>,
    name: String,
    kind: ConnectionKind,
    settings: StrictSettings,
    credential_source: Option<StrictCredentialSource>,
    #[serde(default)]
    color: Option<ColorLabel>,
    sort: i64,
    created_at: i64,
    updated_at: i64,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StrictSettings {
    Rdp(StrictRdp),
    Ssh(StrictSsh),
    Telnet(StrictTelnet),
    Local(StrictLocal),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictRdp {
    host: String,
    port: u16,
    domain: Option<String>,
    username: Option<String>,
    #[serde(default = "default_width")]
    width: u16,
    #[serde(default = "default_height")]
    height: u16,
    #[serde(default = "default_depth")]
    color_depth: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictSsh {
    host: String,
    port: u16,
    username: String,
    auth_method: StrictSshAuth,
    #[serde(default)]
    keepalive_secs: Option<u16>,
    #[serde(default)]
    startup_command: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictTelnet {
    host: String,
    port: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictLocal {
    program: Option<String>,
    args: Vec<String>,
    working_dir: Option<String>,
    env: Vec<(String, String)>,
}
fn default_width() -> u16 {
    1280
}
fn default_height() -> u16 {
    720
}
fn default_depth() -> u32 {
    32
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum StrictSshAuth {
    Password,
    Agent,
    PublicKey { key_ref: StrictCredentialRef },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCredentialRef {
    service: String,
    account: String,
}
#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum StrictCredentialSource {
    Object(i64),
    Inline {
        username: String,
        domain: Option<String>,
        has_secret: bool,
    },
    Prompt,
}

impl TryFrom<StrictConnection> for Connection {
    type Error = &'static str;
    fn try_from(row: StrictConnection) -> Result<Self, Self::Error> {
        let id = row.id;
        let group_id = row.group_id;
        let name = row.name;
        let kind = row.kind;
        let color = row.color;
        let sort = row.sort;
        let created_at = row.created_at;
        let updated_at = row.updated_at;
        let settings = match row.settings {
            StrictSettings::Rdp(s) => ConnectionSettings::Rdp(RdpSettings {
                host: s.host,
                port: s.port,
                domain: s.domain,
                username: s.username,
                width: s.width,
                height: s.height,
                color_depth: s.color_depth,
            }),
            StrictSettings::Ssh(s) => ConnectionSettings::Ssh(
                SshSettings::new(
                    s.host,
                    s.port,
                    s.username,
                    match s.auth_method {
                        StrictSshAuth::Password => SshAuthMethod::Password,
                        StrictSshAuth::Agent => SshAuthMethod::Agent,
                        StrictSshAuth::PublicKey { key_ref } => {
                            let id =
                                parse_credential_ref(key_ref.account.as_str(), &key_ref.service)
                                    .map_err(|_| "invalid credential reference")?;
                            SshAuthMethod::PublicKey {
                                key_ref: CredentialRef::new(id, CredentialPurpose::SshKey),
                            }
                        }
                    },
                )
                .with_keepalive_secs(s.keepalive_secs)
                .with_startup_command(s.startup_command),
            ),
            StrictSettings::Telnet(s) => ConnectionSettings::Telnet(TelnetSettings {
                host: s.host,
                port: s.port,
            }),
            StrictSettings::Local(s) => ConnectionSettings::Local(LocalSettings {
                program: s.program,
                args: s.args,
                working_dir: s.working_dir,
                env: s.env,
            }),
        };
        let source = row
            .credential_source
            .map(|s| match s {
                StrictCredentialSource::Object(id) => {
                    if id > 0 {
                        Ok(CredentialSource::Object(CredentialId::new(id)))
                    } else {
                        Err("invalid object reference")
                    }
                }
                StrictCredentialSource::Inline {
                    username,
                    domain,
                    has_secret,
                } => Ok(CredentialSource::Inline {
                    username,
                    domain,
                    has_secret,
                }),
                StrictCredentialSource::Prompt => Ok(CredentialSource::Prompt),
            })
            .transpose()?;
        Connection::new(
            ConnectionId::new(id),
            group_id.map(GroupId::new),
            name,
            kind,
            settings,
            source,
            sort,
            created_at,
            updated_at,
        )
        .map(|connection| connection.with_color(color))
        .map_err(|_| "invalid connection")
    }
}
fn parse_credential_ref(account: &str, service: &str) -> Result<CredentialId, ImportPrepareError> {
    if service != "conman" {
        return Err(ImportPrepareError::Invalid);
    }
    let mut p = account.split(':');
    if p.next() != Some("cred") {
        return Err(ImportPrepareError::Invalid);
    }
    let id_token = p.next().ok_or(ImportPrepareError::Invalid)?;
    let id = id_token
        .parse::<i64>()
        .ok()
        .filter(|x| *x > 0)
        .ok_or(ImportPrepareError::Invalid)?;
    if id.to_string() != id_token {
        return Err(ImportPrepareError::Invalid);
    }
    if p.next() != Some("ssh-key") || p.next().is_some() {
        return Err(ImportPrepareError::Invalid);
    }
    Ok(CredentialId::new(id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCredentialSecret {
    credential_id: i64,
    purpose: String,
    secret_hex: SecretHex,
}
impl TryFrom<StrictCredentialSecret> for PreparedCredentialSecret {
    type Error = &'static str;
    fn try_from(row: StrictCredentialSecret) -> Result<Self, Self::Error> {
        let credential_id = CredentialId::new(row.credential_id);
        if row.credential_id <= 0 {
            return Err("invalid credential secret target");
        }
        let purpose = parse_purpose(&row.purpose).ok_or("invalid secret purpose")?;
        let value = decode_secret(row.secret_hex.0).map_err(|_| "invalid secret encoding")?;
        Ok(Self {
            credential_id,
            purpose,
            value,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictConnectionSecret {
    connection_id: i64,
    purpose: String,
    secret_hex: SecretHex,
}
impl TryFrom<StrictConnectionSecret> for PreparedConnectionSecret {
    type Error = &'static str;
    fn try_from(row: StrictConnectionSecret) -> Result<Self, Self::Error> {
        if row.connection_id <= 0 || row.purpose != "password" {
            return Err("invalid connection secret target");
        }
        let value = decode_secret(row.secret_hex.0).map_err(|_| "invalid secret encoding")?;
        Ok(Self {
            connection_id: ConnectionId::new(row.connection_id),
            value,
        })
    }
}
struct SecretHex(Zeroizing<String>);
impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SecretHex;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("canonical borrowed lowercase hexadecimal")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(SecretHex(Zeroizing::new(v.to_owned())))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Err(E::custom("secret hex must be unescaped"))
            }
        }
        d.deserialize_str(V)
    }
}

fn preflight_shape(input: &[u8]) -> Result<(), ImportPrepareError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut start = 0usize;
    let mut array_counts: Vec<usize> = Vec::new();
    let mut stack: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let mut string_bytes = 0usize;
    let mut string_count = 0usize;
    let mut object_count = 0usize;
    while i < input.len() {
        let b = input[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                let len =
                    decoded_json_string_len(&input[start..i]).ok_or(ImportPrepareError::Invalid)?;
                if len > MAX_STRING_BYTES {
                    return Err(ImportPrepareError::Invalid);
                }
                string_bytes = string_bytes
                    .checked_add(len)
                    .ok_or(ImportPrepareError::Invalid)?;
                string_count = string_count.saturating_add(1);
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                start = i + 1;
            }
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(ImportPrepareError::Invalid);
                }
                stack.push(b);
                if b == b'[' {
                    array_counts.push(0)
                } else {
                    object_count += 1
                }
            }
            b']' | b'}' => {
                if let Some(open) = stack.pop() {
                    if (open == b'[' && b != b']') || (open == b'{' && b != b'}') {
                        return Err(ImportPrepareError::Invalid);
                    }
                    if open == b'[' {
                        array_counts.pop();
                    }
                }
                depth = depth.saturating_sub(1);
            }
            b',' if stack.last() == Some(&b'[')
                && let Some(last) = array_counts.last_mut() =>
            {
                *last += 1;
                if *last >= MAX_ITEMS {
                    return Err(ImportPrepareError::Invalid);
                }
            }
            _ => {}
        }
        i += 1;
    }
    if in_string {
        return Err(ImportPrepareError::Invalid);
    }
    // Preflight the model-side working set before serde allocates row vectors.
    // The two string-byte copies cover retained strings plus the largest
    // simultaneous conversion overlap (including a secret-hex String and its
    // decoded Secret bytes); the two String-slot copies cover nested vectors
    // and their growth slack. StreamVec converts one strict DTO row at a time,
    // so no strict-row Vec coexists with the normalized-row Vec. Every valid
    // array row is an object, so each row contributes one object-count slot;
    // assigning two largest-row slots per object covers geometric row-Vec
    // growth without assuming which model row type is largest. The extra 256
    // bytes per object cover ID, topology, and secret-target validation
    // tables. The fixed 64 KiB covers serde's
    // bounded escaped-string scratch (individual strings are capped at 64
    // KiB) and parser bookkeeping. The byte multiplier also covers the
    // simultaneous single-row strict-to-normalized conversion and secret-hex
    // decode; there is no second full DTO collection.
    // Separately, input.capacity() is capped at 16 MiB and remains live during
    // parsing, so peak owned input+model working memory is bounded by 32 MiB
    // plus allocator metadata. This estimate excludes whitespace from the
    // model side because whitespace remains only in the separately bounded
    // input buffer.
    let largest_row = [
        std::mem::size_of::<CredentialFolder>(),
        std::mem::size_of::<Credential>(),
        std::mem::size_of::<Group>(),
        std::mem::size_of::<Connection>(),
        std::mem::size_of::<PreparedCredentialSecret>(),
        std::mem::size_of::<PreparedConnectionSecret>(),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let object_allowance = largest_row.saturating_mul(2).saturating_add(256);
    let estimate = string_bytes
        .saturating_mul(2)
        .saturating_add(string_count.saturating_mul(2 * std::mem::size_of::<String>()))
        .saturating_add(object_count.saturating_mul(object_allowance))
        .saturating_add(PREFLIGHT_FIXED_OVERHEAD);
    if estimate > MAX_MODEL_BYTES {
        return Err(ImportPrepareError::Invalid);
    }
    Ok(())
}

fn decoded_json_string_len(raw: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut out = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out = out.checked_add(1)?;
            i += 1;
            continue;
        }
        i += 1;
        let e = *raw.get(i)?;
        i += 1;
        match e {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => out = out.checked_add(1)?,
            b'u' => {
                let first = parse_u16_hex(raw.get(i..i + 4)?)?;
                i += 4;
                let scalar = if (0xD800..=0xDBFF).contains(&first) {
                    if raw.get(i..i + 2)? != b"\\u" {
                        return None;
                    }
                    i += 2;
                    let second = parse_u16_hex(raw.get(i..i + 4)?)?;
                    i += 4;
                    if !(0xDC00..=0xDFFF).contains(&second) {
                        return None;
                    }
                    0x10000 + (((first as u32 - 0xD800) << 10) | (second as u32 - 0xDC00))
                } else if (0xDC00..=0xDFFF).contains(&first) {
                    return None;
                } else {
                    first as u32
                };
                out = out.checked_add(if scalar <= 0x7f {
                    1
                } else if scalar <= 0x7ff {
                    2
                } else if scalar <= 0xffff {
                    3
                } else {
                    4
                })?;
            }
            _ => return None,
        }
        if out > MAX_STRING_BYTES {
            return Some(out);
        }
    }
    Some(out)
}

/// Reject escaped secret member names or values before serde_json can place
/// decoded secret text in its non-zeroizing scratch buffer.
fn reject_noncanonical_secret_hex(input: &[u8]) -> Result<(), ImportPrepareError> {
    let mut i = 0usize;
    while i < input.len() {
        if input[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let end = string_end(input, start).ok_or(ImportPrepareError::Invalid)?;
        let raw = &input[start..end];
        i = end + 1;
        // Only object member names are relevant. Advancing over the complete
        // JSON string above is essential: quotes escaped inside ordinary
        // metadata values must not be reinterpreted as tokens.
        let mut colon = i;
        skip_ws(input, &mut colon);
        if input.get(colon) == Some(&b':') && key_decodes_to_secret_hex(raw) {
            if raw != b"secret_hex" {
                return Err(ImportPrepareError::Invalid);
            }
            let mut value = colon + 1;
            skip_ws(input, &mut value);
            if input.get(value) == Some(&b'"') {
                let value_start = value + 1;
                let value_end =
                    string_end(input, value_start).ok_or(ImportPrepareError::Invalid)?;
                let token = &input[value_start..value_end];
                if token.contains(&b'\\')
                    || !token
                        .iter()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err(ImportPrepareError::Invalid);
                }
            }
        }
    }
    Ok(())
}

fn string_end(input: &[u8], mut i: usize) -> Option<usize> {
    let mut escaped = false;
    while i < input.len() {
        let b = input[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}
fn skip_ws(input: &[u8], i: &mut usize) {
    while input.get(*i).is_some_and(u8::is_ascii_whitespace) {
        *i += 1;
    }
}
fn key_decodes_to_secret_hex(raw: &[u8]) -> bool {
    const EXPECTED: &[u8] = b"secret_hex";
    let mut decoded = [0u8; 10];
    let mut n = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' {
            i += 1;
            let Some(&escape) = raw.get(i) else {
                return false;
            };
            i += 1;
            let byte = match escape {
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                b'b' => 8,
                b'f' => 12,
                b'n' => 10,
                b'r' => 13,
                b't' => 9,
                b'u' => {
                    let Some(hex) = raw.get(i..i + 4) else {
                        return false;
                    };
                    i += 4;
                    let Some(code) = parse_u16_hex(hex) else {
                        return false;
                    };
                    if code > 0x7f {
                        return false;
                    }
                    code as u8
                }
                _ => return false,
            };
            if n >= decoded.len() {
                return false;
            }
            decoded[n] = byte;
            n += 1;
        } else {
            if n >= decoded.len() {
                return false;
            }
            decoded[n] = raw[i];
            n += 1;
            i += 1;
        }
    }
    &decoded[..n] == EXPECTED
}
fn parse_u16_hex(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    let mut n = 0u16;
    for b in bytes {
        n = n
            .checked_mul(16)?
            .checked_add((*b as char).to_digit(16)? as u16)?;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::ConnectionRepository;
    use std::sync::{Arc, Mutex};

    fn empty() -> String {
        r#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_owned()
    }
    fn parse(s: String) -> Result<PreparedImport, ImportPrepareError> {
        prepare_import(ImportFormat::ConManJson, Zeroizing::new(s.into_bytes()))
    }
    fn invalid(result: Result<PreparedImport, ImportPrepareError>) {
        assert!(matches!(result, Err(ImportPrepareError::Invalid)));
    }
    fn with_credentials_and_secrets() -> String {
        r#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[{"id":1,"name":"object","kind":"password","folder_id":null,"username":"u"}],"groups":[],"connections":[{"id":2,"group_id":null,"name":"inline","kind":"rdp","settings":{"rdp":{"host":"localhost","port":3389,"domain":null,"username":null,"width":1280,"height":720,"color_depth":32}},"credential_source":{"kind":"inline","value":{"username":"u","domain":null,"has_secret":true}},"sort":0,"created_at":0,"updated_at":0}],"credential_secrets":[{"credential_id":1,"purpose":"password","secret_hex":"70617373"}],"connection_secrets":[{"connection_id":2,"purpose":"password","secret_hex":"6869"}]}"#.to_owned()
    }

    fn local_settings_import(args: &[&str], name: &str) -> String {
        let args = args
            .iter()
            .map(|arg| format!("\"{arg}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[{{"id":1,"group_id":null,"name":"{name}","kind":"local","settings":{{"local":{{"program":null,"args":[{args}],"working_dir":null,"env":[]}}}},"credential_source":null,"sort":0,"created_at":0,"updated_at":0}}]}}"#
        )
    }

    fn topology_import() -> String {
        r#"{"conman_export_version":1,"exported_at":0,"credential_folders":[{"id":11,"parent_id":10,"name":"child-folder","sort":1},{"id":10,"parent_id":null,"name":"root-folder","sort":0}],"credentials":[{"id":30,"name":"ssh-key","kind":"ssh-key","folder_id":11,"username":"ssh-user"}],"groups":[{"id":51,"parent_id":50,"name":"child-group","sort":1,"default_credential":30},{"id":50,"parent_id":null,"name":"root-group","sort":0,"default_credential":null}],"connections":[{"id":70,"group_id":51,"name":"ssh","kind":"ssh","settings":{"ssh":{"host":"localhost","port":22,"username":"ssh-user","auth_method":{"method":"public_key","key_ref":{"service":"conman","account":"cred:30:ssh-key"}}}},"credential_source":{"kind":"object","value":30},"sort":0,"created_at":0,"updated_at":0}]}"#.to_owned()
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RepoFault {
        None,
        ConnectionInsert,
        UnknownRollback,
        UnknownCommit,
    }

    struct TestRepository {
        inner: crate::repository::SqliteRepository,
        fault: RepoFault,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl TestRepository {
        fn new(fault: RepoFault) -> Self {
            Self {
                inner: crate::repository::SqliteRepository::open_in_memory()
                    .expect("open test database"),
                fault,
                events: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl AtomicImportRepository for TestRepository {
        fn begin_import(&self) -> Result<Box<dyn ImportTransaction + '_>, RepositoryError> {
            self.events.lock().expect("event lock").push("begin_db");
            Ok(Box::new(TestTransaction {
                inner: Some(self.inner.begin_import()?),
                fault: self.fault,
                events: Arc::clone(&self.events),
            }))
        }
    }

    struct TestTransaction<'a> {
        inner: Option<Box<dyn ImportTransaction + 'a>>,
        fault: RepoFault,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl ImportTransaction for TestTransaction<'_> {
        fn insert_credential_folder(
            &mut self,
            value: &CredentialFolder,
        ) -> Result<CredentialFolderId, RepositoryError> {
            self.events
                .lock()
                .expect("event lock")
                .push("insert_folder");
            self.inner
                .as_mut()
                .expect("transaction active")
                .insert_credential_folder(value)
        }

        fn insert_credential(
            &mut self,
            value: &Credential,
        ) -> Result<CredentialId, RepositoryError> {
            self.events
                .lock()
                .expect("event lock")
                .push("insert_credential");
            self.inner
                .as_mut()
                .expect("transaction active")
                .insert_credential(value)
        }

        fn insert_group(&mut self, value: &Group) -> Result<GroupId, RepositoryError> {
            self.events.lock().expect("event lock").push("insert_group");
            self.inner
                .as_mut()
                .expect("transaction active")
                .insert_group(value)
        }

        fn insert_connection(
            &mut self,
            value: &Connection,
        ) -> Result<ConnectionId, RepositoryError> {
            self.events
                .lock()
                .expect("event lock")
                .push("insert_connection");
            if self.fault == RepoFault::ConnectionInsert {
                return Err(RepositoryError::Backend(
                    "injected insert failure".to_owned(),
                ));
            }
            self.inner
                .as_mut()
                .expect("transaction active")
                .insert_connection(value)
        }

        fn rollback(mut self: Box<Self>) -> Result<(), RepositoryError> {
            self.events.lock().expect("event lock").push("rollback");
            let result = self.inner.take().expect("transaction active").rollback();
            if self.fault == RepoFault::UnknownRollback {
                return Err(RepositoryError::Backend(
                    "injected unknown rollback".to_owned(),
                ));
            }
            result
        }

        fn commit(mut self: Box<Self>) -> Result<(), ImportDatabaseCommitError> {
            self.events.lock().expect("event lock").push("commit");
            let result = self.inner.take().expect("transaction active").commit();
            if self.fault == RepoFault::UnknownCommit && result.is_ok() {
                return Err(ImportDatabaseCommitError::Unknown);
            }
            result
        }
    }

    struct TestCoordinator {
        fail_begin: bool,
        fail_store_at: Option<usize>,
        needs_reconcile: bool,
        invalid_reconcile_refs: bool,
        incomplete_unknown_refs: bool,
        targets: Vec<CredentialRef>,
        affected: Vec<SecretRefId>,
        stores: usize,
        resolved: Vec<ImportDatabaseOutcome>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl TestCoordinator {
        fn new(events: Arc<Mutex<Vec<&'static str>>>) -> Self {
            Self {
                fail_begin: false,
                fail_store_at: None,
                needs_reconcile: false,
                invalid_reconcile_refs: false,
                incomplete_unknown_refs: false,
                targets: Vec::new(),
                affected: Vec::new(),
                stores: 0,
                resolved: Vec::new(),
                events,
            }
        }

        fn target_identity(target: &CredentialRef) -> Option<SecretRefId> {
            let mut parts = target.account().split(':');
            let kind = parts.next()?;
            let id = parts.next()?.parse::<i64>().ok()?;
            let purpose = match parts.next()? {
                "password" => CredentialPurpose::Password,
                "ssh-key" => CredentialPurpose::SshKey,
                "ssh-passphrase" => CredentialPurpose::SshPassphrase,
                _ => return None,
            };
            if parts.next().is_some() {
                return None;
            }
            match kind {
                "cred" => Some(SecretRefId::Credential {
                    id: CredentialId::new(id),
                    purpose,
                }),
                "conn" => Some(SecretRefId::Connection {
                    id: ConnectionId::new(id),
                    purpose,
                }),
                _ => None,
            }
        }
    }

    impl ImportSecretCoordinator for TestCoordinator {
        fn begin(&mut self, targets: &[CredentialRef]) -> Result<(), ImportSecretStageError> {
            self.events
                .lock()
                .expect("event lock")
                .push("journal_begin");
            self.targets = targets.to_vec();
            self.affected = targets.iter().filter_map(Self::target_identity).collect();
            if self.fail_begin {
                Err(ImportSecretStageError::JournalUnavailable)
            } else {
                Ok(())
            }
        }

        fn store(
            &mut self,
            target: CredentialRef,
            secret: Secret,
        ) -> Result<(), ImportSecretStageError> {
            self.events.lock().expect("event lock").push("secret_store");
            let allowed = self.targets.iter().any(|known| known == &target);
            let nonempty = !secret.expose().is_empty();
            let call = self.stores;
            self.stores += 1;
            if !allowed || !nonempty || self.fail_store_at == Some(call) {
                Err(ImportSecretStageError::StoreFailed)
            } else {
                Ok(())
            }
        }

        fn resolve_database_outcome(
            &mut self,
            outcome: ImportDatabaseOutcome,
        ) -> ImportSecretResolution {
            self.events
                .lock()
                .expect("event lock")
                .push("journal_resolve");
            self.resolved.push(outcome);
            if self.needs_reconcile {
                let affected = if self.invalid_reconcile_refs {
                    vec![SecretRefId::Credential {
                        id: CredentialId::new(i64::MAX),
                        purpose: CredentialPurpose::Password,
                    }]
                } else if self.incomplete_unknown_refs && outcome == ImportDatabaseOutcome::Unknown
                {
                    self.affected.iter().take(1).copied().collect()
                } else {
                    self.affected.clone()
                };
                let affected_total =
                    if self.incomplete_unknown_refs && outcome == ImportDatabaseOutcome::Unknown {
                        affected.len() as u32
                    } else {
                        self.affected.len() as u32
                    };
                ImportSecretResolution::NeedsReconcile(ImportDegraded {
                    affected: affected.into_boxed_slice(),
                    affected_total,
                    affected_truncated: false,
                    database_outcome: outcome,
                })
            } else {
                ImportSecretResolution::Clean
            }
        }
    }

    #[test]
    fn accepts_secret_free_v1_and_safe_summary() {
        let p = parse(empty()).unwrap();
        let s = p.summary();
        assert_eq!(s.counts.connections, 0);
        assert!(!s.contains_secrets);
        assert_eq!(s.warnings, [None; 3]);
        assert!(p.allocated_bytes() <= MAX_MODEL_BYTES);
    }

    #[test]
    fn accepts_credential_and_inline_secrets_without_exposing_them_in_summary() {
        let p = parse(with_credentials_and_secrets()).unwrap();
        let s = p.summary();
        assert!(s.contains_secrets);
        assert_eq!(s.counts.credentials, 1);
        assert_eq!(s.counts.connections, 1);
        assert!(p.allocated_bytes() <= MAX_MODEL_BYTES);
    }

    #[test]
    fn requires_local_settings_sequences_and_canonical_credential_ids() {
        let local = empty().replace(
            "\"connections\":[]",
            "\"connections\":[{\"id\":2,\"group_id\":null,\"name\":\"local\",\"kind\":\"local\",\"settings\":{\"local\":{\"program\":null,\"args\":[],\"working_dir\":null,\"env\":[]}},\"credential_source\":null,\"sort\":0,\"created_at\":0,\"updated_at\":0}]",
        );
        assert!(parse(local.clone()).is_ok());
        invalid(parse(local.replace("\"args\":[],", "")));
        invalid(parse(local.replace("\"env\":[]", "")));

        assert!(parse_credential_ref("cred:1:ssh-key", "conman").is_ok());
        assert!(parse_credential_ref("cred:+1:ssh-key", "conman").is_err());
        assert!(parse_credential_ref("cred:01:ssh-key", "conman").is_err());
    }

    #[test]
    fn public_key_auth_requires_a_key_credential_and_inline_secret_requires_password() {
        let wrong_credential_kind =
            topology_import().replace("\"kind\":\"ssh-key\"", "\"kind\":\"password\"");
        invalid(parse(wrong_credential_kind));

        let wrong_inline_key_purpose = with_credentials_and_secrets().replace(
            "\"connection_secrets\":[{\"connection_id\":2,\"purpose\":\"password\"",
            "\"connection_secrets\":[{\"connection_id\":2,\"purpose\":\"ssh-key\"",
        );
        invalid(parse(wrong_inline_key_purpose));
        let wrong_inline_passphrase_purpose = with_credentials_and_secrets().replace(
            "\"connection_secrets\":[{\"connection_id\":2,\"purpose\":\"password\"",
            "\"connection_secrets\":[{\"connection_id\":2,\"purpose\":\"ssh-passphrase\"",
        );
        invalid(parse(wrong_inline_passphrase_purpose));
    }

    #[test]
    fn commit_remaps_all_topology_and_ssh_key_references() {
        let repo = TestRepository::new(RepoFault::None);
        let prepared = parse(topology_import()).expect("prepare topology import");
        let stats = commit_prepared_import(prepared, &repo, None).expect("commit import");
        assert_eq!(stats.credential_folders_imported, 2);
        assert_eq!(stats.credentials_imported, 1);
        assert_eq!(stats.groups_imported, 2);
        assert_eq!(stats.connections_imported, 1);

        let folders = repo.inner.list_credential_folders().expect("read folders");
        let root_folder = folders
            .iter()
            .find(|row| row.name == "root-folder")
            .expect("root folder inserted");
        let child_folder = folders
            .iter()
            .find(|row| row.name == "child-folder")
            .expect("child folder inserted");
        assert_ne!(root_folder.id, CredentialFolderId::new(10));
        assert_eq!(child_folder.parent_id, Some(root_folder.id));

        let credentials = repo.inner.list_credentials().expect("read credentials");
        let credential = &credentials[0];
        assert_ne!(credential.id, CredentialId::new(30));
        assert_eq!(credential.folder_id, Some(child_folder.id));

        let groups = repo.inner.list_groups().expect("read groups");
        let root_group = groups
            .iter()
            .find(|row| row.name == "root-group")
            .expect("root group inserted");
        let child_group = groups
            .iter()
            .find(|row| row.name == "child-group")
            .expect("child group inserted");
        assert_eq!(child_group.parent_id, Some(root_group.id));
        assert_eq!(child_group.default_credential, Some(credential.id));

        let connections = repo.inner.list_connections().expect("read connections");
        let connection = &connections[0];
        assert_eq!(connection.group_id, Some(child_group.id));
        assert_eq!(
            connection.credential_source,
            Some(CredentialSource::Object(credential.id))
        );
        let ConnectionSettings::Ssh(settings) = &connection.settings else {
            panic!("expected SSH settings");
        };
        let SshAuthMethod::PublicKey { key_ref } = &settings.auth_method else {
            panic!("expected public-key auth");
        };
        assert_eq!(
            key_ref.account(),
            format!("cred:{}:ssh-key", credential.id.get())
        );
    }

    #[test]
    fn secret_import_journals_all_fresh_targets_before_stores_and_commit() {
        let repo = TestRepository::new(RepoFault::None);
        let mut coordinator = TestCoordinator::new(Arc::clone(&repo.events));
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        let stats = commit_prepared_import(prepared, &repo, Some(&mut coordinator))
            .expect("commit secret import");
        assert_eq!(stats.secrets_imported, 2);
        assert_eq!(coordinator.targets.len(), 2);
        assert_eq!(coordinator.stores, 2);
        assert_eq!(coordinator.resolved, [ImportDatabaseOutcome::Committed]);
        assert!(
            coordinator
                .targets
                .iter()
                .any(|target| target.account() == "cred:1:password")
        );
        assert!(
            coordinator
                .targets
                .iter()
                .any(|target| target.account() == "conn:1:password")
        );

        let events = repo.events.lock().expect("event lock").clone();
        let begin = events
            .iter()
            .position(|event| *event == "journal_begin")
            .unwrap();
        let first_store = events
            .iter()
            .position(|event| *event == "secret_store")
            .unwrap();
        let commit = events.iter().position(|event| *event == "commit").unwrap();
        let resolve = events
            .iter()
            .position(|event| *event == "journal_resolve")
            .unwrap();
        assert!(events[..begin].contains(&"insert_connection"));
        assert!(begin < first_store && first_store < commit && commit < resolve);
    }

    #[test]
    fn missing_coordinator_fails_before_database_writes() {
        let repo = TestRepository::new(RepoFault::None);
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        assert!(matches!(
            commit_prepared_import(prepared, &repo, None),
            Err(PreparedImportCommitError::SecretStoreUnavailable)
        ));
        assert!(
            repo.inner
                .list_credentials()
                .expect("read credentials")
                .is_empty()
        );
        assert!(
            repo.inner
                .list_connections()
                .expect("read connections")
                .is_empty()
        );
    }

    #[test]
    fn stage_failure_explicitly_rolls_back_before_clean_resolution() {
        let repo = TestRepository::new(RepoFault::None);
        let mut coordinator = TestCoordinator::new(Arc::clone(&repo.events));
        coordinator.fail_store_at = Some(0);
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        assert!(matches!(
            commit_prepared_import(prepared, &repo, Some(&mut coordinator)),
            Err(PreparedImportCommitError::SecretStage(
                ImportSecretStageError::StoreFailed
            ))
        ));
        assert_eq!(coordinator.resolved, [ImportDatabaseOutcome::NotCommitted]);
        let events = repo.events.lock().expect("event lock").clone();
        let rollback = events
            .iter()
            .position(|event| *event == "rollback")
            .unwrap();
        let resolve = events
            .iter()
            .position(|event| *event == "journal_resolve")
            .unwrap();
        assert!(rollback < resolve);
        assert!(
            repo.inner
                .list_credentials()
                .expect("read credentials")
                .is_empty()
        );
        assert!(
            repo.inner
                .list_connections()
                .expect("read connections")
                .is_empty()
        );
    }

    #[test]
    fn unknown_rollback_and_commit_fail_closed_with_database_outcome() {
        let rollback_repo = TestRepository::new(RepoFault::UnknownRollback);
        let mut rollback_coordinator = TestCoordinator::new(Arc::clone(&rollback_repo.events));
        rollback_coordinator.fail_store_at = Some(0);
        rollback_coordinator.needs_reconcile = true;
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        let error =
            commit_prepared_import(prepared, &rollback_repo, Some(&mut rollback_coordinator))
                .expect_err("unknown rollback must fail closed");
        assert!(matches!(
            error,
            PreparedImportCommitError::PartialRequiresReconcile(ImportDegraded {
                database_outcome: ImportDatabaseOutcome::Unknown,
                ..
            })
        ));
        assert_eq!(
            rollback_coordinator.resolved,
            [ImportDatabaseOutcome::Unknown]
        );

        let commit_repo = TestRepository::new(RepoFault::UnknownCommit);
        let mut commit_coordinator = TestCoordinator::new(Arc::clone(&commit_repo.events));
        commit_coordinator.needs_reconcile = true;
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        let error = commit_prepared_import(prepared, &commit_repo, Some(&mut commit_coordinator))
            .expect_err("unknown commit must fail closed");
        assert!(matches!(
            error,
            PreparedImportCommitError::PartialRequiresReconcile(ImportDegraded {
                database_outcome: ImportDatabaseOutcome::Unknown,
                ..
            })
        ));
        assert_eq!(
            commit_coordinator.resolved,
            [ImportDatabaseOutcome::Unknown]
        );
        assert_eq!(
            commit_repo
                .inner
                .list_connections()
                .expect("read connections")
                .len(),
            1
        );
    }

    #[test]
    fn coordinator_degraded_refs_must_match_requested_targets() {
        let repo = TestRepository::new(RepoFault::None);
        let mut coordinator = TestCoordinator::new(Arc::clone(&repo.events));
        coordinator.fail_store_at = Some(0);
        coordinator.needs_reconcile = true;
        coordinator.invalid_reconcile_refs = true;
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        assert!(matches!(
            commit_prepared_import(prepared, &repo, Some(&mut coordinator)),
            Err(PreparedImportCommitError::DatabaseOutcomeUnknown)
        ));

        let repo = TestRepository::new(RepoFault::UnknownCommit);
        let mut coordinator = TestCoordinator::new(Arc::clone(&repo.events));
        coordinator.needs_reconcile = true;
        coordinator.incomplete_unknown_refs = true;
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        assert!(matches!(
            commit_prepared_import(prepared, &repo, Some(&mut coordinator)),
            Err(PreparedImportCommitError::DatabaseOutcomeUnknown)
        ));
    }

    #[test]
    fn row_insert_failure_rolls_back_before_any_journal_or_store() {
        let repo = TestRepository::new(RepoFault::ConnectionInsert);
        let mut coordinator = TestCoordinator::new(Arc::clone(&repo.events));
        let prepared = parse(with_credentials_and_secrets()).expect("prepare secret import");
        assert!(matches!(
            commit_prepared_import(prepared, &repo, Some(&mut coordinator)),
            Err(PreparedImportCommitError::Persistence)
        ));
        let events = repo.events.lock().expect("event lock").clone();
        assert!(events.contains(&"rollback"));
        assert!(!events.contains(&"journal_begin"));
        assert!(!events.contains(&"secret_store"));
        assert!(
            repo.inner
                .list_credentials()
                .expect("read credentials")
                .is_empty()
        );
        assert!(
            repo.inner
                .list_connections()
                .expect("read connections")
                .is_empty()
        );
    }

    #[test]
    fn rejects_unknown_fields_bad_version_and_malformed_json() {
        let unknown = empty().replace("\"groups\":[]", "\"groups\":[],\"extra\":1");
        invalid(parse(unknown));
        let version = empty().replace("version\":1", "version\":2");
        invalid(parse(version));
        invalid(parse("{".into()));
        let nested = empty().replace(
            "\"connections\":[]",
            "\"connections\":[{\"id\":2,\"group_id\":null,\"name\":\"x\",\"kind\":\"rdp\",\"settings\":{\"rdp\":{\"host\":\"h\",\"port\":3389,\"domain\":null,\"username\":null,\"width\":1280,\"height\":720,\"color_depth\":32,\"extra\":true}},\"credential_source\":null,\"sort\":0,\"created_at\":0,\"updated_at\":0}]",
        );
        invalid(parse(nested));
    }

    #[test]
    fn rejects_duplicate_ids_missing_references_cycles_and_domain_mismatch() {
        let duplicate = empty().replace("\"groups\":[]", "\"groups\":[{\"id\":1,\"parent_id\":null,\"name\":\"a\",\"sort\":0},{\"id\":1,\"parent_id\":null,\"name\":\"b\",\"sort\":0}]");
        invalid(parse(duplicate));
        let missing = empty().replace("\"groups\":[]", "\"groups\":[{\"id\":1,\"parent_id\":null,\"name\":\"a\",\"sort\":0,\"default_credential\":4}]");
        invalid(parse(missing));
        let cycle = empty().replace("\"groups\":[]", "\"groups\":[{\"id\":1,\"parent_id\":2,\"name\":\"a\",\"sort\":0},{\"id\":2,\"parent_id\":1,\"name\":\"b\",\"sort\":0}]");
        invalid(parse(cycle));
        let bad_domain = empty().replace("\"connections\":[]", "\"connections\":[{\"id\":2,\"group_id\":null,\"name\":\"x\",\"kind\":\"ssh\",\"settings\":{\"rdp\":{\"host\":\"h\",\"port\":3389,\"domain\":null,\"username\":null,\"width\":1280,\"height\":720,\"color_depth\":32}},\"credential_source\":null,\"sort\":0,\"created_at\":0,\"updated_at\":0}]");
        invalid(parse(bad_domain));
    }

    #[test]
    fn rejects_bad_secret_hex_purpose_and_duplicate_target() {
        let bad_hex = with_credentials_and_secrets().replace("70617373", "7061537A");
        invalid(parse(bad_hex));
        let bad_purpose = with_credentials_and_secrets()
            .replace("\"purpose\":\"password\"", "\"purpose\":\"ssh-key\"");
        invalid(parse(bad_purpose));
        let duplicate = with_credentials_and_secrets().replace("\"connection_secrets\":[", "\"connection_secrets\":[{\"connection_id\":2,\"purpose\":\"password\",\"secret_hex\":\"61\"},");
        invalid(parse(duplicate));
        let escaped = with_credentials_and_secrets()
            .replace("70617373", "70\\u0036\\u0031\\u0037\\u0033\\u0037\\u0033");
        invalid(parse(escaped));
    }

    #[test]
    fn escaped_secret_hex_text_inside_metadata_is_not_a_member_name() {
        let metadata = br#"{"metadata":"text containing \"secret_hex\":\"not-hex\""}"#;
        assert!(reject_noncanonical_secret_hex(metadata).is_ok());
        assert!(key_decodes_to_secret_hex(br#"secret\u005fhex"#));
    }

    #[test]
    fn enforces_input_string_depth_and_array_bounds() {
        let over = vec![b' '; MAX_INPUT_BYTES + 1];
        assert!(matches!(
            prepare_import(ImportFormat::ConManJson, Zeroizing::new(over)),
            Err(ImportPrepareError::TooLarge)
        ));
        let mut oversized_capacity = Vec::with_capacity(MAX_INPUT_BYTES + 1);
        oversized_capacity.extend_from_slice(empty().as_bytes());
        assert!(matches!(
            prepare_import(ImportFormat::ConManJson, Zeroizing::new(oversized_capacity)),
            Err(ImportPrepareError::TooLarge)
        ));
        let mut padded = empty().into_bytes();
        padded.resize(MAX_INPUT_BYTES, b' ');
        assert!(prepare_import(ImportFormat::ConManJson, Zeroizing::new(padded)).is_ok());
        let long = empty().replace(
            "\"groups\":[]",
            &format!(
                "\"groups\":[],\"x\":\"{}\"",
                "a".repeat(MAX_STRING_BYTES + 1)
            ),
        );
        invalid(parse(long));
        let max_string = empty().replace(
            "\"groups\":[]",
            &format!("\"groups\":[],\"x\":\"{}\"", "a".repeat(MAX_STRING_BYTES)),
        );
        assert!(preflight_shape(max_string.as_bytes()).is_ok());
        let array = empty().replace(
            "\"groups\":[]",
            &format!(
                "\"groups\":[{}],\"connections\":[]",
                (0..MAX_ITEMS + 1)
                    .map(|_| "null")
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        );
        invalid(parse(array));
        let groups = (1..=MAX_ITEMS)
            .map(|id| format!("{{\"id\":{id},\"parent_id\":null,\"name\":\"g\",\"sort\":0}}"))
            .collect::<Vec<_>>()
            .join(",");
        let max_array = empty().replace("\"groups\":[]", &format!("\"groups\":[{groups}]"));
        assert_eq!(
            parse(max_array).unwrap().summary().counts.groups,
            MAX_ITEMS as u32
        );
        let deep = format!(
            "{{\"conman_export_version\":1,\"exported_at\":0,\"credential_folders\":[],\"credentials\":[],\"groups\":[],\"connections\":[],\"x\":{}}}",
            "[".repeat(MAX_DEPTH) + "0" + &"]".repeat(MAX_DEPTH)
        );
        invalid(parse(deep));
    }

    #[test]
    fn snapshot_compatibility_checks_each_serialized_settings_row_without_retaining_json() {
        let max_string = "a".repeat(MAX_STRING_BYTES);
        let valid = parse(local_settings_import(&[&max_string], "profile"))
            .expect("one bounded local argument fits the snapshot settings cap");
        assert!(valid.validate_workspace_snapshot_compatibility().is_ok());

        let oversized = "a".repeat(MAX_STRING_BYTES);
        invalid(parse(local_settings_import(
            &[&oversized, &oversized],
            "profile",
        )));
    }

    #[test]
    fn imported_text_cell_limits_are_below_snapshot_reader_limits() {
        let max_name = "n".repeat(MAX_STRING_BYTES);
        let valid = parse(local_settings_import(&[], &max_name))
            .expect("parser string cap is stricter than snapshot text-cell cap");
        assert!(valid.validate_workspace_snapshot_compatibility().is_ok());
    }

    #[test]
    fn prepared_import_preserves_colors_accepts_o1_omission_and_rejects_unknown_labels() {
        use crate::SqliteRepository;
        use cm_core::ConnectionRepository as _;

        let json = serde_json::json!({
            "conman_export_version": 1,
            "exported_at": 100,
            "credential_folders": [],
            "credentials": [],
            "groups": [
                {
                    "id": 1,
                    "parent_id": null,
                    "name": "g-red",
                    "sort": 0,
                    "default_credential": null,
                    "color": "red"
                },
                {
                    "id": 2,
                    "parent_id": 1,
                    "name": "g-omitted",
                    "sort": 1,
                    "default_credential": null
                },
                {
                    "id": 3,
                    "parent_id": null,
                    "name": "g-null",
                    "sort": 2,
                    "default_credential": null,
                    "color": null
                }
            ],
            "connections": [
                {
                    "id": 10,
                    "group_id": 1,
                    "name": "c-blue",
                    "kind": "local",
                    "settings": { "local": { "program": null, "args": [], "working_dir": null, "env": [] } },
                    "credential_source": null,
                    "color": "blue",
                    "sort": 0,
                    "created_at": 0,
                    "updated_at": 0
                },
                {
                    "id": 11,
                    "group_id": 2,
                    "name": "c-omitted",
                    "kind": "local",
                    "settings": { "local": { "program": null, "args": [], "working_dir": null, "env": [] } },
                    "credential_source": null,
                    "sort": 1,
                    "created_at": 0,
                    "updated_at": 0
                },
                {
                    "id": 12,
                    "group_id": 3,
                    "name": "c-null",
                    "kind": "local",
                    "settings": { "local": { "program": null, "args": [], "working_dir": null, "env": [] } },
                    "credential_source": null,
                    "color": null,
                    "sort": 2,
                    "created_at": 0,
                    "updated_at": 0
                }
            ]
        })
        .to_string();

        let prepared = parse(json.clone()).expect("valid color import prepares");
        let repo = SqliteRepository::open_in_memory().expect("open repo");
        let stats = commit_prepared_import(prepared, &repo, None).expect("commit prepared import");
        assert_eq!(stats.groups_imported, 3);
        assert_eq!(stats.connections_imported, 3);

        let groups = repo.list_groups().expect("list groups");
        assert_eq!(
            groups.iter().find(|g| g.name == "g-red").unwrap().color,
            Some(ColorLabel::Red)
        );
        assert_eq!(
            groups.iter().find(|g| g.name == "g-omitted").unwrap().color,
            None
        );
        assert_eq!(
            groups.iter().find(|g| g.name == "g-null").unwrap().color,
            None
        );

        let conns = repo.list_connections().expect("list connections");
        assert_eq!(
            conns.iter().find(|c| c.name == "c-blue").unwrap().color,
            Some(ColorLabel::Blue)
        );
        assert_eq!(
            conns.iter().find(|c| c.name == "c-omitted").unwrap().color,
            None
        );
        assert_eq!(
            conns.iter().find(|c| c.name == "c-null").unwrap().color,
            None
        );

        invalid(parse(json.replace("\"red\"", "\"chartreuse\"")));
        invalid(parse(json.replace("\"blue\"", "\"neon\"")));
    }

    #[test]
    fn prepared_import_validates_normalizes_and_round_trips_ssh_options() {
        use crate::SqliteRepository;
        use cm_core::ConnectionRepository as _;

        let max_cmd = "m".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES);
        let json = serde_json::json!({
            "conman_export_version": 1,
            "exported_at": 100,
            "credential_folders": [],
            "credentials": [],
            "groups": [],
            "connections": [
                {
                    "id": 1,
                    "group_id": null,
                    "name": "ssh-min",
                    "kind": "ssh",
                    "settings": {
                        "ssh": {
                            "host": "min.example",
                            "port": 22,
                            "username": "ops",
                            "auth_method": { "method": "agent" },
                            "keepalive_secs": 10,
                            "startup_command": "tmux attach"
                        }
                    },
                    "credential_source": null,
                    "sort": 0,
                    "created_at": 0,
                    "updated_at": 0
                },
                {
                    "id": 2,
                    "group_id": null,
                    "name": "ssh-max",
                    "kind": "ssh",
                    "settings": {
                        "ssh": {
                            "host": "max.example",
                            "port": 22,
                            "username": "ops",
                            "auth_method": { "method": "password" },
                            "keepalive_secs": 3600,
                            "startup_command": max_cmd
                        }
                    },
                    "credential_source": null,
                    "sort": 1,
                    "created_at": 0,
                    "updated_at": 0
                },
                {
                    "id": 3,
                    "group_id": null,
                    "name": "ssh-omitted",
                    "kind": "ssh",
                    "settings": {
                        "ssh": {
                            "host": "old.example",
                            "port": 22,
                            "username": "ops",
                            "auth_method": { "method": "agent" }
                        }
                    },
                    "credential_source": null,
                    "sort": 2,
                    "created_at": 0,
                    "updated_at": 0
                },
                {
                    "id": 4,
                    "group_id": null,
                    "name": "ssh-empty",
                    "kind": "ssh",
                    "settings": {
                        "ssh": {
                            "host": "empty.example",
                            "port": 22,
                            "username": "ops",
                            "auth_method": { "method": "agent" },
                            "keepalive_secs": null,
                            "startup_command": ""
                        }
                    },
                    "credential_source": null,
                    "sort": 3,
                    "created_at": 0,
                    "updated_at": 0
                }
            ]
        })
        .to_string();

        let prepared = parse(json).expect("valid ssh options import prepares");
        let repo = SqliteRepository::open_in_memory().expect("open repo");
        let stats = commit_prepared_import(prepared, &repo, None).expect("commit prepared import");
        assert_eq!(stats.connections_imported, 4);

        let conns = repo.list_connections().expect("list connections");
        let get_ssh = |name: &str| {
            let conn = conns.iter().find(|c| c.name == name).unwrap();
            let ConnectionSettings::Ssh(s) = &conn.settings else {
                panic!("expected ssh");
            };
            s.clone()
        };

        let s_min = get_ssh("ssh-min");
        assert_eq!(s_min.keepalive_secs, Some(10));
        assert_eq!(s_min.startup_command.as_deref(), Some("tmux attach"));

        let s_max = get_ssh("ssh-max");
        assert_eq!(s_max.keepalive_secs, Some(3600));
        assert_eq!(s_max.startup_command.as_deref(), Some(max_cmd.as_str()));

        let s_omitted = get_ssh("ssh-omitted");
        assert_eq!(s_omitted.keepalive_secs, None);
        assert_eq!(s_omitted.startup_command, None);

        let s_empty = get_ssh("ssh-empty");
        assert_eq!(s_empty.keepalive_secs, None);
        assert_eq!(s_empty.startup_command, None);

        // Strict rejections on StrictSsh.
        let make_single = |ssh_obj: serde_json::Value| {
            serde_json::json!({
                "conman_export_version": 1,
                "exported_at": 100,
                "credential_folders": [],
                "credentials": [],
                "groups": [],
                "connections": [{
                    "id": 1,
                    "group_id": null,
                    "name": "bad-ssh",
                    "kind": "ssh",
                    "settings": { "ssh": ssh_obj },
                    "credential_source": null,
                    "sort": 0,
                    "created_at": 0,
                    "updated_at": 0
                }]
            })
            .to_string()
        };

        // Unknown field on StrictSsh rejected (deny_unknown_fields preserved).
        invalid(parse(make_single(serde_json::json!({
            "host": "h",
            "port": 22,
            "username": "u",
            "auth_method": { "method": "agent" },
            "extra": true
        }))));

        // Out-of-range keepalive rejected.
        for bad_ka in [0_u16, 9, 3601] {
            invalid(parse(make_single(serde_json::json!({
                "host": "h",
                "port": 22,
                "username": "u",
                "auth_method": { "method": "agent" },
                "keepalive_secs": bad_ka
            }))));
        }

        // Over-limit and control/line-separator startup_command rejected.
        let over_cmd = "a".repeat(SshSettings::STARTUP_COMMAND_MAX_BYTES + 1);
        for bad_cmd in [
            over_cmd.as_str(),
            "a\nb",
            "a\rb",
            "a\0b",
            "a\tb",
            "a\x1bb",
            "a\u{2028}b",
            "a\u{2029}b",
        ] {
            invalid(parse(make_single(serde_json::json!({
                "host": "h",
                "port": 22,
                "username": "u",
                "auth_method": { "method": "agent" },
                "startup_command": bad_cmd
            }))));
        }
    }
}
