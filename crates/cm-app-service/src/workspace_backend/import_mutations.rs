//! Durable recovery for one atomic import batch of keychain secrets.
//!
//! This journal is intentionally separate from the single-target secret
//! mutation journal. It contains canonical references and transaction state,
//! never secret bytes.

use std::collections::HashSet;
#[cfg(all(test, target_os = "linux"))]
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use cm_core::{
    ConnectionId, ConnectionRepository, CredentialError, CredentialId, CredentialPurpose,
    CredentialRef, CredentialStore, MAX_WORKSPACE_RECOVERY_REFS, Secret, SecretRefId,
};
use cm_storage::{
    ImportDatabaseOutcome, ImportDegraded, ImportSecretCoordinator, ImportSecretResolution,
    ImportSecretStageError,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::secret_mutations::{CredentialAccessInitError, Journal, JournalState, MAX_SECRET_BYTES};

const JOURNAL_NAME: &str = "pending-import-secrets.json";
const TEMP_NAME: &str = "pending-import-secrets.json.tmp";
const RECOVERY_NAME: &str = "pending-import-secrets.recovery.json";
const RECOVERY_TEMP_NAME: &str = "pending-import-secrets.recovery.json.tmp";
const MAX_JOURNAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_TARGETS: usize = MAX_WORKSPACE_RECOVERY_REFS;
const MAX_REPORT_TARGETS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    KeychainChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DatabaseOutcome {
    Committed,
    NotCommitted,
    Unknown,
}

enum RecordOutcomeError {
    JournalUnavailable,
    DifferentOperation(Vec<CredentialRef>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEntry {
    operation_id: String,
    phase: Phase,
    database_outcome: Option<DatabaseOutcome>,
    targets: Vec<String>,
    reconciliation: Option<BatchReconciliation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchReconciliation {
    operation_id: String,
    operation: ReconciliationOperation,
    phase: Phase,
    database_outcome: Option<DatabaseOutcome>,
    targets: Vec<String>,
}

/// The only owner-thread operations allowed to act on an unresolved batch
/// reference set. This is private to the service; it is not a wire DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReconciliationOperation {
    Replace,
    Clear,
    DeleteCredential,
    DeleteConnection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconciliationResolution {
    Committed,
    RolledBack,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchDocument {
    version: u8,
    revision: u64,
    entry: Option<BatchEntry>,
}

impl BatchDocument {
    fn empty() -> Self {
        Self {
            version: 1,
            revision: 0,
            entry: None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ImportJournal {
    journal: Journal,
    operation_lock: Arc<Mutex<()>>,
    #[cfg(all(test, target_os = "linux"))]
    fault: Arc<AtomicU16>,
    #[cfg(all(test, target_os = "linux"))]
    write_count: Arc<AtomicU16>,
}

impl ImportJournal {
    #[cfg(target_os = "linux")]
    pub(super) fn open(
        journal: Journal,
        _registry: Arc<super::secret_mutations::DegradedRegistry>,
    ) -> Result<Self, ()> {
        let batch = Self {
            journal,
            operation_lock: Arc::new(Mutex::new(())),
            #[cfg(all(test, target_os = "linux"))]
            fault: Arc::new(AtomicU16::new(0)),
            #[cfg(all(test, target_os = "linux"))]
            write_count: Arc::new(AtomicU16::new(0)),
        };
        let main = batch.read_named(JOURNAL_NAME)?;
        let recovery = batch.read_named(RECOVERY_NAME)?;
        #[cfg(target_os = "linux")]
        let temporary = batch.read_named(TEMP_NAME)?;
        #[cfg(target_os = "linux")]
        let recovery_temporary = batch.read_named(RECOVERY_TEMP_NAME)?;
        #[cfg(target_os = "linux")]
        let has_artifacts = main.is_some()
            || recovery.is_some()
            || temporary.is_some()
            || recovery_temporary.is_some();
        let document = merge_documents(main, recovery)?;
        if document.version != 1 {
            return Err(());
        }
        #[cfg(target_os = "linux")]
        let refs = document
            .entry
            .as_ref()
            .map(validate_entry)
            .transpose()?
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        {
            let JournalState::Linux(state) = &batch.journal.state;
            if !state.durability_available() && has_artifacts {
                return Err(());
            }
            if temporary.is_some() || recovery_temporary.is_some() {
                if !state.durability_available() {
                    return Err(());
                }
                if temporary.is_some() {
                    state.remove_file(TEMP_NAME).map_err(|_| ())?;
                }
                if recovery_temporary.is_some() {
                    state.remove_file(RECOVERY_TEMP_NAME).map_err(|_| ())?;
                }
            }
            _registry.replace_import_references(refs.into_iter().collect());
            Ok(batch)
        }
        #[cfg(not(target_os = "linux"))]
        Err(())
    }

    fn read_named(&self, _name: &str) -> Result<Option<BatchDocument>, ()> {
        match &self.journal.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => state
                .read_file(_name, MAX_JOURNAL_BYTES)
                .map_err(|_| ())?
                .map(|bytes| parse_document(&bytes))
                .transpose(),
            #[cfg(not(target_os = "linux"))]
            JournalState::Unsupported => Err(()),
        }
    }

    fn read(&self) -> Result<BatchDocument, ()> {
        merge_documents(
            self.read_named(JOURNAL_NAME)?,
            self.read_named(RECOVERY_NAME)?,
        )
    }

    /// Returns the complete validated import guard set. The registry is an
    /// independent in-memory guard, so either disagreement with the durable
    /// journal makes the workspace summary unavailable.
    pub(crate) fn unresolved_references(
        &self,
        registry: &super::secret_mutations::DegradedRegistry,
    ) -> Result<Vec<SecretRefId>, ()> {
        let document = self.read()?;
        let Some(entry) = document.entry.as_ref() else {
            return if registry.has_exact_import_references(&[])? {
                Ok(Vec::new())
            } else {
                Err(())
            };
        };
        let targets = validate_entry(entry)?;
        if targets.len() > MAX_TARGETS || !registry.has_exact_import_references(&targets)? {
            return Err(());
        }
        let mut references = Vec::new();
        references
            .try_reserve_exact(targets.len())
            .map_err(|_| ())?;
        for target in &targets {
            references.push(to_ref_id(target).ok_or(())?);
        }
        if references.len() != targets.len() {
            return Err(());
        }
        Ok(references)
    }

    fn write(&self, document: &BatchDocument) -> Result<(), ()> {
        let mut next = document.clone();
        next.revision = document.revision.checked_add(1).ok_or(())?;
        let bytes = serde_json::to_vec(&next).map_err(|_| ())?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(());
        }
        self.atomic_replace(RECOVERY_NAME, RECOVERY_TEMP_NAME, &bytes)?;
        self.atomic_replace(JOURNAL_NAME, TEMP_NAME, &bytes)
    }

    fn clear(&self) -> Result<(), ()> {
        let prior = self.read()?;
        let empty = BatchDocument {
            version: 1,
            revision: prior.revision.checked_add(1).ok_or(())?,
            entry: None,
        };
        let bytes = serde_json::to_vec(&empty).map_err(|_| ())?;
        if self
            .atomic_replace(RECOVERY_NAME, RECOVERY_TEMP_NAME, &bytes)
            .is_err()
        {
            self.restore_clear_state(&prior);
            return Err(());
        }
        if self
            .atomic_replace(JOURNAL_NAME, TEMP_NAME, &bytes)
            .is_err()
        {
            self.restore_clear_state(&prior);
            return Err(());
        }
        #[cfg(target_os = "linux")]
        {
            let JournalState::Linux(state) = &self.journal.state;
            state.remove_file(RECOVERY_NAME).map(|_| ()).map_err(|_| ())
        }
        #[cfg(not(target_os = "linux"))]
        Err(())
    }

    fn restore_clear_state(&self, prior: &BatchDocument) {
        let Ok(bytes) = serde_json::to_vec(prior) else {
            return;
        };
        let _ = self.atomic_replace(RECOVERY_NAME, RECOVERY_TEMP_NAME, &bytes);
        let _ = self.atomic_replace(JOURNAL_NAME, TEMP_NAME, &bytes);
    }

    fn atomic_replace(&self, _target: &str, _temporary: &str, _bytes: &[u8]) -> Result<(), ()> {
        match &self.journal.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => {
                #[cfg(test)]
                let write_number = self.write_count.fetch_add(1, Ordering::SeqCst) + 1;
                let result = state.atomic_replace_with(
                    _target,
                    _temporary,
                    _bytes,
                    MAX_JOURNAL_BYTES,
                    |stage| {
                        #[cfg(test)]
                        {
                            let point = match stage {
                                cm_platform::private_state::AtomicWriteStage::TempCreated => 1,
                                cm_platform::private_state::AtomicWriteStage::ContentsWritten => 2,
                                cm_platform::private_state::AtomicWriteStage::FileSynced => 3,
                                cm_platform::private_state::AtomicWriteStage::Renamed => 4,
                            };
                            self.fail_at(write_number, point)
                        }
                        #[cfg(not(test))]
                        {
                            let _ = stage;
                            false
                        }
                    },
                );
                if result.is_err() {
                    let _ = state.remove_file(_temporary);
                    Err(())
                } else {
                    Ok(())
                }
            }
            #[cfg(not(target_os = "linux"))]
            JournalState::Unsupported => Err(()),
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn fail_at(&self, write_number: u16, stage: u16) -> bool {
        self.fault
            .compare_exchange(
                write_number.saturating_mul(10).saturating_add(stage),
                0,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    #[cfg(all(test, target_os = "linux"))]
    fn inject_failure(&self, write_number: u16, stage: u16) {
        self.fault.store(
            write_number.saturating_mul(10).saturating_add(stage),
            Ordering::SeqCst,
        );
    }

    pub(crate) fn recover(
        &self,
        repository: &dyn ConnectionRepository,
        registry: &super::secret_mutations::DegradedRegistry,
    ) -> Result<(), CredentialAccessInitError> {
        let _lock = self
            .operation_lock
            .lock()
            .map_err(|_| CredentialAccessInitError::invalid_journal())?;
        let document = self
            .read()
            .map_err(|_| CredentialAccessInitError::invalid_journal())?;
        let Some(entry) = document.entry else {
            registry.replace_import_references(HashSet::new());
            return Ok(());
        };
        let targets =
            validate_entry(&entry).map_err(|_| CredentialAccessInitError::invalid_journal())?;
        let mut present = 0usize;
        for target in &targets {
            let owner_present = match parse_ref(target)
                .map_err(|_| CredentialAccessInitError::invalid_journal())?
            {
                ParsedRef::Credential(id, _) => repository
                    .get_credential(id)
                    .map_err(|_| CredentialAccessInitError::invalid_journal())?
                    .is_some(),
                ParsedRef::Connection(id, _) => repository
                    .get_connection(id)
                    .map_err(|_| CredentialAccessInitError::invalid_journal())?
                    .is_some(),
            };
            if owner_present {
                present += 1;
            }
        }
        if present == targets.len() {
            if entry.database_outcome == Some(DatabaseOutcome::NotCommitted) {
                registry.replace_import_references(targets.into_iter().collect());
                return Err(CredentialAccessInitError::invalid_journal());
            }
            registry.replace_import_references(targets.into_iter().collect());
            return Ok(());
        }
        if present != 0 {
            registry.replace_import_references(targets.into_iter().collect());
            return Err(CredentialAccessInitError::invalid_journal());
        }
        if entry.database_outcome == Some(DatabaseOutcome::Committed) {
            registry.replace_import_references(targets.into_iter().collect());
            return Err(CredentialAccessInitError::invalid_journal());
        }
        // Neither owner-row absence nor presence proves which individual
        // keychain writes completed. Leave every exact target guarded until
        // an explicit matching mutation reconciles the batch.
        registry.replace_import_references(targets.into_iter().collect());
        Ok(())
    }
}

pub(crate) struct ImportCoordinator {
    raw_store: Arc<dyn CredentialStore>,
    journal: ImportJournal,
    registry: Arc<super::secret_mutations::DegradedRegistry>,
    staged_targets: Option<Vec<CredentialRef>>,
    owned_operation_id: Option<String>,
    reconciliation_prior: Option<Vec<(CredentialRef, Option<Secret>)>>,
    reconciliation_written: HashSet<CredentialRef>,
}

impl ImportCoordinator {
    pub(super) fn new(
        raw_store: Arc<dyn CredentialStore>,
        journal: ImportJournal,
        registry: Arc<super::secret_mutations::DegradedRegistry>,
    ) -> Self {
        Self {
            raw_store,
            journal,
            registry,
            staged_targets: None,
            owned_operation_id: None,
            reconciliation_prior: None,
            reconciliation_written: HashSet::new(),
        }
    }

    fn active_targets(&self) -> Result<Vec<CredentialRef>, ()> {
        self.journal
            .read()?
            .entry
            .as_ref()
            .map(validate_entry)
            .transpose()?
            .ok_or(())
    }

    pub(crate) fn unresolved_targets_for_credential(
        &self,
        id: CredentialId,
    ) -> Result<Option<Vec<CredentialRef>>, ()> {
        let Some(targets) = self.unresolved_targets()? else {
            return Ok(None);
        };
        let matches = targets
            .into_iter()
            .filter(|reference| {
                matches!(parse_ref(reference), Ok(ParsedRef::Credential(owner, _)) if owner == id)
            })
            .collect::<Vec<_>>();
        Ok((!matches.is_empty()).then_some(matches))
    }

    pub(crate) fn unresolved_target_for_connection(
        &self,
        id: ConnectionId,
    ) -> Result<Option<CredentialRef>, ()> {
        let Some(targets) = self.unresolved_targets()? else {
            return Ok(None);
        };
        Ok(targets.into_iter().find(|reference| {
            matches!(parse_ref(reference), Ok(ParsedRef::Connection(owner, _)) if owner == id)
        }))
    }

    pub(crate) fn unresolved_report(
        &self,
        database_outcome: ImportDatabaseOutcome,
    ) -> ImportDegraded {
        let mut targets: Vec<_> = self.registry.import_references().into_iter().collect();
        targets.sort_by(|left, right| left.account().cmp(right.account()));
        let affected = targets
            .iter()
            .take(MAX_REPORT_TARGETS)
            .filter_map(to_ref_id)
            .collect::<Vec<_>>();
        ImportDegraded {
            affected: affected.into_boxed_slice(),
            affected_total: targets.len().min(u32::MAX as usize) as u32,
            affected_truncated: targets.len() > MAX_REPORT_TARGETS,
            database_outcome,
        }
    }

    fn unresolved_targets(&self) -> Result<Option<Vec<CredentialRef>>, ()> {
        let document = self.journal.read()?;
        document.entry.as_ref().map(validate_entry).transpose()
    }

    fn degraded(
        &self,
        targets: &[CredentialRef],
        database_outcome: ImportDatabaseOutcome,
    ) -> ImportSecretResolution {
        self.registry
            .replace_import_references(targets.iter().cloned().collect());
        let affected: Vec<_> = targets
            .iter()
            .take(MAX_REPORT_TARGETS)
            .filter_map(to_ref_id)
            .collect();
        ImportSecretResolution::NeedsReconcile(ImportDegraded {
            affected: affected.into_boxed_slice(),
            affected_total: targets.len().min(u32::MAX as usize) as u32,
            affected_truncated: targets.len() > MAX_REPORT_TARGETS,
            database_outcome,
        })
    }

    fn report_without_changing_guard(
        &self,
        targets: &[CredentialRef],
        database_outcome: ImportDatabaseOutcome,
    ) -> ImportSecretResolution {
        let affected = targets
            .iter()
            .take(MAX_REPORT_TARGETS)
            .filter_map(to_ref_id)
            .collect::<Vec<_>>();
        ImportSecretResolution::NeedsReconcile(ImportDegraded {
            affected: affected.into_boxed_slice(),
            affected_total: targets.len().min(u32::MAX as usize) as u32,
            affected_truncated: targets.len() > MAX_REPORT_TARGETS,
            database_outcome,
        })
    }

    fn preserve_owned_and_foreign_guards(
        &self,
        owned: &[CredentialRef],
        foreign: &[CredentialRef],
        database_outcome: ImportDatabaseOutcome,
    ) -> ImportSecretResolution {
        let mut guarded = self.registry.import_references();
        guarded.extend(owned.iter().cloned());
        guarded.extend(foreign.iter().cloned());
        self.registry.replace_import_references(guarded);
        self.report_without_changing_guard(owned, database_outcome)
    }

    fn record_outcome(
        &self,
        operation_id: &str,
        expected_targets: &[CredentialRef],
        outcome: ImportDatabaseOutcome,
    ) -> Result<(), RecordOutcomeError> {
        let mut document = self
            .journal
            .read()
            .map_err(|_| RecordOutcomeError::JournalUnavailable)?;
        let Some(entry) = document.entry.as_mut() else {
            return Err(RecordOutcomeError::JournalUnavailable);
        };
        let targets = validate_entry(entry).map_err(|_| RecordOutcomeError::JournalUnavailable)?;
        if entry.operation_id != operation_id || targets.as_slice() != expected_targets {
            return Err(RecordOutcomeError::DifferentOperation(targets));
        }
        entry.database_outcome = Some(match outcome {
            ImportDatabaseOutcome::Committed => DatabaseOutcome::Committed,
            ImportDatabaseOutcome::NotCommitted => DatabaseOutcome::NotCommitted,
            ImportDatabaseOutcome::Unknown => DatabaseOutcome::Unknown,
        });
        self.journal
            .write(&document)
            .map_err(|_| RecordOutcomeError::JournalUnavailable)
    }

    /// Persist a bounded owner-thread intent before touching any keychain
    /// item. The intent may cover multiple exact purposes for one credential
    /// deletion; all other batch references remain guarded.
    pub(crate) fn begin_reconciliation(
        &mut self,
        targets: &[CredentialRef],
        operation: ReconciliationOperation,
    ) -> Result<(), ()> {
        let _lock = self.journal.operation_lock.lock().map_err(|_| ())?;
        let mut refs = targets.to_vec();
        refs.sort_by(|left, right| left.account().cmp(right.account()));
        if refs.is_empty()
            || refs.len() > MAX_TARGETS
            || refs.iter().any(|reference| {
                reference.service() != CredentialRef::SERVICE || parse_ref(reference).is_err()
            })
            || refs.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(());
        }
        let mut document = self.journal.read()?;
        let entry = document.entry.as_mut().ok_or(())?;
        let outer = validate_entry(entry)?;
        if refs.iter().any(|reference| !outer.contains(reference)) {
            return Err(());
        }
        let accounts: Vec<_> = refs
            .iter()
            .map(|reference| reference.account().to_owned())
            .collect();
        if let Some(existing) = &entry.reconciliation {
            if existing.operation != operation || existing.targets != accounts {
                return Err(());
            }
            if existing.database_outcome != Some(DatabaseOutcome::NotCommitted) {
                // An unresolved or committed attempt may have changed secrets;
                // continue that exact persisted operation and keep every
                // outer reference guarded.
                self.reconciliation_prior = None;
                self.reconciliation_written.clear();
                return Ok(());
            }
        }
        let mut prior = Vec::with_capacity(refs.len());
        for reference in &refs {
            prior.push((
                reference.clone(),
                self.raw_store.get(reference).map_err(|_| ())?,
            ));
        }
        let intent = BatchReconciliation {
            operation_id: Uuid::new_v4().to_string(),
            operation,
            phase: Phase::Prepared,
            database_outcome: None,
            targets: accounts,
        };
        validate_reconciliation(&intent, &outer)?;
        entry.reconciliation = Some(intent.clone());
        if self.journal.write(&document).is_err() {
            return Err(());
        }
        self.reconciliation_prior = Some(prior);
        self.reconciliation_written.clear();
        Ok(())
    }

    pub(crate) fn store_reconciled(
        &mut self,
        target: &CredentialRef,
        secret: Secret,
    ) -> Result<(), ()> {
        if secret.expose().len() > MAX_SECRET_BYTES {
            return Err(());
        }
        let _lock = self.journal.operation_lock.lock().map_err(|_| ())?;
        let mut document = self.journal.read()?;
        let entry = document.entry.as_mut().ok_or(())?;
        let intent = entry.reconciliation.as_mut().ok_or(())?;
        if intent.operation != ReconciliationOperation::Replace
            || intent.targets.len() != 1
            || intent.targets[0] != target.account()
            || target.service() != CredentialRef::SERVICE
        {
            return Err(());
        }
        intent.phase = Phase::KeychainChanged;
        self.journal.write(&document)?;
        self.raw_store.store(target, &secret).map_err(|_| ())?;
        if !self.raw_store.get(target).is_ok_and(|stored| {
            stored
                .as_ref()
                .is_some_and(|stored| stored.expose() == secret.expose())
        }) {
            return Err(());
        }
        self.reconciliation_written.insert(target.clone());
        Ok(())
    }

    pub(crate) fn delete_reconciled(&mut self) -> Result<(), ()> {
        let _lock = self.journal.operation_lock.lock().map_err(|_| ())?;
        let mut document = self.journal.read()?;
        let entry = document.entry.as_mut().ok_or(())?;
        let intent = entry.reconciliation.as_mut().ok_or(())?;
        if !matches!(
            intent.operation,
            ReconciliationOperation::Clear
                | ReconciliationOperation::DeleteCredential
                | ReconciliationOperation::DeleteConnection
        ) {
            return Err(());
        }
        let refs = intent
            .targets
            .iter()
            .map(|account| parse_ref_account(account).map(parsed_ref_to_ref))
            .collect::<Result<Vec<_>, ()>>()?;
        intent.phase = Phase::KeychainChanged;
        self.journal.write(&document)?;
        for reference in &refs {
            if !delete_if_present(self.raw_store.as_ref(), reference)
                || self.raw_store.get(reference).map_err(|_| ())?.is_some()
            {
                return Err(());
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_reconciliation(
        &mut self,
        outcome: ImportDatabaseOutcome,
    ) -> ReconciliationResolution {
        let _lock = match self.journal.operation_lock.lock() {
            Ok(lock) => lock,
            Err(_) => return self.mark_reconciliation_unresolved(outcome),
        };
        let mut document = match self.journal.read() {
            Ok(document) => document,
            Err(()) => return self.mark_reconciliation_unresolved(outcome),
        };
        let (targets, operation) = {
            let Some(entry) = document.entry.as_mut() else {
                return ReconciliationResolution::Unresolved;
            };
            let Some(intent) = entry.reconciliation.as_mut() else {
                return ReconciliationResolution::Unresolved;
            };
            intent.database_outcome = Some(match outcome {
                ImportDatabaseOutcome::Committed => DatabaseOutcome::Committed,
                ImportDatabaseOutcome::NotCommitted => DatabaseOutcome::NotCommitted,
                ImportDatabaseOutcome::Unknown => DatabaseOutcome::Unknown,
            });
            (intent.targets.clone(), intent.operation)
        };
        if self.journal.write(&document).is_err() {
            return self.mark_reconciliation_unresolved(outcome);
        }
        match outcome {
            ImportDatabaseOutcome::Unknown => self.mark_reconciliation_unresolved(outcome),
            ImportDatabaseOutcome::NotCommitted => {
                let Some(prior) = self.reconciliation_prior.as_ref() else {
                    return self.mark_reconciliation_unresolved(outcome);
                };
                for (reference, previous) in prior {
                    let restored = match previous {
                        Some(secret) => self.raw_store.store(reference, secret).is_ok(),
                        None => delete_if_present(self.raw_store.as_ref(), reference),
                    };
                    let verified = match (restored, previous) {
                        (true, Some(secret)) => self.raw_store.get(reference).is_ok_and(|value| {
                            value
                                .as_ref()
                                .is_some_and(|value| value.expose() == secret.expose())
                        }),
                        (true, None) => self
                            .raw_store
                            .get(reference)
                            .is_ok_and(|value| value.is_none()),
                        _ => false,
                    };
                    if !verified {
                        return self.mark_reconciliation_unresolved(outcome);
                    }
                }
                if let Some(entry) = document.entry.as_mut() {
                    entry.reconciliation = None;
                } else {
                    return self.mark_reconciliation_unresolved(outcome);
                }
                if self.journal.write(&document).is_ok() {
                    self.reconciliation_prior = None;
                    self.reconciliation_written.clear();
                    self.reconciliation_degraded(outcome);
                    ReconciliationResolution::RolledBack
                } else {
                    self.reconciliation_degraded(outcome);
                    ReconciliationResolution::Unresolved
                }
            }
            ImportDatabaseOutcome::Committed => {
                let refs = match targets
                    .iter()
                    .map(|account| parse_ref_account(account).map(parsed_ref_to_ref))
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(refs) => refs,
                    Err(()) => return self.mark_reconciliation_unresolved(outcome),
                };
                let verified = match operation {
                    ReconciliationOperation::Replace => refs.iter().all(|reference| {
                        self.reconciliation_written.contains(reference)
                            && self
                                .raw_store
                                .get(reference)
                                .is_ok_and(|value| value.is_some())
                    }),
                    _ => refs.iter().all(|reference| {
                        self.raw_store
                            .get(reference)
                            .is_ok_and(|value| value.is_none())
                    }),
                };
                if !verified {
                    return self.mark_reconciliation_unresolved(outcome);
                }
                let remaining_accounts = {
                    let Some(entry) = document.entry.as_mut() else {
                        return self.mark_reconciliation_unresolved(outcome);
                    };
                    entry.targets.retain(|account| !targets.contains(account));
                    entry.reconciliation = None;
                    entry.targets.clone()
                };
                if remaining_accounts.is_empty() {
                    if self.journal.clear().is_err() {
                        return self.mark_reconciliation_unresolved(outcome);
                    }
                    self.registry.replace_import_references(HashSet::new());
                } else {
                    if self.journal.write(&document).is_err() {
                        return self.mark_reconciliation_unresolved(outcome);
                    }
                    let remaining = remaining_accounts
                        .iter()
                        .map(|account| parse_ref_account(account).map(parsed_ref_to_ref))
                        .collect::<Result<Vec<_>, _>>();
                    match remaining {
                        Ok(refs) => self
                            .registry
                            .replace_import_references(refs.into_iter().collect()),
                        Err(()) => return self.mark_reconciliation_unresolved(outcome),
                    }
                }
                self.reconciliation_prior = None;
                self.reconciliation_written.clear();
                ReconciliationResolution::Committed
            }
        }
    }

    fn reconciliation_degraded(&self, outcome: ImportDatabaseOutcome) {
        let targets = self
            .active_targets()
            .ok()
            .filter(|targets| !targets.is_empty())
            .unwrap_or_else(|| self.registry.import_references().into_iter().collect());
        let _ = self.degraded(&targets, outcome);
    }

    fn mark_reconciliation_unresolved(
        &self,
        outcome: ImportDatabaseOutcome,
    ) -> ReconciliationResolution {
        self.reconciliation_degraded(outcome);
        ReconciliationResolution::Unresolved
    }
}

impl ImportSecretCoordinator for ImportCoordinator {
    fn begin(&mut self, targets: &[CredentialRef]) -> Result<(), ImportSecretStageError> {
        let _lock = self
            .journal
            .operation_lock
            .lock()
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?;
        let _admission = self.registry.lock_admission();
        if self
            .registry
            .has_main_recovery_reference()
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?
        {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        let mut refs = targets.to_vec();
        refs.sort_by(|left, right| left.account().cmp(right.account()));
        if refs.windows(2).any(|pair| pair[0] == pair[1])
            || refs.iter().any(|reference| {
                reference.service() != CredentialRef::SERVICE || parse_ref(reference).is_err()
            })
        {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        let existing = self
            .journal
            .read()
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?;
        if existing.entry.is_some() {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        if !self.registry.import_references().is_empty() {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        // A batch import only creates secrets for freshly imported owners.
        // Never overwrite an existing account even if its database row was
        // previously absent; a numeric ID reuse must fail closed.
        for reference in &refs {
            match self.raw_store.get(reference) {
                Ok(None) => {}
                Ok(Some(_)) | Err(_) => return Err(ImportSecretStageError::StoreFailed),
            }
        }
        let mut document = existing;
        if document.entry.is_some() {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        let operation_id = Uuid::new_v4().to_string();
        document.entry = Some(BatchEntry {
            operation_id: operation_id.clone(),
            phase: Phase::Prepared,
            database_outcome: None,
            targets: refs
                .iter()
                .map(|reference| reference.account().to_owned())
                .collect(),
            reconciliation: None,
        });
        self.staged_targets = Some(refs.clone());
        self.owned_operation_id = Some(operation_id);
        self.registry
            .replace_import_references(refs.iter().cloned().collect());
        if self.journal.write(&document).is_err() {
            if self
                .journal
                .read()
                .is_ok_and(|written| written.entry.is_none())
            {
                self.registry.replace_import_references(HashSet::new());
                self.staged_targets = None;
                self.owned_operation_id = None;
            }
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        #[cfg(all(test, target_os = "linux"))]
        linux_process_death_checkpoint("prepared");
        Ok(())
    }

    fn store(
        &mut self,
        target: CredentialRef,
        secret: Secret,
    ) -> Result<(), ImportSecretStageError> {
        let _lock = self
            .journal
            .operation_lock
            .lock()
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?;
        if secret.expose().len() > MAX_SECRET_BYTES {
            return Err(ImportSecretStageError::StoreFailed);
        }
        let mut document = self
            .journal
            .read()
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?;
        let entry = document
            .entry
            .as_mut()
            .ok_or(ImportSecretStageError::JournalUnavailable)?;
        let staged_targets = self
            .staged_targets
            .as_ref()
            .ok_or(ImportSecretStageError::JournalUnavailable)?;
        if self.owned_operation_id.as_deref() != Some(entry.operation_id.as_str())
            || target.service() != CredentialRef::SERVICE
            || !validate_entry(entry).is_ok_and(|references| {
                references.as_slice() == staged_targets.as_slice() && references.contains(&target)
            })
        {
            return Err(ImportSecretStageError::JournalUnavailable);
        }
        entry.phase = Phase::KeychainChanged;
        self.journal
            .write(&document)
            .map_err(|_| ImportSecretStageError::JournalUnavailable)?;
        self.raw_store
            .store(&target, &secret)
            .map_err(|_| ImportSecretStageError::StoreFailed)?;
        let stored = self
            .raw_store
            .get(&target)
            .map_err(|_| ImportSecretStageError::StoreFailed)?;
        if stored
            .as_ref()
            .is_none_or(|stored| stored.expose() != secret.expose())
        {
            return Err(ImportSecretStageError::StoreFailed);
        }
        #[cfg(all(test, target_os = "linux"))]
        linux_process_death_checkpoint("stored");
        Ok(())
    }

    fn resolve_database_outcome(
        &mut self,
        outcome: ImportDatabaseOutcome,
    ) -> ImportSecretResolution {
        #[cfg(all(test, target_os = "linux"))]
        match outcome {
            ImportDatabaseOutcome::Committed => {
                linux_process_death_checkpoint("committed_before_retirement")
            }
            ImportDatabaseOutcome::Unknown => {
                linux_process_death_checkpoint("unknown_after_actual_commit")
            }
            ImportDatabaseOutcome::NotCommitted => {}
        }
        let _lock = match self.journal.operation_lock.lock() {
            Ok(lock) => lock,
            Err(_) => {
                return ImportSecretResolution::NeedsReconcile(ImportDegraded {
                    affected: Box::new([]),
                    affected_total: 0,
                    affected_truncated: false,
                    database_outcome: outcome,
                });
            }
        };
        let Some(operation_id) = self.owned_operation_id.clone() else {
            if outcome == ImportDatabaseOutcome::NotCommitted {
                // This coordinator did not stage a secret, so a confirmed
                // rollback belongs to its caller and says nothing about any
                // other operation already recorded in the journal.
                return ImportSecretResolution::Clean;
            }
            // The caller cannot prove whether its own database transaction
            // committed, but this coordinator has no owned secret operation.
            return self.report_without_changing_guard(&[], ImportDatabaseOutcome::Unknown);
        };
        let owned_targets = self.staged_targets.clone().unwrap_or_default();
        let foreign_targets = self.journal.read().ok().and_then(|document| {
            document.entry.as_ref().and_then(|entry| {
                validate_entry(entry).ok().and_then(|targets| {
                    (entry.operation_id != operation_id || targets != owned_targets)
                        .then_some(targets)
                })
            })
        });
        if let Some(foreign) = foreign_targets {
            return self.preserve_owned_and_foreign_guards(
                &owned_targets,
                &foreign,
                ImportDatabaseOutcome::Unknown,
            );
        }
        let targets = match self.active_targets() {
            Ok(targets) => targets,
            Err(()) if self.staged_targets.is_some() => {
                let targets = self.staged_targets.clone().unwrap_or_default();
                if outcome == ImportDatabaseOutcome::NotCommitted {
                    let mut clean = true;
                    for target in &targets {
                        if !delete_and_verify_absent(self.raw_store.as_ref(), target) {
                            clean = false;
                        }
                    }
                    if clean && self.journal.clear().is_ok() {
                        self.registry.replace_import_references(HashSet::new());
                        self.staged_targets = None;
                        self.owned_operation_id = None;
                        return ImportSecretResolution::Clean;
                    }
                }
                return self.degraded(&targets, outcome);
            }
            Err(()) if outcome != ImportDatabaseOutcome::Unknown => {
                return ImportSecretResolution::Clean;
            }
            Err(()) => {
                return ImportSecretResolution::NeedsReconcile(ImportDegraded {
                    affected: Box::new([]),
                    affected_total: 0,
                    affected_truncated: false,
                    database_outcome: outcome,
                });
            }
        };
        match self.record_outcome(&operation_id, &owned_targets, outcome) {
            Ok(()) => {}
            Err(RecordOutcomeError::DifferentOperation(foreign)) => {
                return self.preserve_owned_and_foreign_guards(
                    &owned_targets,
                    &foreign,
                    ImportDatabaseOutcome::Unknown,
                );
            }
            Err(RecordOutcomeError::JournalUnavailable) => {
                return self.preserve_owned_and_foreign_guards(&owned_targets, &[], outcome);
            }
        }
        match outcome {
            ImportDatabaseOutcome::Unknown => self.degraded(&targets, outcome),
            ImportDatabaseOutcome::Committed => {
                if self.journal.clear().is_ok() {
                    self.registry.replace_import_references(HashSet::new());
                    self.staged_targets = None;
                    self.owned_operation_id = None;
                    ImportSecretResolution::Clean
                } else {
                    self.degraded(&targets, outcome)
                }
            }
            ImportDatabaseOutcome::NotCommitted => {
                let mut clean = true;
                for target in &targets {
                    if !delete_and_verify_absent(self.raw_store.as_ref(), target) {
                        clean = false;
                    }
                }
                if clean && self.journal.clear().is_ok() {
                    self.registry.replace_import_references(HashSet::new());
                    self.staged_targets = None;
                    self.owned_operation_id = None;
                    ImportSecretResolution::Clean
                } else {
                    self.degraded(&targets, outcome)
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_document(bytes: &[u8]) -> Result<BatchDocument, ()> {
    if bytes.len() > MAX_JOURNAL_BYTES {
        return Err(());
    }
    let document: BatchDocument = serde_json::from_slice(bytes).map_err(|_| ())?;
    if document.version != 1 {
        return Err(());
    }
    if let Some(entry) = &document.entry {
        if document.revision == 0 {
            return Err(());
        }
        validate_entry(entry)?;
        let id = Uuid::parse_str(&entry.operation_id).map_err(|_| ())?;
        if id.to_string() != entry.operation_id {
            return Err(());
        }
    }
    Ok(document)
}

fn merge_documents(
    main: Option<BatchDocument>,
    recovery: Option<BatchDocument>,
) -> Result<BatchDocument, ()> {
    let main = main.unwrap_or_else(BatchDocument::empty);
    if main.version != 1 {
        return Err(());
    }
    let Some(recovery) = recovery else {
        return if main.entry.is_none() {
            Ok(main)
        } else {
            Err(())
        };
    };
    if recovery.version != 1 {
        return Err(());
    }
    if recovery.revision == main.revision {
        return if recovery == main { Ok(main) } else { Err(()) };
    }
    let (older, newer) = if recovery.revision > main.revision {
        (&main, &recovery)
    } else {
        (&recovery, &main)
    };
    validate_document_transition(older, newer)?;
    Ok(newer.clone())
}

fn validate_document_transition(older: &BatchDocument, newer: &BatchDocument) -> Result<(), ()> {
    if newer.version != older.version || older.revision.checked_add(1) != Some(newer.revision) {
        return Err(());
    }
    match (&older.entry, &newer.entry) {
        (None, Some(next)) => {
            if next.phase != Phase::Prepared
                || next.database_outcome.is_some()
                || next.reconciliation.is_some()
            {
                return Err(());
            }
            Ok(())
        }
        (Some(previous), Some(next)) => validate_entry_transition(previous, next),
        (Some(previous), None) => {
            if previous.reconciliation.is_none()
                && matches!(
                    previous.database_outcome,
                    Some(DatabaseOutcome::Committed | DatabaseOutcome::NotCommitted)
                )
            {
                return Ok(());
            }
            if previous.reconciliation.as_ref().is_some_and(|intent| {
                intent.database_outcome == Some(DatabaseOutcome::Committed)
                    && intent.targets == previous.targets
            }) {
                return Ok(());
            }
            Err(())
        }
        (None, None) => Err(()),
    }
}

fn validate_entry_transition(previous: &BatchEntry, next: &BatchEntry) -> Result<(), ()> {
    if previous.operation_id != next.operation_id
        || previous.phase == Phase::KeychainChanged && next.phase != Phase::KeychainChanged
        || !valid_outcome_transition(previous.database_outcome, next.database_outcome)
    {
        return Err(());
    }
    let same_targets = previous.targets == next.targets;
    let retires_intent_targets = previous.reconciliation.as_ref().is_some_and(|intent| {
        intent.database_outcome == Some(DatabaseOutcome::Committed)
            && next.reconciliation.is_none()
            && next.targets.len() < previous.targets.len()
            && previous
                .targets
                .iter()
                .filter(|target| !intent.targets.contains(target))
                .eq(next.targets.iter())
    });
    if !same_targets && !retires_intent_targets {
        return Err(());
    }
    match (&previous.reconciliation, &next.reconciliation) {
        (None, None) => Ok(()),
        (None, Some(intent)) => {
            if !same_targets || intent.phase != Phase::Prepared || intent.database_outcome.is_some()
            {
                return Err(());
            }
            Ok(())
        }
        (Some(old), Some(new)) => {
            let retry_after_rollback = old.database_outcome == Some(DatabaseOutcome::NotCommitted)
                && new.database_outcome.is_none()
                && new.phase == Phase::Prepared
                && old.operation == new.operation
                && old.targets == new.targets
                && old.operation_id != new.operation_id;
            if retry_after_rollback {
                return if same_targets { Ok(()) } else { Err(()) };
            }
            if !same_targets
                || old.operation_id != new.operation_id
                || old.operation != new.operation
                || old.targets != new.targets
                || old.phase == Phase::KeychainChanged && new.phase != Phase::KeychainChanged
                || !valid_outcome_transition(old.database_outcome, new.database_outcome)
            {
                return Err(());
            }
            Ok(())
        }
        (Some(old), None) => {
            if (same_targets && old.database_outcome == Some(DatabaseOutcome::NotCommitted))
                || retires_intent_targets
            {
                return Ok(());
            }
            if old.database_outcome != Some(DatabaseOutcome::NotCommitted) {
                return Err(());
            }
            Err(())
        }
    }
}

fn valid_outcome_transition(
    previous: Option<DatabaseOutcome>,
    next: Option<DatabaseOutcome>,
) -> bool {
    match (previous, next) {
        (left, right) if left == right => true,
        (None, Some(_)) => true,
        (
            Some(DatabaseOutcome::Unknown),
            Some(DatabaseOutcome::Committed | DatabaseOutcome::NotCommitted),
        ) => true,
        _ => false,
    }
}

fn validate_entry(entry: &BatchEntry) -> Result<Vec<CredentialRef>, ()> {
    if entry.targets.is_empty() || entry.targets.len() > MAX_TARGETS {
        return Err(());
    }
    let mut refs = Vec::new();
    refs.try_reserve_exact(entry.targets.len())
        .map_err(|_| ())?;
    let mut unique = HashSet::new();
    unique.try_reserve(entry.targets.len()).map_err(|_| ())?;
    for account in &entry.targets {
        let reference = parsed_ref_to_ref(parse_ref_account(account)?);
        if !unique.insert(reference.clone()) {
            return Err(());
        }
        refs.push(reference);
    }
    if refs
        .windows(2)
        .any(|pair| pair[0].account() >= pair[1].account())
    {
        return Err(());
    }
    if let Some(intent) = &entry.reconciliation {
        validate_reconciliation(intent, &refs)?;
    }
    Ok(refs)
}

fn validate_reconciliation(
    intent: &BatchReconciliation,
    outer: &[CredentialRef],
) -> Result<(), ()> {
    if intent.targets.is_empty() || intent.targets.len() > outer.len() {
        return Err(());
    }
    let id = Uuid::parse_str(&intent.operation_id).map_err(|_| ())?;
    if id.to_string() != intent.operation_id {
        return Err(());
    }
    let mut refs = Vec::new();
    refs.try_reserve_exact(intent.targets.len())
        .map_err(|_| ())?;
    let mut unique = HashSet::new();
    unique.try_reserve(intent.targets.len()).map_err(|_| ())?;
    for account in &intent.targets {
        let reference = parsed_ref_to_ref(parse_ref_account(account)?);
        if !unique.insert(reference.clone())
            || !outer.contains(&reference)
            || reference.account() != account
        {
            return Err(());
        }
        refs.push(reference);
    }
    if refs
        .windows(2)
        .any(|pair| pair[0].account() >= pair[1].account())
    {
        return Err(());
    }
    match intent.operation {
        ReconciliationOperation::Replace | ReconciliationOperation::Clear if refs.len() != 1 => {
            return Err(());
        }
        ReconciliationOperation::DeleteCredential => {
            let Some(ParsedRef::Credential(id, _)) =
                refs.first().and_then(|reference| parse_ref(reference).ok())
            else {
                return Err(());
            };
            if refs.iter().any(|reference| {
                !matches!(parse_ref(reference), Ok(ParsedRef::Credential(other, _)) if other == id)
            }) {
                return Err(());
            }
        }
        ReconciliationOperation::DeleteConnection
            if refs.len() != 1
                || !matches!(
                    parse_ref(&refs[0]),
                    Ok(ParsedRef::Connection(_, CredentialPurpose::Password))
                ) =>
        {
            return Err(());
        }
        ReconciliationOperation::DeleteConnection => {}
        _ => {}
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ParsedRef {
    Credential(CredentialId, CredentialPurpose),
    Connection(ConnectionId, CredentialPurpose),
}

fn parse_ref(reference: &CredentialRef) -> Result<ParsedRef, ()> {
    if reference.service() != CredentialRef::SERVICE {
        return Err(());
    }
    parse_ref_account(reference.account())
}

fn parse_ref_account(account: &str) -> Result<ParsedRef, ()> {
    let mut parts = account.split(':');
    let prefix = parts.next().ok_or(())?;
    let raw = parts.next().ok_or(())?.parse::<i64>().map_err(|_| ())?;
    let purpose = match parts.next().ok_or(())? {
        "password" => CredentialPurpose::Password,
        "ssh-key" => CredentialPurpose::SshKey,
        "ssh-passphrase" => CredentialPurpose::SshPassphrase,
        _ => return Err(()),
    };
    if parts.next().is_some() || raw <= 0 {
        return Err(());
    }
    let parsed = match prefix {
        "cred" => ParsedRef::Credential(CredentialId::new(raw), purpose),
        "conn" => ParsedRef::Connection(ConnectionId::new(raw), purpose),
        _ => return Err(()),
    };
    let reference = parsed_ref_to_ref(parsed);
    if reference.account() != account {
        return Err(());
    }
    Ok(parsed)
}

fn parsed_ref_to_ref(reference: ParsedRef) -> CredentialRef {
    match reference {
        ParsedRef::Credential(id, purpose) => CredentialRef::new(id, purpose),
        ParsedRef::Connection(id, purpose) => CredentialRef::for_connection(id, purpose),
    }
}

fn to_ref_id(reference: &CredentialRef) -> Option<SecretRefId> {
    match parse_ref(reference).ok()? {
        ParsedRef::Credential(id, purpose) => Some(SecretRefId::Credential { id, purpose }),
        ParsedRef::Connection(id, purpose) => Some(SecretRefId::Connection { id, purpose }),
    }
}

fn delete_if_present(store: &dyn CredentialStore, target: &CredentialRef) -> bool {
    matches!(
        store.delete(target),
        Ok(()) | Err(CredentialError::NotFound)
    )
}

fn delete_and_verify_absent(store: &dyn CredentialStore, target: &CredentialRef) -> bool {
    delete_if_present(store, target) && matches!(store.get(target), Ok(None))
}

/// Test-only rendezvous used by a parent Linux test to SIGKILL the exact child
/// after a durable import checkpoint. The selector and marker path are read
/// only from the isolated test subprocess; production builds contain no hook.
#[cfg(all(test, target_os = "linux"))]
fn linux_process_death_checkpoint(name: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if !matches!(
        name,
        "prepared" | "stored" | "committed_before_retirement" | "unknown_after_actual_commit"
    ) || name.len() > 64
    {
        return;
    }
    if std::env::var_os("CONMAN_TEST_IMPORT_CRASH_CHECKPOINT").as_deref()
        != Some(std::ffi::OsStr::new(name))
    {
        return;
    }
    let Some(marker) = std::env::var_os("CONMAN_TEST_IMPORT_CRASH_MARKER") else {
        return;
    };
    let marker = std::path::PathBuf::from(marker);
    if marker.file_name() != Some(std::ffi::OsStr::new("child-checkpoint-ready")) {
        return;
    }
    let Some(parent) = marker.parent() else {
        return;
    };
    let temporary = marker.with_extension("tmp");
    let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
    else {
        return;
    };
    if file.write_all(name.as_bytes()).is_err() || file.sync_all().is_err() {
        let _ = std::fs::remove_file(&temporary);
        return;
    }
    drop(file);
    if std::fs::rename(&temporary, &marker).is_err() {
        let _ = std::fs::remove_file(&temporary);
        return;
    }
    if std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .is_err()
    {
        return;
    }
    loop {
        std::thread::park();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use cm_core::{Credential, CredentialKind};
    use cm_storage::{AtomicImportRepository, SqliteRepository};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct TestStore {
        values: Mutex<std::collections::HashMap<String, Vec<u8>>>,
        store_calls: AtomicUsize,
        get_calls: AtomicUsize,
        delete_calls: AtomicUsize,
        store_succeeds_without_writing: AtomicBool,
        fail_store_at: AtomicUsize,
        fail_get_at: AtomicUsize,
        delete_succeeds_without_removing: AtomicBool,
        marker_path: Mutex<Option<PathBuf>>,
        saw_keychain_phase_before_store: AtomicBool,
    }

    impl CredentialStore for TestStore {
        fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
            let call = self.store_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(path) = self.marker_path.lock().unwrap().as_ref() {
                let marker = fs::read_to_string(path).unwrap_or_default();
                if marker.contains(key.account()) && marker.contains("keychain_changed") {
                    self.saw_keychain_phase_before_store
                        .store(true, Ordering::SeqCst);
                }
            }
            if !self.store_succeeds_without_writing.load(Ordering::SeqCst) {
                self.values
                    .lock()
                    .unwrap()
                    .insert(key.account().to_owned(), secret.expose().to_vec());
            }
            if self.fail_store_at.load(Ordering::SeqCst) == call {
                return Err(CredentialError::Backend(
                    "injected store failure".to_owned(),
                ));
            }
            Ok(())
        }

        fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
            let call = self.get_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_get_at.load(Ordering::SeqCst) == call {
                return Err(CredentialError::Backend("injected get failure".to_owned()));
            }
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(key.account())
                .map(|bytes| Secret::new(bytes.clone())))
        }

        fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            if !self.delete_succeeds_without_removing.load(Ordering::SeqCst) {
                self.values.lock().unwrap().remove(key.account());
            }
            Ok(())
        }
    }

    struct TempWorkspace(PathBuf);

    impl TempWorkspace {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("conman-import-journal-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            set_private_mode(&path);
            let app_private = path.join(".conman");
            fs::create_dir_all(&app_private).unwrap();
            set_private_mode(&app_private);
            let private = app_private.join("gateway-private");
            fs::create_dir_all(&private).unwrap();
            set_private_mode(&private);
            Self(path)
        }

        fn private_dir(&self) -> PathBuf {
            self.0.join(".conman").join("gateway-private")
        }

        fn at(path: PathBuf) -> Self {
            Self(path)
        }

        fn prepare(
            &self,
            raw: Arc<TestStore>,
        ) -> super::super::secret_mutations::PreparedCredentialAccess {
            raw.marker_path
                .lock()
                .unwrap()
                .replace(self.private_dir().join(RECOVERY_NAME));
            super::super::secret_mutations::prepare_credential_access_guard(raw, &self.0).unwrap()
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Persisted test-only substitute for a credential store. Its private
    /// directory is created under the isolated workspace and it is reopened
    /// by the parent after the child process is killed.
    struct PersistedTestStore {
        path: PathBuf,
        account: String,
    }

    impl CredentialStore for PersistedTestStore {
        fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
            if key.account() != self.account {
                return Err(CredentialError::Backend("unexpected test reference".into()));
            }
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&self.path)
                .map_err(|_| CredentialError::Backend("test store write failed".into()))?;
            file.write_all(secret.expose())
                .and_then(|()| file.sync_all())
                .map_err(|_| CredentialError::Backend("test store write failed".into()))?;
            fs::File::open(self.path.parent().expect("test store has a parent"))
                .and_then(|directory| directory.sync_all())
                .map_err(|_| CredentialError::Backend("test store write failed".into()))?;
            Ok(())
        }

        fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
            if key.account() != self.account {
                return Ok(None);
            }
            match fs::read(&self.path) {
                Ok(bytes) => Ok(Some(Secret::new(bytes))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(CredentialError::Backend("test store read failed".into())),
            }
        }

        fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
            if key.account() != self.account {
                return Err(CredentialError::NotFound);
            }
            match fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Err(CredentialError::NotFound)
                }
                Err(_) => Err(CredentialError::Backend("test store delete failed".into())),
            }
        }
    }

    struct KillChildOnDrop(Child);

    impl Drop for KillChildOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn persisted_store(
        workspace: &TempWorkspace,
        target: &CredentialRef,
    ) -> Arc<PersistedTestStore> {
        let directory = workspace.0.join("private-test-store");
        fs::create_dir_all(&directory).unwrap();
        set_private_mode(&directory);
        Arc::new(PersistedTestStore {
            path: directory.join("one-test-secret"),
            account: target.account().to_owned(),
        })
    }

    fn kill_at_checkpoint(workspace: &TempWorkspace, checkpoint: &str) {
        use std::os::unix::process::ExitStatusExt as _;

        let marker = workspace.0.join("child-checkpoint-ready");
        let test_module = module_path!();
        let crate_prefix = format!("{}::", env!("CARGO_CRATE_NAME"));
        let test_module = test_module
            .strip_prefix(&crate_prefix)
            .unwrap_or(test_module);
        let test_name = format!("{test_module}::linux_process_death_child");
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env("CONMAN_TEST_IMPORT_CRASH_CHECKPOINT", checkpoint)
            .env("CONMAN_TEST_IMPORT_CRASH_MARKER", &marker)
            .env("CONMAN_TEST_IMPORT_CRASH_WORKSPACE", &workspace.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = KillChildOnDrop(child);
        let process_start_time = child_start_time(child.0.id());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if marker.exists() {
                assert_eq!(fs::read(&marker).unwrap(), checkpoint.as_bytes());
                assert_eq!(child_start_time(child.0.id()), process_start_time);
                assert!(child.0.try_wait().unwrap().is_none());
                child.0.kill().unwrap();
                let status = child.0.wait().unwrap();
                assert_eq!(status.signal(), Some(9), "child must die from SIGKILL");
                return;
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!("checkpoint child exited before rendezvous: {status}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "checkpoint child timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn child_start_time(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let close = stat.rfind(')').unwrap();
        stat[close + 1..]
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap()
    }

    fn begin_test_import_transaction(
        repository: &SqliteRepository,
        id: CredentialId,
    ) -> Box<dyn cm_storage::ImportTransaction + '_> {
        let mut transaction = repository.begin_import().unwrap();
        let inserted = transaction
            .insert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "isolated process-death fixture".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: None,
            })
            .unwrap();
        assert_eq!(inserted, id);
        transaction
    }

    fn commit_test_credential_report_unknown(
        transaction: Box<dyn cm_storage::ImportTransaction + '_>,
    ) -> ImportDatabaseOutcome {
        // The SQLite transaction really commits; only the result observed by
        // the import coordinator is uncertain, as when the caller loses the
        // commit acknowledgement.
        transaction.commit().unwrap();
        ImportDatabaseOutcome::Unknown
    }

    fn install_test_entry(coordinator: &ImportCoordinator, targets: &[CredentialRef]) {
        let mut accounts = targets
            .iter()
            .map(|target| target.account().to_owned())
            .collect::<Vec<_>>();
        accounts.sort();
        let document = BatchDocument {
            version: 1,
            revision: 0,
            entry: Some(BatchEntry {
                operation_id: Uuid::new_v4().to_string(),
                phase: Phase::Prepared,
                database_outcome: None,
                targets: accounts,
                reconciliation: None,
            }),
        };
        coordinator.journal.write(&document).unwrap();
        coordinator
            .registry
            .replace_import_references(targets.iter().cloned().collect());
    }

    #[test]
    fn unresolved_references_carries_the_full_frozen_limit_and_rejects_overflow() {
        assert_eq!(MAX_TARGETS, MAX_WORKSPACE_RECOVERY_REFS);
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let coordinator = access.import_coordinator().unwrap();
        let targets = (1..=MAX_TARGETS / 4)
            .flat_map(|id| {
                let id = id as i64;
                [
                    CredentialRef::new(CredentialId::new(id), CredentialPurpose::Password),
                    CredentialRef::new(CredentialId::new(id), CredentialPurpose::SshKey),
                    CredentialRef::new(CredentialId::new(id), CredentialPurpose::SshPassphrase),
                    CredentialRef::for_connection(
                        ConnectionId::new(id),
                        CredentialPurpose::Password,
                    ),
                ]
            })
            .collect::<Vec<_>>();
        install_test_entry(&coordinator, &targets);

        let references = coordinator
            .journal
            .unresolved_references(&coordinator.registry)
            .unwrap();
        assert_eq!(references.len(), MAX_WORKSPACE_RECOVERY_REFS);
        let expected = targets
            .iter()
            .map(|target| to_ref_id(target).expect("canonical target converts"))
            .collect::<HashSet<_>>();
        assert_eq!(references.iter().copied().collect::<HashSet<_>>(), expected);

        let overflow = (1..=MAX_TARGETS + 1)
            .map(|id| CredentialRef::new(CredentialId::new(id as i64), CredentialPurpose::Password))
            .collect::<Vec<_>>();
        install_test_entry(&coordinator, &overflow);
        assert!(
            coordinator
                .journal
                .unresolved_references(&coordinator.registry)
                .is_err()
        );
    }

    #[test]
    fn unresolved_references_rejects_malformed_journal_and_registry_mismatch() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let coordinator = access.import_coordinator().unwrap();
        assert!(
            coordinator
                .journal
                .unresolved_references(&coordinator.registry)
                .unwrap()
                .is_empty()
        );

        let target = CredentialRef::new(CredentialId::new(91), CredentialPurpose::Password);
        install_test_entry(&coordinator, std::slice::from_ref(&target));
        coordinator
            .registry
            .replace_import_references(HashSet::new());
        assert!(
            coordinator
                .journal
                .unresolved_references(&coordinator.registry)
                .is_err()
        );

        coordinator
            .registry
            .replace_import_references([target.clone()].into_iter().collect());
        let mut malformed = coordinator.journal.read().unwrap();
        malformed.entry.as_mut().unwrap().targets[0] = "cred:091:password".to_owned();
        coordinator.journal.write(&malformed).unwrap();
        assert!(
            coordinator
                .journal
                .unresolved_references(&coordinator.registry)
                .is_err()
        );
    }

    #[test]
    fn batch_journal_producer_and_reader_enforce_the_two_mibibyte_cap() {
        use std::os::unix::fs::OpenOptionsExt as _;

        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let coordinator = access.import_coordinator().unwrap();
        let oversized_document = BatchDocument {
            version: 1,
            revision: 0,
            entry: Some(BatchEntry {
                operation_id: Uuid::new_v4().to_string(),
                phase: Phase::Prepared,
                database_outcome: None,
                targets: vec!["x".repeat(MAX_JOURNAL_BYTES)],
                reconciliation: None,
            }),
        };
        assert!(coordinator.journal.write(&oversized_document).is_err());
        assert!(!workspace.private_dir().join(JOURNAL_NAME).exists());
        assert!(!workspace.private_dir().join(RECOVERY_NAME).exists());

        let path = workspace.private_dir().join(JOURNAL_NAME);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.set_len((MAX_JOURNAL_BYTES + 1) as u64).unwrap();
        file.sync_all().unwrap();
        assert!(
            coordinator
                .journal
                .unresolved_references(&coordinator.registry)
                .is_err()
        );
    }

    #[test]
    fn import_begin_rejects_existing_single_secret_recovery_before_batch_io() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let single_id = CredentialId::new(92);
        let main = access.coordinator().unwrap();
        main.begin_entry(
            single_id,
            super::super::secret_mutations::Operation::Create,
            Uuid::new_v4(),
        )
        .unwrap();
        main.mark_degraded_reference(
            cm_core::application::SecretRefId::Credential {
                id: single_id,
                purpose: cm_core::CredentialPurpose::Password,
            },
            false,
        );

        let main_path = workspace.private_dir().join("pending-secrets.json");
        let main_recovery_path = workspace
            .private_dir()
            .join("pending-secrets.recovery.json");
        let main_before = fs::read(&main_path).unwrap();
        assert!(!main_recovery_path.exists());
        let target = CredentialRef::new(CredentialId::new(93), CredentialPurpose::Password);
        let mut import = access.import_coordinator().unwrap();

        assert_eq!(
            import.begin(std::slice::from_ref(&target)),
            Err(ImportSecretStageError::JournalUnavailable)
        );
        assert_eq!(fs::read(&main_path).unwrap(), main_before);
        assert!(!main_recovery_path.exists());
        for name in [TEMP_NAME, RECOVERY_TEMP_NAME] {
            assert!(
                !workspace.private_dir().join(name).exists(),
                "batch journal artifact {name} must not be created"
            );
        }
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(raw.get_calls.load(Ordering::SeqCst), 0);
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 0);
        assert!(
            access
                .guarded_store()
                .get(&CredentialRef::new(single_id, CredentialPurpose::Password))
                .is_err()
        );
    }

    #[test]
    fn linux_process_death_child() {
        let Some(checkpoint) = std::env::var_os("CONMAN_TEST_IMPORT_CRASH_CHECKPOINT") else {
            return;
        };
        let checkpoint = checkpoint.to_string_lossy();
        let workspace_path = std::env::var_os("CONMAN_TEST_IMPORT_CRASH_WORKSPACE")
            .expect("parent supplies an isolated workspace path");
        let workspace = TempWorkspace::at(PathBuf::from(workspace_path));
        let target_id = CredentialId::new(1);
        let target = CredentialRef::new(target_id, CredentialPurpose::Password);
        let raw = persisted_store(&workspace, &target);
        let raw_store: Arc<dyn CredentialStore> = raw;
        let access = super::super::secret_mutations::prepare_credential_access_guard(
            raw_store,
            &workspace.0,
        )
        .unwrap();
        let repository = SqliteRepository::open(workspace.0.join("workspace.sqlite")).unwrap();
        let transaction = begin_test_import_transaction(&repository, target_id);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&target));

        match checkpoint.as_ref() {
            "prepared" => linux_process_death_checkpoint("prepared"),
            "stored" => {
                coordinator
                    .store(
                        target.clone(),
                        Secret::new(b"synthetic test-only secret".to_vec()),
                    )
                    .unwrap();
            }
            "committed_before_retirement" | "unknown_after_actual_commit" => {
                coordinator
                    .store(
                        target.clone(),
                        Secret::new(b"synthetic test-only secret".to_vec()),
                    )
                    .unwrap();
                let outcome = if checkpoint == "unknown_after_actual_commit" {
                    commit_test_credential_report_unknown(transaction)
                } else {
                    transaction.commit().unwrap();
                    ImportDatabaseOutcome::Committed
                };
                let _ = coordinator.resolve_database_outcome(outcome);
            }
            _ => panic!("unexpected test checkpoint selector"),
        }
        panic!("selected process-death checkpoint did not rendezvous");
    }

    #[test]
    fn linux_sigkill_reopen_preserves_exact_import_guard_and_sqlite_state() {
        for (checkpoint, has_secret, has_database_row) in [
            ("prepared", false, false),
            ("stored", true, false),
            ("committed_before_retirement", true, true),
            ("unknown_after_actual_commit", true, true),
        ] {
            let workspace = TempWorkspace::new();
            let target_id = CredentialId::new(1);
            let target = CredentialRef::new(target_id, CredentialPurpose::Password);
            kill_at_checkpoint(&workspace, checkpoint);

            let raw = persisted_store(&workspace, &target);
            let raw_store: Arc<dyn CredentialStore> = raw.clone();
            let access = super::super::secret_mutations::prepare_credential_access_guard(
                raw_store,
                &workspace.0,
            )
            .unwrap();
            let repository = SqliteRepository::open(workspace.0.join("workspace.sqlite")).unwrap();
            access.recover_import_batch(&repository).unwrap();

            assert!(
                access.guarded_store().get(&target).is_err(),
                "the exact reference remains guarded after {checkpoint}"
            );
            let sibling = CredentialRef::new(CredentialId::new(2), CredentialPurpose::Password);
            assert!(
                access.guarded_store().get(&sibling).unwrap().is_none(),
                "an unrelated reference remains available after {checkpoint}"
            );
            assert_eq!(
                raw.get(&target).unwrap().is_some(),
                has_secret,
                "persisted test-store state after {checkpoint}"
            );
            assert_eq!(
                repository.get_credential(target_id).unwrap().is_some(),
                has_database_row,
                "reopened SQLite state after {checkpoint}"
            );
        }
    }

    fn set_private_mode(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn document_merge_accepts_only_durable_exact_intent_retirement() {
        let first = CredentialRef::new(CredentialId::new(795), CredentialPurpose::SshKey);
        let second = CredentialRef::new(CredentialId::new(795), CredentialPurpose::SshPassphrase);
        let previous = BatchEntry {
            operation_id: Uuid::new_v4().to_string(),
            phase: Phase::KeychainChanged,
            database_outcome: Some(DatabaseOutcome::Unknown),
            targets: vec![first.account().to_owned(), second.account().to_owned()],
            reconciliation: Some(BatchReconciliation {
                operation_id: Uuid::new_v4().to_string(),
                operation: ReconciliationOperation::Clear,
                phase: Phase::KeychainChanged,
                database_outcome: Some(DatabaseOutcome::Committed),
                targets: vec![first.account().to_owned()],
            }),
        };
        let mut retired = previous.clone();
        retired.targets = vec![second.account().to_owned()];
        retired.reconciliation = None;
        assert!(validate_entry_transition(&previous, &retired).is_ok());

        let mut forged = previous.clone();
        forged.reconciliation.as_mut().unwrap().database_outcome = Some(DatabaseOutcome::Unknown);
        assert!(validate_entry_transition(&forged, &retired).is_err());

        let mut wrong_set = retired.clone();
        wrong_set.targets = vec![first.account().to_owned()];
        assert!(validate_entry_transition(&previous, &wrong_set).is_err());
    }

    fn insert_credential(repository: &SqliteRepository, name: &str) -> CredentialId {
        repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: name.to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: None,
            })
            .unwrap()
    }

    fn begin_batch(
        access: &super::super::secret_mutations::PreparedCredentialAccess,
        targets: &[CredentialRef],
    ) -> ImportCoordinator {
        let mut coordinator = access.import_coordinator().unwrap();
        coordinator.begin(targets).unwrap();
        coordinator
    }

    fn leave_batch_unresolved(
        access: &super::super::secret_mutations::PreparedCredentialAccess,
        targets: &[CredentialRef],
    ) {
        let mut coordinator = begin_batch(access, targets);
        for target in targets {
            coordinator
                .store(target.clone(), Secret::new(b"staged".to_vec()))
                .unwrap();
        }
        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::Unknown),
            ImportSecretResolution::NeedsReconcile(_)
        ));
    }

    #[test]
    fn begin_rejects_preexisting_secret_without_journaling_or_mutating_it() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let target = CredentialRef::new(CredentialId::new(796), CredentialPurpose::SshKey);
        raw.store(&target, &Secret::new(b"existing".to_vec()))
            .unwrap();
        let store_calls = raw.store_calls.load(Ordering::SeqCst);
        let access = workspace.prepare(Arc::clone(&raw));
        let mut coordinator = access.import_coordinator().unwrap();

        assert_eq!(
            coordinator.begin(std::slice::from_ref(&target)),
            Err(ImportSecretStageError::StoreFailed)
        );
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"existing"
        );
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), store_calls);
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 0);
        assert!(coordinator.journal.read().unwrap().entry.is_none());
        for name in [JOURNAL_NAME, RECOVERY_NAME, TEMP_NAME, RECOVERY_TEMP_NAME] {
            assert!(!workspace.private_dir().join(name).exists());
        }
        assert_eq!(
            access
                .guarded_store()
                .get(&target)
                .unwrap()
                .unwrap()
                .expose(),
            b"existing"
        );
    }

    #[test]
    fn begin_fails_closed_when_existing_secret_lookup_fails() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let target = CredentialRef::new(CredentialId::new(797), CredentialPurpose::SshKey);
        raw.fail_get_at.store(1, Ordering::SeqCst);
        let access = workspace.prepare(Arc::clone(&raw));
        let mut coordinator = access.import_coordinator().unwrap();

        assert_eq!(
            coordinator.begin(std::slice::from_ref(&target)),
            Err(ImportSecretStageError::StoreFailed)
        );
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 0);
        assert!(coordinator.journal.read().unwrap().entry.is_none());
        for name in [JOURNAL_NAME, RECOVERY_NAME, TEMP_NAME, RECOVERY_TEMP_NAME] {
            assert!(!workspace.private_dir().join(name).exists());
        }
    }

    #[test]
    fn committed_replace_retires_only_its_exact_reference_after_verified_store() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let target = CredentialRef::new(CredentialId::new(790), CredentialPurpose::SshKey);
        let sibling = CredentialRef::new(CredentialId::new(790), CredentialPurpose::SshPassphrase);
        leave_batch_unresolved(&access, &[target.clone(), sibling.clone()]);

        let mut coordinator = access.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                std::slice::from_ref(&target),
                ReconciliationOperation::Replace,
            )
            .unwrap();
        coordinator
            .store_reconciled(&target, Secret::new(b"replacement".to_vec()))
            .unwrap();
        assert!(matches!(
            coordinator.resolve_reconciliation(ImportDatabaseOutcome::Committed),
            ReconciliationResolution::Committed
        ));
        assert!(access.guarded_store().get(&sibling).is_err());
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"replacement"
        );
    }

    #[test]
    fn credential_delete_reconciles_both_ssh_purposes_as_one_exact_set() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let id = CredentialId::new(791);
        let key = CredentialRef::new(id, CredentialPurpose::SshKey);
        let passphrase = CredentialRef::new(id, CredentialPurpose::SshPassphrase);
        leave_batch_unresolved(&access, &[key.clone(), passphrase.clone()]);

        let mut coordinator = access.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                &[passphrase.clone(), key.clone()],
                ReconciliationOperation::DeleteCredential,
            )
            .unwrap();
        coordinator.delete_reconciled().unwrap();
        assert!(matches!(
            coordinator.resolve_reconciliation(ImportDatabaseOutcome::Committed),
            ReconciliationResolution::Committed
        ));
        assert!(raw.values.lock().unwrap().is_empty());
        assert!(access.guarded_store().get(&key).is_ok());
        assert!(access.guarded_store().get(&passphrase).is_ok());
    }

    #[test]
    fn not_committed_reconciliation_restores_prior_value_and_keeps_batch_guard() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let target = CredentialRef::new(CredentialId::new(792), CredentialPurpose::Password);
        let access = workspace.prepare(Arc::clone(&raw));
        leave_batch_unresolved(&access, std::slice::from_ref(&target));
        raw.store(&target, &Secret::new(b"prior".to_vec())).unwrap();

        let mut coordinator = access.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                std::slice::from_ref(&target),
                ReconciliationOperation::Replace,
            )
            .unwrap();
        coordinator
            .store_reconciled(&target, Secret::new(b"replacement".to_vec()))
            .unwrap();
        assert!(matches!(
            coordinator.resolve_reconciliation(ImportDatabaseOutcome::NotCommitted),
            ReconciliationResolution::RolledBack
        ));
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"prior"
        );
        assert!(access.guarded_store().get(&target).is_err());
    }

    #[test]
    fn restarted_reconciliation_unknown_keeps_intent_and_every_reference_guarded() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let target = CredentialRef::new(CredentialId::new(793), CredentialPurpose::SshKey);
        let sibling = CredentialRef::new(CredentialId::new(793), CredentialPurpose::SshPassphrase);
        let access = workspace.prepare(Arc::clone(&raw));
        leave_batch_unresolved(&access, &[target.clone(), sibling.clone()]);
        let mut coordinator = access.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                std::slice::from_ref(&target),
                ReconciliationOperation::Clear,
            )
            .unwrap();
        coordinator.delete_reconciled().unwrap();
        drop(coordinator);

        let recovered = workspace.prepare(Arc::clone(&raw));
        assert!(
            recovered
                .recover_import_batch(&SqliteRepository::open_in_memory().unwrap())
                .is_ok()
        );
        let mut coordinator = recovered.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                std::slice::from_ref(&target),
                ReconciliationOperation::Clear,
            )
            .unwrap();
        assert!(matches!(
            coordinator.resolve_reconciliation(ImportDatabaseOutcome::Unknown),
            ReconciliationResolution::Unresolved
        ));
        assert!(recovered.guarded_store().get(&target).is_err());
        assert!(recovered.guarded_store().get(&sibling).is_err());
        assert!(
            coordinator
                .journal
                .read()
                .unwrap()
                .entry
                .unwrap()
                .reconciliation
                .is_some()
        );
    }

    #[test]
    fn failed_retirement_write_keeps_exact_target_guarded() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let target = CredentialRef::new(CredentialId::new(794), CredentialPurpose::Password);
        leave_batch_unresolved(&access, std::slice::from_ref(&target));
        let mut coordinator = access.import_coordinator().unwrap();
        coordinator
            .begin_reconciliation(
                std::slice::from_ref(&target),
                ReconciliationOperation::Clear,
            )
            .unwrap();
        coordinator.delete_reconciled().unwrap();
        let retirement_marker_write = coordinator.journal.write_count.load(Ordering::SeqCst) + 3;
        coordinator
            .journal
            .inject_failure(retirement_marker_write, 1);

        assert!(matches!(
            coordinator.resolve_reconciliation(ImportDatabaseOutcome::Committed),
            ReconciliationResolution::Unresolved
        ));
        assert!(access.guarded_store().get(&target).is_err());
        assert!(coordinator.journal.read().unwrap().entry.is_some());
    }

    #[test]
    fn batch_journal_records_keychain_phase_before_first_secret_write() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let key = CredentialRef::new(CredentialId::new(701), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));

        coordinator
            .store(key.clone(), Secret::new(b"secret".to_vec()))
            .unwrap();

        assert!(raw.saw_keychain_phase_before_store.load(Ordering::SeqCst));
        let marker = fs::read_to_string(workspace.private_dir().join(RECOVERY_NAME)).unwrap();
        assert!(marker.contains("keychain_changed"));
        assert!(marker.contains(key.account()));
    }

    #[test]
    fn confirmed_rollback_compensates_every_target_after_partial_store_failure() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        raw.fail_store_at.store(2, Ordering::SeqCst);
        let access = workspace.prepare(Arc::clone(&raw));
        let first = CredentialRef::new(CredentialId::new(711), CredentialPurpose::Password);
        let second =
            CredentialRef::for_connection(ConnectionId::new(712), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, &[first.clone(), second.clone()]);
        coordinator
            .store(first.clone(), Secret::new(b"first".to_vec()))
            .unwrap();
        assert!(matches!(
            coordinator.store(second.clone(), Secret::new(b"second".to_vec())),
            Err(ImportSecretStageError::StoreFailed)
        ));

        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::Clean
        ));
        assert!(raw.values.lock().unwrap().is_empty());
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 2);
        assert!(
            access
                .import_journal
                .as_ref()
                .unwrap()
                .read()
                .unwrap()
                .entry
                .is_none()
        );
    }

    #[test]
    fn rollback_keeps_guard_when_delete_reports_success_but_secret_remains() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let target = CredentialRef::new(CredentialId::new(798), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&target));
        coordinator
            .store(target.clone(), Secret::new(b"retained secret".to_vec()))
            .unwrap();
        raw.delete_succeeds_without_removing
            .store(true, Ordering::SeqCst);

        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::NeedsReconcile(_)
        ));
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"retained secret"
        );
        assert!(access.guarded_store().get(&target).is_err());
        assert!(
            access
                .import_journal
                .as_ref()
                .unwrap()
                .read()
                .unwrap()
                .entry
                .is_some()
        );
    }

    #[test]
    fn successful_store_without_exact_value_is_rejected_and_retained_secret_stays_guarded() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let target = CredentialRef::new(CredentialId::new(800), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&target));
        // Model an adapter that reports success without writing while an
        // out-of-band value appears after begin() checked initial absence.
        raw.values
            .lock()
            .unwrap()
            .insert(target.account().to_owned(), b"unexpected".to_vec());
        raw.store_succeeds_without_writing
            .store(true, Ordering::SeqCst);

        assert_eq!(
            coordinator.store(target.clone(), Secret::new(b"requested".to_vec())),
            Err(ImportSecretStageError::StoreFailed)
        );
        raw.delete_succeeds_without_removing
            .store(true, Ordering::SeqCst);
        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::NeedsReconcile(_)
        ));
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"unexpected"
        );
        assert!(access.guarded_store().get(&target).is_err());
    }

    #[test]
    fn staged_target_rollback_keeps_guard_when_delete_reports_success_but_secret_remains() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let target = CredentialRef::new(CredentialId::new(799), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&target));
        coordinator
            .store(target.clone(), Secret::new(b"retained secret".to_vec()))
            .unwrap();
        raw.delete_succeeds_without_removing
            .store(true, Ordering::SeqCst);
        // Force active_targets() into its staged-target recovery branch.
        fs::write(
            workspace.private_dir().join(JOURNAL_NAME),
            b"invalid journal",
        )
        .unwrap();

        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::NeedsReconcile(_)
        ));
        assert_eq!(
            raw.values.lock().unwrap().get(target.account()).unwrap(),
            b"retained secret"
        );
        assert!(access.guarded_store().get(&target).is_err());
    }

    #[test]
    fn committed_metadata_recovery_retains_the_batch_guard_for_explicit_reconciliation() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = insert_credential(&repository, "committed");
        let key = CredentialRef::new(id, CredentialPurpose::Password);
        {
            let access = workspace.prepare(Arc::clone(&raw));
            let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
            coordinator
                .store(key.clone(), Secret::new(b"committed secret".to_vec()))
                .unwrap();
        }

        let recovered = workspace.prepare(Arc::clone(&raw));
        recovered.recover_import_batch(&repository).unwrap();
        assert_eq!(
            raw.values
                .lock()
                .unwrap()
                .get(key.account())
                .unwrap()
                .as_slice(),
            b"committed secret"
        );
        assert!(matches!(
            recovered.guarded_store().get(&key),
            Err(CredentialError::Degraded)
        ));
        assert!(
            recovered
                .import_journal
                .as_ref()
                .unwrap()
                .read()
                .unwrap()
                .entry
                .is_some()
        );
    }

    #[test]
    fn unknown_outcome_recovery_with_no_metadata_retains_secret_and_guard() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let repository = SqliteRepository::open_in_memory().unwrap();
        let key = CredentialRef::new(CredentialId::new(721), CredentialPurpose::Password);
        {
            let access = workspace.prepare(Arc::clone(&raw));
            let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
            coordinator
                .store(key.clone(), Secret::new(b"uncertain".to_vec()))
                .unwrap();
            assert!(matches!(
                coordinator.resolve_database_outcome(ImportDatabaseOutcome::Unknown),
                ImportSecretResolution::NeedsReconcile(ImportDegraded {
                    database_outcome: ImportDatabaseOutcome::Unknown,
                    ..
                })
            ));
        }

        let recovered = workspace.prepare(Arc::clone(&raw));
        recovered.recover_import_batch(&repository).unwrap();
        assert!(raw.values.lock().unwrap().contains_key(key.account()));
        assert!(matches!(
            recovered.guarded_store().get(&key),
            Err(CredentialError::Degraded)
        ));
        assert!(
            recovered
                .import_journal
                .as_ref()
                .unwrap()
                .read()
                .unwrap()
                .entry
                .is_some()
        );
    }

    #[test]
    fn mixed_metadata_recovery_fails_closed_for_every_batch_reference() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let repository = SqliteRepository::open_in_memory().unwrap();
        let present_id = insert_credential(&repository, "partial");
        let absent_id = CredentialId::new(present_id.get() + 1);
        let present = CredentialRef::new(present_id, CredentialPurpose::Password);
        let absent = CredentialRef::new(absent_id, CredentialPurpose::Password);
        {
            let access = workspace.prepare(Arc::clone(&raw));
            let mut coordinator = begin_batch(&access, &[present.clone(), absent.clone()]);
            coordinator
                .store(present.clone(), Secret::new(b"partial".to_vec()))
                .unwrap();
        }

        let recovered = workspace.prepare(Arc::clone(&raw));
        assert!(recovered.recover_import_batch(&repository).is_err());
        for key in [&present, &absent] {
            assert!(matches!(
                recovered.guarded_store().get(key),
                Err(CredentialError::Degraded)
            ));
        }
        assert!(raw.values.lock().unwrap().contains_key(present.account()));
    }

    #[test]
    fn exact_guard_and_single_or_second_batch_conflicts_are_enforced() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let key = CredentialRef::new(CredentialId::new(731), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
        let guarded = access.guarded_store();
        let get_calls_before_guarded_attempts = raw.get_calls.load(Ordering::SeqCst);
        assert!(matches!(guarded.get(&key), Err(CredentialError::Degraded)));
        assert!(matches!(
            guarded.store(&key, &Secret::new(vec![1])),
            Err(CredentialError::Degraded)
        ));
        assert!(matches!(
            guarded.delete(&key),
            Err(CredentialError::Degraded)
        ));
        assert_eq!(
            raw.get_calls.load(Ordering::SeqCst),
            get_calls_before_guarded_attempts
        );
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 0);

        let other_purpose = CredentialRef::new(CredentialId::new(731), CredentialPurpose::SshKey);
        assert!(guarded.get(&other_purpose).unwrap().is_none());
        assert_eq!(
            raw.get_calls.load(Ordering::SeqCst),
            get_calls_before_guarded_attempts + 1
        );

        let mut second = access.import_coordinator().unwrap();
        assert!(second.begin(std::slice::from_ref(&key)).is_err());
        let single = access.coordinator().unwrap();
        assert!(
            single
                .begin_entry(
                    CredentialId::new(731),
                    super::super::secret_mutations::Operation::Create,
                    Uuid::new_v4()
                )
                .is_err()
        );
        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::Clean
        ));
    }

    #[test]
    fn rejected_import_cannot_resolve_or_retire_an_existing_batch() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let existing = CredentialRef::new(CredentialId::new(801), CredentialPurpose::Password);
        let attempted = CredentialRef::new(CredentialId::new(802), CredentialPurpose::Password);
        leave_batch_unresolved(&access, std::slice::from_ref(&existing));
        let main_path = workspace.private_dir().join(JOURNAL_NAME);
        let recovery_path = workspace.private_dir().join(RECOVERY_NAME);
        let main_before = fs::read(&main_path).unwrap();
        let recovery_before = fs::read(&recovery_path).unwrap();
        let store_calls_before = raw.store_calls.load(Ordering::SeqCst);
        let delete_calls_before = raw.delete_calls.load(Ordering::SeqCst);

        let mut rejected = access.import_coordinator().unwrap();
        assert!(rejected.begin(std::slice::from_ref(&attempted)).is_err());
        assert!(matches!(
            rejected.store(
                existing.clone(),
                Secret::new(b"must not overwrite".to_vec())
            ),
            Err(ImportSecretStageError::JournalUnavailable)
        ));
        assert!(matches!(
            rejected.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted),
            ImportSecretResolution::Clean
        ));

        assert_eq!(fs::read(&main_path).unwrap(), main_before);
        assert_eq!(fs::read(&recovery_path).unwrap(), recovery_before);
        assert_eq!(
            raw.values.lock().unwrap().get(existing.account()).unwrap(),
            b"staged"
        );
        assert!(access.guarded_store().get(&existing).is_err());
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), store_calls_before);
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), delete_calls_before);
        assert!(!raw.values.lock().unwrap().contains_key(attempted.account()));
    }

    #[test]
    fn foreign_journal_identity_mismatch_preserves_both_guards_and_does_not_delete() {
        for same_uuid in [false, true] {
            let workspace = TempWorkspace::new();
            let raw = Arc::new(TestStore::default());
            let access = workspace.prepare(Arc::clone(&raw));
            let owned = CredentialRef::new(CredentialId::new(803), CredentialPurpose::Password);
            let foreign = CredentialRef::new(CredentialId::new(804), CredentialPurpose::Password);
            let mut coordinator = begin_batch(&access, std::slice::from_ref(&owned));
            coordinator
                .store(owned.clone(), Secret::new(b"owned secret".to_vec()))
                .unwrap();
            raw.store(&foreign, &Secret::new(b"foreign secret".to_vec()))
                .unwrap();

            let mut foreign_document =
                parse_document(&fs::read(workspace.private_dir().join(JOURNAL_NAME)).unwrap())
                    .unwrap();
            let entry = foreign_document.entry.as_mut().unwrap();
            let owned_uuid = entry.operation_id.clone();
            entry.operation_id = if same_uuid {
                owned_uuid
            } else {
                Uuid::new_v4().to_string()
            };
            entry.targets = vec![foreign.account().to_owned()];
            entry.database_outcome = None;
            entry.reconciliation = None;
            coordinator.journal.write(&foreign_document).unwrap();
            let main_path = workspace.private_dir().join(JOURNAL_NAME);
            let recovery_path = workspace.private_dir().join(RECOVERY_NAME);
            let main_before = fs::read(&main_path).unwrap();
            let recovery_before = fs::read(&recovery_path).unwrap();
            let store_calls_before = raw.store_calls.load(Ordering::SeqCst);
            let delete_calls_before = raw.delete_calls.load(Ordering::SeqCst);

            let ImportSecretResolution::NeedsReconcile(report) =
                coordinator.resolve_database_outcome(ImportDatabaseOutcome::NotCommitted)
            else {
                panic!("UUID/target mismatch must remain unresolved");
            };
            assert_eq!(report.database_outcome, ImportDatabaseOutcome::Unknown);
            assert_eq!(report.affected.as_ref(), &[to_ref_id(&owned).unwrap()]);
            assert_eq!(fs::read(&main_path).unwrap(), main_before);
            assert_eq!(fs::read(&recovery_path).unwrap(), recovery_before);
            assert_eq!(
                raw.values.lock().unwrap().get(owned.account()).unwrap(),
                b"owned secret"
            );
            assert_eq!(
                raw.values.lock().unwrap().get(foreign.account()).unwrap(),
                b"foreign secret"
            );
            let guarded = access.guarded_store();
            assert!(guarded.get(&owned).is_err());
            assert!(guarded.get(&foreign).is_err());
            assert_eq!(raw.store_calls.load(Ordering::SeqCst), store_calls_before);
            assert_eq!(raw.delete_calls.load(Ordering::SeqCst), delete_calls_before);
        }
    }

    #[test]
    fn conflicting_batch_journal_identity_fails_closed() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let key = CredentialRef::new(CredentialId::new(732), CredentialPurpose::Password);
        let coordinator = begin_batch(&access, std::slice::from_ref(&key));
        drop(coordinator);
        drop(access);

        let recovery_path = workspace.private_dir().join(RECOVERY_NAME);
        let mut recovery = parse_document(&fs::read(&recovery_path).unwrap()).unwrap();
        recovery.entry.as_mut().unwrap().targets[0] = "cred:733:password".to_owned();
        fs::write(&recovery_path, serde_json::to_vec(&recovery).unwrap()).unwrap();

        assert!(
            super::super::secret_mutations::prepare_credential_access_guard(raw, &workspace.0)
                .is_err()
        );
    }

    #[test]
    fn interrupted_marker_and_main_replacements_recover_and_retain_refs_at_each_write_stage() {
        for write_number in [3, 4] {
            for stage in 1..=4 {
                let workspace = TempWorkspace::new();
                let raw = Arc::new(TestStore::default());
                let access = workspace.prepare(Arc::clone(&raw));
                let key = CredentialRef::new(
                    CredentialId::new(740 + i64::from(write_number) * 10 + i64::from(stage)),
                    CredentialPurpose::Password,
                );
                let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
                coordinator.journal.inject_failure(write_number, stage);
                assert!(matches!(
                    coordinator.store(key.clone(), Secret::new(b"never staged".to_vec())),
                    Err(ImportSecretStageError::JournalUnavailable)
                ));
                assert_eq!(raw.store_calls.load(Ordering::SeqCst), 0);
                drop(coordinator);
                drop(access);

                let recovered = workspace.prepare(Arc::clone(&raw));
                let empty_repository = SqliteRepository::open_in_memory().unwrap();
                recovered.recover_import_batch(&empty_repository).unwrap();
                assert!(raw.values.lock().unwrap().is_empty());
                assert!(
                    recovered
                        .import_journal
                        .as_ref()
                        .unwrap()
                        .read()
                        .unwrap()
                        .entry
                        .is_some()
                );
                assert!(matches!(
                    recovered.guarded_store().get(&key),
                    Err(CredentialError::Degraded)
                ));
            }
        }
    }

    #[test]
    fn failed_outcome_marker_write_retains_guard_and_durable_batch_record() {
        let workspace = TempWorkspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.prepare(Arc::clone(&raw));
        let key = CredentialRef::new(CredentialId::new(751), CredentialPurpose::Password);
        let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
        coordinator
            .store(key.clone(), Secret::new(b"committed".to_vec()))
            .unwrap();
        coordinator.journal.inject_failure(5, 1);

        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::Committed),
            ImportSecretResolution::NeedsReconcile(ImportDegraded {
                database_outcome: ImportDatabaseOutcome::Committed,
                ..
            })
        ));
        assert!(matches!(
            access.guarded_store().get(&key),
            Err(CredentialError::Degraded)
        ));
        assert!(coordinator.journal.read().unwrap().entry.is_some());
    }

    #[test]
    fn failed_clear_replacements_retain_guard_and_recovery_evidence() {
        for write_number in [7, 8] {
            for stage in 1..=4 {
                let workspace = TempWorkspace::new();
                let raw = Arc::new(TestStore::default());
                let access = workspace.prepare(Arc::clone(&raw));
                let key = CredentialRef::new(
                    CredentialId::new(770 + i64::from(write_number) + i64::from(stage)),
                    CredentialPurpose::Password,
                );
                let mut coordinator = begin_batch(&access, std::slice::from_ref(&key));
                coordinator
                    .store(key.clone(), Secret::new(b"committed".to_vec()))
                    .unwrap();
                coordinator.journal.inject_failure(write_number, stage);

                assert!(matches!(
                    coordinator.resolve_database_outcome(ImportDatabaseOutcome::Committed),
                    ImportSecretResolution::NeedsReconcile(ImportDegraded {
                        database_outcome: ImportDatabaseOutcome::Committed,
                        ..
                    })
                ));
                assert!(matches!(
                    access.guarded_store().get(&key),
                    Err(CredentialError::Degraded)
                ));
                assert!(coordinator.journal.read().unwrap().entry.is_some());
            }
        }
    }
}
