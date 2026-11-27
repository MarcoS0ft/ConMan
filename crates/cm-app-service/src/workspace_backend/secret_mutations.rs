//! Password secret mutation durability and access guard.
//!
//! The journal deliberately contains only recovery metadata. Secret bytes are
//! owned by `cm_core::Secret` and never cross this module's error boundary.

#[cfg(any(test, not(target_os = "linux")))]
use std::fs;
#[cfg(all(test, target_os = "linux"))]
use std::path::PathBuf;
#[cfg(all(test, target_os = "linux"))]
use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};
use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
};

use cm_core::{
    ConnectionId, ConnectionRepository, CredentialError, CredentialId, CredentialPurpose,
    CredentialRef, CredentialStore, Secret, SecretRefId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const JOURNAL_NAME: &str = "pending-secrets.json";
const TEMP_NAME: &str = "pending-secrets.json.tmp";
const RECOVERY_NAME: &str = "pending-secrets.recovery.json";
const RECOVERY_TEMP_NAME: &str = "pending-secrets.recovery.json.tmp";
const MAX_JOURNAL_BYTES: usize = 4096;
pub(crate) const MAX_SECRET_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMutationCapability {
    Available,
    Unavailable,
}

#[derive(Debug)]
pub struct CredentialAccessInitError {
    message: &'static str,
}

impl std::fmt::Display for CredentialAccessInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for CredentialAccessInitError {}

impl CredentialAccessInitError {
    pub(super) fn invalid_journal() -> Self {
        Self {
            message: "pending credential recovery record is invalid or inaccessible",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
    Create,
    Replace,
    Clear,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    KeychainChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalEntry {
    operation_id: String,
    target: String,
    operation: Operation,
    phase: Phase,
    metadata_committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalDocument {
    version: u8,
    pub(super) entry: Option<JournalEntry>,
}

impl JournalDocument {
    fn empty() -> Self {
        Self {
            version: 1,
            entry: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DegradedReference {
    reference: SecretRefId,
    metadata_committed: bool,
}

#[derive(Default)]
pub(super) struct DegradedRegistry {
    reference: Mutex<Option<DegradedReference>>,
    import_references: Mutex<HashSet<CredentialRef>>,
    admission: Mutex<()>,
}

impl DegradedRegistry {
    fn check(&self, key: &CredentialRef) -> Result<(), CredentialError> {
        let slot = self
            .reference
            .lock()
            .map_err(|_| CredentialError::Degraded)?;
        if slot.is_some_and(|degraded| key == &credential_ref_for(degraded.reference))
            || self
                .import_references
                .lock()
                .map_err(|_| CredentialError::Degraded)?
                .contains(key)
        {
            Err(CredentialError::Degraded)
        } else {
            Ok(())
        }
    }

    pub(super) fn replace_import_references(&self, references: HashSet<CredentialRef>) {
        *self
            .import_references
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = references;
    }

    pub(super) fn import_references(&self) -> HashSet<CredentialRef> {
        self.import_references
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn has_exact_import_references(
        &self,
        references: &[CredentialRef],
    ) -> Result<bool, ()> {
        let registered = self.import_references.lock().map_err(|_| ())?;
        Ok(registered.len() == references.len()
            && references
                .iter()
                .all(|reference| registered.contains(reference)))
    }

    pub(super) fn lock_admission(&self) -> std::sync::MutexGuard<'_, ()> {
        self.admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, value: Option<DegradedReference>) {
        *self
            .reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
    }

    fn get(&self) -> Option<DegradedReference> {
        *self
            .reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn try_get(&self) -> Result<Option<DegradedReference>, ()> {
        self.reference.lock().map(|value| *value).map_err(|_| ())
    }

    pub(super) fn has_main_recovery_reference(&self) -> Result<bool, ()> {
        self.reference
            .lock()
            .map(|value| value.is_some())
            .map_err(|_| ())
    }
}

/// Credential access state prepared after exclusive workspace ownership.
/// Only this owner has the raw credential adapter used by reconciliation.
pub struct PreparedCredentialAccess {
    raw_store: Arc<dyn CredentialStore>,
    guarded_store: Arc<dyn CredentialStore>,
    registry: Arc<DegradedRegistry>,
    journal: Option<Journal>,
    pub(super) import_journal: Option<super::import_mutations::ImportJournal>,
    capability: SecretMutationCapability,
}

impl std::fmt::Debug for PreparedCredentialAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCredentialAccess")
            .field("capability", &self.capability)
            .field("degraded", &self.registry.get().is_some())
            .finish_non_exhaustive()
    }
}

impl PreparedCredentialAccess {
    pub fn guarded_store(&self) -> Arc<dyn CredentialStore> {
        Arc::clone(&self.guarded_store)
    }

    pub fn secret_mutation_capability(&self) -> SecretMutationCapability {
        self.capability
    }

    #[cfg(test)]
    pub(crate) fn unavailable_for_test(raw_store: Arc<dyn CredentialStore>) -> Self {
        let registry = Arc::new(DegradedRegistry::default());
        let guarded_store: Arc<dyn CredentialStore> = Arc::new(GuardCredentialStore {
            inner: Arc::clone(&raw_store),
            registry: Arc::clone(&registry),
        });
        Self {
            raw_store,
            guarded_store,
            registry,
            journal: None,
            import_journal: None,
            capability: SecretMutationCapability::Unavailable,
        }
    }

    pub(crate) fn coordinator(&self) -> Option<SecretCoordinator> {
        self.journal.as_ref().map(|journal| SecretCoordinator {
            raw_store: Arc::clone(&self.raw_store),
            journal: journal.clone(),
            registry: Arc::clone(&self.registry),
        })
    }

    pub(crate) fn import_coordinator(&self) -> Option<super::import_mutations::ImportCoordinator> {
        self.import_journal.as_ref().map(|journal| {
            super::import_mutations::ImportCoordinator::new(
                Arc::clone(&self.raw_store),
                journal.clone(),
                Arc::clone(&self.registry),
            )
        })
    }

    pub(crate) fn recover_import_batch(
        &self,
        repository: &dyn ConnectionRepository,
    ) -> Result<(), CredentialAccessInitError> {
        if let Some(journal) = &self.import_journal {
            journal.recover(repository, &self.registry)?;
        }
        Ok(())
    }

    /// Returns the complete, typed set of references whose secret state still
    /// requires explicit owner reconciliation. This is called on the
    /// serialized workspace owner before each authoritative snapshot.
    pub(crate) fn unresolved_recovery_refs(
        &self,
    ) -> Result<Box<[SecretRefId]>, CredentialAccessInitError> {
        let main = if let Some(journal) = &self.journal {
            journal.recovery_reference(&self.registry)?
        } else if self
            .registry
            .try_get()
            .map_err(|_| CredentialAccessInitError::invalid_journal())?
            .is_none()
        {
            None
        } else {
            return Err(CredentialAccessInitError::invalid_journal());
        };
        let batch = if let Some(journal) = &self.import_journal {
            journal
                .unresolved_references(&self.registry)
                .map_err(|_| CredentialAccessInitError::invalid_journal())?
        } else if self
            .registry
            .has_exact_import_references(&[])
            .map_err(|_| CredentialAccessInitError::invalid_journal())?
        {
            Vec::new()
        } else {
            return Err(CredentialAccessInitError::invalid_journal());
        };
        if main.is_some() && !batch.is_empty() {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        let main_count = if main.is_some() { 1usize } else { 0usize };
        let total = main_count
            .checked_add(batch.len())
            .ok_or_else(CredentialAccessInitError::invalid_journal)?;
        if total > cm_core::MAX_WORKSPACE_RECOVERY_REFS {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        let mut refs = Vec::new();
        refs.try_reserve_exact(total)
            .map_err(|_| CredentialAccessInitError::invalid_journal())?;
        if let Some(reference) = main {
            refs.push(reference);
        }
        refs.extend(batch);
        Ok(refs.into_boxed_slice())
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn degraded_id(&self) -> Option<(CredentialId, bool)> {
        self.registry
            .get()
            .and_then(|record| match record.reference {
                SecretRefId::Credential {
                    id,
                    purpose: CredentialPurpose::Password,
                } => Some((id, record.metadata_committed)),
                _ => None,
            })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn set_import_references_for_test(
        &self,
        references: impl IntoIterator<Item = CredentialRef>,
    ) {
        self.registry
            .replace_import_references(references.into_iter().collect());
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn inject_journal_failure(&self, write_number: u16, stage: u16) {
        if let Some(journal) = &self.journal {
            journal.inject_failure(write_number, stage);
        }
    }
}

/// Prepare journal recovery and the guarded keychain interface.
pub fn prepare_credential_access_guard(
    raw_store: Arc<dyn CredentialStore>,
    workspace_private_dir: &Path,
) -> Result<PreparedCredentialAccess, CredentialAccessInitError> {
    let registry = Arc::new(DegradedRegistry::default());
    #[cfg(not(target_os = "linux"))]
    {
        reject_existing_private_state(workspace_private_dir)?;
        let guarded_store: Arc<dyn CredentialStore> = Arc::new(GuardCredentialStore {
            inner: Arc::clone(&raw_store),
            registry: Arc::clone(&registry),
        });
        Ok(PreparedCredentialAccess {
            raw_store,
            guarded_store,
            registry,
            journal: None,
            import_journal: None,
            capability: SecretMutationCapability::Unavailable,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let journal = {
            let private_state = match cm_platform::private_state::GatewayPrivateState::open(
                workspace_private_dir,
            ) {
                Ok(state) => state,
                Err(cm_platform::private_state::PrivateStateError::Unavailable) => {
                    let guarded_store: Arc<dyn CredentialStore> = Arc::new(GuardCredentialStore {
                        inner: Arc::clone(&raw_store),
                        registry: Arc::clone(&registry),
                    });
                    return Ok(PreparedCredentialAccess {
                        raw_store,
                        guarded_store,
                        registry,
                        journal: None,
                        import_journal: None,
                        capability: SecretMutationCapability::Unavailable,
                    });
                }
                Err(_) => return Err(CredentialAccessInitError::invalid_journal()),
            };
            Journal {
                state: JournalState::Linux(private_state),
                #[cfg(test)]
                fault: Some(Arc::new(AtomicU16::new(0))),
                #[cfg(test)]
                write_count: Arc::new(AtomicU16::new(0)),
                #[cfg(test)]
                cleanup_fault: Some(Arc::new(AtomicU8::new(0))),
            }
        };
        let main_bytes = journal.read_bytes_optional(JOURNAL_NAME)?;
        let recovery_bytes = journal.read_bytes_optional(RECOVERY_NAME)?;
        let temp_bytes = journal.read_bytes_optional(TEMP_NAME)?;
        let recovery_temp_bytes = journal.read_bytes_optional(RECOVERY_TEMP_NAME)?;
        let mut main_doc = main_bytes
            .as_deref()
            .map(parse_document)
            .transpose()?
            .unwrap_or_else(JournalDocument::empty);
        let recovery_doc = if let Some(bytes) = recovery_bytes.as_deref() {
            let document = parse_document(bytes)?;
            if document.entry.is_none() {
                return Err(CredentialAccessInitError::invalid_journal());
            }
            document
        } else {
            JournalDocument::empty()
        };
        if let Some(recovery_entry) = recovery_doc.entry {
            if main_doc
                .entry
                .as_ref()
                .is_some_and(|entry| entry != &recovery_entry)
            {
                return Err(CredentialAccessInitError::invalid_journal());
            }
            main_doc.entry = Some(recovery_entry);
        }
        if let Some(entry) = main_doc.entry.as_ref() {
            let reference = parse_target(&entry.target)
                .ok_or_else(CredentialAccessInitError::invalid_journal)?;
            registry.set(Some(DegradedReference {
                reference,
                metadata_committed: entry.metadata_committed,
            }));
        }
        let import_journal = match super::import_mutations::ImportJournal::open(
            journal.clone(),
            Arc::clone(&registry),
        ) {
            Ok(batch) => batch,
            Err(_) => return Err(CredentialAccessInitError::invalid_journal()),
        };
        if !registry.import_references().is_empty() && main_doc.entry.is_some() {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        match &journal.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => {
                if !state.durability_available() {
                    if main_bytes.is_some()
                        || recovery_bytes.is_some()
                        || temp_bytes.is_some()
                        || recovery_temp_bytes.is_some()
                    {
                        return Err(CredentialAccessInitError::invalid_journal());
                    }
                    let guarded_store: Arc<dyn CredentialStore> = Arc::new(GuardCredentialStore {
                        inner: Arc::clone(&raw_store),
                        registry: Arc::clone(&registry),
                    });
                    return Ok(PreparedCredentialAccess {
                        raw_store,
                        guarded_store,
                        registry,
                        journal: None,
                        import_journal: None,
                        capability: SecretMutationCapability::Unavailable,
                    });
                }
                for (temp, existing) in [
                    (TEMP_NAME, temp_bytes.is_some()),
                    (RECOVERY_TEMP_NAME, recovery_temp_bytes.is_some()),
                ] {
                    if existing {
                        state
                            .remove_file(temp)
                            .map_err(|_| CredentialAccessInitError::invalid_journal())?;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            JournalState::Unsupported => return Err(CredentialAccessInitError::invalid_journal()),
        }
        let guarded_store: Arc<dyn CredentialStore> = Arc::new(GuardCredentialStore {
            inner: Arc::clone(&raw_store),
            registry: Arc::clone(&registry),
        });
        Ok(PreparedCredentialAccess {
            raw_store,
            guarded_store,
            registry,
            journal: Some(journal),
            import_journal: Some(import_journal),
            capability: SecretMutationCapability::Available,
        })
    }
}

struct GuardCredentialStore {
    inner: Arc<dyn CredentialStore>,
    registry: Arc<DegradedRegistry>,
}

impl CredentialStore for GuardCredentialStore {
    fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
        self.registry.check(key)?;
        self.inner.store(key, secret)
    }

    fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
        self.registry.check(key)?;
        self.inner.get(key)
    }

    fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
        self.registry.check(key)?;
        self.inner.delete(key)
    }
}

#[derive(Clone)]
pub(super) enum JournalState {
    #[cfg(target_os = "linux")]
    Linux(cm_platform::private_state::GatewayPrivateState),
    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    Unsupported,
}

#[derive(Clone)]
pub(super) struct Journal {
    pub(super) state: JournalState,
    #[cfg(all(test, target_os = "linux"))]
    fault: Option<Arc<AtomicU16>>,
    #[cfg(all(test, target_os = "linux"))]
    write_count: Arc<AtomicU16>,
    #[cfg(all(test, target_os = "linux"))]
    cleanup_fault: Option<Arc<AtomicU8>>,
}

impl Journal {
    pub(super) fn read_bytes_optional(
        &self,
        _name: &str,
    ) -> Result<Option<Vec<u8>>, CredentialAccessInitError> {
        match &self.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => state
                .read_file(_name, MAX_JOURNAL_BYTES)
                .map_err(|_| CredentialAccessInitError::invalid_journal()),
            #[cfg(not(target_os = "linux"))]
            JournalState::Unsupported => Err(CredentialAccessInitError::invalid_journal()),
        }
    }

    fn read_optional(
        &self,
        name: &str,
    ) -> Result<Option<JournalDocument>, CredentialAccessInitError> {
        self.read_bytes_optional(name)?
            .map(|bytes| parse_document(&bytes))
            .transpose()
    }

    pub(super) fn read(&self) -> Result<JournalDocument, CredentialAccessInitError> {
        let main = self.read_optional(JOURNAL_NAME)?;
        let recovery = self.read_optional(RECOVERY_NAME)?;
        let mut effective = main.unwrap_or_else(JournalDocument::empty);
        if let Some(recovery) = recovery {
            let recovery_entry = recovery
                .entry
                .ok_or_else(CredentialAccessInitError::invalid_journal)?;
            if effective
                .entry
                .as_ref()
                .is_some_and(|entry| entry != &recovery_entry)
            {
                return Err(CredentialAccessInitError::invalid_journal());
            }
            effective.entry = Some(recovery_entry);
        }
        Ok(effective)
    }

    fn recovery_reference(
        &self,
        registry: &DegradedRegistry,
    ) -> Result<Option<SecretRefId>, CredentialAccessInitError> {
        let document = self.read()?;
        let Some(entry) = document.entry else {
            if registry
                .try_get()
                .map_err(|_| CredentialAccessInitError::invalid_journal())?
                .is_some()
            {
                return Err(CredentialAccessInitError::invalid_journal());
            }
            return Ok(None);
        };
        let reference =
            parse_target(&entry.target).ok_or_else(CredentialAccessInitError::invalid_journal)?;
        if registry
            .try_get()
            .map_err(|_| CredentialAccessInitError::invalid_journal())?
            .is_none_or(|registered| {
                registered.reference != reference
                    || registered.metadata_committed != entry.metadata_committed
            })
        {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        Ok(Some(reference))
    }

    fn write(&self, document: &JournalDocument) -> Result<(), ()> {
        self.write_at(JOURNAL_NAME, TEMP_NAME, document)
    }

    fn write_at(
        &self,
        _target: &str,
        _temporary: &str,
        document: &JournalDocument,
    ) -> Result<(), ()> {
        #[cfg(all(test, target_os = "linux"))]
        let write_number = self.write_count.fetch_add(1, Ordering::SeqCst) + 1;
        let bytes = serde_json::to_vec(document).map_err(|_| ())?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(());
        }
        match &self.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => {
                let result = state.atomic_replace_with(
                    _target,
                    _temporary,
                    &bytes,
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

    fn clear(&self) -> Result<(), ()> {
        let prior = self.read().map_err(|_| ())?;
        if let Some(entry) = &prior.entry {
            self.write_at(
                RECOVERY_NAME,
                RECOVERY_TEMP_NAME,
                &JournalDocument {
                    version: 1,
                    entry: Some(entry.clone()),
                },
            )?;
        }
        self.write(&JournalDocument::empty())?;
        #[cfg(all(test, target_os = "linux"))]
        if self.fail_cleanup(1) {
            return Err(());
        }
        match &self.state {
            #[cfg(target_os = "linux")]
            JournalState::Linux(state) => {
                state
                    .remove_file_with(RECOVERY_NAME, || {
                        #[cfg(all(test, target_os = "linux"))]
                        {
                            self.fail_cleanup(2)
                        }
                        #[cfg(not(all(test, target_os = "linux")))]
                        {
                            false
                        }
                    })
                    .map_err(|_| ())?;
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            JournalState::Unsupported => Err(()),
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn fail_at(&self, write_number: u16, stage: u16) -> bool {
        self.fault.as_ref().is_some_and(|fault| {
            fault
                .compare_exchange(
                    write_number.saturating_mul(10).saturating_add(stage),
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    fn inject_failure(&self, write_number: u16, stage: u16) {
        if let Some(fault) = &self.fault {
            fault.store(
                write_number.saturating_mul(10).saturating_add(stage),
                Ordering::SeqCst,
            );
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn inject_cleanup_failure(&self, stage: u8) {
        if let Some(fault) = &self.cleanup_fault {
            fault.store(stage, Ordering::SeqCst);
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn fail_cleanup(&self, stage: u8) -> bool {
        self.cleanup_fault.as_ref().is_some_and(|fault| {
            fault
                .compare_exchange(stage, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        })
    }
}

#[derive(Clone)]
pub(crate) struct SecretCoordinator {
    raw_store: Arc<dyn CredentialStore>,
    journal: Journal,
    registry: Arc<DegradedRegistry>,
}

impl SecretCoordinator {
    /// Returns the typed owner only when the unresolved target is a credential password.
    pub(crate) fn degraded_credential_password(&self) -> Option<(CredentialId, bool)> {
        self.registry.get().and_then(|value| match value.reference {
            SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            } => Some((id, value.metadata_committed)),
            _ => None,
        })
    }

    pub(crate) fn degraded_reference(&self) -> Option<(SecretRefId, bool)> {
        self.registry
            .get()
            .map(|value| (value.reference, value.metadata_committed))
    }

    pub(crate) fn mark_degraded_reference(&self, reference: SecretRefId, metadata_committed: bool) {
        self.registry.set(Some(DegradedReference {
            reference,
            metadata_committed,
        }));
    }

    pub(crate) fn clear_degraded(&self) {
        self.registry.set(None);
    }

    pub(crate) fn raw_store(&self) -> &dyn CredentialStore {
        self.raw_store.as_ref()
    }

    pub(crate) fn operation_id() -> Uuid {
        Uuid::new_v4()
    }

    pub(crate) fn unresolved_operation(&self) -> Option<(SecretRefId, Operation)> {
        self.journal.read().ok()?.entry.and_then(|entry| {
            parse_target(&entry.target).map(|reference| (reference, entry.operation))
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn begin_entry(
        &self,
        id: CredentialId,
        operation: Operation,
        operation_id: Uuid,
    ) -> Result<(), ()> {
        self.begin_entry_for(
            SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            },
            operation,
            operation_id,
        )
    }

    pub(crate) fn begin_entry_for(
        &self,
        reference: SecretRefId,
        operation: Operation,
        operation_id: Uuid,
    ) -> Result<(), ()> {
        if !is_supported_journal_operation(reference, operation) {
            return Err(());
        }
        let _admission = self.registry.lock_admission();
        if !self.registry.import_references().is_empty() {
            return Err(());
        }
        if self.journal.read().map_err(|_| ())?.entry.is_some() {
            return Err(());
        }
        self.journal.write(&JournalDocument {
            version: 1,
            entry: Some(JournalEntry {
                operation_id: operation_id.to_string(),
                target: target_for_reference(reference),
                operation,
                phase: Phase::Prepared,
                metadata_committed: false,
            }),
        })
    }

    pub(crate) fn keychain_changed_for(
        &self,
        reference: SecretRefId,
        metadata_committed: bool,
    ) -> Result<(), ()> {
        let mut doc = self.journal.read().map_err(|_| ())?;
        let entry = doc.entry.as_mut().ok_or(())?;
        if entry.target != target_for_reference(reference) {
            return Err(());
        }
        entry.phase = Phase::KeychainChanged;
        entry.metadata_committed = metadata_committed;
        self.journal.write(&doc)
    }

    pub(crate) fn clear_journal(&self) -> Result<(), ()> {
        self.journal.clear()
    }

    pub(crate) fn restore(
        &self,
        key: &CredentialRef,
        prior: Option<&Secret>,
    ) -> Result<(), CredentialError> {
        match prior {
            Some(secret) => self.raw_store.store(key, secret),
            None => match self.raw_store.delete(key) {
                Ok(()) | Err(CredentialError::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
        }
    }

    pub(crate) fn compensate_uncertain(
        &self,
        key: &CredentialRef,
        prior: Option<&Secret>,
    ) -> Result<(), CredentialError> {
        let current = self.raw_store.get(key)?;
        if current
            .as_ref()
            .is_some_and(|secret| secret.expose().len() > MAX_SECRET_BYTES)
        {
            return Err(CredentialError::Backend("secret exceeds limit".to_owned()));
        }
        match (current.as_ref(), prior) {
            (None, None) => Ok(()),
            (Some(current), Some(prior)) if current.expose() == prior.expose() => Ok(()),
            _ => self.restore(key, prior),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
fn target_for(id: CredentialId) -> String {
    target_for_reference(SecretRefId::Credential {
        id,
        purpose: CredentialPurpose::Password,
    })
}

fn target_for_reference(reference: SecretRefId) -> String {
    match reference {
        SecretRefId::Credential { id, purpose } => {
            format!("cred:{}:{}", id.get(), purpose.as_str())
        }
        SecretRefId::Connection { id, purpose } => {
            format!("conn:{}:{}", id.get(), purpose.as_str())
        }
    }
}

fn is_supported_journal_reference(reference: SecretRefId) -> bool {
    matches!(
        reference,
        SecretRefId::Credential {
            purpose: CredentialPurpose::Password,
            ..
        } | SecretRefId::Credential {
            purpose: CredentialPurpose::SshKey,
            ..
        } | SecretRefId::Connection {
            purpose: CredentialPurpose::Password,
            ..
        }
    )
}

fn is_supported_journal_operation(reference: SecretRefId, operation: Operation) -> bool {
    is_supported_journal_reference(reference)
        && match reference {
            SecretRefId::Credential { .. } => true,
            SecretRefId::Connection { .. } => operation == Operation::Delete,
        }
}

fn credential_ref_for(reference: SecretRefId) -> CredentialRef {
    match reference {
        SecretRefId::Credential { id, purpose } => CredentialRef::new(id, purpose),
        SecretRefId::Connection { id, purpose } => CredentialRef::for_connection(id, purpose),
    }
}

fn parse_target(target: &str) -> Option<SecretRefId> {
    let mut parts = target.split(':');
    let owner = parts.next()?;
    let id = parts.next()?.parse::<i64>().ok()?;
    let purpose = match parts.next()? {
        "password" => CredentialPurpose::Password,
        "ssh-key" => CredentialPurpose::SshKey,
        _ => return None,
    };
    if parts.next().is_some() || id <= 0 {
        return None;
    }
    let reference = match owner {
        "cred" => SecretRefId::Credential {
            id: CredentialId::new(id),
            purpose,
        },
        "conn" => SecretRefId::Connection {
            id: ConnectionId::new(id),
            purpose,
        },
        _ => return None,
    };
    (target_for_reference(reference) == target).then_some(reference)
}

fn parse_document(bytes: &[u8]) -> Result<JournalDocument, CredentialAccessInitError> {
    if bytes.len() > MAX_JOURNAL_BYTES {
        return Err(CredentialAccessInitError::invalid_journal());
    }
    let doc: JournalDocument =
        serde_json::from_slice(bytes).map_err(|_| CredentialAccessInitError::invalid_journal())?;
    if doc.version != 1 {
        return Err(CredentialAccessInitError::invalid_journal());
    }
    if let Some(entry) = &doc.entry {
        let uuid = Uuid::parse_str(&entry.operation_id)
            .map_err(|_| CredentialAccessInitError::invalid_journal())?;
        let reference = parse_target(&entry.target);
        if uuid.to_string() != entry.operation_id
            || reference.is_none_or(|reference| {
                !is_supported_journal_reference(reference)
                    || !is_supported_journal_operation(reference, entry.operation)
                    || entry.target != target_for_reference(reference)
            })
        {
            return Err(CredentialAccessInitError::invalid_journal());
        }
    }
    Ok(doc)
}

#[cfg(not(target_os = "linux"))]
fn reject_existing_private_state(workspace: &Path) -> Result<(), CredentialAccessInitError> {
    let app_private = workspace.join(".conman");
    match fs::symlink_metadata(&app_private) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(CredentialAccessInitError::invalid_journal()),
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        Ok(_) => {}
    }
    let directory = app_private.join("gateway-private");
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(CredentialAccessInitError::invalid_journal()),
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Err(CredentialAccessInitError::invalid_journal());
        }
        Ok(_) => {}
    }
    for name in [
        JOURNAL_NAME,
        TEMP_NAME,
        RECOVERY_NAME,
        RECOVERY_TEMP_NAME,
        "pending-import-secrets.json",
        "pending-import-secrets.json.tmp",
        "pending-import-secrets.recovery.json",
        "pending-import-secrets.recovery.json.tmp",
    ] {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(_) => return Err(CredentialAccessInitError::invalid_journal()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(CredentialAccessInitError::invalid_journal()),
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
fn ensure_private_directory(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = path.parent().expect("private directory parent");
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
            return Err(std::io::Error::other("invalid private parent directory"));
        }
        if parent_metadata.mode() & 0o077 != 0 {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(std::io::Error::other("invalid journal directory"));
        }
        if metadata.mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn main_journal_target_parser_accepts_typed_positive_secret_references() {
        assert_eq!(
            parse_target("conn:17:password"),
            Some(SecretRefId::Connection {
                id: cm_core::ConnectionId::new(17),
                purpose: CredentialPurpose::Password,
            })
        );
        assert_eq!(
            parse_target("cred:18:password"),
            Some(SecretRefId::Credential {
                id: CredentialId::new(18),
                purpose: CredentialPurpose::Password,
            })
        );
        assert_eq!(
            parse_target("conn:17:ssh-key"),
            Some(SecretRefId::Connection {
                id: cm_core::ConnectionId::new(17),
                purpose: CredentialPurpose::SshKey,
            })
        );
        for malformed in [
            "conn:0:password",
            "conn:-1:password",
            "conn:17:password:extra",
            "connection:17:password",
            "conn:017:password",
        ] {
            assert_eq!(parse_target(malformed), None, "accepted {malformed}");
        }
    }

    #[test]
    fn connection_main_journal_target_accepts_delete_only() {
        let reference = SecretRefId::Connection {
            id: cm_core::ConnectionId::new(19),
            purpose: CredentialPurpose::Password,
        };
        for operation in [Operation::Create, Operation::Replace, Operation::Clear] {
            let bytes = serde_json::to_vec(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for_reference(reference),
                    operation,
                    phase: Phase::Prepared,
                    metadata_committed: false,
                }),
            })
            .unwrap();
            assert!(
                parse_document(&bytes).is_err(),
                "accepted connection operation {operation:?}"
            );
        }
        let delete = serde_json::to_vec(&JournalDocument {
            version: 1,
            entry: Some(JournalEntry {
                operation_id: Uuid::new_v4().to_string(),
                target: target_for_reference(reference),
                operation: Operation::Delete,
                phase: Phase::Prepared,
                metadata_committed: false,
            }),
        })
        .unwrap();
        assert!(parse_document(&delete).is_ok());
    }

    #[test]
    fn startup_rejects_connection_main_journals_with_non_delete_operations() {
        let reference = SecretRefId::Connection {
            id: cm_core::ConnectionId::new(20),
            purpose: CredentialPurpose::Password,
        };
        for operation in [Operation::Create, Operation::Replace, Operation::Clear] {
            let workspace = TempPath::new();
            ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
            make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))))
                .write(&JournalDocument {
                    version: 1,
                    entry: Some(JournalEntry {
                        operation_id: Uuid::new_v4().to_string(),
                        target: target_for_reference(reference),
                        operation,
                        phase: Phase::Prepared,
                        metadata_committed: false,
                    }),
                })
                .unwrap();

            assert!(
                prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).is_err(),
                "startup accepted connection operation {operation:?}"
            );
        }

        let workspace = TempPath::new();
        ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
        let journal = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
        journal
            .write(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: "conn:20:ssh-key".to_owned(),
                    operation: Operation::Delete,
                    phase: Phase::Prepared,
                    metadata_committed: false,
                }),
            })
            .unwrap();
        let raw = Arc::new(Store::default());
        assert!(prepare_credential_access_guard(raw.clone(), &workspace.0).is_err());
        assert_eq!(raw.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn connection_main_journal_writer_rejects_non_delete_operations_without_state() {
        let workspace = TempPath::new();
        ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
        let prepared =
            prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).unwrap();
        let coordinator = prepared.coordinator().unwrap();
        let reference = SecretRefId::Connection {
            id: cm_core::ConnectionId::new(21),
            purpose: CredentialPurpose::Password,
        };
        for operation in [Operation::Create, Operation::Replace, Operation::Clear] {
            assert!(
                coordinator
                    .begin_entry_for(reference, operation, SecretCoordinator::operation_id())
                    .is_err()
            );
            assert!(prepared.registry.get().is_none());
            assert!(
                prepared
                    .journal
                    .as_ref()
                    .unwrap()
                    .read()
                    .unwrap()
                    .entry
                    .is_none()
            );
            assert!(prepared.unresolved_recovery_refs().unwrap().is_empty());
        }
    }
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct Store {
        calls: AtomicUsize,
        values: Mutex<HashMap<String, Secret>>,
    }

    impl CredentialStore for Store {
        fn store(&self, key: &CredentialRef, secret: &Secret) -> Result<(), CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.values.lock().unwrap().insert(
                key.account().to_owned(),
                Secret::new(secret.expose().to_vec()),
            );
            Ok(())
        }

        fn get(&self, key: &CredentialRef) -> Result<Option<Secret>, CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(key.account())
                .map(|secret| Secret::new(secret.expose().to_vec())))
        }

        fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.values.lock().unwrap().remove(key.account());
            Ok(())
        }
    }

    struct TempPath(PathBuf);

    impl TempPath {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("conman-secret-journal-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }
    }

    fn make_journal(
        workspace: &TempPath,
        fault: Option<Arc<AtomicU16>>,
        cleanup_fault: Option<Arc<AtomicU8>>,
    ) -> Journal {
        Journal {
            state: JournalState::Linux(
                cm_platform::private_state::GatewayPrivateState::open(&workspace.0).unwrap(),
            ),
            fault,
            write_count: Arc::new(AtomicU16::new(0)),
            cleanup_fault,
        }
    }

    fn read_test_document(path: &Path) -> JournalDocument {
        parse_document(&fs::read(path).unwrap()).unwrap()
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn recovery_degrades_exact_reference_and_guard_blocks_all_store_operations() {
        let workspace = TempPath::new();
        let private = workspace.0.join(".conman").join("gateway-private");
        ensure_private_directory(&private).unwrap();
        let id = CredentialId::new(41);
        let journal = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
        journal
            .write(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for(id),
                    operation: Operation::Replace,
                    phase: Phase::KeychainChanged,
                    metadata_committed: false,
                }),
            })
            .unwrap();
        let raw = Arc::new(Store::default());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace.0).unwrap();
        assert_eq!(
            prepared.secret_mutation_capability(),
            SecretMutationCapability::Available
        );
        assert_eq!(prepared.degraded_id(), Some((id, false)));
        assert_eq!(
            prepared.unresolved_recovery_refs().unwrap().as_ref(),
            &[SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            }]
        );
        let store = prepared.guarded_store();
        let key = CredentialRef::new(id, CredentialPurpose::Password);
        assert!(matches!(store.get(&key), Err(CredentialError::Degraded)));
        assert!(matches!(
            store.store(&key, &Secret::new(vec![1])),
            Err(CredentialError::Degraded)
        ));
        assert!(matches!(store.delete(&key), Err(CredentialError::Degraded)));
        assert_eq!(raw.calls.load(Ordering::SeqCst), 0);
        assert!(
            store
                .get(&CredentialRef::new(
                    CredentialId::new(42),
                    CredentialPurpose::Password
                ))
                .is_ok()
        );
        assert_eq!(raw.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn connection_recovery_guard_blocks_only_the_exact_inline_password_key() {
        let workspace = TempPath::new();
        let private = workspace.0.join(".conman").join("gateway-private");
        ensure_private_directory(&private).unwrap();
        let connection_id = cm_core::ConnectionId::new(61);
        let reference = SecretRefId::Connection {
            id: connection_id,
            purpose: CredentialPurpose::Password,
        };
        let journal = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
        journal
            .write(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for_reference(reference),
                    operation: Operation::Delete,
                    phase: Phase::KeychainChanged,
                    metadata_committed: false,
                }),
            })
            .unwrap();
        let raw = Arc::new(Store::default());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace.0).unwrap();
        let guarded = prepared.guarded_store();
        let exact_key = CredentialRef::for_connection(connection_id, CredentialPurpose::Password);
        let same_numeric_credential_key =
            CredentialRef::new(CredentialId::new(61), CredentialPurpose::Password);

        assert!(matches!(
            guarded.get(&exact_key),
            Err(CredentialError::Degraded)
        ));
        assert!(guarded.get(&same_numeric_credential_key).unwrap().is_none());
        assert_eq!(raw.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn recovery_summary_is_empty_for_healthy_state_and_fails_on_guard_mismatch() {
        let workspace = TempPath::new();
        ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
        let prepared =
            prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).unwrap();
        assert!(prepared.unresolved_recovery_refs().unwrap().is_empty());

        let id = CredentialId::new(42);
        prepared.registry.set(Some(DegradedReference {
            reference: SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            },
            metadata_committed: false,
        }));
        assert!(prepared.unresolved_recovery_refs().is_err());
    }

    #[test]
    fn recovery_summary_rejects_coexisting_single_and_batch_guards() {
        let workspace = TempPath::new();
        ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
        let id = CredentialId::new(43);
        let journal = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
        journal
            .write(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for(id),
                    operation: Operation::Replace,
                    phase: Phase::KeychainChanged,
                    metadata_committed: false,
                }),
            })
            .unwrap();
        let prepared =
            prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).unwrap();
        let batch_ref = CredentialRef::new(CredentialId::new(44), CredentialPurpose::Password);
        prepared
            .registry
            .replace_import_references([batch_ref].into_iter().collect());
        assert!(prepared.unresolved_recovery_refs().is_err());
    }

    #[test]
    fn recovery_summary_preserves_exact_connection_secret_reference() {
        let workspace = TempPath::new();
        ensure_private_directory(&workspace.0.join(".conman").join("gateway-private")).unwrap();
        let reference = SecretRefId::Connection {
            id: cm_core::ConnectionId::new(52),
            purpose: CredentialPurpose::Password,
        };
        let journal = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
        journal
            .write(&JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for_reference(reference),
                    operation: Operation::Delete,
                    phase: Phase::KeychainChanged,
                    metadata_committed: false,
                }),
            })
            .unwrap();
        let prepared =
            prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).unwrap();

        assert_eq!(
            prepared.unresolved_recovery_refs().unwrap().as_ref(),
            &[reference]
        );
        assert_eq!(
            prepared
                .registry
                .get()
                .map(|record| (record.reference, record.metadata_committed)),
            Some((reference, false))
        );
    }

    #[test]
    fn malformed_or_symlinked_recovery_record_fails_closed() {
        let workspace = TempPath::new();
        let private = workspace.0.join(".conman").join("gateway-private");
        ensure_private_directory(&private).unwrap();
        let path = private.join(JOURNAL_NAME);
        fs::write(&path, br#"{"version":2,"entry":null}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).is_err());
        fs::remove_file(&path).unwrap();
        let target = private.join("outside");
        fs::write(&target, br#"{"version":1,"entry":null}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            assert!(
                prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).is_err()
            );
        }
    }

    #[test]
    fn journal_write_and_clear_faults_never_report_success() {
        for point in 1..=4 {
            let workspace = TempPath::new();
            let private = workspace.0.join(".conman").join("gateway-private");
            ensure_private_directory(&private).unwrap();
            let fault = Arc::new(AtomicU16::new(10 + point));
            let journal = make_journal(&workspace, Some(fault), Some(Arc::new(AtomicU8::new(0))));
            let entry = JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for(CredentialId::new(73)),
                    operation: Operation::Replace,
                    phase: Phase::Prepared,
                    metadata_committed: false,
                }),
            };
            assert!(journal.write(&entry).is_err(), "fault point {point}");
            if point == 4 {
                assert_eq!(journal.read().unwrap(), entry);
            }
        }

        for point in 1..=4 {
            let workspace = TempPath::new();
            let private = workspace.0.join(".conman").join("gateway-private");
            ensure_private_directory(&private).unwrap();
            let initial = make_journal(&workspace, None, Some(Arc::new(AtomicU8::new(0))));
            let entry = JournalDocument {
                version: 1,
                entry: Some(JournalEntry {
                    operation_id: Uuid::new_v4().to_string(),
                    target: target_for(CredentialId::new(74)),
                    operation: Operation::Delete,
                    phase: Phase::KeychainChanged,
                    metadata_committed: true,
                }),
            };
            initial.write(&entry).unwrap();
            let journal = make_journal(
                &workspace,
                Some(Arc::new(AtomicU16::new(20 + point))),
                Some(Arc::new(AtomicU8::new(0))),
            );
            assert!(journal.clear().is_err(), "clear fault point {point}");
            if point == 4 {
                assert_eq!(journal.read().unwrap(), entry);
                assert_eq!(
                    read_test_document(&private.join(JOURNAL_NAME)),
                    JournalDocument::empty()
                );
            } else {
                assert_eq!(journal.read().unwrap(), entry);
            }
            if point == 4 {
                let recovery = read_test_document(&private.join(RECOVERY_NAME));
                assert_eq!(recovery.entry, entry.entry);
                let prepared =
                    prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0)
                        .unwrap();
                assert_eq!(prepared.degraded_id(), Some((CredentialId::new(74), true)));
            }
        }
    }

    #[test]
    fn backup_cleanup_failures_restart_as_marker_or_proven_empty_state() {
        for (stage, expect_degraded) in [(1, true), (2, false)] {
            let workspace = TempPath::new();
            let private = workspace.0.join(".conman").join("gateway-private");
            ensure_private_directory(&private).unwrap();
            let journal = make_journal(
                &workspace,
                Some(Arc::new(AtomicU16::new(0))),
                Some(Arc::new(AtomicU8::new(0))),
            );
            let id = CredentialId::new(91);
            journal
                .write(&JournalDocument {
                    version: 1,
                    entry: Some(JournalEntry {
                        operation_id: Uuid::new_v4().to_string(),
                        target: target_for(id),
                        operation: Operation::Delete,
                        phase: Phase::KeychainChanged,
                        metadata_committed: true,
                    }),
                })
                .unwrap();
            journal.inject_cleanup_failure(stage);
            assert!(journal.clear().is_err());

            let prepared =
                prepare_credential_access_guard(Arc::new(Store::default()), &workspace.0).unwrap();
            if expect_degraded {
                assert_eq!(prepared.degraded_id(), Some((id, true)));
            } else {
                // Main-empty was durably synchronized before backup removal;
                // with no backup present, the committed operation is proven complete.
                assert_eq!(prepared.degraded_id(), None);
                assert_eq!(
                    prepared.secret_mutation_capability(),
                    SecretMutationCapability::Available
                );
            }
        }
    }
}
