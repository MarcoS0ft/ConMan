//! Owner-thread mutations that reconcile an exact unresolved import-secret set.
//!
//! These helpers are called only after the backend has validated the expected
//! revision and reserved room for the one revision transition. They do not
//! expose the raw credential store or make reconciliation a wire operation.

use cm_core::application::{CredentialSecretIntent, InlineSecretIntent, SecretChange};
use cm_core::{
    Connection, ConnectionId, Credential, CredentialId, CredentialKind, CredentialPurpose,
    CredentialRef,
};
use cm_storage::{
    ImportDatabaseOutcome, ImportDegraded, SecretCommitError, SecretMutationRepository,
    SecretMutationTransaction,
};

use super::import_mutations::{
    ImportCoordinator, ReconciliationOperation, ReconciliationResolution,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchReconcileResult {
    NotApplicable,
    Committed,
}

#[derive(Debug)]
pub(crate) enum BatchReconcileError {
    /// A batch reference guards this owner, but the requested mutation cannot
    /// safely resolve exactly one of its purposes.
    InvalidIntent,
    ResourceLimit,
    PersistenceFailed,
    SecretStoreFailed,
    Partial {
        metadata_committed: bool,
        changed: bool,
        report: ImportDegraded,
    },
}

pub(crate) fn reconcile_credential_secret(
    repository: &dyn SecretMutationRepository,
    coordinator: &mut ImportCoordinator,
    id: CredentialId,
    value: Credential,
    intent: CredentialSecretIntent,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    let Some(targets) = coordinator
        .unresolved_targets_for_credential(id)
        .map_err(|_| partial(coordinator, ImportDatabaseOutcome::Unknown, true, false))?
    else {
        return Ok(BatchReconcileResult::NotApplicable);
    };

    if value.id != id {
        return Err(BatchReconcileError::InvalidIntent);
    }
    let (purpose, change) = take_single_change(intent)?;
    if matches!(&change, SecretChange::Replace(secret) if secret.expose().len() > super::secret_mutations::MAX_SECRET_BYTES)
    {
        return Err(BatchReconcileError::ResourceLimit);
    }
    let target = CredentialRef::new(id, purpose);
    if !targets.contains(&target) || !kind_supports_purpose(value.kind, purpose) {
        return Err(BatchReconcileError::InvalidIntent);
    }
    let operation = match &change {
        SecretChange::Replace(_) => ReconciliationOperation::Replace,
        SecretChange::Clear => ReconciliationOperation::Clear,
        SecretChange::Keep => return Err(BatchReconcileError::InvalidIntent),
    };

    let mut transaction = repository
        .begin_secret_mutation()
        .map_err(|_| BatchReconcileError::PersistenceFailed)?;
    let _current = match transaction.get_credential(id) {
        Ok(Some(current)) if current.kind == value.kind => current,
        Ok(_) => {
            return rollback_without_intent(
                transaction,
                coordinator,
                BatchReconcileError::InvalidIntent,
            );
        }
        Err(_) => {
            return rollback_without_intent(
                transaction,
                coordinator,
                BatchReconcileError::PersistenceFailed,
            );
        }
    };

    if coordinator
        .begin_reconciliation(std::slice::from_ref(&target), operation)
        .is_err()
    {
        let rollback = transaction.rollback().is_ok();
        if rollback {
            return Err(partial(
                coordinator,
                ImportDatabaseOutcome::NotCommitted,
                false,
                false,
            ));
        }
        return Err(partial(
            coordinator,
            ImportDatabaseOutcome::Unknown,
            true,
            true,
        ));
    }

    let secret_result = match change {
        SecretChange::Replace(secret) => coordinator.store_reconciled(&target, secret),
        SecretChange::Clear => coordinator.delete_reconciled(),
        SecretChange::Keep => unreachable!("validated above"),
    };
    if secret_result.is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::SecretStoreFailed,
        );
    }

    if !matches!(transaction.upsert_credential(&value), Ok(saved) if saved == id) {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::PersistenceFailed,
        );
    }
    commit_with_intent(transaction, coordinator)
}

pub(crate) fn reconcile_credential_delete(
    repository: &dyn SecretMutationRepository,
    coordinator: &mut ImportCoordinator,
    id: CredentialId,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    let Some(targets) = coordinator
        .unresolved_targets_for_credential(id)
        .map_err(|_| partial(coordinator, ImportDatabaseOutcome::Unknown, true, false))?
    else {
        return Ok(BatchReconcileResult::NotApplicable);
    };
    let mut transaction = repository
        .begin_secret_mutation()
        .map_err(|_| BatchReconcileError::PersistenceFailed)?;
    let metadata_present = match transaction.get_credential(id) {
        Ok(current) => current.is_some(),
        Err(_) => {
            return rollback_without_intent(
                transaction,
                coordinator,
                BatchReconcileError::PersistenceFailed,
            );
        }
    };
    if coordinator
        .begin_reconciliation(&targets, ReconciliationOperation::DeleteCredential)
        .is_err()
    {
        return rollback_before_mutation(transaction, coordinator);
    }
    if coordinator.delete_reconciled().is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::SecretStoreFailed,
        );
    }
    if metadata_present && transaction.delete_credential(id).is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::PersistenceFailed,
        );
    }
    commit_with_intent(transaction, coordinator)
}

pub(crate) fn reconcile_connection_delete(
    repository: &dyn SecretMutationRepository,
    coordinator: &mut ImportCoordinator,
    id: ConnectionId,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    let Some(target) = coordinator
        .unresolved_target_for_connection(id)
        .map_err(|_| partial(coordinator, ImportDatabaseOutcome::Unknown, true, false))?
    else {
        return Ok(BatchReconcileResult::NotApplicable);
    };
    let mut transaction = repository
        .begin_secret_mutation()
        .map_err(|_| BatchReconcileError::PersistenceFailed)?;
    let metadata_present = match transaction.get_connection(id) {
        Ok(current) => current.is_some(),
        Err(_) => {
            return rollback_without_intent(
                transaction,
                coordinator,
                BatchReconcileError::PersistenceFailed,
            );
        }
    };
    if coordinator
        .begin_reconciliation(
            std::slice::from_ref(&target),
            ReconciliationOperation::DeleteConnection,
        )
        .is_err()
    {
        return rollback_before_mutation(transaction, coordinator);
    }
    if coordinator.delete_reconciled().is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::SecretStoreFailed,
        );
    }
    if metadata_present && transaction.delete_connection(id).is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::PersistenceFailed,
        );
    }
    commit_with_intent(transaction, coordinator)
}

pub(crate) fn reconcile_inline_connection_secret(
    repository: &dyn SecretMutationRepository,
    coordinator: &mut ImportCoordinator,
    id: ConnectionId,
    value: Connection,
    intent: InlineSecretIntent,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    let Some(target) = coordinator
        .unresolved_target_for_connection(id)
        .map_err(|_| partial(coordinator, ImportDatabaseOutcome::Unknown, true, false))?
    else {
        return Ok(BatchReconcileResult::NotApplicable);
    };
    if value.id != id {
        return Err(BatchReconcileError::InvalidIntent);
    }
    let operation = match &intent {
        InlineSecretIntent::Keep => return Err(BatchReconcileError::InvalidIntent),
        InlineSecretIntent::Replace(_) => ReconciliationOperation::Replace,
        InlineSecretIntent::Clear => ReconciliationOperation::Clear,
    };
    match (&value.credential_source, &intent) {
        (
            Some(cm_core::CredentialSource::Inline {
                has_secret: true, ..
            }),
            InlineSecretIntent::Replace(_),
        )
        | (
            Some(cm_core::CredentialSource::Inline {
                has_secret: false, ..
            }),
            InlineSecretIntent::Clear,
        ) => {}
        _ => return Err(BatchReconcileError::InvalidIntent),
    }
    if matches!(&intent, InlineSecretIntent::Replace(secret) if secret.expose().len() > super::secret_mutations::MAX_SECRET_BYTES)
    {
        return Err(BatchReconcileError::ResourceLimit);
    }

    let mut transaction = repository
        .begin_secret_mutation()
        .map_err(|_| BatchReconcileError::PersistenceFailed)?;
    if coordinator
        .begin_reconciliation(std::slice::from_ref(&target), operation)
        .is_err()
    {
        return rollback_before_mutation(transaction, coordinator);
    }
    let secret_result = match intent {
        InlineSecretIntent::Replace(secret) => coordinator.store_reconciled(&target, secret),
        InlineSecretIntent::Clear => coordinator.delete_reconciled(),
        InlineSecretIntent::Keep => unreachable!("validated above"),
    };
    if secret_result.is_err() {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::SecretStoreFailed,
        );
    }
    if !matches!(transaction.upsert_connection(&value), Ok(saved) if saved == id) {
        return rollback_with_intent(
            transaction,
            coordinator,
            BatchReconcileError::PersistenceFailed,
        );
    }
    commit_with_intent(transaction, coordinator)
}

fn take_single_change(
    intent: CredentialSecretIntent,
) -> Result<(CredentialPurpose, SecretChange), BatchReconcileError> {
    let CredentialSecretIntent {
        password,
        ssh_key,
        ssh_passphrase,
    } = intent;
    let mut changes = Vec::with_capacity(3);
    if !matches!(&password, SecretChange::Keep) {
        changes.push((CredentialPurpose::Password, password));
    }
    if !matches!(&ssh_key, SecretChange::Keep) {
        changes.push((CredentialPurpose::SshKey, ssh_key));
    }
    if !matches!(&ssh_passphrase, SecretChange::Keep) {
        changes.push((CredentialPurpose::SshPassphrase, ssh_passphrase));
    }
    if changes.len() != 1 {
        return Err(BatchReconcileError::InvalidIntent);
    }
    Ok(changes.pop().expect("one change was checked"))
}

fn kind_supports_purpose(kind: CredentialKind, purpose: CredentialPurpose) -> bool {
    matches!(
        (kind, purpose),
        (CredentialKind::Password, CredentialPurpose::Password)
            | (CredentialKind::SshKey, CredentialPurpose::SshKey)
            | (
                CredentialKind::SshKeyWithPassphrase,
                CredentialPurpose::SshKey
            )
            | (
                CredentialKind::SshKeyWithPassphrase,
                CredentialPurpose::SshPassphrase
            )
    )
}

fn rollback_without_intent(
    transaction: Box<dyn SecretMutationTransaction + '_>,
    coordinator: &ImportCoordinator,
    error: BatchReconcileError,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    if transaction.rollback().is_ok() {
        Err(error)
    } else {
        Err(partial(
            coordinator,
            ImportDatabaseOutcome::Unknown,
            true,
            true,
        ))
    }
}

fn rollback_before_mutation(
    transaction: Box<dyn SecretMutationTransaction + '_>,
    coordinator: &ImportCoordinator,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    if transaction.rollback().is_ok() {
        Err(partial(
            coordinator,
            ImportDatabaseOutcome::NotCommitted,
            false,
            false,
        ))
    } else {
        Err(partial(
            coordinator,
            ImportDatabaseOutcome::Unknown,
            true,
            true,
        ))
    }
}

fn rollback_with_intent(
    transaction: Box<dyn SecretMutationTransaction + '_>,
    coordinator: &mut ImportCoordinator,
    error: BatchReconcileError,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    if transaction.rollback().is_err() {
        let _ = coordinator.resolve_reconciliation(ImportDatabaseOutcome::Unknown);
        return Err(partial(
            coordinator,
            ImportDatabaseOutcome::Unknown,
            true,
            true,
        ));
    }
    match coordinator.resolve_reconciliation(ImportDatabaseOutcome::NotCommitted) {
        ReconciliationResolution::RolledBack => Err(error),
        ReconciliationResolution::Unresolved => Err(partial(
            coordinator,
            ImportDatabaseOutcome::NotCommitted,
            false,
            true,
        )),
        ReconciliationResolution::Committed => Err(partial(
            coordinator,
            ImportDatabaseOutcome::Unknown,
            true,
            true,
        )),
    }
}

fn commit_with_intent(
    transaction: Box<dyn SecretMutationTransaction + '_>,
    coordinator: &mut ImportCoordinator,
) -> Result<BatchReconcileResult, BatchReconcileError> {
    match transaction.commit() {
        Ok(()) => match coordinator.resolve_reconciliation(ImportDatabaseOutcome::Committed) {
            ReconciliationResolution::Committed => Ok(BatchReconcileResult::Committed),
            ReconciliationResolution::RolledBack | ReconciliationResolution::Unresolved => Err(
                partial(coordinator, ImportDatabaseOutcome::Committed, true, true),
            ),
        },
        Err(SecretCommitError::NotCommitted(_)) => {
            match coordinator.resolve_reconciliation(ImportDatabaseOutcome::NotCommitted) {
                ReconciliationResolution::RolledBack => Err(BatchReconcileError::PersistenceFailed),
                ReconciliationResolution::Unresolved => Err(partial(
                    coordinator,
                    ImportDatabaseOutcome::NotCommitted,
                    false,
                    true,
                )),
                ReconciliationResolution::Committed => Err(partial(
                    coordinator,
                    ImportDatabaseOutcome::Unknown,
                    true,
                    true,
                )),
            }
        }
        Err(SecretCommitError::Unknown) => {
            let _ = coordinator.resolve_reconciliation(ImportDatabaseOutcome::Unknown);
            Err(partial(
                coordinator,
                ImportDatabaseOutcome::Unknown,
                true,
                true,
            ))
        }
    }
}

fn partial(
    coordinator: &ImportCoordinator,
    outcome: ImportDatabaseOutcome,
    metadata_committed: bool,
    changed: bool,
) -> BatchReconcileError {
    BatchReconcileError::Partial {
        metadata_committed,
        changed,
        report: coordinator.unresolved_report(outcome),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use cm_core::{ConnectionKind, ConnectionSettings, CredentialSource, RdpSettings};
    use cm_core::{ConnectionRepository, CredentialError, CredentialStore};
    use cm_storage::{ImportSecretCoordinator, SqliteRepository};
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    #[derive(Default)]
    struct TestStore(Mutex<HashMap<String, Vec<u8>>>);

    impl CredentialStore for TestStore {
        fn store(
            &self,
            key: &CredentialRef,
            secret: &cm_core::Secret,
        ) -> Result<(), CredentialError> {
            self.0
                .lock()
                .unwrap()
                .insert(key.account().to_owned(), secret.expose().to_vec());
            Ok(())
        }

        fn get(&self, key: &CredentialRef) -> Result<Option<cm_core::Secret>, CredentialError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(key.account())
                .map(|bytes| cm_core::Secret::new(bytes.clone())))
        }

        fn delete(&self, key: &CredentialRef) -> Result<(), CredentialError> {
            self.0.lock().unwrap().remove(key.account());
            Ok(())
        }
    }

    struct Workspace(PathBuf);

    impl Workspace {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("conman-batch-reconcile-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            private_mode(&root);
            let private = root.join(".conman").join("gateway-private");
            fs::create_dir_all(&private).unwrap();
            private_mode(&root.join(".conman"));
            private_mode(&private);
            Self(root)
        }

        fn access(
            &self,
            raw: Arc<TestStore>,
        ) -> super::super::secret_mutations::PreparedCredentialAccess {
            super::super::secret_mutations::prepare_credential_access_guard(raw, &self.0).unwrap()
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_mode(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn credential(id: CredentialId, name: &str) -> Credential {
        Credential {
            id,
            name: name.to_owned(),
            kind: CredentialKind::Password,
            folder_id: None,
            username: Some("user".to_owned()),
        }
    }

    fn leave_batch_unresolved(
        access: &super::super::secret_mutations::PreparedCredentialAccess,
        target: CredentialRef,
    ) {
        let mut coordinator = access.import_coordinator().unwrap();
        coordinator.begin(std::slice::from_ref(&target)).unwrap();
        coordinator
            .store(target, cm_core::Secret::new(b"staged".to_vec()))
            .unwrap();
        assert!(matches!(
            coordinator.resolve_database_outcome(ImportDatabaseOutcome::Unknown),
            cm_storage::ImportSecretResolution::NeedsReconcile(_)
        ));
    }

    #[test]
    fn credential_secret_replace_commits_metadata_and_retires_exact_guard() {
        let workspace = Workspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.access(Arc::clone(&raw));
        let repository = SqliteRepository::open_in_memory().unwrap();
        let existing = repository
            .upsert_credential(&credential(CredentialId::UNSAVED, "before"))
            .unwrap();
        let target = CredentialRef::new(existing, CredentialPurpose::Password);
        leave_batch_unresolved(&access, target.clone());
        let value = credential(existing, "after");
        let mut coordinator = access.import_coordinator().unwrap();

        assert!(matches!(
            reconcile_credential_secret(
                &repository,
                &mut coordinator,
                existing,
                value,
                CredentialSecretIntent {
                    password: SecretChange::Replace(cm_core::Secret::new(b"new-secret".to_vec())),
                    ssh_key: SecretChange::Keep,
                    ssh_passphrase: SecretChange::Keep,
                },
            ),
            Ok(BatchReconcileResult::Committed)
        ));
        assert_eq!(
            repository.get_credential(existing).unwrap().unwrap().name,
            "after"
        );
        assert_eq!(raw.get(&target).unwrap().unwrap().expose(), b"new-secret");
        assert!(access.guarded_store().get(&target).is_ok());
    }

    #[test]
    fn credential_delete_retires_all_pending_purposes_and_metadata() {
        let workspace = Workspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.access(Arc::clone(&raw));
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "ssh".to_owned(),
                kind: CredentialKind::SshKeyWithPassphrase,
                folder_id: None,
                username: Some("user".to_owned()),
            })
            .unwrap();
        let key = CredentialRef::new(id, CredentialPurpose::SshKey);
        let passphrase = CredentialRef::new(id, CredentialPurpose::SshPassphrase);
        let mut batch = access.import_coordinator().unwrap();
        batch.begin(&[key.clone(), passphrase.clone()]).unwrap();
        batch
            .store(key, cm_core::Secret::new(b"key".to_vec()))
            .unwrap();
        batch
            .store(passphrase, cm_core::Secret::new(b"pass".to_vec()))
            .unwrap();
        let _ = batch.resolve_database_outcome(ImportDatabaseOutcome::Unknown);
        drop(batch);
        let mut coordinator = access.import_coordinator().unwrap();

        assert!(matches!(
            reconcile_credential_delete(&repository, &mut coordinator, id),
            Ok(BatchReconcileResult::Committed)
        ));
        assert!(repository.get_credential(id).unwrap().is_none());
        assert!(raw.0.lock().unwrap().is_empty());
        assert!(
            access
                .guarded_store()
                .get(&CredentialRef::new(id, CredentialPurpose::SshKey))
                .is_ok()
        );
    }

    #[test]
    fn connection_delete_retires_exact_inline_secret_and_allows_absent_owner() {
        let workspace = Workspace::new();
        let raw = Arc::new(TestStore::default());
        let access = workspace.access(Arc::clone(&raw));
        let repository = SqliteRepository::open_in_memory().unwrap();
        let value = Connection::new(
            ConnectionId::UNSAVED,
            None,
            "inline".to_owned(),
            ConnectionKind::Rdp,
            ConnectionSettings::Rdp(RdpSettings {
                host: "example.invalid".to_owned(),
                ..RdpSettings::default()
            }),
            Some(CredentialSource::Inline {
                username: "user".to_owned(),
                domain: None,
                has_secret: true,
            }),
            0,
            0,
            0,
        )
        .unwrap();
        let id = repository.upsert_connection(&value).unwrap();
        let target = CredentialRef::for_connection(id, CredentialPurpose::Password);
        leave_batch_unresolved(&access, target.clone());
        let mut coordinator = access.import_coordinator().unwrap();

        assert!(matches!(
            reconcile_connection_delete(&repository, &mut coordinator, id),
            Ok(BatchReconcileResult::Committed)
        ));
        assert!(repository.get_connection(id).unwrap().is_none());
        assert!(raw.get(&target).unwrap().is_none());
        assert!(access.guarded_store().get(&target).is_ok());

        let mut provisional = access.import_coordinator().unwrap();
        provisional.begin(std::slice::from_ref(&target)).unwrap();
        provisional
            .store(
                target.clone(),
                cm_core::Secret::new(b"provisional".to_vec()),
            )
            .unwrap();
        let _ = provisional.resolve_database_outcome(ImportDatabaseOutcome::Unknown);
        drop(provisional);
        let mut coordinator = access.import_coordinator().unwrap();
        assert!(matches!(
            reconcile_connection_delete(&repository, &mut coordinator, id),
            Ok(BatchReconcileResult::Committed)
        ));
        assert!(raw.get(&target).unwrap().is_none());
    }
}
