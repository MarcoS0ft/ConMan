//! Prepared native workspace backend for bounded profile/preferences access
//! and the currently supported saved SSH/RDP session subset.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cm_core::application::{
    AppCommand, AppError, AppField, AppNotification, AppResult, ApplicationControl, BundledFont,
    Capability, CredentialSecretIntent, GatewayPreferences, InlineSecretIntent,
    LocalSettingsIntent, MutationMeta, MutationOutcome, MutationResult, QuickConnectAuth,
    QuickConnectSettings, RequestId, SessionTarget, WorkspaceDto, WorkspaceMutation,
    WorkspaceRevision,
};
use cm_core::{
    AppConfigError, AppConfigStore, AppSettings, Connection, ConnectionKind, ConnectionRepository,
    ConnectionSettings, Credential, CredentialError, CredentialKind, CredentialPurpose,
    CredentialSource, DEFAULT_TERMINAL_FONT_FAMILY, DestinationError, DomainError, Group, GroupId,
    RepositoryError, SessionCommand, SessionDestinationAuthorizer, SessionProvider, SessionStatus,
    SettingKey, SettingsService, SshAuthMethod, SshSettings, TerminalOptions,
    WorkspaceResultOverhead,
};
use cm_session::{
    ChallengeClock, ChallengeIdAllocator, ChallengeRouterError, SessionActor, SessionActorError,
    SessionActorEvent, SessionActorSurface, SessionKey,
};
use cm_storage::{
    SecretCommitError, SecretMutationRepository, SecretMutationTransaction, SqliteRepository,
    WorkspaceSnapshotError,
};

mod backend_import;
mod backend_reconciliation;
mod import_mutations;
mod secret_mutations;
pub use secret_mutations::{
    CredentialAccessInitError, PreparedCredentialAccess, SecretMutationCapability,
    prepare_credential_access_guard,
};

use crate::{
    BackendCommandCompletion, BackendCommandExecution, BackendInitError, NativeBackendEvent,
    NativeCommandBackend, NativeSessionAllocation, OpenSessionExecutionContext,
};

const OUTCOME_CAPACITY: usize = 1_024;
const OUTCOME_RETENTION: Duration = Duration::from_secs(10 * 60);
const MAX_TERMINAL_COLS: u16 = 512;
const MAX_TERMINAL_ROWS: u16 = 256;
const MAX_TERMINAL_CELLS: usize = 131_072;
const MAX_RDP_WIDTH: u16 = 1920;
const MAX_RDP_HEIGHT: u16 = 1080;
const MAX_RDP_SESSIONS: usize = 2;
const MAX_RDP_AGGREGATE_PIXELS: u64 = 4_147_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RdpSessionState {
    key: SessionKey,
    width: u16,
    height: u16,
    clipboard_authority: bool,
    clipboard_revision: Option<u64>,
}

impl RdpSessionState {
    fn pixels(self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

struct RetainedOutcome {
    request_id: RequestId,
    completed_at: Instant,
    outcome: MutationOutcome,
}

struct PendingTerminalSearch {
    request_id: RequestId,
    key: SessionKey,
    search_id: cm_core::TerminalSearchId,
    requested_revision: Option<cm_core::TerminalContentRevision>,
    cancel: bool,
    deadline: Instant,
    reply: std::sync::mpsc::Receiver<cm_core::TerminalSearchReply>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BackendSessionMetadata {
    key: SessionKey,
    saved_connection_id: Option<cm_core::ConnectionId>,
    kind: ConnectionKind,
}

struct WorkspaceCommandBackend {
    repository: SqliteRepository,
    config: Arc<dyn AppConfigStore>,
    dependencies: WorkspaceBackendDependencies,
    actor: SessionActor,
    sessions: [Option<BackendSessionMetadata>; cm_session::MAX_SESSION_ACTOR_SLOTS],
    rdp_sessions: [Option<RdpSessionState>; MAX_RDP_SESSIONS],
    preferences: GatewayPreferences,
    revision: WorkspaceRevision,
    outcomes: VecDeque<RetainedOutcome>,
    pending_searches: [Option<PendingTerminalSearch>; cm_session::MAX_SESSION_ACTOR_SLOTS],
    ready_search_completions: VecDeque<BackendCommandCompletion>,
    secret_access: PreparedCredentialAccess,
    secret_coordinator: Option<secret_mutations::SecretCoordinator>,
    import_previews: backend_import::ImportPreviewManager,
}

/// Required native session adapters. The gateway supplies an authorizer that
/// resolves exactly once and returns the complete approved address set; the
/// provider must consume those addresses without resolving the host again.
pub struct WorkspaceBackendDependencies {
    pub session_provider: Arc<dyn SessionProvider>,
    pub credentials: Arc<dyn cm_core::CredentialStore>,
    pub destination_authorizer: Arc<dyn SessionDestinationAuthorizer>,
    pub challenge_clock: Arc<dyn ChallengeClock>,
}

impl std::fmt::Debug for WorkspaceBackendDependencies {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkspaceBackendDependencies")
            .field("session_provider", &"<injected>")
            .field("credentials", &"<injected>")
            .field("destination_authorizer", &"<injected>")
            .field("challenge_clock", &"<injected>")
            .finish()
    }
}

/// Prepares the shared native workspace backend from already-open dependencies.
/// The caller must acquire the workspace guard before opening the repository or
/// starting the service worker.
pub fn prepare_workspace_backend(
    repository: SqliteRepository,
    config: Arc<dyn AppConfigStore>,
    dependencies: WorkspaceBackendDependencies,
    prepared_access: PreparedCredentialAccess,
) -> Result<Box<dyn NativeCommandBackend>, BackendInitError> {
    Ok(Box::new(WorkspaceCommandBackend::prepare(
        repository,
        config,
        dependencies,
        prepared_access,
    )?))
}

impl WorkspaceCommandBackend {
    fn prepare(
        repository: SqliteRepository,
        config: Arc<dyn AppConfigStore>,
        mut dependencies: WorkspaceBackendDependencies,
        prepared_access: PreparedCredentialAccess,
    ) -> Result<Self, BackendInitError> {
        prepared_access
            .recover_import_batch(&repository)
            .map_err(|_| BackendInitError::new("failed to recover import secret state"))?;
        dependencies.credentials = prepared_access.guarded_store();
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
        let mut ready_search_completions = VecDeque::new();
        ready_search_completions
            .try_reserve_exact(cm_core::application::MAX_ACCEPTED_REQUESTS)
            .map_err(|_| BackendInitError::new("failed to reserve terminal-search completions"))?;
        if ready_search_completions.capacity() < cm_core::application::MAX_ACCEPTED_REQUESTS {
            return Err(BackendInitError::new(
                "failed to reserve terminal-search completions",
            ));
        }

        Ok(WorkspaceCommandBackend {
            repository,
            config,
            actor: SessionActor::new(
                Arc::new(ChallengeIdAllocator::default()),
                Arc::clone(&dependencies.challenge_clock),
            ),
            sessions: [None; cm_session::MAX_SESSION_ACTOR_SLOTS],
            rdp_sessions: [None; MAX_RDP_SESSIONS],
            dependencies,
            preferences,
            revision: WorkspaceRevision(0),
            outcomes,
            pending_searches: std::array::from_fn(|_| None),
            ready_search_completions,
            secret_coordinator: prepared_access.coordinator(),
            secret_access: prepared_access,
            import_previews: Default::default(),
        })
    }

    fn rdp_state_index(&self, key: SessionKey) -> Option<usize> {
        self.rdp_sessions
            .iter()
            .position(|state| state.as_ref().is_some_and(|state| state.key == key))
    }

    fn rdp_state(&self, key: SessionKey) -> Option<&RdpSessionState> {
        self.rdp_sessions
            .iter()
            .flatten()
            .find(|state| state.key == key)
    }

    fn rdp_state_mut(&mut self, key: SessionKey) -> Option<&mut RdpSessionState> {
        self.rdp_sessions
            .iter_mut()
            .flatten()
            .find(|state| state.key == key)
    }

    fn remove_rdp_state(&mut self, key: SessionKey) {
        if let Some(index) = self.rdp_state_index(key) {
            self.rdp_sessions[index] = None;
        }
    }

    fn has_session(&self, key: SessionKey) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|metadata| metadata.key == key)
    }

    fn record_session(
        &mut self,
        key: SessionKey,
        saved_connection_id: Option<cm_core::ConnectionId>,
        kind: ConnectionKind,
    ) {
        for slot in &mut self.sessions {
            if slot.is_some_and(|metadata| {
                metadata.key.id == key.id && metadata.key.generation != key.generation
            }) {
                *slot = None;
            }
        }
        if let Some(slot) = self
            .sessions
            .iter_mut()
            .find(|slot| slot.is_some_and(|metadata| metadata.key == key))
        {
            *slot = Some(BackendSessionMetadata {
                key,
                saved_connection_id,
                kind,
            });
            return;
        }
        let slot = self
            .sessions
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("service and actor share the fixed eight-session bound");
        *slot = Some(BackendSessionMetadata {
            key,
            saved_connection_id,
            kind,
        });
    }

    fn aggregate_rdp_pixels(
        &self,
        replacing: Option<SessionKey>,
        width: u32,
        height: u32,
    ) -> Option<u64> {
        self.rdp_sessions
            .iter()
            .flatten()
            .filter(|state| Some(state.key) != replacing)
            .try_fold(
                u64::from(width).checked_mul(u64::from(height))?,
                |total, state| total.checked_add(state.pixels()),
            )
    }
}

enum CoordinatedFailure {
    Ordinary(AppError),
    Partial {
        id: cm_core::CredentialId,
        metadata_committed: bool,
        changed: bool,
    },
    PartialReference {
        reference: cm_core::application::SecretRefId,
        metadata_committed: bool,
        changed: bool,
    },
}

fn coordinate_credential_secret_upsert(
    repository: &SqliteRepository,
    coordinator: &secret_mutations::SecretCoordinator,
    value: Credential,
    purpose: CredentialPurpose,
    change: cm_core::application::SecretChange,
) -> Result<(cm_core::CredentialId, bool), CoordinatedFailure> {
    let reference = cm_core::application::SecretRefId::Credential {
        id: value.id,
        purpose,
    };
    let creating = value.id.is_unsaved();
    let mut tx = repository
        .begin_secret_mutation()
        .map_err(|_| CoordinatedFailure::Ordinary(AppError::PersistenceFailed))?;
    let mut metadata_unchanged = false;
    if !creating {
        let current = match tx.get_credential(value.id) {
            Ok(current) => current,
            Err(_) => {
                let rolled_back = tx.rollback().is_ok();
                if !rolled_back {
                    coordinator.mark_degraded_reference(reference, true);
                    return Err(CoordinatedFailure::Partial {
                        id: value.id,
                        metadata_committed: true,
                        changed: true,
                    });
                }
                return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
            }
        };
        let Some(current) = current else {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::Partial {
                    id: value.id,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return Err(CoordinatedFailure::Ordinary(AppError::NotFound));
        };
        // This transaction changes one secret purpose only. Converting an
        // existing credential kind could leave other purpose references
        // behind, so type changes must use a separate multi-purpose contract.
        if current.kind != value.kind {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::Partial {
                    id: value.id,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return Err(CoordinatedFailure::Ordinary(AppError::Validation {
                field: AppField::Credential,
            }));
        }
        if !credential_kind_supports(current.kind, purpose) {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::Partial {
                    id: value.id,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return Err(CoordinatedFailure::Ordinary(AppError::Validation {
                field: AppField::Credential,
            }));
        }
        metadata_unchanged = current == value;
    }
    let id = match tx.upsert_credential(&value) {
        Ok(id) => id,
        Err(error) => {
            let rollback = tx.rollback();
            if rollback.is_err() {
                if !creating {
                    coordinator.mark_degraded_reference(reference, true);
                    return Err(CoordinatedFailure::Partial {
                        id: value.id,
                        metadata_committed: true,
                        changed: true,
                    });
                }
                return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
            }
            return Err(CoordinatedFailure::Ordinary(map_repository_error(error)));
        }
    };
    run_credential_secret_transaction(
        coordinator,
        tx,
        id,
        purpose,
        change,
        PasswordTransactionOptions {
            delete_metadata: false,
            creating,
            metadata_unchanged,
            recovery_operation: None,
        },
    )
    .map(|changed| (id, changed))
}

/// Keep the SSH private-key reference stored in the connection settings in
/// sync with the credential object that the connection will actually use.
/// The reference arrives separately from `credential_source` on the wire, so
/// trusting it would allow an unsaved (id 0) or unrelated keychain account to
/// be persisted even when the user selected a saved credential.
fn canonicalize_ssh_public_key_ref(
    connection: &mut Connection,
    groups: &[Group],
    credentials: &[Credential],
) -> Result<(), AppError> {
    if !matches!(
        &connection.settings,
        ConnectionSettings::Ssh(SshSettings {
            auth_method: SshAuthMethod::PublicKey { .. },
            ..
        })
    ) {
        return Ok(());
    }

    let credential_id =
        cm_core::resolve_effective_credential(connection, groups).ok_or(AppError::Validation {
            field: AppField::Credential,
        })?;
    let credential = credentials
        .iter()
        .find(|credential| credential.id == credential_id)
        .ok_or(AppError::NotFound)?;
    if !matches!(
        credential.kind,
        CredentialKind::SshKey | CredentialKind::SshKeyWithPassphrase
    ) {
        return Err(AppError::Validation {
            field: AppField::Credential,
        });
    }
    let ConnectionSettings::Ssh(SshSettings {
        auth_method: SshAuthMethod::PublicKey { key_ref },
        ..
    }) = &mut connection.settings
    else {
        unreachable!("SSH public-key settings were checked above")
    };
    *key_ref = cm_core::CredentialRef::new(credential_id, CredentialPurpose::SshKey);
    Ok(())
}

fn coordinate_credential_delete(
    repository: &SqliteRepository,
    coordinator: &secret_mutations::SecretCoordinator,
    id: cm_core::CredentialId,
    purpose: CredentialPurpose,
    kind: CredentialKind,
) -> Result<(), CoordinatedFailure> {
    let reference = cm_core::application::SecretRefId::Credential { id, purpose };
    let mut tx = repository
        .begin_secret_mutation()
        .map_err(|_| CoordinatedFailure::Ordinary(AppError::PersistenceFailed))?;
    let current = match tx.get_credential(id) {
        Ok(current) => current,
        Err(_) => {
            let rolled_back = tx.rollback().is_ok();
            if !rolled_back {
                return Err(mark_credential_delete_partial(coordinator, reference, id));
            }
            return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
        }
    };
    if current
        .as_ref()
        .is_none_or(|credential| credential.kind != kind)
    {
        if tx.rollback().is_err() {
            return Err(mark_credential_delete_partial(coordinator, reference, id));
        }
        return Err(CoordinatedFailure::Ordinary(AppError::NotFound));
    }
    if let Err(error) = tx.delete_credential(id) {
        let rollback = tx.rollback();
        if rollback.is_err() {
            return Err(mark_credential_delete_partial(coordinator, reference, id));
        }
        return Err(CoordinatedFailure::Ordinary(map_repository_error(error)));
    }
    run_credential_secret_transaction(
        coordinator,
        tx,
        id,
        purpose,
        cm_core::application::SecretChange::Clear,
        PasswordTransactionOptions {
            delete_metadata: true,
            creating: false,
            metadata_unchanged: false,
            recovery_operation: None,
        },
    )
    .map(|_| ())
}

fn mark_credential_delete_partial(
    coordinator: &secret_mutations::SecretCoordinator,
    reference: cm_core::application::SecretRefId,
    id: cm_core::CredentialId,
) -> CoordinatedFailure {
    coordinator.mark_degraded_reference(reference, true);
    if matches!(
        &reference,
        cm_core::application::SecretRefId::Credential {
            purpose: CredentialPurpose::Password,
            ..
        }
    ) {
        CoordinatedFailure::Partial {
            id,
            metadata_committed: true,
            changed: true,
        }
    } else {
        CoordinatedFailure::PartialReference {
            reference,
            metadata_committed: true,
            changed: true,
        }
    }
}

fn coordinate_connection_delete(
    repository: &SqliteRepository,
    coordinator: &secret_mutations::SecretCoordinator,
    id: cm_core::ConnectionId,
) -> Result<(), CoordinatedFailure> {
    use cm_core::application::SecretRefId;
    let reference = SecretRefId::Connection {
        id,
        purpose: CredentialPurpose::Password,
    };
    let key = cm_core::CredentialRef::for_connection(id, CredentialPurpose::Password);
    let unresolved = coordinator.unresolved_operation();
    let degraded = coordinator.degraded_reference();
    if unresolved.is_some() != degraded.is_some()
        || unresolved.is_some_and(|(target, operation)| {
            target != reference || operation != secret_mutations::Operation::Delete
        })
        || degraded.is_some_and(|(target, _)| {
            unresolved.is_some_and(|(journal_target, _)| journal_target != target)
        })
    {
        let (target, metadata_committed) = degraded
            .or_else(|| unresolved.map(|(target, _)| (target, false)))
            .unwrap_or((reference, false));
        return Err(CoordinatedFailure::PartialReference {
            reference: target,
            metadata_committed,
            changed: false,
        });
    }
    let reconciling = unresolved.is_some();
    let mut tx = repository
        .begin_secret_mutation()
        .map_err(|_| CoordinatedFailure::Ordinary(AppError::PersistenceFailed))?;
    let current = match tx.get_connection(id) {
        Ok(current) => current,
        Err(_) => {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::PartialReference {
                    reference,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
        }
    };
    if let Some(connection) = current.as_ref()
        && !matches!(
            connection.credential_source.as_ref(),
            Some(CredentialSource::Inline { .. })
        )
    {
        if tx.rollback().is_err() {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed: true,
                changed: true,
            });
        }
        return Err(if reconciling {
            unresolved_connection_failure(coordinator, reference, false)
        } else {
            CoordinatedFailure::Ordinary(AppError::NotFound)
        });
    }
    if current.is_none() && !reconciling {
        if tx.rollback().is_err() {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed: true,
                changed: true,
            });
        }
        return Err(CoordinatedFailure::Ordinary(AppError::NotFound));
    }
    if current.is_some()
        && let Err(error) = tx.delete_connection(id)
    {
        if tx.rollback().is_err() {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed: true,
                changed: true,
            });
        }
        return Err(CoordinatedFailure::Ordinary(map_repository_error(error)));
    }
    let prior = match coordinator.raw_store().get(&key) {
        Ok(value)
            if value.as_ref().is_none_or(|secret| {
                secret.expose().len() <= secret_mutations::MAX_SECRET_BYTES
            }) =>
        {
            value
        }
        _ => {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::PartialReference {
                    reference,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return if reconciling {
                Err(unresolved_connection_failure(coordinator, reference, false))
            } else {
                Err(CoordinatedFailure::Ordinary(
                    AppError::SecretStoreUnavailable,
                ))
            };
        }
    };
    if !reconciling
        && coordinator
            .begin_entry_for(
                reference,
                secret_mutations::Operation::Delete,
                secret_mutations::SecretCoordinator::operation_id(),
            )
            .is_err()
    {
        let metadata_committed = tx.rollback().is_err();
        if metadata_committed {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed: true,
                changed: true,
            });
        }
        let (target, metadata_committed) = coordinator
            .degraded_reference()
            .unwrap_or((reference, false));
        return Err(CoordinatedFailure::PartialReference {
            reference: target,
            metadata_committed,
            changed: false,
        });
    }
    let delete_result = match coordinator.raw_store().delete(&key) {
        Ok(()) | Err(CredentialError::NotFound) => Ok(()),
        Err(error) => Err(error),
    };
    if delete_result.is_err() {
        let restored = coordinator
            .compensate_uncertain(&key, prior.as_ref())
            .is_ok();
        let rolled_back = tx.rollback().is_ok();
        if restored && rolled_back && !reconciling && coordinator.clear_journal().is_ok() {
            return Err(CoordinatedFailure::Ordinary(AppError::SecretMutationFailed));
        }
        let metadata_committed = if rolled_back {
            unresolved.is_some_and(|_| {
                coordinator
                    .degraded_reference()
                    .is_some_and(|(_, committed)| committed)
            })
        } else {
            true
        };
        coordinator.mark_degraded_reference(reference, metadata_committed);
        return Err(CoordinatedFailure::PartialReference {
            reference,
            metadata_committed,
            changed: !restored || !rolled_back,
        });
    }
    if !reconciling && coordinator.keychain_changed_for(reference, false).is_err() {
        let restored = coordinator.restore(&key, prior.as_ref()).is_ok();
        let rolled_back = tx.rollback().is_ok();
        if restored && rolled_back && coordinator.clear_journal().is_ok() {
            return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
        }
        let metadata_committed = !rolled_back;
        coordinator.mark_degraded_reference(reference, metadata_committed);
        return Err(CoordinatedFailure::PartialReference {
            reference,
            metadata_committed,
            changed: !restored || !rolled_back,
        });
    }
    match tx.commit() {
        Ok(()) => {}
        Err(SecretCommitError::NotCommitted(_)) => {
            let restored = coordinator.restore(&key, prior.as_ref()).is_ok();
            if restored && !reconciling && coordinator.clear_journal().is_ok() {
                return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
            }
            let metadata_committed = unresolved.is_some_and(|_| {
                coordinator
                    .degraded_reference()
                    .is_some_and(|(_, committed)| committed)
            });
            coordinator.mark_degraded_reference(reference, metadata_committed);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed,
                changed: !restored,
            });
        }
        Err(SecretCommitError::Unknown) => {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::PartialReference {
                reference,
                metadata_committed: true,
                changed: true,
            });
        }
    }
    if !reconciling && coordinator.keychain_changed_for(reference, true).is_err() {
        coordinator.mark_degraded_reference(reference, true);
        return Err(CoordinatedFailure::PartialReference {
            reference,
            metadata_committed: true,
            changed: true,
        });
    }
    if coordinator.clear_journal().is_err() {
        coordinator.mark_degraded_reference(reference, true);
        return Err(CoordinatedFailure::PartialReference {
            reference,
            metadata_committed: true,
            changed: true,
        });
    }
    coordinator.clear_degraded();
    Ok(())
}

fn unresolved_connection_failure(
    coordinator: &secret_mutations::SecretCoordinator,
    fallback: cm_core::application::SecretRefId,
    changed: bool,
) -> CoordinatedFailure {
    let (reference, metadata_committed) = coordinator
        .degraded_reference()
        .unwrap_or((fallback, false));
    CoordinatedFailure::PartialReference {
        reference,
        metadata_committed,
        changed,
    }
}

fn coordinate_unresolved_cleanup(
    repository: &SqliteRepository,
    coordinator: &secret_mutations::SecretCoordinator,
    id: cm_core::CredentialId,
    purpose: CredentialPurpose,
    operation: secret_mutations::Operation,
) -> Result<(), CoordinatedFailure> {
    let tx = repository
        .begin_secret_mutation()
        .map_err(|_| CoordinatedFailure::Ordinary(AppError::PersistenceFailed))?;
    run_credential_secret_transaction(
        coordinator,
        tx,
        id,
        purpose,
        cm_core::application::SecretChange::Clear,
        PasswordTransactionOptions {
            delete_metadata: false,
            creating: false,
            metadata_unchanged: false,
            recovery_operation: Some(operation),
        },
    )
    .map(|_| ())
}

struct PasswordTransactionOptions {
    delete_metadata: bool,
    creating: bool,
    metadata_unchanged: bool,
    recovery_operation: Option<secret_mutations::Operation>,
}

fn run_credential_secret_transaction(
    coordinator: &secret_mutations::SecretCoordinator,
    tx: Box<dyn SecretMutationTransaction + '_>,
    id: cm_core::CredentialId,
    purpose: CredentialPurpose,
    change: cm_core::application::SecretChange,
    options: PasswordTransactionOptions,
) -> Result<bool, CoordinatedFailure> {
    use cm_core::application::SecretChange;
    let PasswordTransactionOptions {
        delete_metadata,
        creating,
        metadata_unchanged,
        recovery_operation,
    } = options;
    let reference = cm_core::application::SecretRefId::Credential { id, purpose };
    let key = cm_core::CredentialRef::new(id, purpose);
    let unresolved = coordinator.degraded_reference();
    let expected_operation = recovery_operation.unwrap_or({
        if creating {
            secret_mutations::Operation::Create
        } else if delete_metadata {
            secret_mutations::Operation::Delete
        } else if matches!(&change, SecretChange::Replace(_)) {
            secret_mutations::Operation::Replace
        } else {
            secret_mutations::Operation::Clear
        }
    });
    let journal_operation = coordinator.unresolved_operation();
    if unresolved.is_some() != journal_operation.is_some()
        || journal_operation.is_some_and(|(unresolved_reference, unresolved_operation)| {
            unresolved_reference != reference || unresolved_operation != expected_operation
        })
    {
        let rolled_back = tx.rollback().is_ok();
        let (reference, metadata_committed) = unresolved
            .or_else(|| journal_operation.map(|(reference, _)| (reference, false)))
            .unwrap_or((reference, false));
        if !rolled_back {
            coordinator.mark_degraded_reference(reference, true);
        }
        return Err(CoordinatedFailure::PartialReference {
            reference,
            metadata_committed: if rolled_back {
                metadata_committed
            } else {
                true
            },
            changed: !rolled_back,
        });
    }
    if unresolved.is_some_and(|(degraded_ref, _)| degraded_ref != reference) {
        if tx.rollback().is_err() {
            let (degraded_ref, _) = unresolved.expect("checked unresolved record");
            coordinator.mark_degraded_reference(degraded_ref, true);
            return Err(CoordinatedFailure::PartialReference {
                reference: degraded_ref,
                metadata_committed: true,
                changed: true,
            });
        }
        let (degraded_ref, metadata_committed) = unresolved.expect("checked unresolved record");
        return Err(CoordinatedFailure::PartialReference {
            reference: degraded_ref,
            metadata_committed,
            changed: false,
        });
    }
    let reconciling = unresolved.is_some();
    let prior = match coordinator.raw_store().get(&key) {
        Ok(value)
            if value.as_ref().is_none_or(|secret| {
                secret.expose().len() <= secret_mutations::MAX_SECRET_BYTES
            }) =>
        {
            value
        }
        _ => {
            let rollback = tx.rollback();
            if rollback.is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::Partial {
                    id,
                    metadata_committed: true,
                    changed: true,
                });
            }
            if reconciling {
                return Err(CoordinatedFailure::Partial {
                    id,
                    metadata_committed: unresolved.unwrap().1,
                    changed: false,
                });
            }
            return Err(CoordinatedFailure::Ordinary(
                AppError::SecretStoreUnavailable,
            ));
        }
    };
    if matches!(&change, SecretChange::Replace(secret) if secret.expose().len() > secret_mutations::MAX_SECRET_BYTES)
    {
        if tx.rollback().is_err() {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::Partial {
                id,
                metadata_committed: true,
                changed: true,
            });
        }
        if reconciling {
            let metadata_committed = unresolved.expect("reconciliation record").1;
            return Err(CoordinatedFailure::Partial {
                id,
                metadata_committed,
                changed: false,
            });
        }
        return Err(CoordinatedFailure::Ordinary(AppError::ResourceLimit));
    }
    if metadata_unchanged {
        let same_secret = match &change {
            SecretChange::Replace(secret) => prior
                .as_ref()
                .is_some_and(|stored| stored.expose() == secret.expose()),
            SecretChange::Clear => prior.is_none(),
            SecretChange::Keep => true,
        };
        if same_secret && !reconciling {
            if tx.rollback().is_err() {
                coordinator.mark_degraded_reference(reference, true);
                return Err(CoordinatedFailure::Partial {
                    id,
                    metadata_committed: true,
                    changed: true,
                });
            }
            return Ok(false);
        }
    }
    if !reconciling
        && coordinator
            .begin_entry_for(
                reference,
                if creating {
                    secret_mutations::Operation::Create
                } else if delete_metadata {
                    secret_mutations::Operation::Delete
                } else if matches!(&change, SecretChange::Replace(_)) {
                    secret_mutations::Operation::Replace
                } else {
                    secret_mutations::Operation::Clear
                },
                secret_mutations::SecretCoordinator::operation_id(),
            )
            .is_err()
    {
        let rollback = tx.rollback();
        let metadata_committed = rollback.is_err();
        coordinator.mark_degraded_reference(reference, metadata_committed);
        return Err(CoordinatedFailure::Partial {
            id,
            metadata_committed,
            changed: metadata_committed,
        });
    }
    let keychain_result = match &change {
        SecretChange::Replace(secret) => coordinator.raw_store().store(&key, secret),
        SecretChange::Keep => Ok(()),
        SecretChange::Clear => match coordinator.raw_store().delete(&key) {
            Ok(()) | Err(CredentialError::NotFound) => Ok(()),
            Err(error) => Err(error),
        },
    };
    if keychain_result.is_err() {
        let restored = coordinator
            .compensate_uncertain(&key, prior.as_ref())
            .is_ok();
        let rolled_back = tx.rollback().is_ok();
        if restored && rolled_back && !reconciling && coordinator.clear_journal().is_ok() {
            return Err(CoordinatedFailure::Ordinary(AppError::SecretMutationFailed));
        }
        let metadata_committed = if rolled_back {
            unresolved.is_some_and(|(_, committed)| committed)
        } else {
            true
        };
        coordinator.mark_degraded_reference(reference, metadata_committed);
        return Err(CoordinatedFailure::Partial {
            id,
            metadata_committed,
            changed: !restored || !rolled_back,
        });
    }
    if !reconciling && coordinator.keychain_changed_for(reference, false).is_err() {
        let restored = coordinator.restore(&key, prior.as_ref()).is_ok();
        let rolled_back = tx.rollback().is_ok();
        if restored && rolled_back && coordinator.clear_journal().is_ok() {
            return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
        }
        let metadata_committed = !rolled_back;
        coordinator.mark_degraded_reference(reference, metadata_committed);
        return Err(CoordinatedFailure::Partial {
            id,
            metadata_committed,
            changed: !restored || !rolled_back,
        });
    }
    match tx.commit() {
        Ok(()) => {}
        Err(SecretCommitError::NotCommitted(_)) => {
            let restored = coordinator.restore(&key, prior.as_ref()).is_ok();
            if restored && !reconciling && coordinator.clear_journal().is_ok() {
                return Err(CoordinatedFailure::Ordinary(AppError::PersistenceFailed));
            }
            // `NotCommitted` is the storage proof that its explicit rollback
            // succeeded; only the prior unresolved record can contribute a
            // committed hint during reconciliation.
            let metadata_committed = unresolved.is_some_and(|(_, committed)| committed);
            coordinator.mark_degraded_reference(reference, metadata_committed);
            return Err(CoordinatedFailure::Partial {
                id,
                metadata_committed,
                changed: !restored,
            });
        }
        Err(SecretCommitError::Unknown) => {
            coordinator.mark_degraded_reference(reference, true);
            return Err(CoordinatedFailure::Partial {
                id,
                metadata_committed: true,
                changed: true,
            });
        }
    }
    if !reconciling && coordinator.keychain_changed_for(reference, true).is_err() {
        coordinator.mark_degraded_reference(reference, true);
        return Err(CoordinatedFailure::Partial {
            id,
            metadata_committed: true,
            changed: true,
        });
    }
    if coordinator.clear_journal().is_err() {
        coordinator.mark_degraded_reference(reference, true);
        return Err(CoordinatedFailure::Partial {
            id,
            metadata_committed: true,
            changed: true,
        });
    }
    coordinator.clear_degraded();
    Ok(true)
}

fn partial_for_degraded(
    coordinator: &secret_mutations::SecretCoordinator,
    revision: WorkspaceRevision,
) -> AppError {
    let (reference, committed) = coordinator.degraded_reference().unwrap_or((
        cm_core::application::SecretRefId::Credential {
            id: cm_core::CredentialId::UNSAVED,
            purpose: CredentialPurpose::Password,
        },
        false,
    ));
    partial_reconcile_error_reference(reference, committed, revision)
}

fn partial_reconcile_error(
    id: cm_core::CredentialId,
    metadata_committed: bool,
    current_revision: WorkspaceRevision,
) -> AppError {
    partial_reconcile_error_reference(
        cm_core::application::SecretRefId::Credential {
            id,
            purpose: CredentialPurpose::Password,
        },
        metadata_committed,
        current_revision,
    )
}

fn partial_credential_reconcile_error(
    id: cm_core::CredentialId,
    purpose: CredentialPurpose,
    metadata_committed: bool,
    current_revision: WorkspaceRevision,
) -> AppError {
    partial_reconcile_error_reference(
        cm_core::application::SecretRefId::Credential { id, purpose },
        metadata_committed,
        current_revision,
    )
}

fn partial_reconcile_error_reference(
    reference: cm_core::application::SecretRefId,
    metadata_committed: bool,
    current_revision: WorkspaceRevision,
) -> AppError {
    AppError::PartialRequiresReconcile {
        metadata_committed,
        current_revision,
        affected: vec![reference].into_boxed_slice(),
        affected_total: 1,
        affected_truncated: false,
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
    fn execute_with_completion(
        &mut self,
        request_id: RequestId,
        session: Option<crate::NativeSessionAllocation>,
        command: AppCommand,
        context: OpenSessionExecutionContext,
    ) -> BackendCommandExecution {
        if Self::is_search_command(&command) {
            if session.is_some() || context.dispatch_authority().is_some() {
                return BackendCommandExecution::Immediate(Err(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Setup,
                }));
            }
            return match self.queue_search_command(request_id, command) {
                Ok(()) => BackendCommandExecution::Pending,
                Err(error) => BackendCommandExecution::Immediate(Err(error)),
            };
        }
        BackendCommandExecution::Immediate(self.execute(request_id, session, command, context))
    }

    fn try_recv_command_completion(&mut self) -> Option<BackendCommandCompletion> {
        self.poll_terminal_search_completion()
    }

    fn execute(
        &mut self,
        request_id: RequestId,
        session: Option<crate::NativeSessionAllocation>,
        command: AppCommand,
        context: OpenSessionExecutionContext,
    ) -> Result<AppResult, AppError> {
        self.import_previews.expire(Instant::now());
        let is_open = matches!(&command, AppCommand::OpenSession { .. });
        if is_open != session.is_some() || (context.dispatch_authority().is_some() && !is_open) {
            return Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            });
        }
        match command {
            AppCommand::Bootstrap => self.bootstrap().map(AppResult::Bootstrap),
            AppCommand::ListWorkspace => {
                let recovery_required = self
                    .secret_access
                    .unresolved_recovery_refs()
                    .map_err(|_| AppError::PersistenceFailed)?;
                self.load_workspace(WorkspaceResultOverhead::Workspace {
                    recovery_required: &recovery_required,
                })
                .map(AppResult::Workspace)
            }
            AppCommand::QueryOutcome {
                original_request_id,
            } => Ok(AppResult::MutationOutcome(
                self.query_outcome(original_request_id),
            )),
            AppCommand::RequestControl => Err(unavailable(Capability::ControlTransfer)),
            AppCommand::Mutate { meta, operation } => {
                self.reserve_outcome(request_id);
                let result = match operation {
                    WorkspaceMutation::ImportCommit {
                        preview_id,
                        preview_revision,
                    } => self
                        .commit_import(request_id, meta, preview_id, preview_revision)
                        .map(|value| (value, true)),
                    operation => self.mutate(meta, operation),
                };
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
            AppCommand::ImportPreview {
                format,
                filename,
                bytes,
            } => self.prepare_import_preview(format, filename, bytes),
            AppCommand::ExportSecretFree => self.export_secret_free(),
            AppCommand::OpenSession { target, size } => self.open_session(
                session.expect("service allocates session opens"),
                target,
                size,
                &context,
            ),
            AppCommand::CloseSession {
                session_id,
                session_generation,
            } => self.close_session(SessionKey {
                id: session_id,
                generation: session_generation,
            }),
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input,
            } => self.admit_session(
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                SessionCommand::Input(input),
            ),
            AppCommand::ResizeSession {
                session_id,
                session_generation,
                cols,
                rows,
            } => self.resize_session(
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                cols,
                rows,
            ),
            AppCommand::ResizeRdpSession {
                session_id,
                session_generation,
                width,
                height,
            } => self.resize_rdp_session(
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                width,
                height,
            ),
            AppCommand::SetViewport {
                session_id,
                session_generation,
                offset,
            } => self.set_viewport(
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                offset,
            ),
            AppCommand::StartTerminalSearch { .. }
            | AppCommand::ContinueTerminalSearch { .. }
            | AppCommand::CancelTerminalSearch { .. } => Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            }),
            AppCommand::DetachSession {
                session_id,
                session_generation,
            } => self.detach_session(SessionKey {
                id: session_id,
                generation: session_generation,
            }),
            AppCommand::AttachSession {
                session_id,
                session_generation,
            } => self.attach_session(SessionKey {
                id: session_id,
                generation: session_generation,
            }),
            AppCommand::ClipboardPasteText {
                session_id,
                session_generation,
                text,
            } => self.paste_clipboard_text(
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                text,
            ),
            command @ AppCommand::RespondChallenge { .. } => self
                .actor
                .respond_challenge(command)
                .map(|()| AppResult::ChallengeResponded)
                .map_err(map_challenge_error),
        }
    }

    fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
        self.import_previews.expire(Instant::now());
        let event = self.actor.try_poll_event()?;
        if let SessionActorEvent::Status { key, status } = &event
            && self.rdp_state(*key).is_some()
        {
            if status == &SessionStatus::Connected {
                self.activate_rdp_clipboard(*key);
            } else {
                self.deactivate_rdp_clipboard(*key);
            }
        }
        match event {
            SessionActorEvent::RdpClipboard { key, event } => match event {
                cm_core::RdpClipboardEvent::RemoteContent {
                    revision,
                    content: cm_core::RemoteClipboardContent::Text(text),
                } if self
                    .rdp_state(key)
                    .is_some_and(|state| state.clipboard_authority)
                    && self.has_session(key) =>
                {
                    Some(NativeBackendEvent::RemoteClipboardText {
                        session_id: key.id,
                        session_generation: key.generation,
                        revision: revision.0,
                        text,
                    })
                }
                _ => None,
            },
            event => Some(map_session_actor_event(event)),
        }
    }

    fn try_recv_retired_session(&mut self) -> Option<crate::NativeSessionAllocation> {
        let key = self.actor.try_recv_retired_session()?;
        if let Some(slot) = self
            .sessions
            .iter_mut()
            .find(|slot| slot.is_some_and(|metadata| metadata.key == key))
        {
            *slot = None;
        }
        self.remove_rdp_state(key);
        Some(NativeSessionAllocation {
            session_id: key.id,
            generation: key.generation,
        })
    }

    fn handle_notification_overflow(
        &mut self,
        overflow: cm_core::application::CriticalOverflow,
    ) -> Option<cm_core::application::CriticalOverflow> {
        let key = SessionKey {
            id: overflow.session_id,
            generation: overflow.generation,
        };
        match overflow.action {
            cm_core::application::OverflowAction::CancelChallenge => {
                let _ = self.actor.cancel(key);
                None
            }
            cm_core::application::OverflowAction::CancelSession => {
                self.deactivate_rdp_clipboard(key);
                let _ = self.actor.cancel(key);
                None
            }
            cm_core::application::OverflowAction::ResyncSurface => {
                match self.actor.refresh_surface(key) {
                    cm_core::AdmissionResult::Accepted { .. } => None,
                    cm_core::AdmissionResult::Full
                    | cm_core::AdmissionResult::Closed
                    | cm_core::AdmissionResult::Unsupported { .. }
                    | cm_core::AdmissionResult::Unavailable { .. }
                    | cm_core::AdmissionResult::ResourceLimit { .. }
                    | cm_core::AdmissionResult::SequenceExhausted => {
                        self.deactivate_rdp_clipboard(key);
                        let _ = self.actor.cancel(key);
                        Some(cm_core::application::CriticalOverflow {
                            action: cm_core::application::OverflowAction::CancelSession,
                            ..overflow
                        })
                    }
                }
            }
        }
    }

    fn fail_closed_notification_overflow(&mut self) {
        let sessions = self.sessions;
        for metadata in sessions.iter().flatten().copied() {
            self.deactivate_rdp_clipboard(metadata.key);
            let _ = self.actor.cancel(metadata.key);
        }
    }
}

fn map_session_actor_event(event: SessionActorEvent) -> NativeBackendEvent {
    match event {
        SessionActorEvent::Surface { key, surface } => match surface {
            SessionActorSurface::Terminal(surface) => NativeBackendEvent::TerminalSurface {
                session_id: key.id,
                session_generation: key.generation,
                surface,
            },
            SessionActorSurface::Framebuffer(frame) => NativeBackendEvent::RdpFrame {
                session_id: key.id,
                session_generation: key.generation,
                frame,
            },
        },
        SessionActorEvent::Status { key, status } => {
            NativeBackendEvent::Notification(AppNotification::SessionChanged {
                session_id: key.id,
                session_generation: key.generation,
                status: status_to_application(status),
            })
        }
        SessionActorEvent::Challenge { challenge, .. } => {
            NativeBackendEvent::Notification(AppNotification::ChallengeIssued { challenge })
        }
        SessionActorEvent::RdpResizeReady { key } => {
            NativeBackendEvent::Notification(AppNotification::RdpResizeReady {
                session_id: key.id,
                session_generation: key.generation,
            })
        }
        SessionActorEvent::RdpClipboard { .. } => {
            unreachable!("clipboard events are handled with the exact session key")
        }
    }
}

impl WorkspaceCommandBackend {
    fn schedule_terminal_search(
        &mut self,
        request_id: RequestId,
        key: SessionKey,
        search_id: cm_core::TerminalSearchId,
        requested_revision: Option<cm_core::TerminalContentRevision>,
        cancel: bool,
        operation: cm_core::TerminalSearchOperation,
    ) -> Result<(), AppError> {
        let existing = self
            .pending_searches
            .iter()
            .position(|pending| pending.as_ref().is_some_and(|pending| pending.key == key));
        let free = self.pending_searches.iter().position(Option::is_none);
        let slot = existing.or(free).ok_or(AppError::ResourceLimit)?;
        if existing.is_some()
            && self.ready_search_completions.len() >= cm_core::application::MAX_ACCEPTED_REQUESTS
        {
            return Err(AppError::ResourceLimit);
        }
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        self.actor
            .search_terminal(key, operation, reply_tx)
            .map_err(|_| AppError::StaleSession)?;
        if let Some(previous) = self.pending_searches[slot].take() {
            let result = if previous.cancel {
                Err(AppError::ResourceLimit)
            } else {
                Ok(AppResult::TerminalSearch(
                    cm_core::TerminalSearchReply::Result {
                        search_id: previous.search_id,
                        owner_content_revision: previous
                            .requested_revision
                            .expect("non-cancel search has a request revision"),
                        outcome: cm_core::TerminalSearchOutcome::SearchExpired,
                    },
                ))
            };
            self.ready_search_completions
                .push_back(BackendCommandCompletion {
                    request_id: previous.request_id,
                    result,
                });
        }
        self.pending_searches[slot] = Some(PendingTerminalSearch {
            request_id,
            key,
            search_id,
            requested_revision,
            cancel,
            deadline: Instant::now() + Duration::from_secs(2),
            reply: reply_rx,
        });
        Ok(())
    }

    fn poll_terminal_search_completion(&mut self) -> Option<BackendCommandCompletion> {
        if let Some(completion) = self.ready_search_completions.pop_front() {
            return Some(completion);
        }
        for index in 0..self.pending_searches.len() {
            let Some(pending) = self.pending_searches[index].as_ref() else {
                continue;
            };
            if !self.has_session(pending.key) {
                let pending = self.pending_searches[index].take()?;
                return Some(BackendCommandCompletion {
                    request_id: pending.request_id,
                    result: Err(AppError::StaleSession),
                });
            }
            if Instant::now() >= pending.deadline {
                let pending = self.pending_searches[index].take()?;
                if !pending.cancel {
                    let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
                    let _ = self.actor.search_terminal(
                        pending.key,
                        cm_core::TerminalSearchOperation::Cancel {
                            search_id: pending.search_id,
                        },
                        cancel_tx,
                    );
                    drop(cancel_rx);
                    return Some(BackendCommandCompletion {
                        request_id: pending.request_id,
                        result: Ok(AppResult::TerminalSearch(
                            cm_core::TerminalSearchReply::Result {
                                search_id: pending.search_id,
                                owner_content_revision: pending
                                    .requested_revision
                                    .expect("non-cancel search has a request revision"),
                                outcome: cm_core::TerminalSearchOutcome::SearchExpired,
                            },
                        )),
                    });
                }
                return Some(BackendCommandCompletion {
                    request_id: pending.request_id,
                    result: Err(AppError::ResourceLimit),
                });
            }
            match pending.reply.try_recv() {
                Ok(reply) => {
                    let pending = self.pending_searches[index].take()?;
                    let result = self.map_terminal_search_reply(&pending, reply);
                    return Some(BackendCommandCompletion {
                        request_id: pending.request_id,
                        result,
                    });
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    let pending = self.pending_searches[index].take()?;
                    return Some(BackendCommandCompletion {
                        request_id: pending.request_id,
                        result: Err(AppError::StaleSession),
                    });
                }
            }
        }
        None
    }

    fn map_terminal_search_reply(
        &self,
        pending: &PendingTerminalSearch,
        reply: cm_core::TerminalSearchReply,
    ) -> Result<AppResult, AppError> {
        use cm_core::{TerminalSearchOutcome as O, TerminalSearchReply as R};
        match reply {
            R::Result {
                search_id,
                owner_content_revision,
                outcome,
            } if !pending.cancel
                && search_id == pending.search_id
                && Some(owner_content_revision) == pending.requested_revision =>
            {
                if outcome == O::NotTerminal {
                    return Err(AppError::Validation {
                        field: AppField::Input,
                    });
                }
                Ok(AppResult::TerminalSearch(R::Result {
                    search_id,
                    owner_content_revision,
                    outcome,
                }))
            }
            R::Cancelled { search_id } if pending.cancel && search_id == pending.search_id => {
                Ok(AppResult::TerminalSearch(R::Cancelled { search_id }))
            }
            R::Rejected { search_id, outcome }
                if search_id == pending.search_id && outcome == O::NotTerminal =>
            {
                Err(AppError::Validation {
                    field: AppField::Input,
                })
            }
            R::Rejected {
                search_id,
                outcome: O::ResourceLimit,
            } if search_id == pending.search_id => Err(AppError::ResourceLimit),
            _ => Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            }),
        }
    }

    fn queue_search_command(
        &mut self,
        request_id: RequestId,
        command: AppCommand,
    ) -> Result<(), AppError> {
        use AppCommand as C;
        match command {
            C::StartTerminalSearch {
                session_id,
                session_generation,
                search_id,
                query,
                direction,
                from,
            } => self.schedule_terminal_search(
                request_id,
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                search_id,
                Some(from.owner_content_revision),
                false,
                cm_core::TerminalSearchOperation::Start {
                    search_id,
                    query,
                    direction,
                    from,
                },
            ),
            C::ContinueTerminalSearch {
                session_id,
                session_generation,
                search_id,
                from,
            } => self.schedule_terminal_search(
                request_id,
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                search_id,
                Some(from.owner_content_revision),
                false,
                cm_core::TerminalSearchOperation::Continue { search_id, from },
            ),
            C::CancelTerminalSearch {
                session_id,
                session_generation,
                search_id,
            } => self.schedule_terminal_search(
                request_id,
                SessionKey {
                    id: session_id,
                    generation: session_generation,
                },
                search_id,
                None,
                true,
                cm_core::TerminalSearchOperation::Cancel { search_id },
            ),
            _ => Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            }),
        }
    }

    fn is_search_command(command: &AppCommand) -> bool {
        matches!(
            command,
            AppCommand::StartTerminalSearch { .. }
                | AppCommand::ContinueTerminalSearch { .. }
                | AppCommand::CancelTerminalSearch { .. }
        )
    }

    fn open_session(
        &mut self,
        allocation: NativeSessionAllocation,
        target: SessionTarget,
        size: cm_core::TerminalSize,
        context: &OpenSessionExecutionContext,
    ) -> Result<AppResult, AppError> {
        let connection_id = match target {
            SessionTarget::Saved(connection_id) => connection_id,
            SessionTarget::QuickConnect { target, auth } => {
                if context.dispatch_authority().is_none() {
                    return Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    });
                }
                return self.open_quick_connect_session(allocation, target, auth, size, context);
            }
            SessionTarget::GatewayTerminal => {
                if context.dispatch_authority().is_some() {
                    return Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    });
                }
                return Err(unavailable(Capability::GatewayTerminal));
            }
        };
        if context.dispatch_authority().is_some() {
            return Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            });
        }
        let recovery_required = self
            .secret_access
            .unresolved_recovery_refs()
            .map_err(|_| AppError::PersistenceFailed)?;
        let snapshot = self.load_workspace(WorkspaceResultOverhead::Workspace {
            recovery_required: &recovery_required,
        })?;
        let connection = snapshot
            .connections
            .iter()
            .find(|connection| connection.id == connection_id)
            .ok_or(AppError::NotFound)?;
        if let Some((degraded_id, metadata_committed)) = self
            .secret_coordinator
            .as_ref()
            .and_then(|coordinator| coordinator.degraded_credential_password())
            && cm_core::resolve_effective_credential(connection, &snapshot.groups)
                == Some(degraded_id)
        {
            return Err(partial_reconcile_error(
                degraded_id,
                metadata_committed,
                self.revision,
            ));
        }
        let inline_reference = cm_core::application::SecretRefId::Connection {
            id: connection_id,
            purpose: CredentialPurpose::Password,
        };
        if matches!(
            connection.credential_source.as_ref(),
            Some(CredentialSource::Inline { .. })
        ) && let Some((reference, metadata_committed)) = self
            .secret_coordinator
            .as_ref()
            .and_then(|coordinator| coordinator.degraded_reference())
            && reference == inline_reference
        {
            return Err(partial_reconcile_error_reference(
                reference,
                metadata_committed,
                self.revision,
            ));
        }
        if connection.kind == ConnectionKind::Rdp {
            return self.open_rdp_session(allocation, connection, &snapshot);
        }
        validate_terminal_size(size.cols, size.rows)?;
        if connection.kind == ConnectionKind::Telnet {
            let ConnectionSettings::Telnet(settings) = &connection.settings else {
                return Err(AppError::PersistenceFailed);
            };
            let authorized = self
                .dependencies
                .destination_authorizer
                .resolve(ConnectionKind::Telnet, &settings.host, settings.port)
                .map_err(map_destination_error)?;
            let target = authorized.into_network_target();
            target
                .validate_for_port(settings.port)
                .map_err(map_destination_error)?;

            let key = SessionKey {
                id: allocation.session_id,
                generation: allocation.generation,
            };
            let reservation = self.actor.reserve(key).map_err(map_actor_error)?;
            let provider_result = self.dependencies.session_provider.connect_telnet(
                settings,
                target,
                size,
                TerminalOptions {
                    max_scrollback: self.preferences.scrollback_limit as usize,
                },
            );
            let session = match provider_result {
                Ok(session) => session,
                Err(_) => {
                    let _ = self.actor.abort(reservation);
                    return Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    });
                }
            };
            let status = status_to_application(session.status());
            return match self.actor.commit(reservation, session) {
                Ok(()) => {
                    self.record_session(key, Some(connection_id), ConnectionKind::Telnet);
                    Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                        id: key.id,
                        generation: key.generation,
                        saved_connection_id: Some(connection_id),
                        kind: ConnectionKind::Telnet,
                        status,
                        rdp_resize_ready: false,
                    }))
                }
                Err(error) => {
                    let session = error.session;
                    session.cancel_handle().cancel();
                    session.shutdown();
                    let _ = self.actor.abort(reservation);
                    Err(map_actor_error(error.reason))
                }
            };
        }
        if connection.kind != ConnectionKind::Ssh {
            return Err(AppError::CapabilityUnavailable {
                capability: capability_for_kind(connection.kind),
            });
        }
        let ConnectionSettings::Ssh(settings) = &connection.settings else {
            return Err(AppError::PersistenceFailed);
        };
        if matches!(&settings.auth_method, SshAuthMethod::Password)
            && let Some(credential_id) =
                cm_core::resolve_effective_credential(connection, &snapshot.groups)
            && snapshot
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .is_none_or(|credential| credential.kind != CredentialKind::Password)
        {
            return Err(AppError::Validation {
                field: AppField::Credential,
            });
        }
        let authorized = self
            .dependencies
            .destination_authorizer
            .resolve(ConnectionKind::Ssh, &settings.host, settings.port)
            .map_err(map_destination_error)?;
        let target = authorized.into_network_target();
        target
            .validate_for_port(settings.port)
            .map_err(map_destination_error)?;

        let key = SessionKey {
            id: allocation.session_id,
            generation: allocation.generation,
        };
        let reservation = self.actor.reserve(key).map_err(map_actor_error)?;
        let effective_settings = effective_ssh_settings(
            connection,
            &snapshot.groups,
            settings,
            &snapshot.credentials,
        );
        let router = match self.actor.challenge_router(reservation) {
            Ok(router) => router,
            Err(error) => {
                let _ = self.actor.abort(reservation);
                return Err(map_actor_error(error));
            }
        };
        let auth = match self.resolve_ssh_auth(
            connection,
            &snapshot.groups,
            &snapshot.credentials,
            &effective_settings,
            router.keyboard_interactive_handler(),
        ) {
            Ok(auth) => auth,
            Err(error) => {
                let _ = self.actor.abort(reservation);
                return Err(error);
            }
        };
        let verifier = router.host_key_verifier();
        let provider_result = self.dependencies.session_provider.connect_ssh(
            &effective_settings,
            target,
            auth,
            verifier,
            size,
            TerminalOptions {
                max_scrollback: self.preferences.scrollback_limit as usize,
            },
        );
        let session = match provider_result {
            Ok(session) => session,
            Err(_) => {
                let _ = self.actor.abort(reservation);
                return Err(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Setup,
                });
            }
        };
        let status = status_to_application(session.status());
        match self.actor.commit(reservation, session) {
            Ok(()) => {
                self.record_session(key, Some(connection_id), ConnectionKind::Ssh);
                Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    saved_connection_id: Some(connection_id),
                    kind: ConnectionKind::Ssh,
                    status,
                    rdp_resize_ready: false,
                }))
            }
            Err(error) => {
                let session = error.session;
                session.cancel_handle().cancel();
                session.shutdown();
                let _ = self.actor.abort(reservation);
                Err(map_actor_error(error.reason))
            }
        }
    }

    fn open_quick_connect_session(
        &mut self,
        allocation: NativeSessionAllocation,
        target: QuickConnectSettings,
        auth: QuickConnectAuth,
        size: cm_core::TerminalSize,
        context: &OpenSessionExecutionContext,
    ) -> Result<AppResult, AppError> {
        if !target.matches_auth(&auth) {
            return Err(AppError::Validation {
                field: AppField::Credential,
            });
        }
        let key = SessionKey {
            id: allocation.session_id,
            generation: allocation.generation,
        };
        match (target, auth) {
            (
                QuickConnectSettings::Ssh {
                    host,
                    port,
                    username,
                },
                QuickConnectAuth::SshPassword(password),
            ) => {
                validate_terminal_size(size.cols, size.rows)?;
                if username.trim().is_empty() {
                    return Err(AppError::Validation {
                        field: AppField::Username,
                    });
                }
                let settings = SshSettings {
                    host,
                    port,
                    username,
                    auth_method: SshAuthMethod::Password,
                };
                let authorized = self
                    .dependencies
                    .destination_authorizer
                    .resolve(ConnectionKind::Ssh, &settings.host, settings.port)
                    .map_err(map_destination_error)?;
                let network_target = authorized.into_network_target();
                network_target
                    .validate_for_port(settings.port)
                    .map_err(map_destination_error)?;
                let reservation = self.actor.reserve(key).map_err(map_actor_error)?;
                let verifier = match self.actor.challenge_router(reservation) {
                    Ok(router) => router.host_key_verifier(),
                    Err(error) => {
                        let _ = self.actor.abort(reservation);
                        return Err(map_actor_error(error));
                    }
                };
                let provider = Arc::clone(&self.dependencies.session_provider);
                let options = TerminalOptions {
                    max_scrollback: self.preferences.scrollback_limit as usize,
                };
                let mut handoff_args = Some((network_target, password, verifier));
                let mut provider_result = None;
                let mut handoff = || {
                    let (network_target, password, verifier) =
                        handoff_args.take().expect("provider handoff runs once");
                    provider_result = Some(provider.connect_ssh(
                        &settings,
                        network_target,
                        cm_core::ssh::SshAuthInput::Password(password),
                        verifier,
                        size,
                        options,
                    ))
                };
                if context
                    .with_authorized_provider_handoff(&mut handoff)
                    .is_err()
                {
                    let _ = self.actor.abort(reservation);
                    return Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    });
                }
                let session = match provider_result.expect("authorized provider callback ran") {
                    Ok(session) => session,
                    Err(_) => {
                        let _ = self.actor.abort(reservation);
                        return Err(AppError::SessionFailed {
                            reason: cm_core::application::SessionFailureKind::Setup,
                        });
                    }
                };
                let status = status_to_application(session.status());
                match self.actor.commit(reservation, session) {
                    Ok(()) => {
                        self.record_session(key, None, ConnectionKind::Ssh);
                        Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                            id: key.id,
                            generation: key.generation,
                            saved_connection_id: None,
                            kind: ConnectionKind::Ssh,
                            status,
                            rdp_resize_ready: false,
                        }))
                    }
                    Err(error) => {
                        let session = error.session;
                        session.cancel_handle().cancel();
                        session.shutdown();
                        let _ = self.actor.abort(reservation);
                        Err(map_actor_error(error.reason))
                    }
                }
            }
            (
                QuickConnectSettings::Rdp {
                    host,
                    port,
                    username,
                    domain,
                    width,
                    height,
                    color_depth,
                },
                QuickConnectAuth::RdpPassword(password),
            ) => {
                if self.rdp_sessions.iter().all(Option::is_some) {
                    return Err(AppError::ResourceLimit);
                }
                if username.trim().is_empty() {
                    return Err(AppError::Validation {
                        field: AppField::Username,
                    });
                }
                if width == 0 || height == 0 || width > MAX_RDP_WIDTH || height > MAX_RDP_HEIGHT {
                    return Err(AppError::Validation {
                        field: AppField::Settings,
                    });
                }
                if self
                    .aggregate_rdp_pixels(None, u32::from(width), u32::from(height))
                    .is_none_or(|pixels| pixels > MAX_RDP_AGGREGATE_PIXELS)
                {
                    return Err(AppError::ResourceLimit);
                }
                let settings = cm_core::RdpSettings {
                    host,
                    port,
                    domain: domain.clone(),
                    username: Some(username.clone()),
                    width,
                    height,
                    color_depth,
                };
                let authorized = self
                    .dependencies
                    .destination_authorizer
                    .resolve(ConnectionKind::Rdp, &settings.host, settings.port)
                    .map_err(map_destination_error)?;
                let network_target = authorized.into_network_target();
                network_target
                    .validate_for_port(settings.port)
                    .map_err(map_destination_error)?;
                let reservation = self.actor.reserve(key).map_err(map_actor_error)?;
                let verifier = match self.actor.challenge_router(reservation) {
                    Ok(router) => router.rdp_cert_verifier(),
                    Err(error) => {
                        let _ = self.actor.abort(reservation);
                        return Err(map_actor_error(error));
                    }
                };
                let provider = Arc::clone(&self.dependencies.session_provider);
                let mut handoff_args = Some((network_target, username, password, domain, verifier));
                let mut provider_result = None;
                let mut handoff = || {
                    let (network_target, username, password, domain, verifier) =
                        handoff_args.take().expect("provider handoff runs once");
                    provider_result = Some(provider.connect_rdp(
                        &settings,
                        network_target,
                        cm_core::rdp::RdpAuthInput {
                            username,
                            password,
                            domain,
                        },
                        verifier,
                        cm_core::SessionEndpointId(allocation.session_id.0),
                    ))
                };
                if context
                    .with_authorized_provider_handoff(&mut handoff)
                    .is_err()
                {
                    let _ = self.actor.abort(reservation);
                    return Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::Setup,
                    });
                }
                let session = match provider_result.expect("authorized provider callback ran") {
                    Ok(session) => session,
                    Err(_) => {
                        let _ = self.actor.abort(reservation);
                        return Err(AppError::SessionFailed {
                            reason: cm_core::application::SessionFailureKind::Setup,
                        });
                    }
                };
                let session_status = session.status();
                let status = status_to_application(session_status.clone());
                let rdp_resize_ready = session.rdp_resize_ready();
                match self.actor.commit(reservation, session) {
                    Ok(()) => {
                        self.record_session(key, None, ConnectionKind::Rdp);
                        let rdp_slot = self
                            .rdp_sessions
                            .iter_mut()
                            .find(|slot| slot.is_none())
                            .expect("RDP count is bounded before provider dispatch");
                        *rdp_slot = Some(RdpSessionState {
                            key,
                            width,
                            height,
                            clipboard_authority: false,
                            clipboard_revision: None,
                        });
                        if session_status == SessionStatus::Connected {
                            self.activate_rdp_clipboard(key);
                        }
                        Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                            id: key.id,
                            generation: key.generation,
                            saved_connection_id: None,
                            kind: ConnectionKind::Rdp,
                            status,
                            rdp_resize_ready,
                        }))
                    }
                    Err(error) => {
                        let session = error.session;
                        session.cancel_handle().cancel();
                        session.shutdown();
                        let _ = self.actor.abort(reservation);
                        Err(map_actor_error(error.reason))
                    }
                }
            }
            _ => Err(AppError::Validation {
                field: AppField::Credential,
            }),
        }
    }

    fn open_rdp_session(
        &mut self,
        allocation: NativeSessionAllocation,
        connection: &Connection,
        snapshot: &WorkspaceDto,
    ) -> Result<AppResult, AppError> {
        if self.rdp_sessions.iter().all(Option::is_some) {
            return Err(AppError::ResourceLimit);
        }
        let ConnectionSettings::Rdp(settings) = &connection.settings else {
            return Err(AppError::PersistenceFailed);
        };
        if settings.width == 0
            || settings.height == 0
            || settings.width > MAX_RDP_WIDTH
            || settings.height > MAX_RDP_HEIGHT
        {
            return Err(AppError::Validation {
                field: AppField::Settings,
            });
        }
        if self
            .aggregate_rdp_pixels(None, u32::from(settings.width), u32::from(settings.height))
            .is_none_or(|pixels| pixels > MAX_RDP_AGGREGATE_PIXELS)
        {
            return Err(AppError::ResourceLimit);
        }

        if let Some(credential_id) =
            cm_core::resolve_effective_credential(connection, &snapshot.groups)
            && snapshot
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .is_none_or(|credential| credential.kind != CredentialKind::Password)
        {
            return Err(AppError::Validation {
                field: AppField::Credential,
            });
        }

        // Resolve and validate the destination before opening the secret store.
        let authorized = self
            .dependencies
            .destination_authorizer
            .resolve(ConnectionKind::Rdp, &settings.host, settings.port)
            .map_err(map_destination_error)?;
        let target = authorized.into_network_target();
        target
            .validate_for_port(settings.port)
            .map_err(map_destination_error)?;

        let auth = cm_core::resolve_connection_auth(
            connection,
            &snapshot.groups,
            &snapshot.credentials,
            self.dependencies.credentials.as_ref(),
            CredentialPurpose::Password,
        )
        .map_err(|_| AppError::SecretStoreUnavailable)?;
        if auth.username.is_empty() {
            return Err(AppError::Validation {
                field: AppField::Username,
            });
        }
        let password = auth.secret.ok_or(AppError::Validation {
            field: AppField::Credential,
        })?;
        if password.expose().is_empty() {
            return Err(AppError::Validation {
                field: AppField::Credential,
            });
        }

        let key = SessionKey {
            id: allocation.session_id,
            generation: allocation.generation,
        };
        let reservation = self.actor.reserve(key).map_err(map_actor_error)?;
        let verifier = match self.actor.challenge_router(reservation) {
            Ok(router) => router.rdp_cert_verifier(),
            Err(error) => {
                let _ = self.actor.abort(reservation);
                return Err(map_actor_error(error));
            }
        };
        let auth = cm_core::rdp::RdpAuthInput {
            username: auth.username,
            password,
            domain: auth.domain,
        };
        let session = match self.dependencies.session_provider.connect_rdp(
            settings,
            target,
            auth,
            verifier,
            cm_core::SessionEndpointId(allocation.session_id.0),
        ) {
            Ok(session) => session,
            Err(_) => {
                let _ = self.actor.abort(reservation);
                return Err(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Setup,
                });
            }
        };
        let session_status = session.status();
        let status = status_to_application(session_status.clone());
        let rdp_resize_ready = session.rdp_resize_ready();
        match self.actor.commit(reservation, session) {
            Ok(()) => {
                self.record_session(key, Some(connection.id), ConnectionKind::Rdp);
                let rdp_slot = self
                    .rdp_sessions
                    .iter_mut()
                    .find(|slot| slot.is_none())
                    .expect("RDP count is bounded before provider dispatch");
                *rdp_slot = Some(RdpSessionState {
                    key,
                    width: settings.width,
                    height: settings.height,
                    clipboard_authority: false,
                    clipboard_revision: None,
                });
                if session_status == SessionStatus::Connected {
                    self.activate_rdp_clipboard(key);
                }
                Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: key.id,
                    generation: key.generation,
                    saved_connection_id: Some(connection.id),
                    kind: ConnectionKind::Rdp,
                    status,
                    rdp_resize_ready,
                }))
            }
            Err(error) => {
                let session = error.session;
                session.cancel_handle().cancel();
                session.shutdown();
                let _ = self.actor.abort(reservation);
                Err(map_actor_error(error.reason))
            }
        }
    }

    fn resolve_ssh_auth(
        &self,
        connection: &Connection,
        groups: &[Group],
        credentials: &[Credential],
        settings: &SshSettings,
        keyboard_interactive_handler: Arc<dyn cm_core::ssh::KbdInteractiveHandler>,
    ) -> Result<cm_core::ssh::SshAuthInput, AppError> {
        match &settings.auth_method {
            SshAuthMethod::Agent => Ok(cm_core::ssh::SshAuthInput::Agent),
            SshAuthMethod::KeyboardInteractive => {
                if connection.credential_source != Some(CredentialSource::Prompt) {
                    return Err(AppError::Validation {
                        field: AppField::Credential,
                    });
                }
                Ok(cm_core::ssh::SshAuthInput::KeyboardInteractive {
                    handler: keyboard_interactive_handler,
                })
            }
            // Password mode consumes the saved Password-purpose credential.
            // A Prompt source remains unavailable here because saved SSH has
            // no independent password-collection flow.
            SshAuthMethod::Password => {
                let auth = cm_core::resolve_connection_auth(
                    connection,
                    groups,
                    credentials,
                    self.dependencies.credentials.as_ref(),
                    CredentialPurpose::Password,
                )
                .map_err(|_| AppError::SecretStoreUnavailable)?;
                let password = auth.secret.ok_or(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Authentication,
                })?;
                if password.expose().is_empty() {
                    return Err(AppError::Validation {
                        field: AppField::Credential,
                    });
                }
                Ok(cm_core::ssh::SshAuthInput::Password(password))
            }
            SshAuthMethod::PublicKey { .. } => {
                let key = cm_core::resolve_connection_auth(
                    connection,
                    groups,
                    credentials,
                    self.dependencies.credentials.as_ref(),
                    CredentialPurpose::SshKey,
                )
                .map_err(|_| AppError::SecretStoreUnavailable)?
                .secret
                .ok_or(AppError::SessionFailed {
                    reason: cm_core::application::SessionFailureKind::Authentication,
                })?;
                let passphrase = cm_core::resolve_connection_auth(
                    connection,
                    groups,
                    credentials,
                    self.dependencies.credentials.as_ref(),
                    CredentialPurpose::SshPassphrase,
                )
                .map_err(|_| AppError::SecretStoreUnavailable)?
                .secret;
                Ok(cm_core::ssh::SshAuthInput::KeyMaterial {
                    key_pem: key,
                    passphrase,
                })
            }
        }
    }

    fn close_session(&mut self, key: SessionKey) -> Result<AppResult, AppError> {
        self.deactivate_rdp_clipboard(key);
        self.actor.cancel(key).map_err(map_actor_error)?;
        Ok(AppResult::SessionClosed)
    }

    fn session_dto(&self, key: SessionKey) -> Result<cm_core::application::SessionDto, AppError> {
        let status = self.actor.status(key).ok_or(AppError::StaleSession)?;
        let metadata = self
            .sessions
            .iter()
            .flatten()
            .find(|metadata| metadata.key == key)
            .copied()
            .ok_or(AppError::StaleSession)?;
        let rdp_resize_ready = self.actor.rdp_resize_ready(key).unwrap_or(false);
        Ok(cm_core::application::SessionDto {
            id: key.id,
            generation: key.generation,
            saved_connection_id: metadata.saved_connection_id,
            kind: metadata.kind,
            status: status_to_application(status),
            rdp_resize_ready,
        })
    }

    fn detach_session(&self, key: SessionKey) -> Result<AppResult, AppError> {
        self.session_dto(key)?;
        Ok(AppResult::SessionDetached)
    }

    fn attach_session(&self, key: SessionKey) -> Result<AppResult, AppError> {
        Ok(AppResult::SessionAttached(self.session_dto(key)?))
    }

    fn try_set_rdp_clipboard_active(&mut self, key: SessionKey, active: bool) -> bool {
        if self.rdp_state(key).is_none() || !self.has_session(key) {
            return false;
        }
        matches!(
            self.actor.try_admit(
                key,
                SessionCommand::Input(cm_core::SessionInput::RdpClipboard(
                    cm_core::RdpClipboardCommand::SetActive(active),
                )),
            ),
            cm_core::AdmissionResult::Accepted { .. }
        )
    }

    fn activate_rdp_clipboard(&mut self, key: SessionKey) {
        if self
            .rdp_state(key)
            .is_none_or(|state| state.clipboard_authority)
        {
            return;
        }
        if self.try_set_rdp_clipboard_active(key, true)
            && let Some(state) = self.rdp_state_mut(key)
        {
            state.clipboard_authority = true;
            state.clipboard_revision = Some(0);
        }
    }

    fn deactivate_rdp_clipboard(&mut self, key: SessionKey) {
        if self
            .rdp_state(key)
            .is_some_and(|state| state.clipboard_authority)
        {
            let _ = self.try_set_rdp_clipboard_active(key, false);
        }
        if let Some(state) = self.rdp_state_mut(key) {
            state.clipboard_authority = false;
            state.clipboard_revision = None;
        }
    }

    fn admit_session(
        &mut self,
        key: SessionKey,
        command: SessionCommand,
    ) -> Result<AppResult, AppError> {
        match self.actor.try_admit(key, command) {
            cm_core::AdmissionResult::Accepted { sequence } => {
                Ok(AppResult::SessionInputAccepted { sequence })
            }
            cm_core::AdmissionResult::Full
            | cm_core::AdmissionResult::ResourceLimit { .. }
            | cm_core::AdmissionResult::SequenceExhausted => Err(AppError::ResourceLimit),
            cm_core::AdmissionResult::Unavailable {
                command: cm_core::SessionCommandKind::ResizePixels,
                session: cm_core::SessionKind::Rdp,
            } => Err(unavailable(Capability::RdpResize)),
            cm_core::AdmissionResult::Unavailable { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Unsupported { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Closed => Err(AppError::StaleSession),
        }
    }

    fn resize_session(
        &mut self,
        key: SessionKey,
        cols: u16,
        rows: u16,
    ) -> Result<AppResult, AppError> {
        validate_terminal_size(cols, rows)?;
        match self
            .actor
            .try_admit(key, SessionCommand::ResizeCells { cols, rows })
        {
            cm_core::AdmissionResult::Accepted { .. } => {
                Ok(AppResult::SessionResized { cols, rows })
            }
            cm_core::AdmissionResult::Full
            | cm_core::AdmissionResult::ResourceLimit { .. }
            | cm_core::AdmissionResult::SequenceExhausted => Err(AppError::ResourceLimit),
            cm_core::AdmissionResult::Unavailable { .. }
            | cm_core::AdmissionResult::Unsupported { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Closed => Err(AppError::StaleSession),
        }
    }

    fn resize_rdp_session(
        &mut self,
        key: SessionKey,
        width: u32,
        height: u32,
    ) -> Result<AppResult, AppError> {
        if !self.has_session(key) {
            return Err(AppError::StaleSession);
        }
        let Some(index) = self.rdp_state_index(key) else {
            return Err(AppError::Validation {
                field: AppField::Input,
            });
        };
        validate_rdp_resize(width, height)?;
        if self
            .aggregate_rdp_pixels(Some(key), width, height)
            .is_none_or(|pixels| pixels > MAX_RDP_AGGREGATE_PIXELS)
        {
            return Err(AppError::ResourceLimit);
        }
        match self
            .actor
            .try_admit(key, SessionCommand::ResizePixels { width, height })
        {
            cm_core::AdmissionResult::Accepted { .. } => {
                let state = self.rdp_sessions[index]
                    .as_mut()
                    .expect("RDP state remains occupied during synchronous admission");
                state.width = width as u16;
                state.height = height as u16;
                Ok(AppResult::RdpResizeAccepted { width, height })
            }
            cm_core::AdmissionResult::Unavailable {
                command: cm_core::SessionCommandKind::ResizePixels,
                session: cm_core::SessionKind::Rdp,
            } => Err(unavailable(Capability::RdpResize)),
            cm_core::AdmissionResult::Full
            | cm_core::AdmissionResult::ResourceLimit { .. }
            | cm_core::AdmissionResult::SequenceExhausted => Err(AppError::ResourceLimit),
            cm_core::AdmissionResult::Unavailable { .. }
            | cm_core::AdmissionResult::Unsupported { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Closed => Err(AppError::StaleSession),
        }
    }

    fn paste_clipboard_text(
        &mut self,
        key: SessionKey,
        text: String,
    ) -> Result<AppResult, AppError> {
        if !self.has_session(key) {
            return Err(AppError::StaleSession);
        }
        if !self
            .rdp_state(key)
            .is_some_and(|state| state.clipboard_authority)
        {
            return Err(AppError::Validation {
                field: AppField::Input,
            });
        }
        if text.len() > 1024 * 1024 {
            return Err(AppError::ResourceLimit);
        }
        if text.as_bytes().contains(&0) {
            return Err(AppError::Validation {
                field: AppField::Input,
            });
        }

        let Some(previous_revision) = self
            .rdp_state(key)
            .and_then(|state| state.clipboard_revision)
        else {
            return Err(AppError::StaleSession);
        };
        let revision = previous_revision
            .checked_add(1)
            .filter(|revision| *revision > 0)
            .ok_or(AppError::ResourceLimit)?;
        // Revisions are consumed for every valid publication attempt, even if
        // the session actor declines admission. A retry always has a new id.
        self.rdp_state_mut(key)
            .expect("active clipboard authority has exact RDP state")
            .clipboard_revision = Some(revision);

        match self.actor.try_admit(
            key,
            SessionCommand::Input(cm_core::SessionInput::RdpClipboard(
                cm_core::RdpClipboardCommand::PublishLocal {
                    revision: cm_core::LocalClipboardRevision(revision),
                    snapshot: cm_core::ClipboardSnapshot::Text(text),
                },
            )),
        ) {
            cm_core::AdmissionResult::Accepted { sequence } => {
                Ok(AppResult::ClipboardAccepted { sequence })
            }
            cm_core::AdmissionResult::Full
            | cm_core::AdmissionResult::ResourceLimit { .. }
            | cm_core::AdmissionResult::SequenceExhausted => Err(AppError::ResourceLimit),
            cm_core::AdmissionResult::Unavailable { .. }
            | cm_core::AdmissionResult::Unsupported { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Closed => Err(AppError::StaleSession),
        }
    }

    fn set_viewport(&mut self, key: SessionKey, offset: u32) -> Result<AppResult, AppError> {
        match self.actor.try_admit(
            key,
            SessionCommand::Input(cm_core::SessionInput::Scroll(offset)),
        ) {
            cm_core::AdmissionResult::Accepted { .. } => Ok(AppResult::ViewportSet),
            cm_core::AdmissionResult::Full
            | cm_core::AdmissionResult::ResourceLimit { .. }
            | cm_core::AdmissionResult::Unavailable { .. }
            | cm_core::AdmissionResult::SequenceExhausted => Err(AppError::ResourceLimit),
            cm_core::AdmissionResult::Unsupported { .. } => Err(AppError::Validation {
                field: AppField::Input,
            }),
            cm_core::AdmissionResult::Closed => Err(AppError::StaleSession),
        }
    }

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
        let secret_mutations_available =
            self.secret_access.secret_mutation_capability() == SecretMutationCapability::Available;
        let mut capabilities = vec![
            Capability::Ssh,
            Capability::Telnet,
            Capability::Rdp,
            Capability::QuickConnectPassword,
            Capability::RdpResize,
            Capability::TextClipboard,
            Capability::Search,
            Capability::Import,
            Capability::Export,
        ];
        if secret_mutations_available {
            capabilities.push(Capability::SecretStore);
            capabilities.push(Capability::SavedCredentials);
        }
        let sessions: Vec<_> = self
            .sessions
            .iter()
            .flatten()
            .filter_map(|metadata| self.session_dto(metadata.key).ok())
            .collect();
        let recovery_required = self
            .secret_access
            .unresolved_recovery_refs()
            .map_err(|_| AppError::PersistenceFailed)?;
        let workspace = self.load_workspace(WorkspaceResultOverhead::Bootstrap {
            capabilities: &capabilities,
            sessions: &sessions,
            recovery_required: &recovery_required,
        })?;
        Ok(cm_core::application::BootstrapDto {
            workspace_revision: self.revision,
            control: ApplicationControl::ControlledByThisApplication,
            capabilities,
            workspace,
            preferences: self.preferences.clone(),
            sessions,
            limits: cm_core::application::EffectiveLimits {
                max_sessions: cm_session::MAX_SESSION_ACTOR_SLOTS as u8,
                max_rdp_sessions: MAX_RDP_SESSIONS as u8,
                max_rdp_width: MAX_RDP_WIDTH,
                max_rdp_height: MAX_RDP_HEIGHT,
                max_rdp_aggregate_pixels: MAX_RDP_AGGREGATE_PIXELS,
                max_terminal_cols: MAX_TERMINAL_COLS,
                max_terminal_rows: MAX_TERMINAL_ROWS,
                max_terminal_history_bytes: if self.preferences.scrollback_limit == 0 {
                    0
                } else {
                    cm_session::MAX_TERMINAL_HISTORY_BYTES_PER_PANE as u64
                },
                max_import_bytes: 16 * 1024 * 1024,
                max_clipboard_bytes: 1_048_576,
                max_secret_bytes: secret_mutations::MAX_SECRET_BYTES as u32,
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

        if let Some(mut coordinator) = self.secret_access.import_coordinator() {
            let guarded_delete = match &operation {
                WorkspaceMutation::DeleteCredential { id } => coordinator
                    .unresolved_targets_for_credential(*id)
                    .map(|targets| targets.is_some()),
                WorkspaceMutation::DeleteConnection { id } => coordinator
                    .unresolved_target_for_connection(*id)
                    .map(|target| target.is_some()),
                _ => Ok(false),
            }
            .map_err(|_| self.import_batch_guard_error(&coordinator))?;
            if guarded_delete {
                self.ensure_revision_room()?;
                let result = match operation {
                    WorkspaceMutation::DeleteCredential { id } => {
                        backend_reconciliation::reconcile_credential_delete(
                            &self.repository,
                            &mut coordinator,
                            id,
                        )
                    }
                    WorkspaceMutation::DeleteConnection { id } => {
                        backend_reconciliation::reconcile_connection_delete(
                            &self.repository,
                            &mut coordinator,
                            id,
                        )
                    }
                    _ => unreachable!("guarded delete was checked"),
                };
                return self.finish_import_reconciliation(result, MutationResult::Deleted);
            }
        }

        let recovery_required = self
            .secret_access
            .unresolved_recovery_refs()
            .map_err(|_| AppError::PersistenceFailed)?;
        let snapshot = self.load_workspace(WorkspaceResultOverhead::Workspace {
            recovery_required: &recovery_required,
        })?;
        match operation {
            WorkspaceMutation::UpsertConnection {
                value,
                secret_intent,
                local_settings_intent,
            } => self.upsert_connection(&snapshot, value, secret_intent, local_settings_intent),
            WorkspaceMutation::DeleteConnection { id } => {
                let current = snapshot.connections.iter().find(|value| value.id == id);
                let reference = cm_core::application::SecretRefId::Connection {
                    id,
                    purpose: CredentialPurpose::Password,
                };
                let unresolved = self.secret_coordinator.as_ref().and_then(|coordinator| {
                    coordinator
                        .unresolved_operation()
                        .map(|(target, operation)| (coordinator, target, operation))
                });
                let matching_recovery = if let Some((coordinator, target, operation)) = unresolved {
                    if target == reference && operation == secret_mutations::Operation::Delete {
                        true
                    } else {
                        return Err(partial_for_degraded(coordinator, self.revision));
                    }
                } else {
                    false
                };
                if current.is_none() && !matching_recovery {
                    return Err(AppError::NotFound);
                }
                let inline = current.is_some_and(|connection| {
                    matches!(
                        connection.credential_source.as_ref(),
                        Some(CredentialSource::Inline { .. })
                    )
                });
                if inline || matching_recovery {
                    let Some(coordinator) = self.secret_coordinator.clone() else {
                        return Err(unavailable(Capability::SecretStore));
                    };
                    self.ensure_revision_room()?;
                    return match coordinate_connection_delete(&self.repository, &coordinator, id) {
                        Ok(()) => {
                            self.bump_revision();
                            Ok((MutationResult::Deleted, true))
                        }
                        Err(CoordinatedFailure::Ordinary(error)) => Err(error),
                        Err(CoordinatedFailure::PartialReference {
                            reference,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_reconcile_error_reference(
                                reference,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                        Err(CoordinatedFailure::Partial {
                            id,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_reconcile_error(
                                id,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                    };
                }
                self.ensure_revision_room()?;
                self.repository
                    .delete_connection(id)
                    .map_err(map_repository_error)?;
                self.bump_revision();
                Ok((MutationResult::Deleted, true))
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
                let subtree_connections: Vec<_> = snapshot
                    .connections
                    .iter()
                    .filter(|connection| {
                        connection
                            .group_id
                            .is_some_and(|group_id| group_in_subtree(&snapshot, group_id, id))
                    })
                    .collect();
                let connection_ids: std::collections::HashSet<_> = subtree_connections
                    .iter()
                    .map(|connection| connection.id)
                    .collect();
                let has_inline_secret = subtree_connections.iter().any(|connection| {
                    matches!(
                        connection.credential_source.as_ref(),
                        Some(CredentialSource::Inline {
                            has_secret: true,
                            ..
                        })
                    )
                });
                let has_connection_recovery = snapshot.recovery_required.iter().any(|reference| {
                    matches!(
                        reference,
                        cm_core::application::SecretRefId::Connection { id, .. }
                            if connection_ids.contains(id)
                    )
                });
                if has_inline_secret || has_connection_recovery {
                    return Err(unavailable(Capability::SecretStore));
                }
                self.ensure_revision_room()?;
                self.repository
                    .delete_group_metadata_only(id)
                    .map_err(|error| match error {
                        RepositoryError::Conflict(_) => unavailable(Capability::SecretStore),
                        other => map_repository_error(other),
                    })?;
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
                let current = snapshot.credentials.iter().find(|value| value.id == id);
                let pending_cleanup = self
                    .secret_coordinator
                    .as_ref()
                    .and_then(|coordinator| coordinator.unresolved_operation())
                    .filter(|(reference, operation)| {
                        matches!(
                            reference,
                            cm_core::application::SecretRefId::Credential {
                                id: reference_id,
                                purpose: CredentialPurpose::Password | CredentialPurpose::SshKey,
                            } if *reference_id == id
                        ) && matches!(
                            operation,
                            secret_mutations::Operation::Create
                                | secret_mutations::Operation::Delete
                        )
                    });
                if let (None, Some((reference, operation))) = (current, pending_cleanup) {
                    let Some(coordinator) = self.secret_coordinator.clone() else {
                        unreachable!()
                    };
                    let cm_core::application::SecretRefId::Credential { purpose, .. } = reference
                    else {
                        unreachable!("credential cleanup reference was checked above")
                    };
                    self.ensure_revision_room()?;
                    match coordinate_unresolved_cleanup(
                        &self.repository,
                        &coordinator,
                        id,
                        purpose,
                        operation,
                    ) {
                        Ok(()) => {
                            self.bump_revision();
                            Ok((MutationResult::Deleted, true))
                        }
                        Err(CoordinatedFailure::Ordinary(error)) => Err(error),
                        Err(CoordinatedFailure::Partial {
                            id,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_credential_reconcile_error(
                                id,
                                purpose,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                        Err(CoordinatedFailure::PartialReference {
                            reference,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_reconcile_error_reference(
                                reference,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                    }
                } else {
                    let current = current.ok_or(AppError::NotFound)?;
                    let purpose = match current.kind {
                        CredentialKind::Password => CredentialPurpose::Password,
                        CredentialKind::SshKey => CredentialPurpose::SshKey,
                        CredentialKind::SshKeyWithPassphrase => {
                            return Err(unavailable(Capability::SecretStore));
                        }
                    };
                    let Some(coordinator) = self.secret_coordinator.clone() else {
                        return Err(unavailable(Capability::SecretStore));
                    };
                    let reference = cm_core::application::SecretRefId::Credential { id, purpose };
                    if let Some((degraded_reference, metadata_committed)) = coordinator
                        .degraded_reference()
                        .filter(|(degraded_reference, _)| *degraded_reference != reference)
                    {
                        return Err(partial_reconcile_error_reference(
                            degraded_reference,
                            metadata_committed,
                            self.revision,
                        ));
                    }
                    self.ensure_revision_room()?;
                    match coordinate_credential_delete(
                        &self.repository,
                        &coordinator,
                        id,
                        purpose,
                        current.kind,
                    ) {
                        Ok(()) => {
                            self.bump_revision();
                            Ok((MutationResult::Deleted, true))
                        }
                        Err(CoordinatedFailure::Ordinary(error)) => Err(error),
                        Err(CoordinatedFailure::Partial {
                            id,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_credential_reconcile_error(
                                id,
                                purpose,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                        Err(CoordinatedFailure::PartialReference {
                            reference,
                            metadata_committed,
                            changed,
                        }) => {
                            if changed {
                                self.bump_revision();
                            }
                            Err(partial_reconcile_error_reference(
                                reference,
                                metadata_committed,
                                self.revision,
                            ))
                        }
                    }
                }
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
        canonicalize_ssh_public_key_ref(&mut value, &snapshot.groups, &snapshot.credentials)?;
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
        if let Some(mut coordinator) = self.secret_access.import_coordinator()
            && coordinator
                .unresolved_target_for_connection(value.id)
                .map_err(|_| self.import_batch_guard_error(&coordinator))?
                .is_some()
        {
            self.ensure_revision_room()?;
            let id = value.id;
            let result = backend_reconciliation::reconcile_inline_connection_secret(
                &self.repository,
                &mut coordinator,
                id,
                value,
                secret_intent,
            );
            return self.finish_import_reconciliation(result, MutationResult::ConnectionId(id));
        }
        match &secret_intent {
            InlineSecretIntent::Keep => {}
            InlineSecretIntent::Clear
                if value.credential_source.is_none()
                    && existing.is_none_or(|current| current.credential_source.is_none()) =>
            {
                // A source-less connection has no secret to retain or clear.
            }
            InlineSecretIntent::Replace(_) | InlineSecretIntent::Clear => {
                return Err(unavailable(Capability::SecretStore));
            }
        }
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
        if let Some(mut coordinator) = self.secret_access.import_coordinator()
            && coordinator
                .unresolved_targets_for_credential(value.id)
                .map_err(|_| self.import_batch_guard_error(&coordinator))?
                .is_some()
        {
            self.ensure_revision_room()?;
            let id = value.id;
            let result = backend_reconciliation::reconcile_credential_secret(
                &self.repository,
                &mut coordinator,
                id,
                value,
                secret_intent,
            );
            return self.finish_import_reconciliation(result, MutationResult::CredentialId(id));
        }
        let metadata_only = match existing {
            None => intent_is_clear(&secret_intent),
            Some(current) if current.kind == value.kind => {
                intent_keeps_supported(&value, &secret_intent)
            }
            Some(_) => false,
        };
        if !metadata_only {
            let purpose = match value.kind {
                CredentialKind::Password => CredentialPurpose::Password,
                CredentialKind::SshKey => CredentialPurpose::SshKey,
                CredentialKind::SshKeyWithPassphrase => {
                    return Err(unavailable(Capability::SecretStore));
                }
            };
            if value.kind == CredentialKind::Password
                && self
                    .secret_coordinator
                    .as_ref()
                    .and_then(|coordinator| coordinator.degraded_credential_password())
                    .is_some_and(|(id, _)| id != value.id)
            {
                return Err(partial_for_degraded(
                    self.secret_coordinator
                        .as_ref()
                        .expect("coordinator checked"),
                    self.revision,
                ));
            }
            let Some(coordinator) = self.secret_coordinator.clone() else {
                return Err(unavailable(Capability::SecretStore));
            };
            let reference = cm_core::application::SecretRefId::Credential {
                id: value.id,
                purpose,
            };
            let change = match purpose {
                CredentialPurpose::Password => secret_intent.password,
                CredentialPurpose::SshKey => secret_intent.ssh_key,
                CredentialPurpose::SshPassphrase => unreachable!("unsupported credential kind"),
            };
            let unresolved_operation = coordinator.unresolved_operation();
            if coordinator
                .degraded_reference()
                .is_some_and(|(degraded_reference, _)| degraded_reference == reference)
            {
                let retry_operation = match &change {
                    cm_core::application::SecretChange::Replace(_) => {
                        Some(secret_mutations::Operation::Replace)
                    }
                    cm_core::application::SecretChange::Clear => {
                        Some(secret_mutations::Operation::Clear)
                    }
                    cm_core::application::SecretChange::Keep => None,
                };
                let matching_recovery = existing.is_some()
                    && retry_operation.is_some_and(|operation| {
                        unresolved_operation == Some((reference, operation))
                    });
                if !matching_recovery {
                    return Err(partial_for_degraded(&coordinator, self.revision));
                }
            }
            if unresolved_operation.is_some_and(|(target, operation)| {
                target == reference && operation == secret_mutations::Operation::Create
            }) {
                return Err(partial_for_degraded(&coordinator, self.revision));
            }
            self.ensure_revision_room()?;
            return match coordinate_credential_secret_upsert(
                &self.repository,
                &coordinator,
                value,
                purpose,
                change,
            ) {
                Ok((id, changed)) => {
                    if changed {
                        self.bump_revision();
                    }
                    Ok((MutationResult::CredentialId(id), changed))
                }
                Err(CoordinatedFailure::Ordinary(error)) => Err(error),
                Err(CoordinatedFailure::Partial {
                    id,
                    metadata_committed,
                    changed,
                }) => {
                    if changed {
                        self.bump_revision();
                    }
                    Err(if purpose == CredentialPurpose::Password {
                        partial_reconcile_error(id, metadata_committed, self.revision)
                    } else {
                        partial_reconcile_error_reference(
                            cm_core::application::SecretRefId::Credential { id, purpose },
                            metadata_committed,
                            self.revision,
                        )
                    })
                }
                Err(CoordinatedFailure::PartialReference {
                    reference,
                    metadata_committed,
                    changed,
                }) => {
                    if changed {
                        self.bump_revision();
                    }
                    Err(partial_reconcile_error_reference(
                        reference,
                        metadata_committed,
                        self.revision,
                    ))
                }
            };
        }
        if let Some(coordinator) = self.secret_coordinator.as_ref()
            && let Some((degraded_id, _)) = coordinator.degraded_credential_password()
            && !value.id.is_unsaved()
            && value.id == degraded_id
        {
            return Err(partial_for_degraded(coordinator, self.revision));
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

    fn import_batch_guard_error(
        &self,
        coordinator: &import_mutations::ImportCoordinator,
    ) -> AppError {
        let report = coordinator.unresolved_report(cm_storage::ImportDatabaseOutcome::Unknown);
        AppError::PartialRequiresReconcile {
            metadata_committed: true,
            current_revision: self.revision,
            affected: report.affected,
            affected_total: report.affected_total,
            affected_truncated: report.affected_truncated,
        }
    }

    fn finish_import_reconciliation(
        &mut self,
        result: Result<
            backend_reconciliation::BatchReconcileResult,
            backend_reconciliation::BatchReconcileError,
        >,
        value: MutationResult,
    ) -> Result<(MutationResult, bool), AppError> {
        use backend_reconciliation::{
            BatchReconcileError as Error, BatchReconcileResult as Outcome,
        };
        match result {
            Ok(Outcome::Committed) => {
                self.bump_revision();
                Ok((value, true))
            }
            Ok(Outcome::NotApplicable) | Err(Error::PersistenceFailed) => {
                Err(AppError::PersistenceFailed)
            }
            Err(Error::InvalidIntent) => Err(AppError::Validation {
                field: AppField::Credential,
            }),
            Err(Error::SecretStoreFailed) => Err(AppError::SecretMutationFailed),
            Err(Error::ResourceLimit) => Err(AppError::ResourceLimit),
            Err(Error::Partial {
                metadata_committed,
                changed,
                report,
            }) => {
                if changed {
                    self.bump_revision();
                }
                Err(AppError::PartialRequiresReconcile {
                    metadata_committed,
                    current_revision: self.revision,
                    affected: report.affected,
                    affected_total: report.affected_total,
                    affected_truncated: report.affected_truncated,
                })
            }
        }
    }

    fn bump_revision(&mut self) {
        self.revision.0 += 1;
        self.import_previews.invalidate_for_revision(self.revision);
    }
}

fn map_snapshot_error(error: WorkspaceSnapshotError) -> AppError {
    match error {
        WorkspaceSnapshotError::ResourceLimit => AppError::ResourceLimit,
        WorkspaceSnapshotError::Persistence(_) => AppError::PersistenceFailed,
    }
}

fn status_to_application(status: SessionStatus) -> cm_core::application::ApplicationSessionStatus {
    use cm_core::application::{ApplicationSessionStatus as Status, SessionFailureKind};
    match status {
        SessionStatus::Connecting => Status::Connecting,
        SessionStatus::Connected => Status::Connected,
        SessionStatus::Disconnected => Status::Disconnected,
        SessionStatus::Exited(exit) => Status::Exited(exit),
        SessionStatus::ResourceLimit => Status::Failed(SessionFailureKind::ResourceLimit),
        SessionStatus::Failed(_) => Status::Failed(SessionFailureKind::Setup),
    }
}

fn map_actor_error(error: SessionActorError) -> AppError {
    match error {
        SessionActorError::Capacity | SessionActorError::GenerationExhausted => {
            AppError::ResourceLimit
        }
        SessionActorError::Duplicate
        | SessionActorError::StaleGeneration
        | SessionActorError::ReservationExpired => AppError::StaleSession,
        SessionActorError::InvalidKey | SessionActorError::ReaperUnavailable => {
            AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            }
        }
    }
}

fn map_destination_error(error: DestinationError) -> AppError {
    use cm_core::application::SessionFailureKind;
    match error {
        DestinationError::Denied => AppError::SessionFailed {
            reason: SessionFailureKind::DestinationDenied,
        },
        DestinationError::Timeout => AppError::SessionFailed {
            reason: SessionFailureKind::Timeout,
        },
        DestinationError::ResourceLimit => AppError::ResourceLimit,
    }
}

fn map_challenge_error(error: ChallengeRouterError) -> AppError {
    match error {
        ChallengeRouterError::StaleSession => AppError::StaleSession,
        ChallengeRouterError::NotFound => AppError::NotFound,
        ChallengeRouterError::ChallengeExpired | ChallengeRouterError::ChallengeAlreadyAnswered => {
            AppError::NotFound
        }
        ChallengeRouterError::Validation => AppError::Validation {
            field: AppField::Settings,
        },
        ChallengeRouterError::ResourceLimit => AppError::ResourceLimit,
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
    if value.kind == CredentialKind::SshKey && previous_kind.is_none() && !is_replace(key) {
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

fn effective_ssh_settings(
    connection: &Connection,
    groups: &[Group],
    settings: &SshSettings,
    credentials: &[Credential],
) -> SshSettings {
    let mut effective = settings.clone();
    if let Some(CredentialSource::Inline { username, .. }) = &connection.credential_source
        && !username.is_empty()
    {
        effective.username.clone_from(username);
        return effective;
    }
    let credential_username = cm_core::resolve_effective_credential(connection, groups)
        .and_then(|id| credentials.iter().find(|credential| credential.id == id))
        .and_then(|credential| credential.username.as_deref())
        .filter(|username| !username.is_empty());
    if let Some(username) = credential_username {
        effective.username = username.to_owned();
    }
    effective
}

fn validate_terminal_size(cols: u16, rows: u16) -> Result<(), AppError> {
    let cells = usize::from(cols)
        .checked_mul(usize::from(rows))
        .ok_or(AppError::ResourceLimit)?;
    if cols == 0
        || rows == 0
        || cols > MAX_TERMINAL_COLS
        || rows > MAX_TERMINAL_ROWS
        || cells > MAX_TERMINAL_CELLS
    {
        return Err(AppError::ResourceLimit);
    }
    Ok(())
}

fn validate_rdp_resize(width: u32, height: u32) -> Result<(), AppError> {
    let rgba_bytes = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(4));
    if width == 0
        || height == 0
        || width > u32::from(MAX_RDP_WIDTH)
        || height > u32::from(MAX_RDP_HEIGHT)
        || rgba_bytes
            .is_none_or(|bytes| bytes > u32::from(MAX_RDP_WIDTH) * u32::from(MAX_RDP_HEIGHT) * 4)
    {
        return Err(AppError::ResourceLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    #[cfg(target_os = "linux")]
    use cm_core::application::SecretChange;
    use cm_core::application::{ApplicationMailbox, UnknownOutcomeReason};
    use cm_core::{
        AccentColor, ConnectionId, ConnectionSettings, CredentialFolder, CredentialFolderId,
        CredentialId, Density, GroupId, LocalSettings, RdpSettings, SshAuthMethod, SshSettings,
        TelnetSettings, ThemeMode,
    };
    #[cfg(target_os = "linux")]
    use cm_storage::{ImportSecretCoordinator, ImportSecretResolution};

    #[test]
    fn rdp_resize_ready_actor_edge_maps_to_exact_generation_notification() {
        let key = SessionKey {
            id: cm_core::SessionId(501),
            generation: 17,
        };
        let NativeBackendEvent::Notification(AppNotification::RdpResizeReady {
            session_id,
            session_generation,
        }) = map_session_actor_event(SessionActorEvent::RdpResizeReady { key })
        else {
            panic!("expected RDP resize readiness notification")
        };
        assert_eq!(session_id, key.id);
        assert_eq!(session_generation, key.generation);
    }
    use cm_platform::TextConfigStore;

    #[cfg(unix)]
    #[path = "../../../../../crates/cm-session/tests/support/mod.rs"]
    mod ssh_support;

    static NEXT_PATH: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn ssh_public_key_connection_canonicalizes_selected_and_inherited_credential_refs() {
        let credential_id = CredentialId::new(7);
        let credentials = vec![Credential {
            id: credential_id,
            name: "selected key".into(),
            kind: CredentialKind::SshKey,
            folder_id: None,
            username: Some("operator".into()),
        }];
        let make_connection = |source, group_id| Connection {
            id: ConnectionId::UNSAVED,
            group_id,
            name: "SSH profile".into(),
            kind: ConnectionKind::Ssh,
            settings: ConnectionSettings::Ssh(SshSettings {
                host: "host.example".into(),
                port: 22,
                username: "operator".into(),
                auth_method: SshAuthMethod::PublicKey {
                    key_ref: cm_core::CredentialRef::new(
                        CredentialId::UNSAVED,
                        CredentialPurpose::SshKey,
                    ),
                },
            }),
            credential_source: source,
            color: None,
            sort: 0,
            created_at: 0,
            updated_at: 0,
        };

        let mut selected = make_connection(Some(CredentialSource::Object(credential_id)), None);
        canonicalize_ssh_public_key_ref(&mut selected, &[], &credentials).unwrap();
        let ConnectionSettings::Ssh(settings) = selected.settings else {
            panic!("expected SSH settings")
        };
        assert_eq!(
            settings.auth_method,
            SshAuthMethod::PublicKey {
                key_ref: cm_core::CredentialRef::new(credential_id, CredentialPurpose::SshKey)
            }
        );

        let group_id = GroupId::new(3);
        let groups = vec![Group {
            id: group_id,
            parent_id: None,
            name: "keys".into(),
            sort: 0,
            default_credential: Some(credential_id),
            color: None,
        }];
        let mut inherited = make_connection(None, Some(group_id));
        canonicalize_ssh_public_key_ref(&mut inherited, &groups, &credentials).unwrap();
        let ConnectionSettings::Ssh(settings) = inherited.settings else {
            panic!("expected SSH settings")
        };
        assert_eq!(
            settings.auth_method,
            SshAuthMethod::PublicKey {
                key_ref: cm_core::CredentialRef::new(credential_id, CredentialPurpose::SshKey)
            }
        );

        let mut prompt = make_connection(Some(CredentialSource::Prompt), None);
        assert!(matches!(
            canonicalize_ssh_public_key_ref(&mut prompt, &[], &credentials),
            Err(AppError::Validation {
                field: AppField::Credential
            })
        ));
    }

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

    struct TestCredentialStore {
        password: std::sync::Mutex<Option<Vec<u8>>>,
        ssh_key: std::sync::Mutex<Option<Vec<u8>>>,
        password_purpose_requested: Option<Arc<AtomicBool>>,
    }

    #[derive(Default)]
    struct FaultCredentialStore {
        values: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
        store_calls: AtomicUsize,
        delete_calls: AtomicUsize,
        fail_through: AtomicUsize,
        fail_delete: AtomicBool,
    }

    impl cm_core::CredentialStore for FaultCredentialStore {
        fn store(
            &self,
            key: &cm_core::CredentialRef,
            secret: &cm_core::Secret,
        ) -> Result<(), cm_core::CredentialError> {
            let call = self.store_calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.values
                .lock()
                .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))?
                .insert(key.account().to_owned(), secret.expose().to_vec());
            if call <= self.fail_through.load(Ordering::SeqCst) {
                Err(cm_core::CredentialError::Backend(
                    "injected store failure".into(),
                ))
            } else {
                Ok(())
            }
        }

        fn get(
            &self,
            key: &cm_core::CredentialRef,
        ) -> Result<Option<cm_core::Secret>, cm_core::CredentialError> {
            Ok(self
                .values
                .lock()
                .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))?
                .get(key.account())
                .map(|value| cm_core::Secret::new(value.clone())))
        }

        fn delete(&self, key: &cm_core::CredentialRef) -> Result<(), cm_core::CredentialError> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            self.values
                .lock()
                .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))?
                .remove(key.account());
            if self.fail_delete.load(Ordering::SeqCst) {
                return Err(cm_core::CredentialError::Backend(
                    "injected delete failure".into(),
                ));
            }
            Ok(())
        }
    }

    impl std::fmt::Debug for TestCredentialStore {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("TestCredentialStore")
                .field(
                    "password",
                    &self
                        .password
                        .lock()
                        .ok()
                        .and_then(|value| value.as_ref().map(|_| "<test secret>")),
                )
                .finish()
        }
    }

    impl cm_core::CredentialStore for TestCredentialStore {
        fn store(
            &self,
            key: &cm_core::CredentialRef,
            secret: &cm_core::Secret,
        ) -> Result<(), cm_core::CredentialError> {
            let slot = match key.purpose_str() {
                Some(purpose) if purpose == CredentialPurpose::Password.as_str() => &self.password,
                Some(purpose) if purpose == CredentialPurpose::SshKey.as_str() => &self.ssh_key,
                _ => return Err(cm_core::CredentialError::NotFound),
            };
            *slot
                .lock()
                .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))? =
                Some(secret.expose().to_vec());
            Ok(())
        }

        fn get(
            &self,
            key: &cm_core::CredentialRef,
        ) -> Result<Option<cm_core::Secret>, cm_core::CredentialError> {
            if key.purpose_str() == Some(CredentialPurpose::Password.as_str()) {
                if let Some(requested) = &self.password_purpose_requested {
                    requested.store(true, Ordering::Relaxed);
                }
                return Ok(self
                    .password
                    .lock()
                    .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))?
                    .as_ref()
                    .map(|password| cm_core::Secret::new(password.clone())));
            }
            if key.purpose_str() == Some(CredentialPurpose::SshKey.as_str()) {
                return Ok(self
                    .ssh_key
                    .lock()
                    .map_err(|_| cm_core::CredentialError::Backend("test store poisoned".into()))?
                    .as_ref()
                    .map(|key| cm_core::Secret::new(key.clone())));
            }
            Ok(None)
        }

        fn delete(&self, key: &cm_core::CredentialRef) -> Result<(), cm_core::CredentialError> {
            if key.purpose_str() == Some(CredentialPurpose::Password.as_str()) {
                *self.password.lock().map_err(|_| {
                    cm_core::CredentialError::Backend("test store poisoned".into())
                })? = None;
            }
            if key.purpose_str() == Some(CredentialPurpose::SshKey.as_str()) {
                *self.ssh_key.lock().map_err(|_| {
                    cm_core::CredentialError::Backend("test store poisoned".into())
                })? = None;
            }
            Ok(())
        }
    }

    type TestClipboardEventQueue =
        Arc<std::sync::Mutex<std::collections::VecDeque<cm_core::RdpClipboardEvent>>>;
    type TestClipboardEventQueues = Arc<std::sync::Mutex<Vec<TestClipboardEventQueue>>>;

    #[derive(Debug)]
    struct TestSessionProvider {
        calls: Arc<AtomicUsize>,
        ssh_password_matches_expected: Arc<AtomicBool>,
        ssh_keyboard_interactive: Arc<AtomicBool>,
        rdp_calls: Arc<AtomicUsize>,
        rdp_parameters_valid: Arc<AtomicBool>,
        fail_ssh: bool,
        rdp_resize_ready: Arc<AtomicBool>,
        rdp_admitted: Arc<AtomicU64>,
        rdp_connected: Arc<AtomicBool>,
        rdp_clipboard_available: Arc<AtomicBool>,
        clipboard_admissions: Arc<AtomicUsize>,
        clipboard_revision: Arc<AtomicU64>,
        clipboard_text_checksum: Arc<AtomicU64>,
        clipboard_active: Arc<AtomicBool>,
        clipboard_activations: Arc<AtomicUsize>,
        clipboard_deactivations: Arc<AtomicUsize>,
        clipboard_event_queues: TestClipboardEventQueues,
        rdp_disconnected_sessions: Arc<std::sync::Mutex<Vec<Arc<AtomicBool>>>>,
        staging: cm_core::StreamStagingBudget,
    }

    fn test_clipboard_checksum(text: &str) -> u64 {
        text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        })
    }

    struct TestSession {
        surface: cm_core::Surface,
        cancel: cm_core::SessionCancelHandle,
        admitted: Arc<AtomicU64>,
        is_rdp: bool,
        rdp_resize_ready: Arc<AtomicBool>,
        rdp_connected: Arc<AtomicBool>,
        rdp_disconnected: Arc<AtomicBool>,
        rdp_clipboard_available: Arc<AtomicBool>,
        clipboard_admissions: Arc<AtomicUsize>,
        clipboard_revision: Arc<AtomicU64>,
        clipboard_text_checksum: Arc<AtomicU64>,
        clipboard_active: Arc<AtomicBool>,
        clipboard_activations: Arc<AtomicUsize>,
        clipboard_deactivations: Arc<AtomicUsize>,
        clipboard_events:
            Arc<std::sync::Mutex<std::collections::VecDeque<cm_core::RdpClipboardEvent>>>,
    }

    impl cm_core::Session for TestSession {
        fn surface(&self) -> &cm_core::Surface {
            &self.surface
        }

        fn status(&self) -> cm_core::SessionStatus {
            if self.is_rdp {
                if !self.rdp_connected.load(Ordering::SeqCst) {
                    cm_core::SessionStatus::Connecting
                } else if self.rdp_disconnected.load(Ordering::SeqCst) {
                    cm_core::SessionStatus::Disconnected
                } else {
                    cm_core::SessionStatus::Connected
                }
            } else {
                cm_core::SessionStatus::Connecting
            }
        }

        fn rdp_resize_ready(&self) -> bool {
            self.rdp_resize_ready.load(Ordering::SeqCst)
        }

        fn take_rdp_resize_ready_event(&self) -> bool {
            false
        }

        fn drain_rdp_clipboard_events(&self) -> Vec<cm_core::RdpClipboardEvent> {
            self.clipboard_events
                .lock()
                .expect("test clipboard event queue")
                .drain(..)
                .collect()
        }

        fn shutdown(&self) {
            self.cancel.cancel();
        }

        fn cancel_handle(&self) -> &cm_core::SessionCancelHandle {
            &self.cancel
        }

        fn try_admit(&self, command: cm_core::SessionCommand) -> cm_core::AdmissionResult {
            if let cm_core::SessionCommand::Input(cm_core::SessionInput::RdpClipboard(
                cm_core::RdpClipboardCommand::SetActive(active),
            )) = &command
            {
                self.clipboard_active.store(*active, Ordering::SeqCst);
                if *active {
                    self.clipboard_activations.fetch_add(1, Ordering::SeqCst);
                } else {
                    self.clipboard_deactivations.fetch_add(1, Ordering::SeqCst);
                }
            }
            let is_clipboard_publish = matches!(
                &command,
                cm_core::SessionCommand::Input(cm_core::SessionInput::RdpClipboard(
                    cm_core::RdpClipboardCommand::PublishLocal { .. }
                ))
            );
            if let cm_core::SessionCommand::Input(cm_core::SessionInput::RdpClipboard(
                cm_core::RdpClipboardCommand::PublishLocal {
                    revision,
                    snapshot: cm_core::ClipboardSnapshot::Text(text),
                },
            )) = &command
            {
                self.clipboard_admissions.fetch_add(1, Ordering::SeqCst);
                self.clipboard_revision.store(revision.0, Ordering::SeqCst);
                self.clipboard_text_checksum
                    .store(test_clipboard_checksum(text), Ordering::SeqCst);
            }
            if is_clipboard_publish && !self.rdp_clipboard_available.load(Ordering::SeqCst) {
                return cm_core::AdmissionResult::Unavailable {
                    command: cm_core::SessionCommandKind::Input,
                    session: cm_core::SessionKind::Rdp,
                };
            }
            if matches!(command, cm_core::SessionCommand::ResizePixels { .. }) {
                if !self.is_rdp {
                    return cm_core::AdmissionResult::Unsupported {
                        command: cm_core::SessionCommandKind::ResizePixels,
                        session: cm_core::SessionKind::Terminal,
                    };
                }
                if !self.rdp_resize_ready.load(Ordering::SeqCst) {
                    return cm_core::AdmissionResult::Unavailable {
                        command: cm_core::SessionCommandKind::ResizePixels,
                        session: cm_core::SessionKind::Rdp,
                    };
                }
            }
            cm_core::AdmissionResult::Accepted {
                sequence: self.admitted.fetch_add(1, Ordering::Relaxed) + 1,
            }
        }

        fn search_terminal(
            &self,
            operation: cm_core::TerminalSearchOperation,
            reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
        ) {
            let _ =
                reply.send(operation.rejection_reply(cm_core::TerminalSearchOutcome::NotTerminal));
        }

        fn request_terminal_buffer_export(
            &self,
            reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
        ) {
            let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
        }
    }

    struct ControlledSearchCall {
        operation: cm_core::TerminalSearchOperation,
        reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
    }

    struct ControlledSearchSession {
        surface: cm_core::Surface,
        cancellation: cm_core::SessionCancelHandle,
        search_calls: std::sync::mpsc::Sender<ControlledSearchCall>,
    }

    impl cm_core::Session for ControlledSearchSession {
        fn surface(&self) -> &cm_core::Surface {
            &self.surface
        }

        fn status(&self) -> cm_core::SessionStatus {
            cm_core::SessionStatus::Connected
        }

        fn rdp_resize_ready(&self) -> bool {
            false
        }

        fn take_rdp_resize_ready_event(&self) -> bool {
            false
        }

        fn shutdown(&self) {
            self.cancellation.cancel();
        }

        fn cancel_handle(&self) -> &cm_core::SessionCancelHandle {
            &self.cancellation
        }

        fn try_admit(&self, _: cm_core::SessionCommand) -> cm_core::AdmissionResult {
            cm_core::AdmissionResult::Accepted { sequence: 1 }
        }

        fn search_terminal(
            &self,
            operation: cm_core::TerminalSearchOperation,
            reply: std::sync::mpsc::Sender<cm_core::TerminalSearchReply>,
        ) {
            let _ = self
                .search_calls
                .send(ControlledSearchCall { operation, reply });
        }

        fn request_terminal_buffer_export(
            &self,
            reply: std::sync::mpsc::Sender<cm_core::TerminalBufferExportReply>,
        ) {
            let _ = reply.send(cm_core::TerminalBufferExportReply::NotTerminal);
        }
    }

    fn install_controlled_search_session(
        backend: &mut WorkspaceCommandBackend,
    ) -> (SessionKey, std::sync::mpsc::Receiver<ControlledSearchCall>) {
        let key = SessionKey {
            id: cm_core::SessionId(71),
            generation: 4,
        };
        let (search_calls, received_calls) = std::sync::mpsc::channel();
        let (surface_sender, surface) = cm_core::latest::latest_channel();
        drop(surface_sender);
        let reservation = backend.actor.reserve(key).expect("reserve test actor");
        backend
            .actor
            .commit(
                reservation,
                Box::new(ControlledSearchSession {
                    surface: cm_core::Surface::TerminalGrid(surface),
                    cancellation: cm_core::SessionCancelHandle::new(|| {}),
                    search_calls,
                }),
            )
            .expect("commit controlled search actor");
        backend.record_session(key, None, ConnectionKind::Ssh);
        (key, received_calls)
    }

    struct TestRdpSessionConfig {
        rdp_resize_ready: Arc<AtomicBool>,
        admitted: Arc<AtomicU64>,
        rdp_connected: Arc<AtomicBool>,
        rdp_clipboard_available: Arc<AtomicBool>,
        clipboard_admissions: Arc<AtomicUsize>,
        clipboard_revision: Arc<AtomicU64>,
        clipboard_text_checksum: Arc<AtomicU64>,
        clipboard_active: Arc<AtomicBool>,
        clipboard_activations: Arc<AtomicUsize>,
        clipboard_deactivations: Arc<AtomicUsize>,
        clipboard_events: TestClipboardEventQueue,
        rdp_disconnected: Arc<AtomicBool>,
    }

    impl TestSession {
        fn new(staging: cm_core::StreamStagingBudget) -> Self {
            let (sender, receiver) = cm_core::latest::latest_channel();
            let snapshot = cm_core::GridSnapshot {
                owner_content_revision: cm_core::TerminalContentRevision::new(
                    std::num::NonZeroU64::new(1).unwrap(),
                ),
                size: cm_core::TerminalSize { cols: 2, rows: 1 },
                cells: vec![cm_core::Cell::default(); 2],
                cursor: cm_core::CursorState {
                    row: 0,
                    col: 0,
                    visible: true,
                    shape: cm_core::CursorShape::Block,
                },
                scrollback_len: 0,
                scroll_offset: 0,
                mouse_tracking: false,
            };
            let snapshot_bytes = std::mem::size_of::<cm_core::GridSnapshot>()
                + 2 * std::mem::size_of::<usize>()
                + snapshot.cells.capacity() * std::mem::size_of::<cm_core::Cell>()
                + snapshot
                    .cells
                    .iter()
                    .map(|cell| cell.grapheme.capacity())
                    .sum::<usize>();
            let credit = staging
                .try_reserve(snapshot_bytes)
                .expect("test snapshot fits the explicit staging budget")
                .commit();
            sender
                .publish(cm_core::StagedArc::new(snapshot, credit))
                .expect("publish test surface");
            Self {
                surface: cm_core::Surface::TerminalGrid(receiver),
                cancel: cm_core::SessionCancelHandle::new(|| {}),
                admitted: Arc::new(AtomicU64::new(0)),
                is_rdp: false,
                rdp_resize_ready: Arc::new(AtomicBool::new(false)),
                rdp_connected: Arc::new(AtomicBool::new(false)),
                rdp_disconnected: Arc::new(AtomicBool::new(false)),
                rdp_clipboard_available: Arc::new(AtomicBool::new(false)),
                clipboard_admissions: Arc::new(AtomicUsize::new(0)),
                clipboard_revision: Arc::new(AtomicU64::new(0)),
                clipboard_text_checksum: Arc::new(AtomicU64::new(0)),
                clipboard_active: Arc::new(AtomicBool::new(false)),
                clipboard_activations: Arc::new(AtomicUsize::new(0)),
                clipboard_deactivations: Arc::new(AtomicUsize::new(0)),
                clipboard_events: Arc::new(
                    std::sync::Mutex::new(std::collections::VecDeque::new()),
                ),
            }
        }

        fn new_rdp(config: TestRdpSessionConfig) -> Self {
            let (_, receiver) = cm_core::latest::latest_channel();
            Self {
                surface: cm_core::Surface::Framebuffer(receiver),
                cancel: cm_core::SessionCancelHandle::new(|| {}),
                admitted: config.admitted,
                is_rdp: true,
                rdp_resize_ready: config.rdp_resize_ready,
                rdp_connected: config.rdp_connected,
                rdp_disconnected: config.rdp_disconnected,
                rdp_clipboard_available: config.rdp_clipboard_available,
                clipboard_admissions: config.clipboard_admissions,
                clipboard_revision: config.clipboard_revision,
                clipboard_text_checksum: config.clipboard_text_checksum,
                clipboard_active: config.clipboard_active,
                clipboard_activations: config.clipboard_activations,
                clipboard_deactivations: config.clipboard_deactivations,
                clipboard_events: config.clipboard_events,
            }
        }
    }

    impl cm_core::SessionProvider for TestSessionProvider {
        fn spawn_local(
            &self,
            _: &cm_core::LocalSettings,
            _: cm_core::TerminalSize,
            _: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            unreachable!("workspace backend tests only exercise saved SSH")
        }

        fn connect_ssh(
            &self,
            _: &SshSettings,
            target: cm_core::SessionNetworkTarget,
            auth: cm_core::ssh::SshAuthInput,
            _: Arc<dyn cm_core::ssh::HostKeyVerifier>,
            _: cm_core::TerminalSize,
            _: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            assert!(matches!(
                target,
                cm_core::SessionNetworkTarget::ApprovedAddresses(_)
            ));
            self.ssh_password_matches_expected.store(
                matches!(&auth, cm_core::ssh::SshAuthInput::Password(secret)
                    if secret.expose() == b"stored-ssh-password"),
                Ordering::Relaxed,
            );
            self.ssh_keyboard_interactive.store(
                matches!(
                    &auth,
                    cm_core::ssh::SshAuthInput::KeyboardInteractive { .. }
                ),
                Ordering::Relaxed,
            );
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_ssh {
                return Err(cm_core::SessionSetupError::new("test setup failure"));
            }
            Ok(Box::new(TestSession::new(self.staging.clone())))
        }

        fn connect_telnet(
            &self,
            _: &cm_core::TelnetSettings,
            _: cm_core::SessionNetworkTarget,
            _: cm_core::TerminalSize,
            _: cm_core::TerminalOptions,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            unreachable!("workspace backend tests do not open Telnet")
        }

        fn connect_rdp(
            &self,
            settings: &cm_core::RdpSettings,
            target: cm_core::SessionNetworkTarget,
            auth: cm_core::rdp::RdpAuthInput,
            _: Arc<dyn cm_core::rdp::CertVerifier>,
            endpoint_id: cm_core::SessionEndpointId,
        ) -> Result<Box<dyn cm_core::Session>, cm_core::SessionSetupError> {
            self.rdp_calls.fetch_add(1, Ordering::Relaxed);
            let valid = settings.host == "rdp-target.example.invalid"
                && settings.port == 3389
                && settings.width == 1920
                && settings.height == 1080
                && matches!(target, cm_core::SessionNetworkTarget::ApprovedAddresses(_))
                && auth.username == "rdp-user"
                && auth.domain.as_deref() == Some("LAB")
                && auth.password.expose() == b"test-only-rdp-password"
                && endpoint_id.0 == 77;
            self.rdp_parameters_valid.store(valid, Ordering::Relaxed);
            Ok(Box::new(TestSession::new_rdp(TestRdpSessionConfig {
                rdp_resize_ready: Arc::clone(&self.rdp_resize_ready),
                admitted: Arc::clone(&self.rdp_admitted),
                rdp_connected: Arc::clone(&self.rdp_connected),
                rdp_clipboard_available: Arc::clone(&self.rdp_clipboard_available),
                clipboard_admissions: Arc::clone(&self.clipboard_admissions),
                clipboard_revision: Arc::clone(&self.clipboard_revision),
                clipboard_text_checksum: Arc::clone(&self.clipboard_text_checksum),
                clipboard_active: Arc::clone(&self.clipboard_active),
                clipboard_activations: Arc::clone(&self.clipboard_activations),
                clipboard_deactivations: Arc::clone(&self.clipboard_deactivations),
                clipboard_events: {
                    let queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
                    self.clipboard_event_queues
                        .lock()
                        .expect("test clipboard queues")
                        .push(Arc::clone(&queue));
                    queue
                },
                rdp_disconnected: {
                    let disconnected = Arc::new(AtomicBool::new(false));
                    self.rdp_disconnected_sessions
                        .lock()
                        .expect("test RDP statuses")
                        .push(Arc::clone(&disconnected));
                    disconnected
                },
            })))
        }
    }

    #[derive(Debug)]
    struct TestDestinationAuthorizer {
        deny: bool,
    }

    impl cm_core::SessionDestinationAuthorizer for TestDestinationAuthorizer {
        fn resolve(
            &self,
            _: ConnectionKind,
            host: &str,
            port: u16,
        ) -> Result<cm_core::AuthorizedDestination, cm_core::DestinationError> {
            if self.deny {
                return Err(cm_core::DestinationError::Denied);
            }
            let address = format!("127.0.0.1:{port}")
                .parse()
                .expect("valid test address");
            cm_core::AuthorizedDestination::new(host.to_owned(), vec![address].into_boxed_slice())
        }
    }

    fn test_session_provider(calls: Arc<AtomicUsize>, fail_ssh: bool) -> Arc<TestSessionProvider> {
        Arc::new(TestSessionProvider {
            calls,
            ssh_password_matches_expected: Arc::new(AtomicBool::new(false)),
            ssh_keyboard_interactive: Arc::new(AtomicBool::new(false)),
            rdp_calls: Arc::new(AtomicUsize::new(0)),
            rdp_parameters_valid: Arc::new(AtomicBool::new(false)),
            fail_ssh,
            rdp_resize_ready: Arc::new(AtomicBool::new(true)),
            rdp_admitted: Arc::new(AtomicU64::new(0)),
            rdp_connected: Arc::new(AtomicBool::new(false)),
            rdp_clipboard_available: Arc::new(AtomicBool::new(false)),
            clipboard_admissions: Arc::new(AtomicUsize::new(0)),
            clipboard_revision: Arc::new(AtomicU64::new(0)),
            clipboard_text_checksum: Arc::new(AtomicU64::new(0)),
            clipboard_active: Arc::new(AtomicBool::new(false)),
            clipboard_activations: Arc::new(AtomicUsize::new(0)),
            clipboard_deactivations: Arc::new(AtomicUsize::new(0)),
            clipboard_event_queues: Arc::new(std::sync::Mutex::new(Vec::new())),
            rdp_disconnected_sessions: Arc::new(std::sync::Mutex::new(Vec::new())),
            staging: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
        })
    }

    fn test_dependencies(deny: bool, calls: Arc<AtomicUsize>) -> WorkspaceBackendDependencies {
        WorkspaceBackendDependencies {
            session_provider: test_session_provider(calls, false),
            credentials: Arc::new(TestCredentialStore {
                password: std::sync::Mutex::new(None),
                ssh_key: std::sync::Mutex::new(None),
                password_purpose_requested: None,
            }),
            destination_authorizer: Arc::new(TestDestinationAuthorizer { deny }),
            challenge_clock: Arc::new(cm_session::ProcessChallengeClock),
        }
    }

    fn quick_connect_context() -> OpenSessionExecutionContext {
        OpenSessionExecutionContext::new(Some(Arc::new(
            cm_core::application::OpenSessionDispatchAuthority::new(),
        )))
    }

    fn quick_connect_command(target: QuickConnectSettings, auth: QuickConnectAuth) -> AppCommand {
        AppCommand::OpenSession {
            target: SessionTarget::QuickConnect { target, auth },
            size: cm_core::TerminalSize { cols: 80, rows: 24 },
        }
    }

    struct RdpTestFixture {
        backend: WorkspaceCommandBackend,
        connection_id: ConnectionId,
        path: PathBuf,
        rdp_calls: Arc<AtomicUsize>,
        rdp_parameters_valid: Arc<AtomicBool>,
        password_purpose_requested: Arc<AtomicBool>,
        rdp_resize_ready: Arc<AtomicBool>,
        rdp_admitted: Arc<AtomicU64>,
        rdp_connected: Arc<AtomicBool>,
        rdp_clipboard_available: Arc<AtomicBool>,
        clipboard_admissions: Arc<AtomicUsize>,
        clipboard_revision: Arc<AtomicU64>,
        clipboard_text_checksum: Arc<AtomicU64>,
        clipboard_active: Arc<AtomicBool>,
        clipboard_activations: Arc<AtomicUsize>,
        clipboard_deactivations: Arc<AtomicUsize>,
        clipboard_event_queues: TestClipboardEventQueues,
        rdp_disconnected_sessions: Arc<std::sync::Mutex<Vec<Arc<AtomicBool>>>>,
    }

    fn rdp_test_backend(
        deny_destination: bool,
        password: Option<Vec<u8>>,
        username: Option<&str>,
        has_secret: bool,
        rdp_resize_ready: bool,
    ) -> RdpTestFixture {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("saved RDP", None);
        connection.kind = ConnectionKind::Rdp;
        connection.settings = ConnectionSettings::Rdp(RdpSettings {
            host: "rdp-target.example.invalid".to_owned(),
            port: 3389,
            domain: None,
            username: None,
            width: 1920,
            height: 1080,
            color_depth: 32,
        });
        connection.credential_source = Some(CredentialSource::Inline {
            username: username.unwrap_or_default().to_owned(),
            domain: Some("LAB".to_owned()),
            has_secret,
        });
        let connection_id = repository.upsert_connection(&connection).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let rdp_calls = Arc::new(AtomicUsize::new(0));
        let rdp_parameters_valid = Arc::new(AtomicBool::new(false));
        let password_purpose_requested = Arc::new(AtomicBool::new(false));
        let rdp_resize_ready = Arc::new(AtomicBool::new(rdp_resize_ready));
        let rdp_admitted = Arc::new(AtomicU64::new(0));
        let rdp_connected = Arc::new(AtomicBool::new(false));
        let rdp_clipboard_available = Arc::new(AtomicBool::new(true));
        let clipboard_admissions = Arc::new(AtomicUsize::new(0));
        let clipboard_revision = Arc::new(AtomicU64::new(0));
        let clipboard_text_checksum = Arc::new(AtomicU64::new(0));
        let clipboard_active = Arc::new(AtomicBool::new(false));
        let clipboard_activations = Arc::new(AtomicUsize::new(0));
        let clipboard_deactivations = Arc::new(AtomicUsize::new(0));
        let clipboard_event_queues = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rdp_disconnected_sessions = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dependencies = WorkspaceBackendDependencies {
            session_provider: Arc::new(TestSessionProvider {
                calls: Arc::clone(&calls),
                ssh_password_matches_expected: Arc::new(AtomicBool::new(false)),
                ssh_keyboard_interactive: Arc::new(AtomicBool::new(false)),
                rdp_calls: Arc::clone(&rdp_calls),
                rdp_parameters_valid: Arc::clone(&rdp_parameters_valid),
                fail_ssh: false,
                rdp_resize_ready: Arc::clone(&rdp_resize_ready),
                rdp_admitted: Arc::clone(&rdp_admitted),
                rdp_connected: Arc::clone(&rdp_connected),
                rdp_clipboard_available: Arc::clone(&rdp_clipboard_available),
                clipboard_admissions: Arc::clone(&clipboard_admissions),
                clipboard_revision: Arc::clone(&clipboard_revision),
                clipboard_text_checksum: Arc::clone(&clipboard_text_checksum),
                clipboard_active: Arc::clone(&clipboard_active),
                clipboard_activations: Arc::clone(&clipboard_activations),
                clipboard_deactivations: Arc::clone(&clipboard_deactivations),
                clipboard_event_queues: Arc::clone(&clipboard_event_queues),
                rdp_disconnected_sessions: Arc::clone(&rdp_disconnected_sessions),
                staging: cm_core::StreamStagingBudget::with_limit(1024 * 1024),
            }),
            credentials: Arc::new(TestCredentialStore {
                password: std::sync::Mutex::new(password),
                ssh_key: std::sync::Mutex::new(None),
                password_purpose_requested: Some(Arc::clone(&password_purpose_requested)),
            }),
            destination_authorizer: Arc::new(TestDestinationAuthorizer {
                deny: deny_destination,
            }),
            challenge_clock: Arc::new(cm_session::ProcessChallengeClock),
        };
        let backend = backend_with_dependencies(repository, config, dependencies);
        RdpTestFixture {
            backend,
            connection_id,
            path,
            rdp_calls,
            rdp_parameters_valid,
            password_purpose_requested,
            rdp_resize_ready,
            rdp_admitted,
            rdp_connected,
            rdp_clipboard_available,
            clipboard_admissions,
            clipboard_revision,
            clipboard_text_checksum,
            clipboard_active,
            clipboard_activations,
            clipboard_deactivations,
            clipboard_event_queues,
            rdp_disconnected_sessions,
        }
    }

    fn backend_with(
        repository: SqliteRepository,
        config: Arc<TextConfigStore>,
    ) -> WorkspaceCommandBackend {
        backend_with_dependencies(
            repository,
            config,
            test_dependencies(true, Arc::new(AtomicUsize::new(0))),
        )
    }

    fn backend_with_dependencies(
        repository: SqliteRepository,
        config: Arc<TextConfigStore>,
        dependencies: WorkspaceBackendDependencies,
    ) -> WorkspaceCommandBackend {
        let private = config_path().with_extension("workspace");
        fs::create_dir_all(&private).expect("create test workspace directory");
        let prepared =
            prepare_credential_access_guard(Arc::clone(&dependencies.credentials), &private)
                .expect("prepare credential guard");
        WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared)
            .expect("prepare backend")
    }

    #[cfg(target_os = "linux")]
    struct ImportCommandFixture {
        backend: WorkspaceCommandBackend,
        raw: Arc<FaultCredentialStore>,
        workspace: PathBuf,
        _workspace_guard: Option<cm_platform::WorkspaceGuard>,
    }

    #[cfg(target_os = "linux")]
    fn import_command_fixture(
        repository: SqliteRepository,
        targets: &[(cm_core::CredentialRef, &'static [u8])],
    ) -> ImportCommandFixture {
        use std::os::unix::fs::PermissionsExt;

        let index = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        let workspace = std::env::temp_dir().join(format!(
            "conman-import-command-{}-{index}",
            std::process::id()
        ));
        fs::create_dir(&workspace).expect("create private test workspace");
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))
            .expect("protect test workspace");
        let app_private = workspace.join(".conman");
        let private = app_private.join("gateway-private");
        fs::create_dir(&app_private).expect("create app-private test directory");
        fs::set_permissions(&app_private, fs::Permissions::from_mode(0o700))
            .expect("protect app-private test directory");
        fs::create_dir(&private).expect("create gateway-private test directory");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
            .expect("protect gateway-private test directory");
        let workspace_guard = cm_platform::WorkspaceGuard::acquire(&workspace)
            .expect("hold exclusive workspace ownership during backend lifetime");

        let config_path = workspace.join("preferences.ini");
        let config = config_store(&config_path, "theme=system\n");
        let raw = Arc::new(FaultCredentialStore::default());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace)
            .expect("prepare secret access");
        let mut coordinator = prepared
            .import_coordinator()
            .expect("prepare import coordinator");
        let references = targets
            .iter()
            .map(|(reference, _)| reference.clone())
            .collect::<Vec<_>>();
        coordinator.begin(&references).expect("begin test import");
        for (reference, bytes) in targets {
            coordinator
                .store(reference.clone(), cm_core::Secret::new(bytes.to_vec()))
                .expect("stage test secret");
        }
        assert!(matches!(
            coordinator.resolve_database_outcome(cm_storage::ImportDatabaseOutcome::Unknown),
            ImportSecretResolution::NeedsReconcile(_)
        ));
        drop(coordinator);
        drop(prepared);

        // Reopen the prepared owner before backend construction so recovery
        // reloads the durable exact-ref set instead of inheriting its cache.
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace)
            .expect("reopen prepared secret access");

        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = raw.clone();
        let backend = WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared)
            .expect("prepare backend with recovered import refs");
        ImportCommandFixture {
            backend,
            raw,
            workspace,
            _workspace_guard: Some(workspace_guard),
        }
    }

    #[cfg(target_os = "linux")]
    fn ready_import_fixture(
        repository: SqliteRepository,
        raw: Arc<FaultCredentialStore>,
    ) -> ImportCommandFixture {
        use std::os::unix::fs::PermissionsExt;

        let index = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        let workspace = std::env::temp_dir().join(format!(
            "conman-ready-import-{}-{index}",
            std::process::id()
        ));
        fs::create_dir(&workspace).expect("create private test workspace");
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))
            .expect("protect test workspace");
        let app_private = workspace.join(".conman");
        let private = app_private.join("gateway-private");
        fs::create_dir(&app_private).expect("create app-private test directory");
        fs::set_permissions(&app_private, fs::Permissions::from_mode(0o700))
            .expect("protect app-private test directory");
        fs::create_dir(&private).expect("create gateway-private test directory");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
            .expect("protect gateway-private test directory");
        let workspace_guard = cm_platform::WorkspaceGuard::acquire(&workspace)
            .expect("hold exclusive workspace ownership during backend lifetime");
        let config_path = workspace.join("preferences.ini");
        let config = config_store(&config_path, "theme=system\n");
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace)
            .expect("prepare secret access");
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = raw.clone();
        let backend = WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared)
            .expect("prepare backend with import coordinator");
        ImportCommandFixture {
            backend,
            raw,
            workspace,
            _workspace_guard: Some(workspace_guard),
        }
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
            OpenSessionExecutionContext::default(),
        )
    }

    fn new_group(name: &str, parent_id: Option<GroupId>) -> Group {
        Group {
            id: GroupId::UNSAVED,
            parent_id,
            name: name.to_owned(),
            sort: 0,
            default_credential: None,
            color: None,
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
            color: None,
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
            color: None,
            sort: 0,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn ssh_settings_use_effective_credential_username_for_object_and_group_sources() {
        let credential_id = CredentialId::new(41);
        let credential = Credential {
            id: credential_id,
            name: "ssh identity".to_owned(),
            kind: CredentialKind::SshKey,
            folder_id: None,
            username: Some("credential-user".to_owned()),
        };
        let mut connection = new_connection("saved", None);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!();
        };
        settings.username = "inline-user".to_owned();
        let settings = settings.clone();
        connection.credential_source = Some(CredentialSource::Object(credential_id));
        assert_eq!(
            effective_ssh_settings(
                &connection,
                &[],
                &settings,
                std::slice::from_ref(&credential)
            )
            .username,
            "credential-user"
        );

        connection.credential_source = None;
        let groups = [Group {
            id: GroupId::new(7),
            parent_id: None,
            name: "parent".to_owned(),
            sort: 0,
            default_credential: Some(credential_id),
            color: None,
        }];
        connection.group_id = Some(groups[0].id);
        assert_eq!(
            effective_ssh_settings(
                &connection,
                &groups,
                &settings,
                std::slice::from_ref(&credential)
            )
            .username,
            "credential-user"
        );

        connection.credential_source = Some(CredentialSource::Inline {
            username: "inline-override".to_owned(),
            domain: None,
            has_secret: false,
        });
        assert_eq!(
            effective_ssh_settings(&connection, &groups, &settings, &[credential]).username,
            "inline-override"
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepared_backend_uses_credential_username_for_real_loopback_ssh_auth() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        use cm_core::application::{
            ApplicationMailbox, ChallengeResponse, SessionId, SessionTarget,
        };
        use cm_core::{CredentialPurpose, CredentialRef, CredentialStore, Secret};
        use russh::keys::ssh_key::{HashAlg, PublicKey};
        use ssh_support::{LoopbackSshServer, SshServerConfig};

        fn generate_key(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, String) {
            let path = dir.join(name);
            let status = Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", "", "-q", "-f"])
                .arg(&path)
                .status()
                .expect("run ssh-keygen");
            assert!(status.success());
            let pem = fs::read_to_string(&path).expect("read private key");
            (path, pem)
        }

        let key_dir = std::env::temp_dir().join(format!(
            "conman-backend-ssh-keys-{}-{}",
            std::process::id(),
            NEXT_PATH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&key_dir).unwrap();
        let (host_key_path, _) = generate_key(&key_dir, "host");
        let (user_key_path, key_pem) = generate_key(&key_dir, "user");
        let host_private = russh::keys::load_secret_key(&host_key_path, None).unwrap();
        let user_public = PublicKey::from_openssh(
            &fs::read_to_string(user_key_path.with_extension("pub")).unwrap(),
        )
        .unwrap();
        let fingerprint = user_public.fingerprint(HashAlg::Sha256).to_string();
        let mut server_config = SshServerConfig::new(host_private);
        server_config.accept_pubkey_fingerprint = Some(fingerprint);
        let observed_usernames = Arc::new(std::sync::Mutex::new(Vec::new()));
        server_config.observed_publickey_usernames = Some(Arc::clone(&observed_usernames));
        let mut server = LoopbackSshServer::spawn(server_config);

        let repository = SqliteRepository::open_in_memory().unwrap();
        let credential_id = CredentialId::UNSAVED;
        repository
            .upsert_credential(&Credential {
                id: credential_id,
                name: "loopback key".to_owned(),
                kind: CredentialKind::SshKey,
                folder_id: None,
                username: Some("credential-login".to_owned()),
            })
            .unwrap();
        let credential = repository.list_credentials().unwrap().remove(0);
        let connection_id = repository
            .upsert_connection(&Connection {
                id: ConnectionId::UNSAVED,
                group_id: None,
                name: "loopback ssh".to_owned(),
                kind: ConnectionKind::Ssh,
                settings: ConnectionSettings::Ssh(SshSettings {
                    host: "ssh-target.example.invalid".to_owned(),
                    port: server.port,
                    username: "settings-login".to_owned(),
                    auth_method: SshAuthMethod::PublicKey {
                        key_ref: CredentialRef::new(credential.id, CredentialPurpose::SshKey),
                    },
                }),
                credential_source: Some(CredentialSource::Object(credential.id)),
                color: None,
                sort: 0,
                created_at: 1,
                updated_at: 1,
            })
            .unwrap();

        let credential_store = Arc::new(ssh_support::InMemoryCredentialStore::new());
        credential_store
            .store(
                &CredentialRef::new(credential.id, CredentialPurpose::SshKey),
                &Secret::from_string(key_pem),
            )
            .unwrap();
        let config_path = key_dir.join("prefs.ini");
        let config = Arc::new(TextConfigStore::new(&config_path));
        let trust = key_dir.join("known_hosts");
        let provider = Arc::new(cm_session::SessionProviderImpl::new(
            None,
            cm_session::SessionTrustStorePaths::new(trust, None, key_dir.join("rdp-trust.json")),
            cm_core::StreamStagingBudget::native_gateway(),
            cm_session::RdpPointerPolicy::Disabled,
            cm_session::RdpFramebufferLimits::browser_surface(),
        ));
        let prepared_access = prepare_credential_access_guard(credential_store.clone(), &key_dir)
            .expect("prepare credential guard");
        let dependencies = WorkspaceBackendDependencies {
            session_provider: provider,
            credentials: prepared_access.guarded_store(),
            destination_authorizer: Arc::new(TestDestinationAuthorizer { deny: false }),
            challenge_clock: Arc::new(cm_session::ProcessChallengeClock),
        };
        let mut backend =
            prepare_workspace_backend(repository, config, dependencies, prepared_access)
                .expect("prepare actual provider backend");
        let mut mailbox = ApplicationMailbox::default();
        let request_id = mailbox.accept(AppCommand::Bootstrap).unwrap();
        mailbox.take_command().unwrap();
        let allocation = NativeSessionAllocation {
            session_id: SessionId(40),
            generation: 3,
        };
        let opened = backend.execute(
            request_id,
            Some(allocation),
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            },
            OpenSessionExecutionContext::default(),
        );
        assert!(
            matches!(opened, Ok(AppResult::SessionOpened(_))),
            "{opened:?}"
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut trust_answered = false;
        let mut connected = false;
        while Instant::now() < deadline && !connected {
            if let Some(event) = backend.try_recv_event() {
                match event {
                    NativeBackendEvent::Notification(AppNotification::ChallengeIssued {
                        challenge,
                    }) => {
                        assert!(matches!(
                            challenge.kind,
                            cm_core::application::ChallengeKind::SshHost { .. }
                        ));
                        let mut mailbox = ApplicationMailbox::default();
                        let id = mailbox.accept(AppCommand::Bootstrap).unwrap();
                        mailbox.take_command().unwrap();
                        assert_eq!(
                            backend.execute(
                                id,
                                None,
                                AppCommand::RespondChallenge {
                                    session_id: allocation.session_id,
                                    session_generation: allocation.generation,
                                    challenge_id: challenge.challenge_id,
                                    response: ChallengeResponse::AcceptSshHostKey,
                                },
                                OpenSessionExecutionContext::default(),
                            ),
                            Ok(AppResult::ChallengeResponded)
                        );
                        trust_answered = true;
                    }
                    NativeBackendEvent::Notification(AppNotification::SessionChanged {
                        status: cm_core::application::ApplicationSessionStatus::Connected,
                        ..
                    }) => {
                        connected = true;
                    }
                    NativeBackendEvent::Notification(AppNotification::SessionFailed {
                        reason,
                        ..
                    }) => {
                        panic!("real SSH session failed: {reason:?}");
                    }
                    _ => {}
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(trust_answered, "host trust challenge was never published");
        assert!(connected, "SSH session never connected");
        assert!(
            observed_usernames
                .lock()
                .unwrap()
                .iter()
                .any(|username| username == "credential-login")
        );
        assert!(
            observed_usernames
                .lock()
                .unwrap()
                .iter()
                .all(|username| username == "credential-login")
        );

        let input_id = {
            let mut mailbox = ApplicationMailbox::default();
            let id = mailbox.accept(AppCommand::Bootstrap).unwrap();
            mailbox.take_command().unwrap();
            id
        };
        assert!(matches!(
            backend.execute(
                input_id,
                None,
                AppCommand::SessionInput {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    input: cm_core::SessionInput::Paste(b"loopback-echo".to_vec()),
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionInputAccepted { .. })
        ));
        let echo_deadline = Instant::now() + Duration::from_secs(10);
        let mut echo_seen = false;
        let mut echo_offset = None;
        while Instant::now() < echo_deadline && !echo_seen {
            if let Some(NativeBackendEvent::TerminalSurface { surface, .. }) =
                backend.try_recv_event()
            {
                let rendered: String = surface
                    .cells
                    .iter()
                    .map(|cell| cell.grapheme.as_str())
                    .collect();
                echo_seen = rendered.contains("loopback-echo");
                if echo_seen {
                    echo_offset = Some(surface.scroll_offset);
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(echo_seen, "real SSH echo did not reach terminal surface");

        let same_viewport = echo_offset.expect("echo has a surface snapshot");
        let viewport_id = {
            let mut mailbox = ApplicationMailbox::default();
            let id = mailbox.accept(AppCommand::Bootstrap).unwrap();
            mailbox.take_command().unwrap();
            id
        };
        assert_eq!(
            backend.execute(
                viewport_id,
                None,
                AppCommand::SetViewport {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    offset: same_viewport,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::ViewportSet)
        );
        let resync_deadline = Instant::now() + Duration::from_secs(5);
        let mut refreshed = false;
        while Instant::now() < resync_deadline && !refreshed {
            if let Some(NativeBackendEvent::TerminalSurface { surface, .. }) =
                backend.try_recv_event()
            {
                refreshed = surface.scroll_offset == same_viewport
                    && surface
                        .cells
                        .iter()
                        .map(|cell| cell.grapheme.as_str())
                        .collect::<String>()
                        .contains("loopback-echo");
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(
            refreshed,
            "same-offset viewport did not publish a fresh full surface"
        );

        server.shutdown();
        let close_id = {
            let mut mailbox = ApplicationMailbox::default();
            let id = mailbox.accept(AppCommand::Bootstrap).unwrap();
            mailbox.take_command().unwrap();
            id
        };
        assert_eq!(
            backend.execute(
                close_id,
                None,
                AppCommand::CloseSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let retirement_deadline = Instant::now() + Duration::from_secs(10);
        let mut retired = false;
        while Instant::now() < retirement_deadline && !retired {
            retired = backend.try_recv_retired_session() == Some(allocation);
            if !retired {
                let _ = backend.try_recv_event();
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(
            retired,
            "provider worker was not retired after cancellation"
        );
        let _ = fs::remove_dir_all(key_dir);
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
                OpenSessionExecutionContext::default(),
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

    #[cfg(target_os = "linux")]
    impl Drop for ImportCommandFixture {
        fn drop(&mut self) {
            self._workspace_guard.take();
            let _ = fs::remove_dir_all(&self.workspace);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_delete_reconciles_both_present_ssh_purposes_and_caches_revision() {
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "imported SSH key".to_owned(),
                kind: CredentialKind::SshKeyWithPassphrase,
                folder_id: None,
                username: Some("ssh-user".to_owned()),
            })
            .unwrap();
        let key = cm_core::CredentialRef::new(id, CredentialPurpose::SshKey);
        let passphrase = cm_core::CredentialRef::new(id, CredentialPurpose::SshPassphrase);
        let mut fixture = import_command_fixture(
            repository,
            &[
                (key.clone(), b"imported-key"),
                (passphrase.clone(), b"imported-pass"),
            ],
        );
        let AppResult::Workspace(before_delete) = fixture
            .backend
            .execute(
                request_ids(2)[1],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(
            before_delete.recovery_required.as_ref(),
            &[
                cm_core::application::SecretRefId::Credential {
                    id,
                    purpose: CredentialPurpose::SshKey,
                },
                cm_core::application::SecretRefId::Credential {
                    id,
                    purpose: CredentialPurpose::SshPassphrase,
                },
            ]
        );
        let request_id = request_ids(1)[0];

        assert!(matches!(
            mutate(
                &mut fixture.backend,
                request_id,
                0,
                WorkspaceMutation::DeleteCredential { id },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            })
        ));
        assert!(
            fixture
                .backend
                .repository
                .get_credential(id)
                .unwrap()
                .is_none()
        );
        let values = fixture.raw.values.lock().unwrap();
        assert!(!values.contains_key(key.account()));
        assert!(!values.contains_key(passphrase.account()));
        drop(values);
        let guarded = fixture.backend.secret_access.guarded_store();
        assert!(guarded.get(&key).unwrap().is_none());
        assert!(guarded.get(&passphrase).unwrap().is_none());
        assert!(matches!(
            query(&mut fixture.backend, request_id),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        ));
        assert_eq!(fixture.backend.revision, WorkspaceRevision(1));
        assert_eq!(fixture.raw.store_calls.load(Ordering::SeqCst), 2);
        let AppResult::Workspace(after_delete) = fixture
            .backend
            .execute(
                request_ids(3)[2],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(after_delete.revision, WorkspaceRevision(1));
        assert!(after_delete.recovery_required.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_delete_reconciles_import_secret_when_owner_row_is_absent() {
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = CredentialId::new(880_001);
        let target = cm_core::CredentialRef::new(id, CredentialPurpose::Password);
        let mut fixture =
            import_command_fixture(repository, &[(target.clone(), b"orphaned-secret")]);
        let AppResult::Workspace(orphan_snapshot) = fixture
            .backend
            .execute(
                request_ids(2)[1],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(
            orphan_snapshot.recovery_required.as_ref(),
            &[cm_core::application::SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            }]
        );
        let request_id = request_ids(1)[0];

        assert!(matches!(
            mutate(
                &mut fixture.backend,
                request_id,
                0,
                WorkspaceMutation::DeleteCredential { id },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            })
        ));
        assert!(
            fixture
                .backend
                .repository
                .get_credential(id)
                .unwrap()
                .is_none()
        );
        assert!(fixture.raw.values.lock().unwrap().is_empty());
        assert!(
            fixture
                .backend
                .secret_access
                .guarded_store()
                .get(&target)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            query(&mut fixture.backend, request_id),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        ));
        let AppResult::Workspace(after_delete) = fixture
            .backend
            .execute(
                request_ids(3)[2],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(after_delete.revision, WorkspaceRevision(1));
        assert!(after_delete.recovery_required.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_inline_clear_uses_expected_revision_and_retains_outcome_cache() {
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = Connection {
            credential_source: Some(CredentialSource::Inline {
                username: "inline-user".to_owned(),
                domain: None,
                has_secret: false,
            }),
            ..new_connection("imported inline connection", None)
        };
        connection.id = repository.upsert_connection(&connection).unwrap();
        let id = connection.id;
        let target = cm_core::CredentialRef::for_connection(id, CredentialPurpose::Password);
        let mut fixture = import_command_fixture(repository, &[(target.clone(), b"staged-inline")]);
        let request_ids = request_ids(2);
        let request_id = request_ids[0];

        assert!(matches!(
            mutate(
                &mut fixture.backend,
                request_id,
                0,
                WorkspaceMutation::UpsertConnection {
                    value: connection.clone(),
                    secret_intent: InlineSecretIntent::Clear,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::ConnectionId(saved),
            }) if saved == id
        ));
        assert!(fixture.raw.values.lock().unwrap().is_empty());
        assert_eq!(
            fixture.backend.repository.get_connection(id).unwrap(),
            Some(connection)
        );
        assert!(
            fixture
                .backend
                .secret_access
                .guarded_store()
                .get(&target)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            query(&mut fixture.backend, request_id),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(1),
                result: MutationResult::ConnectionId(saved),
            } if saved == id
        ));
        assert_eq!(fixture.backend.revision, WorkspaceRevision(1));

        let stale_id = request_ids[1];
        assert_eq!(
            mutate(
                &mut fixture.backend,
                stale_id,
                0,
                WorkspaceMutation::DeleteConnection { id },
            ),
            Err(AppError::RevisionConflict {
                current_revision: WorkspaceRevision(1),
            })
        );
        assert!(matches!(
            query(&mut fixture.backend, stale_id),
            MutationOutcome::Failed {
                current_revision: WorkspaceRevision(1),
                error: AppError::RevisionConflict {
                    current_revision: WorkspaceRevision(1),
                },
            }
        ));
    }

    #[test]
    fn bootstrap_and_list_advertise_the_bounded_terminal_and_rdp_profile() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(2);
        let bootstrap = backend
            .execute(
                ids[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::Bootstrap(bootstrap) = bootstrap else {
            panic!("expected bootstrap")
        };
        assert_eq!(bootstrap.workspace_revision, WorkspaceRevision(0));
        assert_eq!(
            bootstrap.control,
            ApplicationControl::ControlledByThisApplication
        );
        assert_eq!(
            bootstrap.capabilities,
            [
                Capability::Ssh,
                Capability::Telnet,
                Capability::Rdp,
                Capability::QuickConnectPassword,
                Capability::RdpResize,
                Capability::TextClipboard,
                Capability::Search,
                Capability::Import,
                Capability::Export,
                #[cfg(target_os = "linux")]
                Capability::SecretStore,
                #[cfg(target_os = "linux")]
                Capability::SavedCredentials,
            ]
        );
        assert_eq!(
            bootstrap.limits.max_secret_bytes,
            secret_mutations::MAX_SECRET_BYTES as u32
        );
        assert_eq!(bootstrap.limits.max_clipboard_bytes, 1_048_576);
        assert!(bootstrap.sessions.is_empty());
        assert_eq!(bootstrap.limits.max_sessions, 8);
        assert_eq!(bootstrap.limits.max_rdp_sessions, 2);
        assert_eq!(bootstrap.limits.max_rdp_width, 1920);
        assert_eq!(bootstrap.limits.max_rdp_height, 1080);
        assert_eq!(bootstrap.limits.max_rdp_aggregate_pixels, 4_147_200);
        assert_eq!(bootstrap.limits.max_terminal_cols, MAX_TERMINAL_COLS);
        assert_eq!(bootstrap.limits.max_terminal_rows, MAX_TERMINAL_ROWS);
        assert_eq!(
            bootstrap.limits.max_terminal_history_bytes,
            cm_session::MAX_TERMINAL_HISTORY_BYTES_PER_PANE as u64
        );
        assert_eq!(bootstrap.workspace.revision, WorkspaceRevision(0));
        assert_eq!(
            bootstrap.preferences.bundled_font,
            BundledFont::JetBrainsMonoNerdFontMono
        );

        let workspace = backend
            .execute(
                ids[1],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::Workspace(workspace) = workspace else {
            panic!("expected workspace")
        };
        assert_eq!(workspace.revision, WorkspaceRevision(0));
        assert!(workspace.connections.is_empty());
        remove_config(&path);
    }

    #[test]
    fn bootstrap_secret_limit_covers_transient_quick_connect_without_secret_mutations() {
        let config_path = config_path();
        let config = config_store(&config_path, "theme=system\n");
        let workspace = config_path.with_extension("unavailable-secret-workspace");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut dependencies = test_dependencies(true, Arc::new(AtomicUsize::new(0)));
        let prepared = secret_mutations::PreparedCredentialAccess::unavailable_for_test(
            Arc::clone(&dependencies.credentials),
        );
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared).unwrap();
        let result = backend
            .execute(
                request_ids(1)[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::Bootstrap(bootstrap) = result else {
            panic!("expected bootstrap")
        };
        assert_eq!(
            bootstrap.capabilities,
            [
                Capability::Ssh,
                Capability::Telnet,
                Capability::Rdp,
                Capability::QuickConnectPassword,
                Capability::RdpResize,
                Capability::TextClipboard,
                Capability::Search,
                Capability::Import,
                Capability::Export,
            ]
        );
        assert!(
            bootstrap
                .capabilities
                .contains(&Capability::QuickConnectPassword)
        );
        assert!(!bootstrap.capabilities.contains(&Capability::SecretStore));
        assert!(
            !bootstrap
                .capabilities
                .contains(&Capability::SavedCredentials)
        );
        assert_eq!(
            bootstrap.limits.max_secret_bytes,
            secret_mutations::MAX_SECRET_BYTES as u32
        );
        assert_eq!(bootstrap.limits.max_clipboard_bytes, 1_048_576);
        let _ = fs::remove_file(config_path);
        let _ = fs::remove_dir_all(workspace);
    }

    #[test]
    fn saved_rdp_dispatches_authorized_fixed_resolution_with_transient_password() {
        let RdpTestFixture {
            mut backend,
            connection_id,
            path,
            rdp_calls,
            rdp_parameters_valid: rdp_valid,
            password_purpose_requested: password_requested,
            rdp_admitted,
            ..
        } = rdp_test_backend(
            false,
            Some(b"test-only-rdp-password".to_vec()),
            Some("rdp-user"),
            true,
            true,
        );
        let ids = request_ids(3);
        let opened = backend.execute(
            ids[0],
            Some(crate::NativeSessionAllocation {
                session_id: cm_core::SessionId(77),
                generation: 1,
            }),
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                // RDP uses the saved pixel resolution; terminal cell size is
                // intentionally irrelevant to this provider dispatch.
                size: cm_core::TerminalSize { cols: 0, rows: 0 },
            },
            OpenSessionExecutionContext::default(),
        );
        assert!(matches!(
            opened,
            Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: cm_core::SessionId(77),
                generation: 1,
                saved_connection_id: Some(opened_connection_id),
                kind: ConnectionKind::Rdp,
                rdp_resize_ready: true,
                ..
            })) if opened_connection_id == connection_id
        ));
        assert_eq!(rdp_calls.load(Ordering::Relaxed), 1);
        assert!(rdp_valid.load(Ordering::Relaxed));
        assert!(password_requested.load(Ordering::Relaxed));
        let first_key = SessionKey {
            id: cm_core::SessionId(77),
            generation: 1,
        };
        let second_key = SessionKey {
            id: cm_core::SessionId(78),
            generation: 4,
        };
        assert_eq!(backend.rdp_state(first_key).unwrap().pixels(), 1920 * 1080);

        assert!(matches!(
            backend.execute(
                ids[2],
                Some(crate::NativeSessionAllocation {
                    session_id: second_key.id,
                    generation: second_key.generation,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 0, rows: 0 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert_eq!(rdp_calls.load(Ordering::Relaxed), 2);
        assert_eq!(backend.rdp_state(second_key).unwrap().pixels(), 1920 * 1080);
        assert_eq!(
            backend
                .rdp_sessions
                .iter()
                .flatten()
                .map(|state| state.pixels())
                .sum::<u64>(),
            MAX_RDP_AGGREGATE_PIXELS
        );
        assert_eq!(
            backend.execute(
                ids[1],
                None,
                AppCommand::ResizeRdpSession {
                    session_id: first_key.id,
                    session_generation: first_key.generation,
                    width: 1280,
                    height: 720,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::RdpResizeAccepted {
                width: 1280,
                height: 720,
            })
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::ResizeRdpSession {
                    session_id: second_key.id,
                    session_generation: second_key.generation,
                    width: 800,
                    height: 600,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::RdpResizeAccepted {
                width: 800,
                height: 600,
            })
        );
        assert_eq!(backend.rdp_state(first_key).unwrap().width, 1280);
        assert_eq!(backend.rdp_state(second_key).unwrap().width, 800);
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 2);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(79),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 0, rows: 0 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit),
            "a third RDP session is rejected before provider dispatch"
        );
        assert_eq!(rdp_calls.load(Ordering::Relaxed), 2);

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: second_key.id,
                    session_generation: second_key.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < retirement_deadline {
            retired = backend.try_recv_retired_session();
            if retired.is_some() {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            retired,
            Some(crate::NativeSessionAllocation {
                session_id: second_key.id,
                generation: second_key.generation,
            })
        );
        assert!(backend.rdp_state(second_key).is_none());
        assert!(backend.rdp_state(first_key).is_some());
        assert_eq!(
            backend.rdp_sessions.iter().flatten().count(),
            1,
            "retiring one session must preserve the other exact-key state"
        );
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn saved_inline_session_reports_only_its_exact_connection_recovery_reference() {
        for (pending_id_matches, session_id) in [(true, 881), (false, 882)] {
            let RdpTestFixture {
                mut backend,
                connection_id,
                path,
                rdp_calls,
                ..
            } = rdp_test_backend(false, None, Some("rdp-user"), false, true);
            let pending_id = if pending_id_matches {
                connection_id
            } else {
                ConnectionId::new(connection_id.get() + 1)
            };
            let reference = cm_core::application::SecretRefId::Connection {
                id: pending_id,
                purpose: CredentialPurpose::Password,
            };
            let coordinator = backend.secret_coordinator.as_ref().unwrap();
            coordinator
                .begin_entry_for(
                    reference,
                    secret_mutations::Operation::Delete,
                    secret_mutations::SecretCoordinator::operation_id(),
                )
                .unwrap();
            coordinator.mark_degraded_reference(reference, false);

            let result = backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(session_id),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 0, rows: 0 },
                },
                OpenSessionExecutionContext::default(),
            );
            if pending_id_matches {
                assert_eq!(
                    result,
                    Err(AppError::PartialRequiresReconcile {
                        metadata_committed: false,
                        current_revision: WorkspaceRevision(0),
                        affected: vec![reference].into_boxed_slice(),
                        affected_total: 1,
                        affected_truncated: false,
                    })
                );
            } else {
                assert_eq!(
                    result,
                    Err(AppError::Validation {
                        field: AppField::Credential,
                    })
                );
            }
            assert_eq!(rdp_calls.load(Ordering::Relaxed), 0);
            remove_config(&path);
        }
    }

    #[test]
    fn rdp_clipboard_paste_is_connected_owner_gated_and_consumes_attempt_revisions() {
        let RdpTestFixture {
            mut backend,
            connection_id,
            path,
            rdp_connected,
            rdp_clipboard_available,
            clipboard_admissions,
            clipboard_revision,
            clipboard_text_checksum,
            rdp_admitted,
            clipboard_active,
            clipboard_activations,
            clipboard_deactivations,
            ..
        } = rdp_test_backend(
            false,
            Some(b"test-only-rdp-password".to_vec()),
            Some("rdp-user"),
            true,
            true,
        );
        let AppResult::Bootstrap(bootstrap) = backend
            .execute(
                request_ids(1)[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .expect("bootstrap reports the service's current capabilities")
        else {
            panic!("expected bootstrap")
        };
        assert!(bootstrap.capabilities.contains(&Capability::TextClipboard));
        assert_eq!(bootstrap.limits.max_clipboard_bytes, 1_048_576);
        let key = SessionKey {
            id: cm_core::SessionId(77),
            generation: 6,
        };
        let opened = backend.execute(
            request_ids(1)[0],
            Some(crate::NativeSessionAllocation {
                session_id: key.id,
                generation: key.generation,
            }),
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                size: cm_core::TerminalSize { cols: 0, rows: 0 },
            },
            OpenSessionExecutionContext::default(),
        );
        assert!(matches!(opened, Ok(AppResult::SessionOpened(_))));
        let paste = |key: SessionKey, text| AppCommand::ClipboardPasteText {
            session_id: key.id,
            session_generation: key.generation,
            text,
        };
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "connecting".to_owned()),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert_eq!(clipboard_admissions.load(Ordering::SeqCst), 0);

        rdp_connected.store(true, Ordering::SeqCst);
        assert!(matches!(
            backend.try_recv_event(),
            Some(NativeBackendEvent::Notification(
                AppNotification::SessionChanged {
                    session_id: cm_core::SessionId(77),
                    session_generation: 6,
                    status: cm_core::application::ApplicationSessionStatus::Connected,
                }
            ))
        ));
        assert!(clipboard_active.load(Ordering::SeqCst));
        assert_eq!(clipboard_activations.load(Ordering::SeqCst), 1);
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 1);
        let marker = "clipboard-secret-marker";
        rdp_clipboard_available.store(false, Ordering::SeqCst);
        let rejected_command = paste(key, marker.to_owned());
        assert!(!format!("{rejected_command:?}").contains(marker));
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                rejected_command,
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert_eq!(clipboard_revision.load(Ordering::SeqCst), 1);
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 1);

        rdp_clipboard_available.store(true, Ordering::SeqCst);
        let accepted = backend
            .execute(
                request_ids(1)[0],
                None,
                paste(key, marker.to_owned()),
                OpenSessionExecutionContext::default(),
            )
            .expect("connected RDP clipboard command is admitted");
        assert_eq!(accepted, AppResult::ClipboardAccepted { sequence: 2 });
        assert!(!format!("{accepted:?}").contains(marker));
        assert_eq!(clipboard_revision.load(Ordering::SeqCst), 2);
        assert_eq!(
            clipboard_text_checksum.load(Ordering::SeqCst),
            test_clipboard_checksum(marker)
        );
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 2);

        let exact_text = "é".repeat(512 * 1024);
        let exact_checksum = test_clipboard_checksum(&exact_text);
        let exact_limit = backend
            .execute(
                request_ids(1)[0],
                None,
                paste(key, exact_text),
                OpenSessionExecutionContext::default(),
            )
            .expect("UTF-8 payload at the 1 MiB byte limit is admitted");
        assert_eq!(exact_limit, AppResult::ClipboardAccepted { sequence: 3 });
        assert_eq!(clipboard_revision.load(Ordering::SeqCst), 3);
        assert_eq!(
            clipboard_text_checksum.load(Ordering::SeqCst),
            exact_checksum
        );

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "nul\0text".to_owned()),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "x".repeat(1024 * 1024 + 1)),
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(
                    SessionKey {
                        generation: key.generation + 1,
                        ..key
                    },
                    "stale".to_owned(),
                ),
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::StaleSession)
        );
        backend.rdp_state_mut(key).unwrap().clipboard_revision = Some(u64::MAX);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "no-wrap".to_owned()),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(clipboard_revision.load(Ordering::SeqCst), 3);
        assert_eq!(clipboard_admissions.load(Ordering::SeqCst), 3);

        rdp_connected.store(false, Ordering::SeqCst);
        assert!(matches!(
            backend.try_recv_event(),
            Some(NativeBackendEvent::Notification(
                AppNotification::SessionChanged {
                    status: cm_core::application::ApplicationSessionStatus::Connecting,
                    ..
                }
            ))
        ));
        assert!(!clipboard_active.load(Ordering::SeqCst));
        assert_eq!(clipboard_deactivations.load(Ordering::SeqCst), 1);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "disconnected".to_owned()),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert_eq!(backend.rdp_state(key).unwrap().clipboard_revision, None);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: key.id,
                    session_generation: key.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < retirement_deadline && retired.is_none() {
            retired = backend.try_recv_retired_session();
            std::thread::yield_now();
        }
        assert_eq!(
            retired,
            Some(crate::NativeSessionAllocation {
                session_id: key.id,
                generation: key.generation,
            })
        );
        assert!(backend.rdp_state(key).is_none());

        rdp_connected.store(true, Ordering::SeqCst);
        let replacement_key = SessionKey {
            generation: key.generation + 1,
            ..key
        };
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: replacement_key.id,
                    generation: replacement_key.generation,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 0, rows: 0 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert!(clipboard_active.load(Ordering::SeqCst));
        assert_eq!(clipboard_activations.load(Ordering::SeqCst), 2);
        assert!(backend.rdp_state(key).is_none());
        assert_eq!(
            backend
                .rdp_state(replacement_key)
                .unwrap()
                .clipboard_revision,
            Some(0),
            "a reused id starts a fresh clipboard revision epoch for its new generation"
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(key, "old-generation".to_owned()),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: replacement_key.id,
                    session_generation: replacement_key.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        assert!(!clipboard_active.load(Ordering::SeqCst));
        assert_eq!(clipboard_deactivations.load(Ordering::SeqCst), 2);
        let retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < retirement_deadline && retired.is_none() {
            retired = backend.try_recv_retired_session();
            std::thread::yield_now();
        }
        assert_eq!(
            retired,
            Some(crate::NativeSessionAllocation {
                session_id: replacement_key.id,
                generation: replacement_key.generation,
            })
        );
        remove_config(&path);
    }

    #[test]
    fn rdp_clipboard_revisions_and_retirement_are_isolated_by_exact_session_key() {
        let RdpTestFixture {
            mut backend,
            connection_id,
            path,
            rdp_connected,
            rdp_clipboard_available,
            clipboard_event_queues,
            rdp_disconnected_sessions,
            ..
        } = rdp_test_backend(
            false,
            Some(b"test-only-rdp-password".to_vec()),
            Some("rdp-user"),
            true,
            true,
        );
        let first = SessionKey {
            id: cm_core::SessionId(90),
            generation: 3,
        };
        let second = SessionKey {
            id: cm_core::SessionId(91),
            generation: 8,
        };
        for key in [first, second] {
            assert!(matches!(
                backend.execute(
                    request_ids(1)[0],
                    Some(crate::NativeSessionAllocation {
                        session_id: key.id,
                        generation: key.generation,
                    }),
                    AppCommand::OpenSession {
                        target: SessionTarget::Saved(connection_id),
                        size: cm_core::TerminalSize { cols: 0, rows: 0 },
                    },
                    OpenSessionExecutionContext::default(),
                ),
                Ok(AppResult::SessionOpened(_))
            ));
        }

        rdp_connected.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut connected = std::collections::HashSet::new();
        while Instant::now() < deadline && connected.len() < 2 {
            if let Some(NativeBackendEvent::Notification(AppNotification::SessionChanged {
                session_id,
                session_generation,
                status: cm_core::application::ApplicationSessionStatus::Connected,
            })) = backend.try_recv_event()
            {
                connected.insert(SessionKey {
                    id: session_id,
                    generation: session_generation,
                });
            } else {
                std::thread::yield_now();
            }
        }
        assert_eq!(connected, [first, second].into_iter().collect());
        let queues = clipboard_event_queues
            .lock()
            .expect("test clipboard queues")
            .clone();
        assert_eq!(queues.len(), 2);
        let staging = cm_core::StreamStagingBudget::with_limit(1024);
        for (queue, revision, text) in [
            (&queues[0], 41, "remote-from-first"),
            (&queues[1], 72, "remote-from-second"),
        ] {
            let text = String::from(text);
            let credit = staging
                .try_reserve(std::mem::size_of::<String>() + text.capacity())
                .expect("test remote text fits staging budget")
                .commit();
            queue.lock().expect("test clipboard event queue").push_back(
                cm_core::RdpClipboardEvent::RemoteContent {
                    revision: cm_core::RemoteClipboardRevision(revision),
                    content: cm_core::RemoteClipboardContent::Text(cm_core::StagedArc::new(
                        text, credit,
                    )),
                },
            );
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut remote_offers = std::collections::HashMap::new();
        while Instant::now() < deadline && remote_offers.len() < 2 {
            if let Some(NativeBackendEvent::RemoteClipboardText {
                session_id,
                session_generation,
                revision,
                text,
            }) = backend.try_recv_event()
            {
                remote_offers.insert(
                    (session_id, session_generation),
                    (revision, text.as_str().to_owned()),
                );
            } else {
                std::thread::yield_now();
            }
        }
        assert_eq!(
            remote_offers,
            [
                (
                    (first.id, first.generation),
                    (41, "remote-from-first".to_owned())
                ),
                (
                    (second.id, second.generation),
                    (72, "remote-from-second".to_owned())
                ),
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(0)
        );
        assert_eq!(
            backend.rdp_state(second).unwrap().clipboard_revision,
            Some(0)
        );

        let paste = |key: SessionKey, text: &str| AppCommand::ClipboardPasteText {
            session_id: key.id,
            session_generation: key.generation,
            text: text.to_owned(),
        };
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(first, "first-a"),
                OpenSessionExecutionContext::default()
            ),
            Ok(AppResult::ClipboardAccepted { .. })
        ));
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(1)
        );
        assert_eq!(
            backend.rdp_state(second).unwrap().clipboard_revision,
            Some(0)
        );
        rdp_clipboard_available.store(false, Ordering::SeqCst);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(second, "second-rejected"),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(1)
        );
        assert_eq!(
            backend.rdp_state(second).unwrap().clipboard_revision,
            Some(1)
        );
        rdp_clipboard_available.store(true, Ordering::SeqCst);
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(second, "second-a"),
                OpenSessionExecutionContext::default()
            ),
            Ok(AppResult::ClipboardAccepted { .. })
        ));
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(1)
        );
        assert_eq!(
            backend.rdp_state(second).unwrap().clipboard_revision,
            Some(2)
        );
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(first, "first-b"),
                OpenSessionExecutionContext::default()
            ),
            Ok(AppResult::ClipboardAccepted { .. })
        ));
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(2)
        );
        assert_eq!(
            backend.rdp_state(second).unwrap().clipboard_revision,
            Some(2)
        );
        let disconnected_sessions = rdp_disconnected_sessions
            .lock()
            .expect("test RDP statuses")
            .clone();
        assert_eq!(disconnected_sessions.len(), 2);
        disconnected_sessions[1].store(true, Ordering::SeqCst);
        let disconnected_deadline = Instant::now() + Duration::from_secs(2);
        let mut second_disconnected = false;
        while Instant::now() < disconnected_deadline && !second_disconnected {
            if let Some(NativeBackendEvent::Notification(AppNotification::SessionChanged {
                session_id,
                session_generation,
                status: cm_core::application::ApplicationSessionStatus::Disconnected,
            })) = backend.try_recv_event()
            {
                second_disconnected =
                    session_id == second.id && session_generation == second.generation;
            } else {
                std::thread::yield_now();
            }
        }
        assert!(second_disconnected, "B must report its disconnected status");
        assert!(backend.rdp_state(first).is_some_and(|state| {
            state.clipboard_authority && state.clipboard_revision == Some(2)
        }));
        assert!(backend.rdp_state(second).is_some_and(|state| {
            !state.clipboard_authority && state.clipboard_revision.is_none()
        }));
        let stale_text = String::from("retired-second-offer");
        let stale_credit = staging
            .try_reserve(std::mem::size_of::<String>() + stale_text.capacity())
            .expect("test remote text fits staging budget")
            .commit();
        queues[1]
            .lock()
            .expect("test clipboard event queue")
            .push_back(cm_core::RdpClipboardEvent::RemoteContent {
                revision: cm_core::RemoteClipboardRevision(73),
                content: cm_core::RemoteClipboardContent::Text(cm_core::StagedArc::new(
                    stale_text,
                    stale_credit,
                )),
            });
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: second.id,
                    session_generation: second.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < retirement_deadline && retired.is_none() {
            retired = backend.try_recv_retired_session();
            if retired.is_none() {
                std::thread::yield_now();
            }
        }
        assert_eq!(
            retired,
            Some(crate::NativeSessionAllocation {
                session_id: second.id,
                generation: second.generation,
            })
        );
        let replacement_generation = second.generation + 1;
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: second.id,
                    generation: replacement_generation,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 0, rows: 0 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(second, "stale-generation"),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
        );
        let stale_deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < stale_deadline {
            if let Some(event) = backend.try_recv_event() {
                assert!(!matches!(
                    event,
                    NativeBackendEvent::RemoteClipboardText {
                        session_id,
                        session_generation,
                        revision: 73,
                        ..
                    } if session_id == second.id && session_generation == second.generation
                ));
            } else {
                std::thread::yield_now();
            }
        }
        assert!(backend.rdp_state(second).is_none());
        let replacement = SessionKey {
            id: second.id,
            generation: replacement_generation,
        };
        assert!(backend.rdp_state(replacement).is_some());
        backend.handle_notification_overflow(cm_core::application::CriticalOverflow {
            session_id: replacement.id,
            generation: replacement.generation,
            action: cm_core::application::OverflowAction::CancelSession,
        });
        assert!(backend.rdp_state(first).is_some_and(|state| {
            state.clipboard_authority && state.clipboard_revision == Some(2)
        }));
        let overflow_retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut overflow_retired = None;
        while Instant::now() < overflow_retirement_deadline && overflow_retired.is_none() {
            overflow_retired = backend.try_recv_retired_session();
            if overflow_retired.is_none() {
                std::thread::yield_now();
            }
        }
        assert_eq!(
            overflow_retired,
            Some(crate::NativeSessionAllocation {
                session_id: replacement.id,
                generation: replacement.generation,
            })
        );
        assert!(backend.rdp_state(replacement).is_none());
        assert!(backend.rdp_state(first).is_some_and(|state| {
            state.clipboard_authority && state.clipboard_revision == Some(2)
        }));
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                None,
                paste(first, "first-c"),
                OpenSessionExecutionContext::default()
            ),
            Ok(AppResult::ClipboardAccepted { .. })
        ));
        assert_eq!(
            backend.rdp_state(first).unwrap().clipboard_revision,
            Some(3)
        );

        remove_config(&path);
    }

    #[test]
    fn rdp_resize_requires_exact_live_ready_generation_and_bounded_dimensions() {
        let RdpTestFixture {
            mut backend,
            connection_id,
            path,
            rdp_resize_ready: rdp_ready,
            rdp_admitted,
            ..
        } = rdp_test_backend(
            false,
            Some(b"test-only-rdp-password".to_vec()),
            Some("rdp-user"),
            true,
            false,
        );
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(81),
            generation: 5,
        };
        let opened = backend.execute(
            request_ids(1)[0],
            Some(allocation),
            AppCommand::OpenSession {
                target: SessionTarget::Saved(connection_id),
                size: cm_core::TerminalSize { cols: 0, rows: 0 },
            },
            OpenSessionExecutionContext::default(),
        );
        assert!(matches!(
            opened,
            Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                rdp_resize_ready: false,
                ..
            }))
        ));
        let resize = |session_generation, width, height| AppCommand::ResizeRdpSession {
            session_id: allocation.session_id,
            session_generation,
            width,
            height,
        };
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(5, 1280, 720),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::CapabilityUnavailable {
                capability: Capability::RdpResize,
            })
        );
        assert_eq!(
            backend
                .rdp_state(SessionKey {
                    id: allocation.session_id,
                    generation: allocation.generation,
                })
                .unwrap()
                .width,
            1920
        );
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 0);
        rdp_ready.store(true, Ordering::SeqCst);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(5, 1280, 720),
                OpenSessionExecutionContext::default()
            ),
            Ok(AppResult::RdpResizeAccepted {
                width: 1280,
                height: 720,
            })
        );
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 1);
        assert_eq!(
            backend
                .rdp_state(SessionKey {
                    id: allocation.session_id,
                    generation: allocation.generation,
                })
                .unwrap()
                .width,
            1280
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(5, 0, 720),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(6, 1280, 720),
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
        );
        assert_eq!(
            backend
                .rdp_state(SessionKey {
                    id: allocation.session_id,
                    generation: allocation.generation,
                })
                .unwrap()
                .width,
            1280
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(5, u32::from(MAX_RDP_WIDTH) + 1, 720),
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                resize(5, 1280, u32::from(MAX_RDP_HEIGHT) + 1),
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(rdp_admitted.load(Ordering::SeqCst), 1);
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let retirement_deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < retirement_deadline && retired.is_none() {
            retired = backend.try_recv_retired_session();
            if retired.is_none() {
                let _ = backend.try_recv_event();
                std::thread::yield_now();
            }
        }
        assert_eq!(retired, Some(allocation));
        remove_config(&path);
    }

    #[test]
    fn saved_rdp_refuses_missing_username_or_password_before_provider_dispatch() {
        let RdpTestFixture {
            backend: mut username_backend,
            connection_id: username_id,
            path: username_path,
            rdp_calls: username_calls,
            ..
        } = rdp_test_backend(
            false,
            Some(b"test-only-rdp-password".to_vec()),
            None,
            true,
            true,
        );
        assert_eq!(
            username_backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(79),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(username_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Username,
            })
        );
        assert_eq!(username_calls.load(Ordering::Relaxed), 0);
        remove_config(&username_path);

        let RdpTestFixture {
            backend: mut password_backend,
            connection_id: password_id,
            path: password_path,
            rdp_calls: password_calls,
            ..
        } = rdp_test_backend(false, None, Some("rdp-user"), false, true);
        assert_eq!(
            password_backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(80),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(password_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Credential,
            })
        );
        assert_eq!(password_calls.load(Ordering::Relaxed), 0);
        remove_config(&password_path);
    }

    #[test]
    fn saved_rdp_rejects_destination_before_secret_resolution_or_provider_dispatch() {
        let RdpTestFixture {
            mut backend,
            connection_id,
            path,
            rdp_calls,
            password_purpose_requested: password_requested,
            ..
        } = rdp_test_backend(
            true,
            Some(b"test-only-rdp-password".to_vec()),
            Some("rdp-user"),
            true,
            true,
        );
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(81),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::DestinationDenied,
            })
        );
        assert_eq!(rdp_calls.load(Ordering::Relaxed), 0);
        assert!(!password_requested.load(Ordering::Relaxed));
        remove_config(&path);
    }

    #[test]
    fn bootstrap_projects_disabled_terminal_history_as_zero() {
        let path = config_path();
        let config = config_store(&path, "scrollback-limit=0\n");
        let mut backend = backend_with(
            SqliteRepository::open_in_memory().unwrap(),
            Arc::clone(&config),
        );
        let bootstrap = backend
            .execute(
                request_ids(1)[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::Bootstrap(bootstrap) = bootstrap else {
            panic!("expected bootstrap")
        };
        assert_eq!(bootstrap.preferences.scrollback_limit, 0);
        assert_eq!(bootstrap.limits.max_terminal_history_bytes, 0);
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
            .load_workspace_snapshot(
                WorkspaceRevision(1),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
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
            .load_workspace_snapshot(
                WorkspaceRevision(2),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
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
            .load_workspace_snapshot(
                WorkspaceRevision(2),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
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
            .load_workspace_snapshot(
                WorkspaceRevision(1),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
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
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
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
        let ids = request_ids(7);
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
                .load_workspace_snapshot(
                    WorkspaceRevision(0),
                    WorkspaceResultOverhead::Workspace {
                        recovery_required: &[]
                    }
                )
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
        let credential_id = backend
            .repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "stored key".to_owned(),
                kind: CredentialKind::SshKey,
                folder_id: None,
                username: None,
            })
            .unwrap();
        let mut stored_object = new_connection("stored object", None);
        stored_object.credential_source = Some(CredentialSource::Object(credential_id));
        stored_object.id = backend
            .repository
            .upsert_connection(&stored_object)
            .unwrap();
        stored_object.credential_source = None;
        assert_eq!(
            mutate(
                &mut backend,
                ids[4],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: stored_object,
                    secret_intent: InlineSecretIntent::Clear,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Err(unavailable(Capability::SecretStore))
        );

        let mut empty_agent = new_connection("empty agent", None);
        let ConnectionSettings::Ssh(settings) = &mut empty_agent.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        assert!(matches!(
            mutate(
                &mut backend,
                ids[5],
                0,
                WorkspaceMutation::UpsertConnection {
                    value: empty_agent,
                    secret_intent: InlineSecretIntent::Clear,
                    local_settings_intent: LocalSettingsIntent::Replace,
                },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::ConnectionId(id),
            }) if id == ConnectionId::new(3)
        ));
        assert!(matches!(
            query(&mut backend, ids[6]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn recursive_group_delete_preserves_saved_credentials_and_removes_unsecreted_connections() {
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
        let mut agent_connection = new_connection("agent node", Some(child_id));
        let ConnectionSettings::Ssh(settings) = &mut agent_connection.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let connection_id = backend
            .repository
            .upsert_connection(&agent_connection)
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
        let mut child = backend.repository.get_group(child_id).unwrap().unwrap();
        child.default_credential = Some(credential_id);
        backend.repository.upsert_group(&child).unwrap();
        backend
            .repository
            .upsert_connection(&new_connection("remaining node", Some(child_id)))
            .unwrap();

        assert_eq!(
            mutate(
                &mut backend,
                now[0],
                0,
                WorkspaceMutation::DeleteConnection { id: connection_id },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                now[1],
                1,
                WorkspaceMutation::DeleteGroup { id: group_id },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(2),
                result: MutationResult::Deleted,
            }
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(
                WorkspaceRevision(2),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
            .unwrap();
        assert!(snapshot.connections.is_empty());
        assert!(snapshot.groups.is_empty());
        assert_eq!(snapshot.credentials.len(), 1);
        assert_eq!(snapshot.credentials[0].id, credential_id);

        assert_eq!(
            mutate(
                &mut backend,
                now[2],
                2,
                WorkspaceMutation::DeleteGroup {
                    id: GroupId::new(999)
                },
            ),
            Err(AppError::NotFound)
        );
        assert!(matches!(
            query(&mut backend, now[3]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn recursive_group_delete_stays_blocked_for_connection_scoped_secret() {
        let (mut backend, path, _) = backend();
        let now = request_ids(2);
        let group_id = backend
            .repository
            .upsert_group(&new_group("inline", None))
            .unwrap();
        let mut connection = new_connection("inline profile", Some(group_id));
        connection.credential_source = Some(CredentialSource::Inline {
            username: "user".to_owned(),
            domain: None,
            has_secret: true,
        });
        let connection_id = backend.repository.upsert_connection(&connection).unwrap();

        assert_eq!(
            mutate(
                &mut backend,
                now[0],
                0,
                WorkspaceMutation::DeleteGroup { id: group_id },
            ),
            Err(unavailable(Capability::SecretStore))
        );
        let snapshot = backend
            .repository
            .load_workspace_snapshot(
                WorkspaceRevision(0),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
            .unwrap();
        assert!(snapshot.groups.iter().any(|group| group.id == group_id));
        assert!(
            snapshot
                .connections
                .iter()
                .any(|connection| connection.id == connection_id)
        );
        assert_eq!(backend.revision, WorkspaceRevision(0));
        assert!(matches!(
            query(&mut backend, now[1]),
            MutationOutcome::Unknown { .. }
        ));
        remove_config(&path);
    }

    #[test]
    fn agent_prompt_and_object_connections_delete_without_secret_store_capability() {
        let (mut backend, path, _) = backend();
        let raw_store = Arc::clone(&backend.dependencies.credentials);
        let credential_id = backend
            .repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "kept credential".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: Some("user".to_owned()),
            })
            .unwrap();
        let credential_key =
            cm_core::CredentialRef::new(credential_id, CredentialPurpose::Password);
        raw_store
            .store(
                &credential_key,
                &cm_core::Secret::new(b"unrelated-object-secret".to_vec()),
            )
            .unwrap();
        backend.secret_access = secret_mutations::PreparedCredentialAccess::unavailable_for_test(
            Arc::clone(&raw_store),
        );
        backend.secret_coordinator = None;

        let mut agent = new_connection("agent", None);
        let ConnectionSettings::Ssh(settings) = &mut agent.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let agent_id = backend.repository.upsert_connection(&agent).unwrap();

        let prompt = Connection {
            credential_source: Some(CredentialSource::Prompt),
            ..new_connection("prompt", None)
        };
        let prompt_id = backend.repository.upsert_connection(&prompt).unwrap();

        let object = Connection {
            credential_source: Some(CredentialSource::Object(credential_id)),
            ..new_connection("object", None)
        };
        let object_id = backend.repository.upsert_connection(&object).unwrap();

        let requests = request_ids(3);
        for (index, (request_id, connection_id)) in requests
            .into_iter()
            .zip([agent_id, prompt_id, object_id])
            .enumerate()
        {
            assert_eq!(
                mutate(
                    &mut backend,
                    request_id,
                    index as u64,
                    WorkspaceMutation::DeleteConnection { id: connection_id },
                )
                .unwrap(),
                AppResult::MutationCommitted {
                    revision: WorkspaceRevision(index as u64 + 1),
                    result: MutationResult::Deleted,
                }
            );
            assert!(
                backend
                    .repository
                    .get_connection(connection_id)
                    .unwrap()
                    .is_none()
            );
        }

        assert!(
            backend
                .repository
                .get_credential(credential_id)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            raw_store.get(&credential_key).unwrap().unwrap().expose(),
            b"unrelated-object-secret"
        );
        assert_eq!(backend.revision, WorkspaceRevision(3));
        remove_config(&path);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn deleting_inline_connection_removes_its_secret_and_replays_the_committed_outcome() {
        let (mut backend, path, _) = backend();
        let target_id = backend
            .repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "inline-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("inline", None)
            })
            .unwrap();
        let target = cm_core::CredentialRef::for_connection(target_id, CredentialPurpose::Password);
        let raw_store = Arc::clone(&backend.dependencies.credentials);
        raw_store
            .store(&target, &cm_core::Secret::new(b"inline-secret".to_vec()))
            .unwrap();
        let request_id = request_ids(1)[0];

        let result = mutate(
            &mut backend,
            request_id,
            0,
            WorkspaceMutation::DeleteConnection { id: target_id },
        )
        .unwrap();
        assert_eq!(
            result,
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        );
        assert_eq!(
            query(&mut backend, request_id),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            }
        );
        assert!(
            backend
                .repository
                .get_connection(target_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(backend.revision, WorkspaceRevision(1));
        assert!(raw_store.get(&target).unwrap().is_none());
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_inline_secret_delete_restores_secret_and_connection_row() {
        use cm_core::CredentialStore;

        let repository = SqliteRepository::open_in_memory().unwrap();
        let target_id = repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "inline-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("inline", None)
            })
            .unwrap();
        let raw = Arc::new(FaultCredentialStore::default());
        let target = cm_core::CredentialRef::for_connection(target_id, CredentialPurpose::Password);
        raw.store(&target, &cm_core::Secret::new(b"inline-secret".to_vec()))
            .unwrap();
        raw.fail_delete.store(true, Ordering::SeqCst);
        let mut fixture = ready_import_fixture(repository, Arc::clone(&raw));
        let request_id = request_ids(1)[0];

        assert_eq!(
            mutate(
                &mut fixture.backend,
                request_id,
                0,
                WorkspaceMutation::DeleteConnection { id: target_id },
            ),
            Err(AppError::SecretMutationFailed)
        );
        assert!(
            fixture
                .backend
                .repository
                .get_connection(target_id)
                .unwrap()
                .is_some()
        );
        assert_eq!(fixture.backend.revision, WorkspaceRevision(0));
        assert_eq!(
            raw.get(&target).unwrap().unwrap().expose(),
            b"inline-secret"
        );
        assert!(
            fixture
                .backend
                .secret_access
                .unresolved_recovery_refs()
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_file(fixture.workspace.join("preferences.ini"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inline_connection_delete_clear_failure_restarts_and_retries_exact_delete() {
        let config_path = config_path();
        let config = config_store(&config_path, "theme=system\n");
        let workspace = config_path.with_extension("connection-delete-clear-recovery");
        let db_path = config_path.with_extension("connection-delete-clear.db");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open(&db_path).unwrap();
        let id = repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "inline-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("inline restart", None)
            })
            .unwrap();
        let reference = cm_core::application::SecretRefId::Connection {
            id,
            purpose: CredentialPurpose::Password,
        };
        let key = cm_core::CredentialRef::for_connection(id, CredentialPurpose::Password);
        let raw = Arc::new(FaultCredentialStore::default());
        raw.values
            .lock()
            .unwrap()
            .insert(key.account().to_owned(), b"inline-secret".to_vec());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        prepared.inject_journal_failure(5, 4);
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config.clone(), dependencies, prepared)
                .unwrap();

        assert!(matches!(
            mutate(
                &mut backend,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteConnection { id },
            ),
            Err(AppError::PartialRequiresReconcile {
                metadata_committed: true,
                current_revision: WorkspaceRevision(1),
                ..
            })
        ));
        assert!(backend.repository.get_connection(id).unwrap().is_none());
        assert!(raw.values.lock().unwrap().get(key.account()).is_none());
        drop(backend);

        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        assert_eq!(
            prepared.unresolved_recovery_refs().unwrap().as_ref(),
            &[reference]
        );
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut recovered = WorkspaceCommandBackend::prepare(
            SqliteRepository::open(&db_path).unwrap(),
            config,
            dependencies,
            prepared,
        )
        .unwrap();
        assert!(matches!(
            mutate(
                &mut recovered,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteConnection { id },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            })
        ));
        assert!(recovered.repository.get_connection(id).unwrap().is_none());
        assert!(raw.values.lock().unwrap().get(key.account()).is_none());
        assert!(
            recovered
                .secret_access
                .unresolved_recovery_refs()
                .unwrap()
                .is_empty()
        );
        drop(recovered);
        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(db_path);
        let _ = fs::remove_dir_all(workspace);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inline_connection_delete_mark_phase_failure_recovers_and_retries_exact_delete() {
        let config_path = config_path();
        let config = config_store(&config_path, "theme=system\n");
        let workspace = config_path.with_extension("connection-delete-phase-recovery");
        let db_path = config_path.with_extension("connection-delete-phase.db");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open(&db_path).unwrap();
        let id = repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "inline-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("inline phase", None)
            })
            .unwrap();
        let reference = cm_core::application::SecretRefId::Connection {
            id,
            purpose: CredentialPurpose::Password,
        };
        let key = cm_core::CredentialRef::for_connection(id, CredentialPurpose::Password);
        let raw = Arc::new(FaultCredentialStore::default());
        raw.values
            .lock()
            .unwrap()
            .insert(key.account().to_owned(), b"inline-secret".to_vec());
        // The compensation writes the old secret and returns an uncertain error.
        raw.fail_through.store(1, Ordering::SeqCst);
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        prepared.inject_journal_failure(2, 1);
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config.clone(), dependencies, prepared)
                .unwrap();

        assert!(matches!(
            mutate(
                &mut backend,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteConnection { id },
            ),
            Err(AppError::PartialRequiresReconcile {
                metadata_committed: false,
                ..
            })
        ));
        assert!(backend.repository.get_connection(id).unwrap().is_some());
        assert_eq!(
            raw.values.lock().unwrap().get(key.account()),
            Some(&b"inline-secret".to_vec())
        );
        drop(backend);

        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        assert_eq!(
            prepared.unresolved_recovery_refs().unwrap().as_ref(),
            &[reference]
        );
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut recovered = WorkspaceCommandBackend::prepare(
            SqliteRepository::open(&db_path).unwrap(),
            config,
            dependencies,
            prepared,
        )
        .unwrap();
        assert!(matches!(
            mutate(
                &mut recovered,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteConnection { id },
            ),
            Ok(AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::Deleted,
            })
        ));
        assert!(recovered.repository.get_connection(id).unwrap().is_none());
        assert!(raw.values.lock().unwrap().get(key.account()).is_none());
        assert!(
            recovered
                .secret_access
                .unresolved_recovery_refs()
                .unwrap()
                .is_empty()
        );
        drop(recovered);
        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(db_path);
        let _ = fs::remove_dir_all(workspace);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pending_connection_delete_blocks_inline_delete_for_another_owner_without_store_write() {
        let repository = SqliteRepository::open_in_memory().unwrap();
        let first_id = repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "first-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("first inline", None)
            })
            .unwrap();
        let second_id = repository
            .upsert_connection(&Connection {
                credential_source: Some(CredentialSource::Inline {
                    username: "second-user".to_owned(),
                    domain: None,
                    has_secret: true,
                }),
                ..new_connection("second inline", None)
            })
            .unwrap();
        let first_reference = cm_core::application::SecretRefId::Connection {
            id: first_id,
            purpose: CredentialPurpose::Password,
        };
        let first_key =
            cm_core::CredentialRef::for_connection(first_id, CredentialPurpose::Password);
        let second_key =
            cm_core::CredentialRef::for_connection(second_id, CredentialPurpose::Password);
        let raw = Arc::new(FaultCredentialStore::default());
        {
            let mut values = raw.values.lock().unwrap();
            values.insert(first_key.account().to_owned(), b"first-secret".to_vec());
            values.insert(second_key.account().to_owned(), b"second-secret".to_vec());
        }
        let mut fixture = ready_import_fixture(repository, Arc::clone(&raw));
        let coordinator = fixture.backend.secret_coordinator.as_ref().unwrap();
        coordinator
            .begin_entry_for(
                first_reference,
                secret_mutations::Operation::Delete,
                secret_mutations::SecretCoordinator::operation_id(),
            )
            .unwrap();
        coordinator.mark_degraded_reference(first_reference, false);

        assert_eq!(
            mutate(
                &mut fixture.backend,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteConnection { id: second_id },
            ),
            Err(partial_reconcile_error_reference(
                first_reference,
                false,
                WorkspaceRevision(0),
            ))
        );
        assert!(
            fixture
                .backend
                .repository
                .get_connection(first_id)
                .unwrap()
                .is_some()
        );
        assert!(
            fixture
                .backend
                .repository
                .get_connection(second_id)
                .unwrap()
                .is_some()
        );
        assert_eq!(raw.delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 0);
        let values = raw.values.lock().unwrap();
        assert_eq!(
            values.get(first_key.account()),
            Some(&b"first-secret".to_vec())
        );
        assert_eq!(
            values.get(second_key.account()),
            Some(&b"second-secret".to_vec())
        );
        let _ = fs::remove_file(fixture.workspace.join("preferences.ini"));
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
            .load_workspace_snapshot(
                WorkspaceRevision(1),
                WorkspaceResultOverhead::Workspace {
                    recovery_required: &[],
                },
            )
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
                        color: None,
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

    #[cfg(target_os = "linux")]
    #[test]
    fn credential_metadata_guard_allows_only_clear_new_or_keep_existing_metadata() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(7);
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
                ids[6],
                1,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "credential".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Clear,
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::CredentialId(id),
            }
        );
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
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(3),
                result: MutationResult::CredentialId(id),
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[5],
                3,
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
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(3),
                result: MutationResult::CredentialId(id),
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[4],
                3,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "secret change".to_owned(),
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
                revision: WorkspaceRevision(3),
                result: MutationResult::CredentialId(id),
            }
        );
        assert_eq!(
            mutate(
                &mut backend,
                ids[3],
                3,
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
                revision: WorkspaceRevision(3),
                result: MutationResult::CredentialId(outcome_id),
            } if outcome_id == id
        ));
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn credential_secret_transaction_rejects_kind_conversion_that_would_leave_another_purpose() {
        let (backend, path, _) = backend();
        let id = backend
            .repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "encrypted SSH key".to_owned(),
                kind: CredentialKind::SshKeyWithPassphrase,
                folder_id: None,
                username: Some("deploy".to_owned()),
            })
            .unwrap();
        let coordinator = backend
            .secret_coordinator
            .as_ref()
            .expect("test backend has a secret coordinator");

        let result = coordinate_credential_secret_upsert(
            &backend.repository,
            coordinator,
            Credential {
                id,
                name: "converted key".to_owned(),
                kind: CredentialKind::SshKey,
                folder_id: None,
                username: Some("deploy".to_owned()),
            },
            CredentialPurpose::SshKey,
            SecretChange::Replace(cm_core::Secret::new(b"replacement key".to_vec())),
        );
        assert!(matches!(
            result,
            Err(CoordinatedFailure::Ordinary(AppError::Validation {
                field: AppField::Credential
            }))
        ));
        let current = backend.repository.list_credentials().unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].kind, CredentialKind::SshKeyWithPassphrase);
        assert_eq!(current[0].name, "encrypted SSH key");
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_key_credential_secret_is_created_replaced_and_cleared_by_exact_purpose() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(4);
        let key_bytes = b"-----BEGIN PRIVATE KEY-----\nkey-one\n-----END PRIVATE KEY-----\n";
        let id = match mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id: CredentialId::UNSAVED,
                    name: "browser SSH key".to_owned(),
                    kind: CredentialKind::SshKey,
                    folder_id: None,
                    username: Some("deploy".to_owned()),
                },
                secret_intent: CredentialSecretIntent {
                    password: SecretChange::Clear,
                    ssh_key: SecretChange::Replace(cm_core::Secret::new(key_bytes.to_vec())),
                    ssh_passphrase: SecretChange::Clear,
                },
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                result: MutationResult::CredentialId(id),
                revision: WorkspaceRevision(1),
            } => id,
            other => panic!("unexpected SSH credential result: {other:?}"),
        };
        let key_ref = cm_core::CredentialRef::new(id, CredentialPurpose::SshKey);
        assert_eq!(
            backend
                .secret_coordinator
                .as_ref()
                .expect("credential store coordinator")
                .raw_store()
                .get(&key_ref)
                .unwrap()
                .unwrap()
                .expose(),
            key_bytes
        );
        assert!(
            backend
                .secret_coordinator
                .as_ref()
                .expect("credential store coordinator")
                .raw_store()
                .get(&cm_core::CredentialRef::new(
                    id,
                    CredentialPurpose::Password
                ))
                .unwrap()
                .is_none()
        );

        let replacement = b"-----BEGIN PRIVATE KEY-----\nkey-two\n-----END PRIVATE KEY-----\n";
        assert!(matches!(
            mutate(
                &mut backend,
                ids[1],
                1,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "browser SSH key renamed".to_owned(),
                        kind: CredentialKind::SshKey,
                        folder_id: None,
                        username: Some("deploy".to_owned()),
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Clear,
                        ssh_key: SecretChange::Replace(cm_core::Secret::new(
                            replacement.to_vec(),
                        )),
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(2),
                result: MutationResult::CredentialId(found),
            } if found == id
        ));
        assert_eq!(
            backend
                .secret_coordinator
                .as_ref()
                .expect("credential store coordinator")
                .raw_store()
                .get(&key_ref)
                .unwrap()
                .unwrap()
                .expose(),
            replacement
        );

        assert!(matches!(
            mutate(
                &mut backend,
                ids[2],
                2,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "browser SSH key renamed".to_owned(),
                        kind: CredentialKind::SshKey,
                        folder_id: None,
                        username: Some("deploy".to_owned()),
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Clear,
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(3),
                result: MutationResult::CredentialId(found),
            } if found == id
        ));
        assert!(
            backend
                .secret_coordinator
                .as_ref()
                .expect("credential store coordinator")
                .raw_store()
                .get(&key_ref)
                .unwrap()
                .is_none()
        );
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deleting_ssh_key_credential_clears_exact_key_purpose() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(2);
        let id = match mutate(
            &mut backend,
            ids[0],
            0,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id: CredentialId::UNSAVED,
                    name: "deletable SSH key".to_owned(),
                    kind: CredentialKind::SshKey,
                    folder_id: None,
                    username: Some("deploy".to_owned()),
                },
                secret_intent: CredentialSecretIntent {
                    password: SecretChange::Clear,
                    ssh_key: SecretChange::Replace(cm_core::Secret::new(b"private key".to_vec())),
                    ssh_passphrase: SecretChange::Clear,
                },
            },
        )
        .unwrap()
        {
            AppResult::MutationCommitted {
                result: MutationResult::CredentialId(id),
                revision: WorkspaceRevision(1),
            } => id,
            other => panic!("unexpected SSH credential result: {other:?}"),
        };
        let key_ref = cm_core::CredentialRef::new(id, CredentialPurpose::SshKey);
        assert!(
            backend
                .secret_coordinator
                .as_ref()
                .unwrap()
                .raw_store()
                .get(&key_ref)
                .unwrap()
                .is_some()
        );

        assert!(matches!(
            mutate(
                &mut backend,
                ids[1],
                1,
                WorkspaceMutation::DeleteCredential { id },
            )
            .unwrap(),
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(2),
                result: MutationResult::Deleted,
            }
        ));
        assert!(
            backend
                .secret_coordinator
                .as_ref()
                .unwrap()
                .raw_store()
                .get(&key_ref)
                .unwrap()
                .is_none()
        );
        assert!(backend.repository.list_credentials().unwrap().is_empty());
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deleting_encrypted_ssh_key_credential_is_rejected_without_mutating_key() {
        let (mut backend, path, _) = backend();
        let id = backend
            .repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "encrypted SSH key".to_owned(),
                kind: CredentialKind::SshKeyWithPassphrase,
                folder_id: None,
                username: Some("deploy".to_owned()),
            })
            .unwrap();
        let store = Arc::clone(&backend.dependencies.credentials);
        let key_ref = cm_core::CredentialRef::new(id, CredentialPurpose::SshKey);
        store
            .store(&key_ref, &cm_core::Secret::new(b"private key".to_vec()))
            .unwrap();

        assert_eq!(
            mutate(
                &mut backend,
                request_ids(1)[0],
                0,
                WorkspaceMutation::DeleteCredential { id },
            ),
            Err(AppError::CapabilityUnavailable {
                capability: Capability::SecretStore,
            })
        );
        assert_eq!(backend.repository.list_credentials().unwrap().len(), 1);
        assert!(store.get(&key_ref).unwrap().is_some());
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncertain_store_failure_compensates_or_keeps_durable_degraded_record() {
        for (fail_through, expect_partial) in [(1, false), (2, true)] {
            let config_path = config_path();
            let config = config_store(&config_path, "theme=system\n");
            let workspace = config_path.with_extension(format!("workspace-{fail_through}"));
            fs::create_dir_all(&workspace).unwrap();
            let repository = SqliteRepository::open_in_memory().unwrap();
            let id = repository
                .upsert_credential(&Credential {
                    id: CredentialId::UNSAVED,
                    name: "before".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                })
                .unwrap();
            let key = cm_core::CredentialRef::new(id, CredentialPurpose::Password);
            let raw = Arc::new(FaultCredentialStore::default());
            raw.values
                .lock()
                .unwrap()
                .insert(key.account().to_owned(), b"old".to_vec());
            raw.fail_through.store(fail_through, Ordering::SeqCst);
            let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
            let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
            dependencies.credentials = prepared.guarded_store();
            let mut backend =
                WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared)
                    .unwrap();
            let request_id = request_ids(1)[0];
            let result = mutate(
                &mut backend,
                request_id,
                0,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "after".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: SecretChange::Replace(cm_core::Secret::new(b"new".to_vec())),
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            );
            let snapshot = backend
                .repository
                .load_workspace_snapshot(
                    backend.revision,
                    WorkspaceResultOverhead::Workspace {
                        recovery_required: &[],
                    },
                )
                .unwrap();
            assert_eq!(snapshot.credentials[0].name, "before");
            assert_eq!(
                raw.values.lock().unwrap().get(key.account()).unwrap(),
                b"old"
            );
            if expect_partial {
                assert!(matches!(
                    result,
                    Err(AppError::PartialRequiresReconcile {
                        metadata_committed: false,
                        current_revision: WorkspaceRevision(1),
                        ..
                    })
                ));
                assert_eq!(backend.revision, WorkspaceRevision(1));
                assert!(matches!(
                    backend.dependencies.credentials.get(&key),
                    Err(cm_core::CredentialError::Degraded)
                ));
                let expected = &[cm_core::application::SecretRefId::Credential {
                    id,
                    purpose: CredentialPurpose::Password,
                }];
                assert_eq!(
                    backend
                        .bootstrap()
                        .unwrap()
                        .workspace
                        .recovery_required
                        .as_ref(),
                    expected
                );
                let AppResult::Workspace(listed) = backend
                    .execute(
                        request_ids(2)[1],
                        None,
                        AppCommand::ListWorkspace,
                        OpenSessionExecutionContext::default(),
                    )
                    .unwrap()
                else {
                    panic!("expected workspace snapshot");
                };
                assert_eq!(listed.recovery_required.as_ref(), expected);
                let recovered = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
                assert_eq!(recovered.degraded_id(), Some((id, false)));
                assert_eq!(
                    recovered.unresolved_recovery_refs().unwrap().as_ref(),
                    &[cm_core::application::SecretRefId::Credential {
                        id,
                        purpose: CredentialPurpose::Password,
                    }]
                );
            } else {
                assert_eq!(result, Err(AppError::SecretMutationFailed));
                assert_eq!(backend.revision, WorkspaceRevision(0));
                assert!(
                    backend
                        .dependencies
                        .credentials
                        .get(&key)
                        .unwrap()
                        .is_some()
                );
                let recovered = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
                assert_eq!(recovered.degraded_id(), None);
            }
            let _ = fs::remove_file(config_path);
            let _ = fs::remove_dir_all(workspace);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn committed_delete_with_failed_journal_clear_recovers_through_delete() {
        let config_path = config_path();
        let config = config_store(&config_path, "theme=system\n");
        let workspace = config_path.with_extension("delete-recovery");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "to delete".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: None,
            })
            .unwrap();
        let key = cm_core::CredentialRef::new(id, CredentialPurpose::Password);
        let raw = Arc::new(FaultCredentialStore::default());
        raw.values
            .lock()
            .unwrap()
            .insert(key.account().to_owned(), b"secret".to_vec());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        prepared.inject_journal_failure(5, 4);
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config.clone(), dependencies, prepared)
                .unwrap();
        let failed = mutate(
            &mut backend,
            request_ids(1)[0],
            0,
            WorkspaceMutation::DeleteCredential { id },
        );
        assert!(matches!(
            failed,
            Err(AppError::PartialRequiresReconcile { .. })
        ));
        assert!(
            backend
                .repository
                .load_workspace_snapshot(
                    backend.revision,
                    WorkspaceResultOverhead::Workspace {
                        recovery_required: &[]
                    }
                )
                .unwrap()
                .credentials
                .iter()
                .all(|value| value.id != id)
        );
        assert!(raw.values.lock().unwrap().get(key.account()).is_none());
        drop(backend);

        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        assert_eq!(prepared.degraded_id(), Some((id, true)));
        assert_eq!(
            prepared.unresolved_recovery_refs().unwrap().as_ref(),
            &[cm_core::application::SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            }]
        );
        assert!(
            !workspace
                .join(".conman")
                .join("gateway-private")
                .join("pending-secrets.json.tmp")
                .exists()
        );
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut recovered = WorkspaceCommandBackend::prepare(
            SqliteRepository::open_in_memory().unwrap(),
            config,
            dependencies,
            prepared,
        )
        .unwrap();
        let expected = &[cm_core::application::SecretRefId::Credential {
            id,
            purpose: CredentialPurpose::Password,
        }];
        assert_eq!(
            recovered
                .bootstrap()
                .unwrap()
                .workspace
                .recovery_required
                .as_ref(),
            expected
        );
        let AppResult::Workspace(listed) = recovered
            .execute(
                request_ids(2)[1],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(listed.recovery_required.as_ref(), expected);
        let journal_path = workspace
            .join(".conman")
            .join("gateway-private")
            .join("pending-secrets.json");
        let recovery_path = workspace
            .join(".conman")
            .join("gateway-private")
            .join("pending-secrets.recovery.json");
        let journal_before = fs::read(&journal_path).unwrap();
        let recovery_before = fs::read(&recovery_path).unwrap();
        let main_document: serde_json::Value = serde_json::from_slice(&journal_before).unwrap();
        assert!(main_document["entry"].is_null());
        let recovery_document: serde_json::Value =
            serde_json::from_slice(&recovery_before).unwrap();
        assert!(!recovery_document["entry"].is_null());
        raw.fail_delete.store(true, Ordering::SeqCst);
        let failed_repair = mutate(
            &mut recovered,
            request_ids(1)[0],
            0,
            WorkspaceMutation::DeleteCredential { id },
        );
        assert!(matches!(
            failed_repair,
            Err(AppError::PartialRequiresReconcile { .. })
        ));
        assert_eq!(fs::read(&journal_path).unwrap(), journal_before);
        assert_eq!(fs::read(&recovery_path).unwrap(), recovery_before);
        raw.fail_delete.store(false, Ordering::SeqCst);
        let result = mutate(
            &mut recovered,
            request_ids(3)[2],
            0,
            WorkspaceMutation::DeleteCredential { id },
        );
        assert!(matches!(
            result,
            Ok(AppResult::MutationCommitted {
                result: MutationResult::Deleted,
                ..
            })
        ));
        assert_eq!(
            recovered
                .secret_coordinator
                .as_ref()
                .unwrap()
                .degraded_credential_password(),
            None
        );
        let _ = fs::remove_file(config_path);
        let _ = fs::remove_dir_all(workspace);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn main_recovery_summary_flows_through_bootstrap_and_list_and_fails_closed() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let workspace = path.with_extension("main-summary-recovery");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "recoverable".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: None,
            })
            .unwrap();
        let raw = Arc::new(FaultCredentialStore::default());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared).unwrap();

        let coordinator = backend.secret_coordinator.as_ref().unwrap().clone();
        coordinator
            .begin_entry(
                id,
                secret_mutations::Operation::Replace,
                secret_mutations::SecretCoordinator::operation_id(),
            )
            .unwrap();
        coordinator.mark_degraded_reference(
            cm_core::application::SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            },
            false,
        );
        let expected = &[cm_core::application::SecretRefId::Credential {
            id,
            purpose: CredentialPurpose::Password,
        }];
        assert_eq!(
            backend
                .bootstrap()
                .unwrap()
                .workspace
                .recovery_required
                .as_ref(),
            expected
        );
        let AppResult::Workspace(listed) = backend
            .execute(
                request_ids(1)[0],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default(),
            )
            .unwrap()
        else {
            panic!("expected workspace snapshot");
        };
        assert_eq!(listed.recovery_required.as_ref(), expected);
        assert_eq!(listed.credentials.len(), 1);

        // A durable marker without its matching in-memory guard is invalid.
        coordinator.clear_degraded();
        assert_eq!(backend.bootstrap(), Err(AppError::PersistenceFailed));
        assert_eq!(
            backend.execute(
                request_ids(2)[1],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::PersistenceFailed)
        );

        // A guard without a durable marker is equally invalid.
        fs::write(
            workspace.join(".conman/gateway-private/pending-secrets.json"),
            br#"{"version":1,"entry":null}"#,
        )
        .expect("clear durable main marker for fail-closed check");
        coordinator.mark_degraded_reference(
            cm_core::application::SecretRefId::Credential {
                id,
                purpose: CredentialPurpose::Password,
            },
            false,
        );
        assert_eq!(backend.bootstrap(), Err(AppError::PersistenceFailed));
        assert_eq!(
            backend.execute(
                request_ids(3)[2],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::PersistenceFailed)
        );

        // Malformed durable state and a second, conflicting batch guard must
        // prevent both authoritative workspace result paths.
        fs::write(
            workspace.join(".conman/gateway-private/pending-secrets.json"),
            b"not-json",
        )
        .unwrap();
        assert_eq!(backend.bootstrap(), Err(AppError::PersistenceFailed));
        assert_eq!(
            backend.execute(
                request_ids(4)[3],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::PersistenceFailed)
        );
        let other = cm_core::CredentialRef::new(
            CredentialId::new(id.get() + 1),
            CredentialPurpose::Password,
        );
        backend
            .secret_access
            .set_import_references_for_test([other]);
        assert_eq!(backend.bootstrap(), Err(AppError::PersistenceFailed));
        assert_eq!(
            backend.execute(
                request_ids(5)[4],
                None,
                AppCommand::ListWorkspace,
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::PersistenceFailed)
        );
        let _ = fs::remove_file(path);
        let _ = fs::remove_dir_all(workspace);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_value_is_noop_only_without_pending_recovery() {
        use cm_core::application::SecretChange;

        #[derive(Clone, Copy)]
        enum Action {
            Replace,
            Clear,
            Keep,
        }
        #[derive(Clone, Copy)]
        enum Pending {
            None,
            Exact(secret_mutations::Operation),
            OtherReference,
        }
        let cases = [
            (Pending::None, Action::Replace, true, 0, 0),
            (
                Pending::Exact(secret_mutations::Operation::Replace),
                Action::Replace,
                true,
                1,
                0,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Clear),
                Action::Clear,
                true,
                0,
                1,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Clear),
                Action::Replace,
                false,
                0,
                0,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Replace),
                Action::Clear,
                false,
                0,
                0,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Replace),
                Action::Keep,
                false,
                0,
                0,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Create),
                Action::Replace,
                false,
                0,
                0,
            ),
            (
                Pending::Exact(secret_mutations::Operation::Delete),
                Action::Replace,
                false,
                0,
                0,
            ),
            (Pending::OtherReference, Action::Replace, false, 0, 0),
        ];

        for (index, (pending, action, succeeds, expected_stores, expected_deletes)) in
            cases.into_iter().enumerate()
        {
            let path = config_path();
            let config = config_store(&path, "theme=system\n");
            let workspace = path.with_extension(format!("same-value-{index}"));
            fs::create_dir_all(&workspace).unwrap();
            let repository = SqliteRepository::open_in_memory().unwrap();
            let id = repository
                .upsert_credential(&Credential {
                    id: CredentialId::UNSAVED,
                    name: "same".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                })
                .unwrap();
            let key = cm_core::CredentialRef::new(id, CredentialPurpose::Password);
            let raw = Arc::new(FaultCredentialStore::default());
            raw.values
                .lock()
                .unwrap()
                .insert(key.account().to_owned(), b"same secret".to_vec());
            let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
            let degraded_id = if matches!(pending, Pending::OtherReference) {
                repository
                    .upsert_credential(&Credential {
                        id: CredentialId::UNSAVED,
                        name: "other".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    })
                    .unwrap()
            } else {
                id
            };
            if !matches!(pending, Pending::None) {
                let coordinator = prepared.coordinator().unwrap();
                let operation = match pending {
                    Pending::Exact(operation) => Some(operation),
                    Pending::OtherReference => Some(secret_mutations::Operation::Replace),
                    Pending::None => None,
                };
                if let Some(operation) = operation {
                    coordinator
                        .begin_entry(
                            degraded_id,
                            operation,
                            secret_mutations::SecretCoordinator::operation_id(),
                        )
                        .unwrap();
                }
                coordinator.mark_degraded_reference(
                    cm_core::application::SecretRefId::Credential {
                        id: degraded_id,
                        purpose: CredentialPurpose::Password,
                    },
                    false,
                );
            }
            let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
            dependencies.credentials = prepared.guarded_store();
            let mut backend =
                WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared)
                    .unwrap();
            let result = mutate(
                &mut backend,
                request_ids(1)[0],
                0,
                WorkspaceMutation::UpsertCredential {
                    value: Credential {
                        id,
                        name: "same".to_owned(),
                        kind: CredentialKind::Password,
                        folder_id: None,
                        username: None,
                    },
                    secret_intent: CredentialSecretIntent {
                        password: match action {
                            Action::Replace => {
                                SecretChange::Replace(cm_core::Secret::new(b"same secret".to_vec()))
                            }
                            Action::Clear => SecretChange::Clear,
                            Action::Keep => SecretChange::Keep,
                        },
                        ssh_key: SecretChange::Clear,
                        ssh_passphrase: SecretChange::Clear,
                    },
                },
            );
            if succeeds {
                assert!(result.is_ok(), "case {index}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(AppError::PartialRequiresReconcile { .. })),
                    "case {index}: {result:?}"
                );
            }
            assert_eq!(
                raw.store_calls.load(Ordering::SeqCst),
                expected_stores,
                "case {index}"
            );
            assert_eq!(
                raw.delete_calls.load(Ordering::SeqCst),
                expected_deletes,
                "case {index}"
            );
            assert_eq!(
                backend
                    .secret_coordinator
                    .as_ref()
                    .unwrap()
                    .degraded_credential_password(),
                (!succeeds).then_some((degraded_id, false)),
                "case {index}"
            );
            assert_eq!(
                backend.revision,
                WorkspaceRevision(if succeeds && !matches!(pending, Pending::None) {
                    1
                } else {
                    0
                }),
                "case {index}"
            );
            let _ = fs::remove_file(path);
            let _ = fs::remove_dir_all(workspace);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_size_limit_accepts_boundary_and_rejects_oversize_before_store() {
        use cm_core::application::SecretChange;

        let config_path = config_path();
        let config = config_store(&config_path, "theme=system\n");
        let workspace = config_path.with_extension("secret-size-boundary");
        fs::create_dir_all(&workspace).unwrap();
        let repository = SqliteRepository::open_in_memory().unwrap();
        let id = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "bounded".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: None,
            })
            .unwrap();
        let key = cm_core::CredentialRef::new(id, CredentialPurpose::Password);
        let raw = Arc::new(FaultCredentialStore::default());
        let prepared = prepare_credential_access_guard(raw.clone(), &workspace).unwrap();
        let mut dependencies = test_dependencies(false, Arc::new(AtomicUsize::new(0)));
        dependencies.credentials = prepared.guarded_store();
        let mut backend =
            WorkspaceCommandBackend::prepare(repository, config, dependencies, prepared).unwrap();
        let requests = request_ids(4);

        let boundary = vec![b'x'; secret_mutations::MAX_SECRET_BYTES];
        let accepted = mutate(
            &mut backend,
            requests[0],
            0,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id,
                    name: "bounded".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                },
                secret_intent: CredentialSecretIntent {
                    password: SecretChange::Replace(cm_core::Secret::new(boundary.clone())),
                    ssh_key: SecretChange::Clear,
                    ssh_passphrase: SecretChange::Clear,
                },
            },
        );
        assert!(accepted.is_ok());
        assert_eq!(backend.revision, WorkspaceRevision(1));
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 1);

        let too_large = vec![b'y'; secret_mutations::MAX_SECRET_BYTES + 1];
        let rejected = mutate(
            &mut backend,
            requests[1],
            1,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id,
                    name: "bounded".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                },
                secret_intent: CredentialSecretIntent {
                    password: SecretChange::Replace(cm_core::Secret::new(too_large)),
                    ssh_key: SecretChange::Clear,
                    ssh_passphrase: SecretChange::Clear,
                },
            },
        );
        assert_eq!(rejected, Err(AppError::ResourceLimit));
        assert_eq!(backend.revision, WorkspaceRevision(1));
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 1);

        raw.values.lock().unwrap().insert(
            key.account().to_owned(),
            vec![b'z'; secret_mutations::MAX_SECRET_BYTES + 1],
        );
        let keep_legacy_value = mutate(
            &mut backend,
            requests[2],
            1,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id,
                    name: "metadata change".to_owned(),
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
        );
        assert!(keep_legacy_value.is_ok());
        assert_eq!(backend.revision, WorkspaceRevision(2));
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 1);

        let rejected_legacy_mutation = mutate(
            &mut backend,
            requests[3],
            2,
            WorkspaceMutation::UpsertCredential {
                value: Credential {
                    id,
                    name: "metadata change".to_owned(),
                    kind: CredentialKind::Password,
                    folder_id: None,
                    username: None,
                },
                secret_intent: CredentialSecretIntent {
                    password: SecretChange::Replace(cm_core::Secret::new(b"new".to_vec())),
                    ssh_key: SecretChange::Clear,
                    ssh_passphrase: SecretChange::Clear,
                },
            },
        );
        assert_eq!(
            rejected_legacy_mutation,
            Err(AppError::SecretStoreUnavailable)
        );
        assert_eq!(backend.revision, WorkspaceRevision(2));
        assert_eq!(raw.store_calls.load(Ordering::SeqCst), 1);
        let _ = fs::remove_file(config_path);
        let _ = fs::remove_dir_all(workspace);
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
            backend.execute(
                ids[0],
                None,
                AppCommand::RequestControl,
                OpenSessionExecutionContext::default()
            ),
            Err(unavailable(Capability::ControlTransfer))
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
                },
                OpenSessionExecutionContext::default()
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
                },
                OpenSessionExecutionContext::default()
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
                },
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
        );
        assert_eq!(
            backend.execute(
                ids[6],
                None,
                AppCommand::StartTerminalSearch {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    search_id: cm_core::TerminalSearchId([1; 16]),
                    query: "x".to_owned(),
                    direction: cm_core::TerminalSearchDirection::Forward,
                    from: cm_core::TerminalSearchCursor {
                        absolute_line: 0,
                        column: 0,
                        owner_content_revision: cm_core::TerminalContentRevision::new(
                            std::num::NonZeroU64::new(1).unwrap(),
                        ),
                    },
                },
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            })
        );
        assert_eq!(
            backend.execute(
                ids[7],
                None,
                AppCommand::ClipboardPasteText {
                    session_id: cm_core::SessionId(1),
                    session_generation: 1,
                    text: "x".to_owned(),
                },
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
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
                    },
                    OpenSessionExecutionContext::default()
                ),
                if matches!(
                    kind,
                    ConnectionKind::Ssh | ConnectionKind::Rdp | ConnectionKind::Telnet
                ) {
                    // The shared fixture denies destinations. Network sessions
                    // reach the policy gate before provider setup.
                    Err(AppError::SessionFailed {
                        reason: cm_core::application::SessionFailureKind::DestinationDenied,
                    })
                } else {
                    Err(unavailable(expected_capability))
                }
            );
        }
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
                },
                OpenSessionExecutionContext::default()
            ),
            Err(AppError::StaleSession)
        );
        remove_config(&path);
    }

    fn search_cursor(revision: u64) -> cm_core::TerminalSearchCursor {
        cm_core::TerminalSearchCursor {
            absolute_line: 3,
            column: 2,
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(revision).expect("nonzero test revision"),
            ),
        }
    }

    fn start_search(key: SessionKey, search_id: u8, revision: u64) -> AppCommand {
        AppCommand::StartTerminalSearch {
            session_id: key.id,
            session_generation: key.generation,
            search_id: cm_core::TerminalSearchId([search_id; 16]),
            query: "needle".to_owned(),
            direction: cm_core::TerminalSearchDirection::Forward,
            from: search_cursor(revision),
        }
    }

    fn search_reply(search_id: u8, revision: u64) -> cm_core::TerminalSearchReply {
        cm_core::TerminalSearchReply::Result {
            search_id: cm_core::TerminalSearchId([search_id; 16]),
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(revision).expect("nonzero test revision"),
            ),
            outcome: cm_core::TerminalSearchOutcome::Page {
                matches: vec![cm_core::TerminalSearchMatch {
                    absolute_line: 5,
                    start_column: 1,
                    end_column: 7,
                }],
                next_cursor: None,
                truncated: false,
            },
        }
    }

    #[test]
    fn terminal_search_completion_waits_for_exact_owner_reply() {
        let (mut backend, path, _) = backend();
        let (key, owner_calls) = install_controlled_search_session(&mut backend);
        let request_id = request_ids(1)[0];
        assert!(matches!(
            backend.execute_with_completion(
                request_id,
                None,
                start_search(key, 11, 7),
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));

        let call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            call.operation,
            cm_core::TerminalSearchOperation::Start {
                search_id,
                ..
            } if search_id == cm_core::TerminalSearchId([11; 16])
        ));
        assert!(backend.try_recv_command_completion().is_none());
        call.reply.send(search_reply(11, 7)).unwrap();

        let completion = backend
            .try_recv_command_completion()
            .expect("owner reply completes the exact request");
        assert_eq!(completion.request_id, request_id);
        assert!(matches!(
            completion.result,
            Ok(AppResult::TerminalSearch(cm_core::TerminalSearchReply::Result {
                search_id,
                owner_content_revision,
                outcome: cm_core::TerminalSearchOutcome::Page { .. },
            })) if search_id == cm_core::TerminalSearchId([11; 16])
                && owner_content_revision.get() == 7
        ));
        assert!(backend.try_recv_command_completion().is_none());
        remove_config(&path);
    }

    #[test]
    fn replacing_terminal_search_expires_old_request_and_keeps_new_request_live() {
        let (mut backend, path, _) = backend();
        let (key, owner_calls) = install_controlled_search_session(&mut backend);
        let requests = request_ids(2);
        assert!(matches!(
            backend.execute_with_completion(
                requests[0],
                None,
                start_search(key, 21, 8),
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let old_call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            old_call.operation,
            cm_core::TerminalSearchOperation::Start {
                search_id,
                ..
            } if search_id == cm_core::TerminalSearchId([21; 16])
        ));
        assert!(matches!(
            backend.execute_with_completion(
                requests[1],
                None,
                start_search(key, 22, 9),
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let new_call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();

        let old_completion = backend
            .try_recv_command_completion()
            .expect("replacement expires the prior accepted request");
        assert_eq!(old_completion.request_id, requests[0]);
        assert!(matches!(
            old_completion.result,
            Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Result {
                    search_id,
                    outcome: cm_core::TerminalSearchOutcome::SearchExpired,
                    ..
                }
            )) if search_id == cm_core::TerminalSearchId([21; 16])
        ));
        assert!(backend.try_recv_command_completion().is_none());
        new_call.reply.send(search_reply(22, 9)).unwrap();
        let new_completion = backend
            .try_recv_command_completion()
            .expect("replacement remains pending until its owner reply");
        assert_eq!(new_completion.request_id, requests[1]);
        assert!(matches!(
            new_completion.result,
            Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Result {
                    search_id,
                    outcome: cm_core::TerminalSearchOutcome::Page { .. },
                    ..
                }
            )) if search_id == cm_core::TerminalSearchId([22; 16])
        ));
        assert!(backend.try_recv_command_completion().is_none());
        remove_config(&path);
    }

    #[test]
    fn terminal_search_cancel_completes_only_after_owner_acknowledges() {
        let (mut backend, path, _) = backend();
        let (key, owner_calls) = install_controlled_search_session(&mut backend);
        let request_id = request_ids(1)[0];
        assert!(matches!(
            backend.execute_with_completion(
                request_id,
                None,
                AppCommand::CancelTerminalSearch {
                    session_id: key.id,
                    session_generation: key.generation,
                    search_id: cm_core::TerminalSearchId([31; 16]),
                },
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            call.operation,
            cm_core::TerminalSearchOperation::Cancel {
                search_id,
            } if search_id == cm_core::TerminalSearchId([31; 16])
        ));
        assert!(backend.try_recv_command_completion().is_none());
        call.reply
            .send(cm_core::TerminalSearchReply::Cancelled {
                search_id: cm_core::TerminalSearchId([31; 16]),
            })
            .unwrap();
        let completion = backend
            .try_recv_command_completion()
            .expect("owner cancellation ack completes request");
        assert_eq!(completion.request_id, request_id);
        assert_eq!(
            completion.result,
            Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Cancelled {
                    search_id: cm_core::TerminalSearchId([31; 16]),
                }
            ))
        );
        assert!(backend.try_recv_command_completion().is_none());
        remove_config(&path);
    }

    #[test]
    fn terminal_search_deadline_and_stale_generation_settle_once() {
        let (mut backend, path, _) = backend();
        let (key, owner_calls) = install_controlled_search_session(&mut backend);
        let requests = request_ids(2);
        assert!(matches!(
            backend.execute_with_completion(
                requests[0],
                None,
                start_search(key, 41, 12),
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let timed_call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();
        backend.pending_searches[0]
            .as_mut()
            .expect("pending timeout fixture")
            .deadline = Instant::now() - Duration::from_millis(1);
        let timed_out = backend
            .try_recv_command_completion()
            .expect("deadline settles pending search");
        assert_eq!(timed_out.request_id, requests[0]);
        assert!(matches!(
            timed_out.result,
            Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Result {
                    outcome: cm_core::TerminalSearchOutcome::SearchExpired,
                    ..
                }
            ))
        ));
        drop(timed_call);
        let timeout_cancel = owner_calls
            .recv_timeout(Duration::from_secs(1))
            .expect("deadline asks the owner to stop the expired stream");
        assert!(matches!(
            timeout_cancel.operation,
            cm_core::TerminalSearchOperation::Cancel {
                search_id,
            } if search_id == cm_core::TerminalSearchId([41; 16])
        ));
        assert!(backend.try_recv_command_completion().is_none());

        assert!(matches!(
            backend.execute_with_completion(
                requests[1],
                None,
                start_search(key, 42, 13),
                OpenSessionExecutionContext::default(),
            ),
            BackendCommandExecution::Pending
        ));
        let stale_call = owner_calls.recv_timeout(Duration::from_secs(1)).unwrap();
        backend.sessions[0] = None;
        let stale = backend
            .try_recv_command_completion()
            .expect("retired generation settles pending search");
        assert_eq!(stale.request_id, requests[1]);
        assert_eq!(stale.result, Err(AppError::StaleSession));
        drop(stale_call);
        assert!(backend.try_recv_command_completion().is_none());
        remove_config(&path);
    }

    #[test]
    fn bounded_import_preview_commit_and_secret_free_export_paths_are_real() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(5);
        let bootstrap = backend
            .execute(
                ids[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .expect("bootstrap");
        let AppResult::Bootstrap(bootstrap) = bootstrap else {
            panic!("expected bootstrap result");
        };
        assert!(bootstrap.capabilities.contains(&Capability::Import));
        assert!(bootstrap.capabilities.contains(&Capability::Export));
        assert_eq!(bootstrap.limits.max_import_bytes, 16 * 1024 * 1024);

        let payload = br#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_vec();
        let preview = backend
            .execute(
                ids[1],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "client-name-is-not-retained.json".to_owned(),
                    bytes: cm_core::Secret::new(payload),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare preview");
        let AppResult::ImportPreview(preview) = preview else {
            panic!("expected import preview");
        };
        assert_eq!(preview.preview_id, cm_core::PreviewId(1));
        assert_eq!(preview.revision, 0);
        assert!(!preview.contains_secrets);

        assert_eq!(
            mutate(
                &mut backend,
                ids[2],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: cm_core::PreviewId(2),
                    preview_revision: 0,
                },
            ),
            Err(AppError::NotFound)
        );
        assert!(backend.import_previews.has_active(preview.preview_id));

        let committed = mutate(
            &mut backend,
            ids[3],
            0,
            WorkspaceMutation::ImportCommit {
                preview_id: preview.preview_id,
                preview_revision: preview.revision,
            },
        )
        .expect("commit prepared import");
        assert!(matches!(
            committed,
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::ImportCommitted(cm_core::application::ImportStatsDto {
                    counts: cm_core::ImportCounts {
                        connections: 0,
                        groups: 0,
                        credentials: 0,
                        credential_folders: 0,
                    },
                    secrets_imported: 0,
                }),
            }
        ));
        assert!(matches!(
            query(&mut backend, ids[3]),
            MutationOutcome::Committed {
                revision: WorkspaceRevision(1),
                result: MutationResult::ImportCommitted(_),
            }
        ));
        assert_eq!(
            mutate(
                &mut backend,
                ids[4],
                1,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(AppError::PreviewExpired)
        );

        let exported = backend
            .execute(
                ids[0],
                None,
                AppCommand::ExportSecretFree,
                OpenSessionExecutionContext::default(),
            )
            .expect("secret-free export");
        let AppResult::Export(exported) = exported else {
            panic!("expected export result");
        };
        assert_eq!(exported.filename, "conman-export.json");
        assert_eq!(exported.content_type, "application/json");
        let json = std::str::from_utf8(&exported.bytes).expect("JSON UTF-8");
        assert!(json.contains("\"conman_export_version\":1"));
        assert!(!json.contains("credential_secrets"));
        remove_config(&path);
    }

    fn secret_bearing_import_payload(secret: &[u8]) -> Vec<u8> {
        let secret_hex = secret
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!(
            r#"{{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[{{"id":1,"name":"imported credential","kind":"password","folder_id":null,"username":"import-user"}}],"groups":[],"connections":[],"credential_secrets":[{{"credential_id":1,"purpose":"password","secret_hex":"{secret_hex}"}}]}}"#
        )
        .into_bytes()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_bearing_import_commits_retained_secret_without_result_leak() {
        use cm_core::{CredentialPurpose, CredentialRef};

        let raw = Arc::new(FaultCredentialStore::default());
        let mut fixture = ready_import_fixture(SqliteRepository::open_in_memory().unwrap(), raw);
        let secret = b"private-import-secret";
        let secret_hex = secret
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let command = AppCommand::ImportPreview {
            format: cm_core::ImportFormat::ConManJson,
            filename: "secret-import.json".to_owned(),
            bytes: cm_core::Secret::new(secret_bearing_import_payload(secret)),
        };
        let debug = format!("{command:?}");
        assert!(!debug.contains(std::str::from_utf8(secret).unwrap()));
        assert!(!debug.contains(&secret_hex));
        let ids = request_ids(3);
        let preview = fixture
            .backend
            .execute(
                ids[0],
                None,
                command,
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare secret-bearing preview");
        let AppResult::ImportPreview(preview) = preview else {
            panic!("expected import preview");
        };
        assert!(preview.contains_secrets);

        let committed = mutate(
            &mut fixture.backend,
            ids[1],
            0,
            WorkspaceMutation::ImportCommit {
                preview_id: preview.preview_id,
                preview_revision: preview.revision,
            },
        )
        .expect("commit secret-bearing import");
        assert!(matches!(
            committed,
            AppResult::MutationCommitted {
                revision: WorkspaceRevision(1),
                result: MutationResult::ImportCommitted(cm_core::application::ImportStatsDto {
                    counts: cm_core::ImportCounts { credentials: 1, .. },
                    secrets_imported: 1,
                }),
            }
        ));
        let credential = fixture
            .backend
            .repository
            .list_credentials()
            .expect("list imported credentials")
            .into_iter()
            .next()
            .expect("imported credential");
        let reference = CredentialRef::new(credential.id, CredentialPurpose::Password);
        let stored = fixture
            .backend
            .secret_access
            .guarded_store()
            .get(&reference)
            .expect("read imported secret")
            .expect("secret retained");
        assert_eq!(stored.expose(), secret);
        let outcome = query(&mut fixture.backend, ids[1]);
        let outcome_debug = format!("{outcome:?}");
        assert!(!outcome_debug.contains(std::str::from_utf8(secret).unwrap()));
        assert!(!outcome_debug.contains(&secret_hex));
        assert_eq!(fixture.backend.revision, WorkspaceRevision(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_import_commit_is_rejected_while_main_secret_recovery_is_pending() {
        let raw = Arc::new(FaultCredentialStore::default());
        let mut fixture = ready_import_fixture(SqliteRepository::open_in_memory().unwrap(), raw);
        let recovery_id = ConnectionId::new(880_099);
        let coordinator = fixture.backend.secret_coordinator.as_ref().unwrap().clone();
        coordinator
            .begin_entry_for(
                cm_core::application::SecretRefId::Connection {
                    id: recovery_id,
                    purpose: CredentialPurpose::Password,
                },
                secret_mutations::Operation::Delete,
                secret_mutations::SecretCoordinator::operation_id(),
            )
            .unwrap();
        let recovery_reference = cm_core::application::SecretRefId::Connection {
            id: recovery_id,
            purpose: CredentialPurpose::Password,
        };
        coordinator
            .keychain_changed_for(recovery_reference, true)
            .unwrap();
        coordinator.mark_degraded_reference(recovery_reference, true);

        let ids = request_ids(2);
        let preview_result = fixture
            .backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "secret-import.json".to_owned(),
                    bytes: cm_core::Secret::new(secret_bearing_import_payload(b"new-secret")),
                },
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::ImportPreview(preview) = preview_result else {
            panic!("expected secret import preview");
        };
        let expected_error = AppError::PartialRequiresReconcile {
            metadata_committed: true,
            current_revision: WorkspaceRevision(0),
            affected: vec![recovery_reference].into_boxed_slice(),
            affected_total: 1,
            affected_truncated: false,
        };
        assert_eq!(
            mutate(
                &mut fixture.backend,
                ids[1],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(expected_error.clone())
        );
        assert_eq!(
            query(&mut fixture.backend, ids[1]),
            MutationOutcome::Failed {
                current_revision: WorkspaceRevision(0),
                error: expected_error,
            }
        );
        assert!(
            fixture
                .backend
                .import_previews
                .has_active(preview.preview_id)
        );
        assert!(
            fixture
                .backend
                .repository
                .list_credentials()
                .unwrap()
                .is_empty()
        );
        assert_eq!(fixture.raw.store_calls.load(Ordering::SeqCst), 0);
        let private = fixture.workspace.join(".conman/gateway-private");
        assert!(!private.join("pending-import-secrets.json").exists());
        assert!(
            !private
                .join("pending-import-secrets.recovery.json")
                .exists()
        );
    }

    #[test]
    fn unavailable_secret_store_rejects_secret_preview_without_replacing_safe_preview() {
        let (mut backend, path, _) = backend();
        let raw = Arc::clone(&backend.dependencies.credentials);
        backend.secret_access =
            secret_mutations::PreparedCredentialAccess::unavailable_for_test(raw);
        let ids = request_ids(4);
        let safe = br#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_vec();
        let result = backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "safe.json".to_owned(),
                    bytes: cm_core::Secret::new(safe),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare safe preview");
        let AppResult::ImportPreview(preview) = result else {
            panic!("expected safe import preview");
        };
        assert_eq!(
            backend.execute(
                ids[1],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "secret.json".to_owned(),
                    bytes: cm_core::Secret::new(secret_bearing_import_payload(b"unavailable")),
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::SecretStoreUnavailable)
        );
        assert!(backend.import_previews.has_active(preview.preview_id));
        assert!(matches!(
            mutate(
                &mut backend,
                ids[2],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Ok(AppResult::MutationCommitted { .. })
        ));
        assert_eq!(backend.revision, WorkspaceRevision(1));
        remove_config(&path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn import_secret_preflight_rejects_existing_fresh_key_without_metadata_write() {
        use cm_core::{CredentialId, CredentialPurpose, CredentialRef};

        let raw = Arc::new(FaultCredentialStore::default());
        let reference = CredentialRef::new(CredentialId::new(1), CredentialPurpose::Password);
        raw.values.lock().unwrap().insert(
            reference.account().to_owned(),
            b"preexisting-secret".to_vec(),
        );
        let mut fixture = ready_import_fixture(SqliteRepository::open_in_memory().unwrap(), raw);
        let ids = request_ids(2);
        let result = fixture
            .backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "secret.json".to_owned(),
                    bytes: cm_core::Secret::new(secret_bearing_import_payload(b"new-secret")),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare secret preview");
        let AppResult::ImportPreview(preview) = result else {
            panic!("expected secret import preview");
        };
        assert_eq!(
            mutate(
                &mut fixture.backend,
                ids[1],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(AppError::PersistenceFailed)
        );
        assert!(
            fixture
                .backend
                .repository
                .list_credentials()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture.raw.values.lock().unwrap().get(reference.account()),
            Some(&b"preexisting-secret".to_vec())
        );
        assert_eq!(fixture.backend.revision, WorkspaceRevision(0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn import_admission_preserves_preexisting_unresolved_batch_guard_and_secret() {
        use cm_core::{CredentialPurpose, CredentialRef, CredentialStore};

        let repository = SqliteRepository::open_in_memory().unwrap();
        let old_id = CredentialId::new(880_011);
        let old_reference = CredentialRef::new(old_id, CredentialPurpose::Password);
        let mut fixture = import_command_fixture(
            repository,
            &[(old_reference.clone(), b"old-unresolved-secret")],
        );
        let private = fixture.workspace.join(".conman/gateway-private");
        let journal = fs::read(private.join("pending-import-secrets.json"))
            .expect("read pre-existing batch journal");
        let recovery = fs::read(private.join("pending-import-secrets.recovery.json"))
            .expect("read pre-existing recovery journal");
        let ids = request_ids(2);
        let result = fixture
            .backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "new-import.json".to_owned(),
                    bytes: cm_core::Secret::new(secret_bearing_import_payload(b"new-secret")),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare new secret preview");
        let AppResult::ImportPreview(preview) = result else {
            panic!("expected import preview");
        };

        let expected_error = AppError::PartialRequiresReconcile {
            metadata_committed: true,
            current_revision: WorkspaceRevision(0),
            affected: vec![cm_core::application::SecretRefId::Credential {
                id: old_id,
                purpose: CredentialPurpose::Password,
            }]
            .into_boxed_slice(),
            affected_total: 1,
            affected_truncated: false,
        };
        assert_eq!(
            mutate(
                &mut fixture.backend,
                ids[1],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(expected_error.clone())
        );
        assert_eq!(
            query(&mut fixture.backend, ids[1]),
            MutationOutcome::Failed {
                current_revision: WorkspaceRevision(0),
                error: expected_error,
            }
        );
        assert!(
            fixture
                .backend
                .import_previews
                .has_active(preview.preview_id)
        );
        assert!(
            fixture
                .backend
                .repository
                .list_credentials()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture.raw.get(&old_reference).unwrap().unwrap().expose(),
            b"old-unresolved-secret"
        );
        assert!(
            fixture
                .backend
                .secret_access
                .guarded_store()
                .get(&old_reference)
                .is_err()
        );
        assert_eq!(fixture.raw.store_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.raw.delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fs::read(private.join("pending-import-secrets.json")).unwrap(),
            journal,
            "failed new admission must not rewrite the old journal identity or outcome"
        );
        assert_eq!(
            fs::read(private.join("pending-import-secrets.recovery.json")).unwrap(),
            recovery,
            "failed new admission must not rewrite the old recovery marker"
        );
        assert_eq!(fixture.backend.revision, WorkspaceRevision(0));
    }

    #[test]
    fn import_preview_expected_revision_mismatch_consumes_matching_preview() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(3);
        let result = backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "safe.json".to_owned(),
                    bytes: cm_core::Secret::new(
                        br#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_vec(),
                    ),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("prepare preview");
        let AppResult::ImportPreview(preview) = result else {
            panic!("expected import preview");
        };
        assert_eq!(
            mutate(
                &mut backend,
                ids[1],
                1,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(AppError::RevisionConflict {
                current_revision: WorkspaceRevision(0),
            })
        );
        assert!(!backend.import_previews.has_active(preview.preview_id));
        assert_eq!(
            mutate(
                &mut backend,
                ids[2],
                0,
                WorkspaceMutation::ImportCommit {
                    preview_id: preview.preview_id,
                    preview_revision: preview.revision,
                },
            ),
            Err(AppError::PreviewExpired)
        );
        remove_config(&path);
    }

    #[test]
    fn import_preview_rejects_invalid_input_and_preserves_prior_preview() {
        let (mut backend, path, _) = backend();
        let ids = request_ids(3);
        let valid = br#"{"conman_export_version":1,"exported_at":0,"credential_folders":[],"credentials":[],"groups":[],"connections":[]}"#.to_vec();
        let preview = backend
            .execute(
                ids[0],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "valid.json".to_owned(),
                    bytes: cm_core::Secret::new(valid),
                },
                OpenSessionExecutionContext::default(),
            )
            .expect("first preview");
        let AppResult::ImportPreview(preview) = preview else {
            panic!("expected import preview");
        };
        assert_eq!(
            backend.execute(
                ids[1],
                None,
                AppCommand::ImportPreview {
                    format: cm_core::ImportFormat::ConManJson,
                    filename: "invalid.json".to_owned(),
                    bytes: cm_core::Secret::new(b"not json".to_vec()),
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Import,
            })
        );
        assert!(backend.import_previews.has_active(preview.preview_id));
        remove_config(&path);
    }

    #[test]
    fn denied_saved_ssh_destination_does_not_reserve_actor_or_call_provider() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("blocked", None);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let connection_id = repository.upsert_connection(&connection).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut backend = backend_with_dependencies(
            repository,
            config,
            test_dependencies(true, Arc::clone(&calls)),
        );
        let request_id = request_ids(1)[0];

        assert_eq!(
            backend.execute(
                request_id,
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(1),
                    generation: 1,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::DestinationDenied,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(backend.actor.occupied_slots(), 0);
        assert!(backend.sessions.iter().all(Option::is_none));
        remove_config(&path);
    }

    #[test]
    fn ssh_open_and_resize_enforce_the_advertised_terminal_bounds() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("agent", None);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let connection_id = repository.upsert_connection(&connection).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut backend = backend_with_dependencies(
            repository,
            config,
            test_dependencies(false, Arc::clone(&calls)),
        );
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(22),
            generation: 4,
        };
        let requests = request_ids(4);

        assert_eq!(
            backend.execute(
                requests[0],
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize {
                        cols: MAX_TERMINAL_COLS + 1,
                        rows: 1,
                    },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(backend.actor.occupied_slots(), 0);

        assert!(matches!(
            backend.execute(
                requests[1],
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize {
                        cols: MAX_TERMINAL_COLS,
                        rows: MAX_TERMINAL_ROWS,
                    },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        assert_eq!(
            backend.execute(
                requests[2],
                None,
                AppCommand::ResizeSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    cols: MAX_TERMINAL_COLS,
                    rows: MAX_TERMINAL_ROWS,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionResized {
                cols: MAX_TERMINAL_COLS,
                rows: MAX_TERMINAL_ROWS,
            })
        );
        assert_eq!(
            backend.execute(
                requests[3],
                None,
                AppCommand::ResizeSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    cols: 1,
                    rows: MAX_TERMINAL_ROWS + 1,
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::ResourceLimit)
        );
        remove_config(&path);
    }

    #[test]
    fn failed_ssh_setup_aborts_reserved_actor_slot_before_returning_error() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("setup failure", None);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let connection_id = repository.upsert_connection(&connection).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut dependencies = test_dependencies(false, Arc::clone(&calls));
        dependencies.session_provider = test_session_provider(Arc::clone(&calls), true);
        let mut backend = backend_with_dependencies(repository, config, dependencies);
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(3),
            generation: 9,
        };

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.actor.occupied_slots(), 0);
        assert!(backend.sessions.iter().all(Option::is_none));
        remove_config(&path);
    }

    #[test]
    fn quick_connect_ssh_provider_failure_releases_slot_without_persisting_credentials() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let credential_store = Arc::new(TestCredentialStore {
            password: std::sync::Mutex::new(None),
            ssh_key: std::sync::Mutex::new(None),
            password_purpose_requested: None,
        });
        let mut dependencies = test_dependencies(false, Arc::clone(&calls));
        dependencies.session_provider = test_session_provider(Arc::clone(&calls), true);
        dependencies.credentials =
            Arc::clone(&credential_store) as Arc<dyn cm_core::CredentialStore>;
        let mut backend = backend_with_dependencies(repository, config, dependencies);
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(31),
            generation: 4,
        };
        let target = QuickConnectSettings::Ssh {
            host: "quick-connect.example.invalid".to_owned(),
            port: 22,
            username: "test-user".to_owned(),
        };

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(allocation),
                quick_connect_command(
                    target,
                    QuickConnectAuth::SshPassword(cm_core::Secret::from_string(
                        "transient-only-password".to_owned(),
                    )),
                ),
                quick_connect_context(),
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::Setup,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.actor.occupied_slots(), 0);
        assert!(backend.sessions.iter().all(Option::is_none));
        assert!(backend.repository.list_connections().unwrap().is_empty());
        assert!(credential_store.password.lock().unwrap().is_none());
        remove_config(&path);
    }

    #[test]
    fn quick_connect_destination_denial_never_dispatches_or_persists_password() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let credential_store = Arc::new(TestCredentialStore {
            password: std::sync::Mutex::new(None),
            ssh_key: std::sync::Mutex::new(None),
            password_purpose_requested: None,
        });
        let mut dependencies = test_dependencies(true, Arc::clone(&calls));
        dependencies.credentials =
            Arc::clone(&credential_store) as Arc<dyn cm_core::CredentialStore>;
        let mut backend = backend_with_dependencies(repository, config, dependencies);
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(32),
            generation: 5,
        };

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(allocation),
                quick_connect_command(
                    QuickConnectSettings::Ssh {
                        host: "denied.example.invalid".to_owned(),
                        port: 22,
                        username: "test-user".to_owned(),
                    },
                    QuickConnectAuth::SshPassword(cm_core::Secret::from_string(
                        "transient-only-password".to_owned(),
                    )),
                ),
                quick_connect_context(),
            ),
            Err(AppError::SessionFailed {
                reason: cm_core::application::SessionFailureKind::DestinationDenied,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(backend.actor.occupied_slots(), 0);
        assert!(backend.repository.list_connections().unwrap().is_empty());
        assert!(credential_store.password.lock().unwrap().is_none());
        remove_config(&path);
    }

    #[test]
    fn quick_connect_dispatches_typed_ssh_and_rdp_password_auth_to_providers() {
        let ssh_path = config_path();
        let ssh_config = config_store(&ssh_path, "theme=system\n");
        let ssh_repository = SqliteRepository::open_in_memory().unwrap();
        let ssh_calls = Arc::new(AtomicUsize::new(0));
        let ssh_provider = test_session_provider(Arc::clone(&ssh_calls), false);
        let mut ssh_dependencies = test_dependencies(false, Arc::clone(&ssh_calls));
        ssh_dependencies.session_provider =
            Arc::clone(&ssh_provider) as Arc<dyn cm_core::SessionProvider>;
        let mut ssh_backend =
            backend_with_dependencies(ssh_repository, ssh_config, ssh_dependencies);
        let ssh_allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(71),
            generation: 2,
        };
        assert!(matches!(
            ssh_backend.execute(
                request_ids(1)[0],
                Some(ssh_allocation),
                quick_connect_command(
                    QuickConnectSettings::Ssh {
                        host: "ssh.example.invalid".to_owned(),
                        port: 22,
                        username: "ssh-user".to_owned(),
                    },
                    QuickConnectAuth::SshPassword(cm_core::Secret::from_string(
                        "test-only-ssh-password".to_owned(),
                    )),
                ),
                quick_connect_context(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert_eq!(ssh_calls.load(Ordering::Relaxed), 1);
        let bootstrap = ssh_backend
            .execute(
                request_ids(1)[0],
                None,
                AppCommand::Bootstrap,
                OpenSessionExecutionContext::default(),
            )
            .unwrap();
        let AppResult::Bootstrap(bootstrap) = bootstrap else {
            panic!("expected bootstrap")
        };
        let session = bootstrap.sessions.first().expect("active session listed");
        assert_eq!(session.id, ssh_allocation.session_id);
        assert_eq!(session.generation, ssh_allocation.generation);
        assert_eq!(session.kind, ConnectionKind::Ssh);
        assert!(matches!(
            ssh_backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::AttachSession {
                    session_id: session.id,
                    session_generation: session.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionAttached(_))
        ));
        assert!(matches!(
            ssh_backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::DetachSession {
                    session_id: session.id,
                    session_generation: session.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionDetached)
        ));
        assert_eq!(
            ssh_backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::AttachSession {
                    session_id: session.id,
                    session_generation: session.generation + 1,
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::StaleSession)
        );
        assert!(
            ssh_backend
                .repository
                .list_connections()
                .unwrap()
                .is_empty()
        );
        remove_config(&ssh_path);

        let rdp_path = config_path();
        let rdp_config = config_store(&rdp_path, "theme=system\n");
        let rdp_repository = SqliteRepository::open_in_memory().unwrap();
        let rdp_calls = Arc::new(AtomicUsize::new(0));
        let rdp_provider = test_session_provider(Arc::clone(&rdp_calls), false);
        let mut rdp_dependencies = test_dependencies(false, Arc::clone(&rdp_calls));
        rdp_dependencies.session_provider =
            Arc::clone(&rdp_provider) as Arc<dyn cm_core::SessionProvider>;
        let mut rdp_backend =
            backend_with_dependencies(rdp_repository, rdp_config, rdp_dependencies);
        let rdp_allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(77),
            generation: 2,
        };
        assert!(matches!(
            rdp_backend.execute(
                request_ids(1)[0],
                Some(rdp_allocation),
                quick_connect_command(
                    QuickConnectSettings::Rdp {
                        host: "rdp-target.example.invalid".to_owned(),
                        port: 3389,
                        username: "rdp-user".to_owned(),
                        domain: Some("LAB".to_owned()),
                        width: 1920,
                        height: 1080,
                        color_depth: 32,
                    },
                    QuickConnectAuth::RdpPassword(cm_core::Secret::from_string(
                        "test-only-rdp-password".to_owned(),
                    )),
                ),
                quick_connect_context(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert!(rdp_provider.rdp_parameters_valid.load(Ordering::Relaxed));
        assert_eq!(rdp_provider.rdp_calls.load(Ordering::Relaxed), 1);
        assert!(
            rdp_backend
                .repository
                .list_connections()
                .unwrap()
                .is_empty()
        );
        remove_config(&rdp_path);
    }

    #[test]
    fn saved_ssh_commits_before_open_and_routes_input_surface_and_retirement() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("agent", None);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!()
        };
        settings.auth_method = SshAuthMethod::Agent;
        let connection_id = repository.upsert_connection(&connection).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut backend = backend_with_dependencies(
            repository,
            config,
            test_dependencies(false, Arc::clone(&calls)),
        );
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(1),
            generation: 1,
        };
        let request_id = request_ids(5);

        assert_eq!(
            backend.execute(
                request_id[0],
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                id: allocation.session_id,
                generation: allocation.generation,
                saved_connection_id: Some(connection_id),
                kind: ConnectionKind::Ssh,
                status: cm_core::application::ApplicationSessionStatus::Connecting,
                rdp_resize_ready: false,
            }))
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            backend.execute(
                request_id[1],
                None,
                AppCommand::ResizeRdpSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    width: 1024,
                    height: 768,
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Input,
            })
        );
        assert!(matches!(
            backend.try_recv_event(),
            Some(NativeBackendEvent::TerminalSurface {
                session_id: cm_core::SessionId(1),
                session_generation: 1,
                surface,
            }) if surface.size == cm_core::TerminalSize { cols: 2, rows: 1 }
        ));
        assert_eq!(
            backend.execute(
                request_id[2],
                None,
                AppCommand::SessionInput {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    input: cm_core::SessionInput::Key(cm_core::KeyEvent {
                        key: cm_core::Key::Enter,
                        mods: cm_core::KeyModifiers::default(),
                    }),
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionInputAccepted { sequence: 1 })
        );
        assert_eq!(
            backend.execute(
                request_id[3],
                None,
                AppCommand::ResizeSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    cols: 100,
                    rows: 30,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionResized {
                cols: 100,
                rows: 30
            })
        );
        assert_eq!(
            backend.execute(
                request_id[4],
                None,
                AppCommand::SetViewport {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                    offset: 12,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::ViewportSet)
        );

        let stale_allocation = crate::NativeSessionAllocation {
            generation: 2,
            ..allocation
        };
        assert_eq!(
            backend.execute(
                request_id[2],
                Some(stale_allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::StaleSession)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                None,
                AppCommand::CloseSession {
                    session_id: allocation.session_id,
                    session_generation: allocation.generation,
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionClosed)
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < deadline {
            retired = backend.try_recv_retired_session();
            if retired.is_some() {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(retired, Some(allocation));
    }

    #[test]
    fn attached_session_uses_registered_telnet_kind() {
        let (mut backend, path, _) = backend();
        let key = SessionKey {
            id: cm_core::SessionId(71),
            generation: 4,
        };
        let reservation = backend.actor.reserve(key).unwrap();
        backend
            .actor
            .commit(
                reservation,
                Box::new(TestSession::new(cm_core::StreamStagingBudget::with_limit(
                    1024 * 1024,
                ))),
            )
            .unwrap();
        let saved_connection_id = cm_core::ConnectionId::new(19);
        backend.record_session(key, Some(saved_connection_id), ConnectionKind::Telnet);

        let AppResult::SessionAttached(session) = backend.attach_session(key).unwrap() else {
            panic!("expected attached session");
        };
        assert_eq!(session.kind, ConnectionKind::Telnet);
        assert_eq!(session.saved_connection_id, Some(saved_connection_id));
        assert_eq!(session.generation, key.generation);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn critical_challenge_overflow_cancels_exact_session_generation() {
        let (mut backend, path, _) = backend();
        let key = SessionKey {
            id: cm_core::SessionId(1),
            generation: 7,
        };
        let reservation = backend.actor.reserve(key).unwrap();
        backend
            .actor
            .commit(
                reservation,
                Box::new(TestSession::new(cm_core::StreamStagingBudget::with_limit(
                    1024 * 1024,
                ))),
            )
            .unwrap();
        backend.record_session(key, None, ConnectionKind::Ssh);

        backend.handle_notification_overflow(cm_core::application::CriticalOverflow {
            session_id: key.id,
            generation: key.generation,
            action: cm_core::application::OverflowAction::CancelChallenge,
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut retired = None;
        while Instant::now() < deadline {
            retired = backend.try_recv_retired_session();
            if retired.is_some() {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(
            retired,
            Some(crate::NativeSessionAllocation {
                session_id: key.id,
                generation: key.generation,
            })
        );
        assert!(backend.sessions.iter().all(Option::is_none));
        remove_config(&path);
    }

    #[test]
    fn saved_ssh_keyboard_interactive_uses_prompt_source_and_reserved_router() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let mut connection = new_connection("keyboard-interactive", None);
        connection.credential_source = Some(CredentialSource::Prompt);
        let ConnectionSettings::Ssh(settings) = &mut connection.settings else {
            unreachable!();
        };
        settings.auth_method = SshAuthMethod::KeyboardInteractive;
        let connection_id = repository.upsert_connection(&connection).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let provider = test_session_provider(Arc::clone(&calls), false);
        let keyboard_interactive = Arc::clone(&provider.ssh_keyboard_interactive);
        let dependencies = WorkspaceBackendDependencies {
            session_provider: provider,
            credentials: Arc::new(TestCredentialStore {
                password: std::sync::Mutex::new(None),
                ssh_key: std::sync::Mutex::new(None),
                password_purpose_requested: None,
            }),
            destination_authorizer: Arc::new(TestDestinationAuthorizer { deny: false }),
            challenge_clock: Arc::new(cm_session::ProcessChallengeClock),
        };
        let mut backend = backend_with_dependencies(repository, config, dependencies);
        let allocation = NativeSessionAllocation {
            session_id: cm_core::SessionId(91),
            generation: 7,
        };
        let request_id = request_ids(1)[0];

        assert!(matches!(
            backend.execute(
                request_id,
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(connection_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(keyboard_interactive.load(Ordering::Relaxed));

        let mut stored_secret_profile = new_connection("invalid keyboard-interactive", None);
        let ConnectionSettings::Ssh(settings) = &mut stored_secret_profile.settings else {
            unreachable!();
        };
        settings.auth_method = SshAuthMethod::KeyboardInteractive;
        stored_secret_profile.id = backend
            .repository
            .upsert_connection(&stored_secret_profile)
            .unwrap();
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(NativeSessionAllocation {
                    session_id: cm_core::SessionId(92),
                    generation: 7,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(stored_secret_profile.id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Credential,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        remove_config(&path);
    }

    #[test]
    fn saved_ssh_password_uses_exact_password_credential_and_rejects_wrong_kind() {
        let path = config_path();
        let config = config_store(&path, "theme=system\n");
        let repository = SqliteRepository::open_in_memory().unwrap();
        let password_credential = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "saved SSH password".to_owned(),
                kind: CredentialKind::Password,
                folder_id: None,
                username: Some("saved-login".to_owned()),
            })
            .unwrap();
        let wrong_kind_credential = repository
            .upsert_credential(&Credential {
                id: CredentialId::UNSAVED,
                name: "SSH key used as password".to_owned(),
                kind: CredentialKind::SshKey,
                folder_id: None,
                username: None,
            })
            .unwrap();

        let store = Arc::new(FaultCredentialStore::default());
        store.values.lock().unwrap().insert(
            cm_core::CredentialRef::new(password_credential, CredentialPurpose::Password)
                .account()
                .to_owned(),
            b"stored-ssh-password".to_vec(),
        );
        // A password secret under the wrong-kind credential ID must not make
        // that credential valid for password authentication.
        store.values.lock().unwrap().insert(
            cm_core::CredentialRef::new(wrong_kind_credential, CredentialPurpose::Password)
                .account()
                .to_owned(),
            b"stored-ssh-password".to_vec(),
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let provider = test_session_provider(Arc::clone(&calls), false);
        let mut dependencies = test_dependencies(false, Arc::clone(&calls));
        dependencies.session_provider = Arc::clone(&provider) as Arc<dyn cm_core::SessionProvider>;
        dependencies.credentials = Arc::clone(&store) as Arc<dyn cm_core::CredentialStore>;
        let mut backend = backend_with_dependencies(repository, config, dependencies);

        let mut saved = new_connection("saved SSH password", None);
        saved.credential_source = Some(CredentialSource::Object(password_credential));
        let saved_id = backend.repository.upsert_connection(&saved).unwrap();
        let allocation = crate::NativeSessionAllocation {
            session_id: cm_core::SessionId(801),
            generation: 3,
        };
        assert!(matches!(
            backend.execute(
                request_ids(1)[0],
                Some(allocation),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(saved_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Ok(AppResult::SessionOpened(_))
        ));
        assert!(
            provider
                .ssh_password_matches_expected
                .load(Ordering::Relaxed)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let mut invalid = new_connection("wrong-kind SSH credential", None);
        invalid.credential_source = Some(CredentialSource::Object(wrong_kind_credential));
        let invalid_id = backend.repository.upsert_connection(&invalid).unwrap();
        assert_eq!(
            backend.execute(
                request_ids(1)[0],
                Some(crate::NativeSessionAllocation {
                    session_id: cm_core::SessionId(802),
                    generation: 3,
                }),
                AppCommand::OpenSession {
                    target: SessionTarget::Saved(invalid_id),
                    size: cm_core::TerminalSize { cols: 80, rows: 24 },
                },
                OpenSessionExecutionContext::default(),
            ),
            Err(AppError::Validation {
                field: AppField::Credential,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(backend.actor.occupied_slots(), 1);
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
                .load_workspace_snapshot(
                    WorkspaceRevision(0),
                    WorkspaceResultOverhead::Workspace {
                        recovery_required: &[]
                    }
                )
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

    #[test]
    fn terminal_resource_limit_status_projects_to_typed_failure_reason() {
        assert_eq!(
            status_to_application(SessionStatus::ResourceLimit),
            cm_core::application::ApplicationSessionStatus::Failed(
                cm_core::application::SessionFailureKind::ResourceLimit,
            )
        );
        assert_eq!(
            status_to_application(SessionStatus::Failed("setup failed".to_owned())),
            cm_core::application::ApplicationSessionStatus::Failed(
                cm_core::application::SessionFailureKind::Setup,
            )
        );
    }
}
