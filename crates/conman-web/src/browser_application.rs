//! Browser-owned C1 `Application` adapter.
//!
//! This adapter stays on the browser event-loop thread. Its `ApplicationMailbox`
//! is the only C1 queue; WebSocket callbacks only parse, validate, and enqueue
//! bounded mailbox events. The shared UI root owns the sole 16 ms poll.

use std::{cell::RefCell, collections::HashMap, rc::Rc};

use cm_core::application::{
    AppCommand, AppError, AppEvent, AppField, AppNotification, AppResult, Application,
    ApplicationControl, ApplicationFailureKind, ApplicationMailbox, Capability, MutationOutcome,
    MutationResult, RequestId, SubmitError, WorkspaceMutation, WorkspaceRevision,
};
use cm_web_protocol::{
    AppFieldDto, ApplicationFailureKindDto, CanonicalUuid, CommandDto, CommandEnvelope,
    CredentialDto, CredentialFolderDto, CredentialRefDto, CredentialSecretIntentDto, DecimalI64,
    DecimalU64, ErrorDetailsDto, GroupDto, InlineSecretIntentDto, MutationOutcomeDto,
    MutationResultDto, NotificationDto, NotificationEnvelope, ReplyEnvelope, RequiredNullable,
    ResultDto, SecretChangeDto, TransferConsumer, TransferDirection, TransferKindDto,
    TransferPermit, TransferRegistry, TransferSocketId, WorkspaceMutationDto, parse_notification,
    parse_reply, parse_strict, serialize_control,
};

use crate::application_mapping;

const MAX_PENDING: usize = 64;

/// Minimal synchronous transport surface. Browser methods are invoked on the
/// JS event-loop thread; test transports can capture exact JSON bytes.
pub(crate) trait BrowserTransport {
    fn ready(&self) -> bool;
    fn send_text(&self, bytes: &[u8]) -> bool;
    fn send_binary(&self, bytes: &[u8]) -> bool;
    fn random_uuid(&self) -> Option<CanonicalUuid>;
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Workspace,
    Simple,
}

#[derive(Debug, Clone)]
struct PendingRequest {
    local_id: RequestId,
    kind: PendingKind,
    outcome_for: Option<RequestId>,
}

#[derive(Debug, Clone)]
struct PendingWorkspace {
    local_id: RequestId,
    wire_id: CanonicalUuid,
    expected_revision: WorkspaceRevision,
}

struct MappedCommand {
    command: CommandDto,
    expected_revision: Option<DecimalU64>,
    session_id: Option<CanonicalUuid>,
    session_generation: Option<u64>,
    outcome_for: Option<RequestId>,
}

struct Shared {
    mailbox: ApplicationMailbox,
    by_wire_id: HashMap<CanonicalUuid, PendingRequest>,
    by_idempotency: HashMap<RequestId, CanonicalUuid>,
    workspace_transfers: HashMap<CanonicalUuid, PendingWorkspace>,
    session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    workspace_revision: WorkspaceRevision,
    control: ApplicationControl,
    initial_bootstrap: Option<cm_core::application::BootstrapDto>,
    closed: bool,
}

/// Single-owner browser transport adapter implementing the frozen C1 port.
pub(crate) struct BrowserApplication {
    shared: RefCell<Shared>,
    transport: Rc<dyn BrowserTransport>,
    transfers: Rc<RefCell<TransferRegistry>>,
    socket: TransferSocketId,
}

impl std::fmt::Debug for BrowserApplication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrowserApplication")
            .field("socket", &self.socket)
            .field("pending", &self.shared.borrow().by_wire_id.len())
            .finish_non_exhaustive()
    }
}

impl BrowserApplication {
    pub(crate) fn new(
        bootstrap: cm_core::application::BootstrapDto,
        session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        transport: Rc<dyn BrowserTransport>,
        transfers: Rc<RefCell<TransferRegistry>>,
        socket: TransferSocketId,
    ) -> Rc<Self> {
        Rc::new(Self {
            shared: RefCell::new(Shared {
                mailbox: ApplicationMailbox::default(),
                by_wire_id: HashMap::with_capacity(MAX_PENDING),
                by_idempotency: HashMap::with_capacity(MAX_PENDING),
                workspace_transfers: HashMap::with_capacity(MAX_PENDING),
                session_ids,
                gateway_epoch,
                lease_generation,
                workspace_revision: bootstrap.workspace_revision,
                control: bootstrap.control,
                initial_bootstrap: Some(bootstrap),
                closed: false,
            }),
            transport,
            transfers,
            socket,
        })
    }

    /// Accept one authenticated WIRE2 workspace snapshot for an outstanding
    /// `ListWorkspace` request after its DATA has been acknowledged.
    pub(crate) fn complete_workspace_transfer(
        &self,
        transfer: cm_web_protocol::ValidatedCompletedTransfer,
    ) -> Result<(), WireAdapterError> {
        if transfer.kind() != TransferKindDto::WorkspaceSnapshot
            || transfer.consumer() != TransferConsumer::WorkspaceSnapshot
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let pending = self
            .shared
            .borrow_mut()
            .workspace_transfers
            .remove(transfer.transfer_id())
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if transfer.request_id() != Some(&pending.wire_id) {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let snapshot: cm_web_protocol::WorkspaceSnapshotPayload =
            parse_strict(transfer.as_bytes()).map_err(|_| WireAdapterError::InvalidTransfer)?;
        if !workspace_transfer_matches(
            &pending,
            transfer.request_id(),
            WorkspaceRevision(snapshot.workspace.revision.0),
        ) {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let workspace = application_mapping::wire_workspace_to_c1(snapshot.workspace)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        self.shared.borrow_mut().workspace_revision = workspace.revision;
        self.enqueue_completion(pending.local_id, Ok(AppResult::Workspace(workspace)))
    }

    /// Receive one bounded UTF-8 control message from the authenticated socket.
    pub(crate) fn receive_text(&self, input: &[u8]) -> Result<(), WireAdapterError> {
        if input.len() > cm_web_protocol::MAX_CONTROL_JSON_BYTES {
            return Err(WireAdapterError::InvalidControlMessage);
        }
        if let Ok(reply) = parse_reply(input) {
            return self.receive_reply(reply);
        }
        let notification =
            parse_notification(input).map_err(|_| WireAdapterError::InvalidControlMessage)?;
        self.receive_notification(notification)
    }

    fn receive_reply(&self, reply: ReplyEnvelope) -> Result<(), WireAdapterError> {
        reply
            .validate()
            .map_err(|_| WireAdapterError::InvalidControlMessage)?;
        let pending = {
            let shared = self.shared.borrow();
            if reply.gateway_epoch != shared.gateway_epoch {
                return Err(WireAdapterError::StaleConnection);
            }
            shared.by_wire_id.get(&reply.request_id).cloned()
        }
        .ok_or(WireAdapterError::UnknownRequest)?;

        if reply.lease_generation.0 != self.shared.borrow().lease_generation {
            self.finish_request(pending.local_id, Err(AppError::NotController));
            return Ok(());
        }

        if let Some(error) = reply.error.0 {
            self.finish_request(pending.local_id, Err(map_error(error, pending.local_id)?));
            return Ok(());
        }
        let result = reply
            .result
            .0
            .ok_or(WireAdapterError::InvalidControlMessage)?;
        if let ResultDto::Workspace {
            transfer_id,
            revision,
        } = result
        {
            if pending.kind != PendingKind::Workspace {
                return Err(WireAdapterError::InvalidControlMessage);
            }
            let permit = TransferPermit {
                transfer_id: transfer_id.clone(),
                kind: TransferKindDto::WorkspaceSnapshot,
                direction: TransferDirection::GatewayToBrowser,
                consumer: TransferConsumer::WorkspaceSnapshot,
                request_id: Some(reply.request_id.clone()),
                lease_generation: self.shared.borrow().lease_generation,
                session: None,
            };
            self.transfers
                .borrow_mut()
                .register_permit(self.socket, permit, self.transport.now_ms())
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            self.shared.borrow_mut().workspace_transfers.insert(
                transfer_id,
                PendingWorkspace {
                    local_id: pending.local_id,
                    wire_id: reply.request_id.clone(),
                    expected_revision: WorkspaceRevision(revision.0),
                },
            );
            return Ok(());
        }
        let outcome = self.map_result(reply.request_id, pending.clone(), result)?;
        if let Ok(result) = &outcome {
            let revision = match result {
                AppResult::MutationCommitted { revision, .. } => Some(*revision),
                AppResult::MutationOutcome(MutationOutcome::Committed { revision, .. }) => {
                    Some(*revision)
                }
                AppResult::MutationOutcome(MutationOutcome::Failed {
                    current_revision, ..
                })
                | AppResult::MutationOutcome(MutationOutcome::Unknown {
                    current_revision, ..
                }) => Some(*current_revision),
                _ => None,
            };
            if let Some(revision) = revision {
                self.shared.borrow_mut().workspace_revision = revision;
            }
        }
        self.finish_request(pending.local_id, outcome);
        Ok(())
    }

    fn map_result(
        &self,
        _wire_id: CanonicalUuid,
        pending: PendingRequest,
        result: ResultDto,
    ) -> Result<Result<AppResult, AppError>, WireAdapterError> {
        match result {
            ResultDto::Workspace { .. } => Err(WireAdapterError::InvalidControlMessage),
            ResultDto::ControlTransferRequested {} => Ok(Ok(AppResult::ControlTransferRequested)),
            ResultDto::MutationCommitted { revision, result } => {
                Ok(Ok(AppResult::MutationCommitted {
                    revision: WorkspaceRevision(revision.0),
                    result: mutation_result(result)?,
                }))
            }
            ResultDto::MutationOutcome { value } => Ok(Ok(AppResult::MutationOutcome(
                mutation_outcome(value, pending.local_id)
                    .map_err(|_| WireAdapterError::InvalidControlMessage)?,
            ))),
            // Sessions, secrets, import/export, challenges, and terminal data
            // are not attached to this metadata-only browser slice.
            _ => Ok(Err(AppError::CapabilityUnavailable {
                capability: Capability::GatewayTerminal,
            })),
        }
    }

    fn receive_notification(&self, envelope: NotificationEnvelope) -> Result<(), WireAdapterError> {
        {
            let shared = self.shared.borrow();
            if envelope.gateway_epoch != shared.gateway_epoch
                || envelope.lease_generation.0 < shared.lease_generation
            {
                return Err(WireAdapterError::StaleConnection);
            }
        }
        let mut shared = self.shared.borrow_mut();
        match envelope.notification {
            NotificationDto::ControlChanged { control } => {
                let control = application_mapping::control(control);
                shared.control = control;
                if envelope.lease_generation.0 > shared.lease_generation {
                    shared.lease_generation = envelope.lease_generation.0;
                }
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ControlChanged { control });
            }
            NotificationDto::ApplicationFailure { reason } => {
                let reason = match reason {
                    ApplicationFailureKindDto::NotificationOverflow => {
                        ApplicationFailureKind::NotificationOverflow
                    }
                    ApplicationFailureKindDto::ServiceStopping => {
                        ApplicationFailureKind::ServiceStopping
                    }
                };
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ApplicationFailure { reason });
                shared.closed = true;
            }
            // The browser slice does not open or control sessions. Receiving a
            // session notification before that backend exists fails closed.
            _ => return Err(WireAdapterError::UnsupportedNotification),
        }
        Ok(())
    }

    fn finish_request(&self, id: RequestId, result: Result<AppResult, AppError>) {
        let mut shared = self.shared.borrow_mut();
        let completed = shared
            .by_wire_id
            .iter()
            .find_map(|(wire_id, pending)| (pending.local_id == id).then_some(wire_id.clone()))
            .and_then(|wire_id| shared.by_wire_id.remove(&wire_id));
        if let Some(pending) = completed {
            let uncertain = matches!(&result, Err(AppError::TransportUncertain { .. }));
            let in_progress = matches!(
                &result,
                Ok(AppResult::MutationOutcome(MutationOutcome::InProgress))
            );
            if let Some(original) = pending.outcome_for {
                if !uncertain && !in_progress {
                    shared.by_idempotency.remove(&original);
                }
            } else if !uncertain && !in_progress {
                shared.by_idempotency.remove(&id);
            }
        }
        let _ = shared.mailbox.enqueue_completion(id, result);
    }

    fn enqueue_completion(
        &self,
        id: RequestId,
        result: Result<AppResult, AppError>,
    ) -> Result<(), WireAdapterError> {
        self.shared
            .borrow_mut()
            .mailbox
            .enqueue_completion(id, result)
            .map_err(|_| WireAdapterError::MailboxFailure)
    }

    fn submit_network(&self, id: RequestId, command: AppCommand) {
        let (epoch, lease, revision, original_idempotency, session_ids, control) = {
            let shared = self.shared.borrow();
            (
                shared.gateway_epoch.clone(),
                shared.lease_generation,
                shared.workspace_revision,
                shared.by_idempotency.clone(),
                shared.session_ids.clone(),
                shared.control,
            )
        };
        let command_kind = matches!(command, AppCommand::Mutate { .. });
        let wire_id = match self.transport.random_uuid() {
            Some(value) => value,
            None => {
                self.finish_request(id, Err(AppError::ResourceLimit));
                return;
            }
        };
        let idempotency_id = if command_kind {
            match self.transport.random_uuid() {
                Some(value) => Some(value),
                None => {
                    self.finish_request(id, Err(AppError::ResourceLimit));
                    return;
                }
            }
        } else {
            None
        };
        let MappedCommand {
            command,
            expected_revision,
            session_id,
            session_generation,
            outcome_for,
        } = match wire_command(command, &original_idempotency, &session_ids) {
            Ok(mapped) => mapped,
            Err(error) => {
                self.finish_request(id, Err(error));
                return;
            }
        };
        if matches!(command, CommandDto::Mutate { .. })
            && control != ApplicationControl::ControlledByThisApplication
        {
            self.finish_request(id, Err(AppError::NotController));
            return;
        }
        let envelope = CommandEnvelope {
            request_id: wire_id.clone(),
            gateway_epoch: epoch,
            lease_generation: DecimalU64(lease),
            session_id: RequiredNullable(session_id),
            session_generation: RequiredNullable(session_generation.map(DecimalU64)),
            expected_revision: RequiredNullable(expected_revision.or_else(|| {
                matches!(command, CommandDto::Mutate { .. }).then_some(DecimalU64(revision.0))
            })),
            idempotency_id: RequiredNullable(idempotency_id.clone()),
            command,
        };
        let bytes = match serialize_control(&envelope) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.finish_request(id, Err(AppError::ResourceLimit));
                return;
            }
        };
        if !self.transport.ready() {
            self.finish_request(id, Err(AppError::TransportUncertain { request_id: id }));
            return;
        }
        self.shared.borrow_mut().by_wire_id.insert(
            wire_id,
            PendingRequest {
                local_id: id,
                kind: if matches!(envelope.command, CommandDto::ListWorkspace {}) {
                    PendingKind::Workspace
                } else {
                    PendingKind::Simple
                },
                outcome_for,
            },
        );
        if let Some(key) = idempotency_id {
            self.shared.borrow_mut().by_idempotency.insert(id, key);
        }
        if !self.transport.send_text(&bytes) {
            self.finish_request(id, Err(AppError::TransportUncertain { request_id: id }));
        }
    }
}

impl Application for BrowserApplication {
    fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
        let mut shared = self.shared.borrow_mut();
        if shared.closed || !self.transport.ready() {
            return Err(SubmitError::Closed);
        }
        if shared.by_wire_id.len() >= MAX_PENDING {
            return Err(SubmitError::QueueFull);
        }
        if matches!(command, AppCommand::Mutate { .. })
            && shared.by_idempotency.len() >= MAX_PENDING
        {
            return Err(SubmitError::QueueFull);
        }
        let is_bootstrap = matches!(command, AppCommand::Bootstrap);
        if is_bootstrap && shared.initial_bootstrap.is_none() {
            return Err(SubmitError::Closed);
        }
        let result_class = command.result_class();
        let id = shared.mailbox.accept(command)?;
        let (accepted_id, accepted_command) = shared
            .mailbox
            .take_command()
            .expect("accepted command is queued");
        debug_assert_eq!(accepted_id, id);
        shared.mailbox.reserve_result(id, result_class)?;
        if let AppCommand::Bootstrap = accepted_command {
            let bootstrap = shared.initial_bootstrap.take().expect("checked above");
            shared
                .mailbox
                .enqueue_completion(id, Ok(AppResult::Bootstrap(bootstrap)))
                .map_err(|_| SubmitError::ResourceLimit)?;
            return Ok(id);
        }
        drop(shared);
        self.submit_network(id, accepted_command);
        Ok(id)
    }

    fn try_recv(&self) -> Option<AppEvent> {
        self.shared.borrow_mut().mailbox.try_recv()
    }
}

/// Failure class for untrusted or out-of-order WIRE input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireAdapterError {
    InvalidControlMessage,
    InvalidTransfer,
    UnknownTransfer,
    UnknownRequest,
    StaleConnection,
    UnsupportedNotification,
    UnsupportedWireError,
    MailboxFailure,
}

fn wire_command(
    command: AppCommand,
    outcomes: &HashMap<RequestId, CanonicalUuid>,
    session_ids: &HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
) -> Result<MappedCommand, AppError> {
    match command {
        AppCommand::ListWorkspace => Ok(MappedCommand {
            command: CommandDto::ListWorkspace {},
            expected_revision: None,
            session_id: None,
            session_generation: None,
            outcome_for: None,
        }),
        AppCommand::RequestControl => Ok(MappedCommand {
            command: CommandDto::RequestControl {},
            expected_revision: None,
            session_id: None,
            session_generation: None,
            outcome_for: None,
        }),
        AppCommand::QueryOutcome {
            original_request_id,
        } => {
            let idempotency_id = outcomes
                .get(&original_request_id)
                .cloned()
                .ok_or(AppError::NotFound)?;
            Ok(MappedCommand {
                command: CommandDto::QueryOutcome { idempotency_id },
                expected_revision: None,
                session_id: None,
                session_generation: None,
                outcome_for: Some(original_request_id),
            })
        }
        AppCommand::Mutate { meta, operation } => Ok(MappedCommand {
            command: CommandDto::Mutate {
                operation: mutation_to_wire(operation)?,
            },
            expected_revision: Some(DecimalU64(meta.expected_revision.0)),
            session_id: None,
            session_generation: None,
            outcome_for: None,
        }),
        // The W2 browser slice attaches metadata and preferences only. These
        // commands remain unavailable until their own transfer/session
        // adapters are frozen and tested.
        AppCommand::Bootstrap
        | AppCommand::ImportPreview { .. }
        | AppCommand::ExportSecretFree
        | AppCommand::OpenSession { .. }
        | AppCommand::CloseSession { .. }
        | AppCommand::DetachSession { .. }
        | AppCommand::AttachSession { .. }
        | AppCommand::SessionInput { .. }
        | AppCommand::ResizeSession { .. }
        | AppCommand::SetViewport { .. }
        | AppCommand::SearchTerminal { .. }
        | AppCommand::ClipboardPasteText { .. }
        | AppCommand::RespondChallenge { .. } => {
            let _ = session_ids;
            Err(AppError::CapabilityUnavailable {
                capability: Capability::GatewayTerminal,
            })
        }
    }
}

fn mutation_to_wire(operation: WorkspaceMutation) -> Result<WorkspaceMutationDto, AppError> {
    Ok(match operation {
        WorkspaceMutation::UpsertConnection {
            value,
            secret_intent,
            local_settings_intent: _,
        } => {
            let secret_intent = match secret_intent {
                cm_core::InlineSecretIntent::Keep => InlineSecretIntentDto::Keep {},
                cm_core::InlineSecretIntent::Clear => InlineSecretIntentDto::Clear {},
                cm_core::InlineSecretIntent::Replace(_) => {
                    return Err(AppError::CapabilityUnavailable {
                        capability: Capability::SecretStore,
                    });
                }
            };
            WorkspaceMutationDto::UpsertConnection {
                value: application_mapping::to_connection_dto(value)
                    .map_err(|_| AppError::ResourceLimit)?,
                secret_intent,
            }
        }
        WorkspaceMutation::DeleteConnection { id } => WorkspaceMutationDto::DeleteConnection {
            id: DecimalI64(id.get()),
        },
        WorkspaceMutation::MoveConnection { id, group_id, sort } => {
            WorkspaceMutationDto::MoveConnection {
                id: DecimalI64(id.get()),
                group_id: RequiredNullable(group_id.map(|id| DecimalI64(id.get()))),
                sort: DecimalI64(sort),
            }
        }
        WorkspaceMutation::UpsertGroup { value } => WorkspaceMutationDto::UpsertGroup {
            value: GroupDto {
                id: DecimalI64(value.id.get()),
                parent_id: RequiredNullable(value.parent_id.map(|id| DecimalI64(id.get()))),
                name: value.name,
                sort: DecimalI64(value.sort),
                default_credential: RequiredNullable(
                    value.default_credential.map(|id| DecimalI64(id.get())),
                ),
            },
        },
        WorkspaceMutation::DeleteGroup { id } => WorkspaceMutationDto::DeleteGroup {
            id: DecimalI64(id.get()),
        },
        WorkspaceMutation::MoveGroup {
            id,
            parent_id,
            sort,
        } => WorkspaceMutationDto::MoveGroup {
            id: DecimalI64(id.get()),
            parent_id: RequiredNullable(parent_id.map(|id| DecimalI64(id.get()))),
            sort: DecimalI64(sort),
        },
        WorkspaceMutation::UpsertCredential {
            value,
            secret_intent,
        } => WorkspaceMutationDto::UpsertCredential {
            value: CredentialDto {
                id: DecimalI64(value.id.get()),
                name: value.name,
                kind: match value.kind {
                    cm_core::CredentialKind::Password => {
                        cm_web_protocol::CredentialKindDto::Password
                    }
                    cm_core::CredentialKind::SshKey => cm_web_protocol::CredentialKindDto::SshKey,
                    cm_core::CredentialKind::SshKeyWithPassphrase => {
                        cm_web_protocol::CredentialKindDto::SshKeyWithPassphrase
                    }
                },
                folder_id: RequiredNullable(value.folder_id.map(|id| DecimalI64(id.get()))),
                username: RequiredNullable(value.username),
            },
            secret_intent: credential_secret_to_wire(secret_intent)?,
        },
        WorkspaceMutation::DeleteCredential { id } => WorkspaceMutationDto::DeleteCredential {
            id: DecimalI64(id.get()),
        },
        WorkspaceMutation::UpsertCredentialFolder { value } => {
            WorkspaceMutationDto::UpsertCredentialFolder {
                value: CredentialFolderDto {
                    id: DecimalI64(value.id.get()),
                    parent_id: RequiredNullable(value.parent_id.map(|id| DecimalI64(id.get()))),
                    name: value.name,
                    sort: DecimalI64(value.sort),
                },
            }
        }
        WorkspaceMutation::DeleteCredentialFolder { id } => {
            WorkspaceMutationDto::DeleteCredentialFolder {
                id: DecimalI64(id.get()),
            }
        }
        WorkspaceMutation::MoveCredentialFolder {
            id,
            parent_id,
            sort,
        } => WorkspaceMutationDto::MoveCredentialFolder {
            id: DecimalI64(id.get()),
            parent_id: RequiredNullable(parent_id.map(|id| DecimalI64(id.get()))),
            sort: DecimalI64(sort),
        },
        WorkspaceMutation::SetPreferences { value } => WorkspaceMutationDto::SetPreferences {
            value: application_mapping::preferences_dto(value),
        },
        WorkspaceMutation::ImportCommit { .. } => {
            return Err(AppError::CapabilityUnavailable {
                capability: Capability::Import,
            });
        }
    })
}

fn credential_secret_to_wire(
    intent: cm_core::CredentialSecretIntent,
) -> Result<CredentialSecretIntentDto, AppError> {
    let convert = |value| match value {
        cm_core::SecretChange::Keep => Ok(SecretChangeDto::Keep {}),
        cm_core::SecretChange::Clear => Ok(SecretChangeDto::Clear {}),
        cm_core::SecretChange::Replace(_) => Err(AppError::CapabilityUnavailable {
            capability: Capability::SecretStore,
        }),
    };
    Ok(CredentialSecretIntentDto {
        password: convert(intent.password)?,
        ssh_key: convert(intent.ssh_key)?,
        ssh_passphrase: convert(intent.ssh_passphrase)?,
    })
}

fn mutation_result(source: MutationResultDto) -> Result<MutationResult, WireAdapterError> {
    use cm_core::{CredentialFolderId, CredentialId, GroupId};
    Ok(match source {
        MutationResultDto::ConnectionId { id } => {
            MutationResult::ConnectionId(cm_core::ConnectionId::new(id.0))
        }
        MutationResultDto::GroupId { id } => MutationResult::GroupId(GroupId::new(id.0)),
        MutationResultDto::CredentialId { id } => {
            MutationResult::CredentialId(CredentialId::new(id.0))
        }
        MutationResultDto::CredentialFolderId { id } => {
            MutationResult::CredentialFolderId(CredentialFolderId::new(id.0))
        }
        MutationResultDto::Deleted {} => MutationResult::Deleted,
        MutationResultDto::Preferences { value } => {
            MutationResult::Preferences(application_mapping::preferences(&value))
        }
        MutationResultDto::ImportCommitted { .. } => {
            return Err(WireAdapterError::InvalidControlMessage);
        }
    })
}

fn mutation_outcome(
    source: MutationOutcomeDto,
    id: RequestId,
) -> Result<MutationOutcome, WireAdapterError> {
    Ok(match source {
        MutationOutcomeDto::Committed { revision, result } => MutationOutcome::Committed {
            revision: WorkspaceRevision(revision.0),
            result: mutation_result(result)?,
        },
        MutationOutcomeDto::Failed {
            current_revision,
            error,
        } => MutationOutcome::Failed {
            current_revision: WorkspaceRevision(current_revision.0),
            error: map_error(error, id)?,
        },
        MutationOutcomeDto::InProgress {} => MutationOutcome::InProgress,
        MutationOutcomeDto::Unknown {
            current_revision,
            reason,
        } => MutationOutcome::Unknown {
            current_revision: WorkspaceRevision(current_revision.0),
            reason: match reason {
                cm_web_protocol::UnknownOutcomeReasonDto::CacheExpired => {
                    cm_core::UnknownOutcomeReason::CacheExpired
                }
                cm_web_protocol::UnknownOutcomeReasonDto::GatewayEpochChanged => {
                    cm_core::UnknownOutcomeReason::GatewayEpochChanged
                }
                cm_web_protocol::UnknownOutcomeReasonDto::NotRetained => {
                    cm_core::UnknownOutcomeReason::NotRetained
                }
            },
        },
    })
}

fn map_error(
    source: cm_web_protocol::ErrorDto,
    request_id: RequestId,
) -> Result<AppError, WireAdapterError> {
    use cm_web_protocol::WireErrorCode as Code;
    Ok(match source.code {
        Code::LeaseRevoked => AppError::NotController,
        Code::StaleEpoch => AppError::StaleEpoch,
        Code::StaleSession => AppError::StaleSession,
        Code::RevisionConflict => match source.details.0 {
            Some(ErrorDetailsDto::RevisionConflict { current_revision }) => {
                AppError::RevisionConflict {
                    current_revision: WorkspaceRevision(current_revision.0),
                }
            }
            _ => return Err(WireAdapterError::InvalidControlMessage),
        },
        Code::NotFound => AppError::NotFound,
        Code::ValidationFailed => match source.details.0 {
            Some(ErrorDetailsDto::Validation { field }) => AppError::Validation {
                field: match field {
                    AppFieldDto::Name => AppField::Name,
                    AppFieldDto::Host => AppField::Host,
                    AppFieldDto::Port => AppField::Port,
                    AppFieldDto::Username => AppField::Username,
                    AppFieldDto::Domain => AppField::Domain,
                    AppFieldDto::Group => AppField::Group,
                    AppFieldDto::Credential => AppField::Credential,
                    AppFieldDto::Settings => AppField::Settings,
                    AppFieldDto::Preference => AppField::Preference,
                    AppFieldDto::Import => AppField::Import,
                    AppFieldDto::Input => AppField::Input,
                },
            },
            _ => return Err(WireAdapterError::InvalidControlMessage),
        },
        Code::CapabilityUnavailable => match source.details.0 {
            Some(ErrorDetailsDto::CapabilityUnavailable { capability }) => {
                AppError::CapabilityUnavailable {
                    capability: application_mapping::capability(capability),
                }
            }
            _ => return Err(WireAdapterError::InvalidControlMessage),
        },
        Code::ResourceLimit | Code::ImportTooLarge | Code::QueueFull => AppError::ResourceLimit,
        Code::PersistenceFailed => AppError::PersistenceFailed,
        Code::SecretStoreUnavailable => AppError::SecretStoreUnavailable,
        Code::SecretWriteFailed => AppError::SecretMutationFailed,
        Code::SecretCompensationFailed => match source.details.0 {
            Some(ErrorDetailsDto::PartialRequiresReconcile {
                metadata_committed,
                current_revision,
                affected,
                affected_total,
                affected_truncated,
            }) => AppError::PartialRequiresReconcile {
                metadata_committed,
                current_revision: WorkspaceRevision(current_revision.0),
                affected: affected
                    .into_iter()
                    .map(secret_ref_id)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                affected_total,
                affected_truncated,
            },
            _ => return Err(WireAdapterError::InvalidControlMessage),
        },
        Code::TransportLost => AppError::TransportUncertain { request_id },
        Code::RevisionExhausted => AppError::RevisionExhausted,
        Code::ServiceStopping => AppError::ServiceStopping,
        Code::SessionFailed => match source.details.0 {
            Some(ErrorDetailsDto::SessionFailed { reason }) => AppError::SessionFailed {
                reason: match reason {
                    cm_web_protocol::SessionFailureKindDto::Setup => {
                        cm_core::SessionFailureKind::Setup
                    }
                    cm_web_protocol::SessionFailureKindDto::Authentication => {
                        cm_core::SessionFailureKind::Authentication
                    }
                    cm_web_protocol::SessionFailureKindDto::TrustRejected => {
                        cm_core::SessionFailureKind::TrustRejected
                    }
                    cm_web_protocol::SessionFailureKindDto::DestinationDenied => {
                        cm_core::SessionFailureKind::DestinationDenied
                    }
                    cm_web_protocol::SessionFailureKindDto::Timeout => {
                        cm_core::SessionFailureKind::Timeout
                    }
                    cm_web_protocol::SessionFailureKindDto::Disconnected => {
                        cm_core::SessionFailureKind::Disconnected
                    }
                    cm_web_protocol::SessionFailureKindDto::ResourceLimit => {
                        cm_core::SessionFailureKind::ResourceLimit
                    }
                    cm_web_protocol::SessionFailureKindDto::Cancelled => {
                        cm_core::SessionFailureKind::Cancelled
                    }
                },
            },
            _ => return Err(WireAdapterError::InvalidControlMessage),
        },
        // These are exact protocol failures with no current C1 error variant.
        // Fail closed at the transport boundary instead of changing semantics.
        Code::InvalidRequest
        | Code::UnsupportedSchema
        | Code::BuildMismatch
        | Code::AuthFailed
        | Code::Unauthenticated
        | Code::OriginDenied
        | Code::CsrfDenied
        | Code::TicketInvalid
        | Code::RateLimited
        | Code::DuplicateOperationMismatch
        | Code::OperationCacheFull
        | Code::OutcomeUnknown
        | Code::PolicyDenied
        | Code::ImportInvalid
        | Code::PreviewExpired
        | Code::ChallengeExpired
        | Code::ChallengeAlreadyAnswered
        | Code::InternalContractError
        | Code::InternalError => return Err(WireAdapterError::UnsupportedWireError),
    })
}

fn secret_ref_id(reference: CredentialRefDto) -> cm_core::SecretRefId {
    use cm_core::{ConnectionId, CredentialId, CredentialPurpose, SecretRefId};
    let purpose = match reference.purpose {
        cm_web_protocol::SecretPurposeDto::Password => CredentialPurpose::Password,
        cm_web_protocol::SecretPurposeDto::SshKey => CredentialPurpose::SshKey,
        cm_web_protocol::SecretPurposeDto::SshPassphrase => CredentialPurpose::SshPassphrase,
    };
    match reference.owner {
        cm_web_protocol::SecretOwnerDto::Connection => SecretRefId::Connection {
            id: ConnectionId::new(reference.entity_id.0),
            purpose,
        },
        cm_web_protocol::SecretOwnerDto::Credential => SecretRefId::Credential {
            id: CredentialId::new(reference.entity_id.0),
            purpose,
        },
    }
}

fn workspace_transfer_matches(
    pending: &PendingWorkspace,
    request_id: Option<&CanonicalUuid>,
    revision: WorkspaceRevision,
) -> bool {
    request_id == Some(&pending.wire_id) && revision == pending.expected_revision
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use cm_core::application::{
        AppCommand, AppError, ApplicationMailbox, RequestId, WorkspaceRevision,
    };
    use cm_web_protocol::{
        CanonicalUuid, CommandDto, CredentialRefDto, DecimalI64, DecimalU64, ErrorDetailsDto,
        ErrorDto, RequiredNullable, RetryHint, SecretOwnerDto, SecretPurposeDto, WireErrorCode,
    };

    use super::{
        MAX_PENDING, PendingWorkspace, WireAdapterError, map_error, secret_ref_id, wire_command,
        workspace_transfer_matches,
    };

    fn idempotency_id() -> CanonicalUuid {
        serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap()
    }

    fn request_id() -> RequestId {
        ApplicationMailbox::default()
            .accept(AppCommand::Bootstrap)
            .unwrap()
    }

    #[test]
    fn outcome_lookup_uses_the_original_idempotency_key() {
        let request = request_id();
        let idempotency = idempotency_id();
        let outcomes = HashMap::from([(request, idempotency.clone())]);
        let mapped = wire_command(
            AppCommand::QueryOutcome {
                original_request_id: request,
            },
            &outcomes,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(
            mapped.command,
            CommandDto::QueryOutcome {
                idempotency_id: idempotency
            }
        );
        assert!(mapped.expected_revision.is_none());
        assert!(mapped.session_id.is_none());
        assert!(mapped.session_generation.is_none());
        assert_eq!(mapped.outcome_for, Some(request));
        assert_eq!(MAX_PENDING, 64);
    }

    #[test]
    fn maps_only_exact_service_errors_and_fails_closed_for_wire_only_codes() {
        let stopped = ErrorDto {
            code: WireErrorCode::ServiceStopping,
            message: "stopping".into(),
            retry: RetryHint::Never,
            details: RequiredNullable(None),
        };
        assert_eq!(
            map_error(stopped, request_id()),
            Ok(AppError::ServiceStopping)
        );

        let wire_only = ErrorDto {
            code: WireErrorCode::PolicyDenied,
            message: "denied".into(),
            retry: RetryHint::Never,
            details: RequiredNullable(None),
        };
        assert_eq!(
            map_error(wire_only, request_id()),
            Err(WireAdapterError::UnsupportedWireError)
        );
    }

    #[test]
    fn partial_secret_reconciliation_preserves_non_secret_identity_only() {
        let connection_ref = CredentialRefDto {
            owner: SecretOwnerDto::Connection,
            entity_id: DecimalI64(7),
            purpose: SecretPurposeDto::SshKey,
        };
        let mapped = secret_ref_id(connection_ref);
        assert_eq!(
            mapped,
            cm_core::SecretRefId::Connection {
                id: cm_core::ConnectionId::new(7),
                purpose: cm_core::CredentialPurpose::SshKey,
            }
        );

        let request = request_id();
        let error = ErrorDto {
            code: WireErrorCode::SecretCompensationFailed,
            message: "reconciliation required".into(),
            retry: RetryHint::Never,
            details: RequiredNullable(Some(ErrorDetailsDto::PartialRequiresReconcile {
                metadata_committed: true,
                current_revision: DecimalU64(9),
                affected: vec![CredentialRefDto {
                    owner: SecretOwnerDto::Connection,
                    entity_id: DecimalI64(7),
                    purpose: SecretPurposeDto::SshKey,
                }],
                affected_total: 1,
                affected_truncated: false,
            })),
        };
        let mapped = map_error(error, request).unwrap();
        assert!(matches!(
            mapped,
            AppError::PartialRequiresReconcile {
                metadata_committed: true,
                current_revision: WorkspaceRevision(9),
                affected,
                affected_total: 1,
                affected_truncated: false,
            } if affected.as_ref() == [cm_core::SecretRefId::Connection {
                id: cm_core::ConnectionId::new(7),
                purpose: cm_core::CredentialPurpose::SshKey,
            }]
        ));
    }

    #[test]
    fn workspace_transfer_requires_the_exact_request_and_revision() {
        let expected = idempotency_id();
        let wrong = serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        let pending = PendingWorkspace {
            local_id: request_id(),
            wire_id: expected.clone(),
            expected_revision: WorkspaceRevision(42),
        };
        assert!(workspace_transfer_matches(
            &pending,
            Some(&expected),
            WorkspaceRevision(42)
        ));
        assert!(!workspace_transfer_matches(
            &pending,
            Some(&wrong),
            WorkspaceRevision(42)
        ));
        assert!(!workspace_transfer_matches(
            &pending,
            Some(&expected),
            WorkspaceRevision(43)
        ));
        assert!(!workspace_transfer_matches(
            &pending,
            None,
            WorkspaceRevision(42)
        ));
    }
}
