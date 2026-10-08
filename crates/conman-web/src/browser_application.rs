//! Browser-owned C1 `Application` adapter.
//!
//! This adapter stays on the browser event-loop thread. Its `ApplicationMailbox`
//! is the only C1 queue; WebSocket callbacks only parse, validate, and enqueue
//! bounded mailbox events. The shared UI root owns the sole 16 ms poll.

use std::{cell::RefCell, collections::HashMap, rc::Rc};

use cm_core::application::{
    AppCommand, AppError, AppEvent, AppField, AppNotification, AppResult, Application,
    ApplicationControl, ApplicationFailureKind, ApplicationMailbox, Capability, ChallengeId,
    MutationOutcome, MutationResult, RequestId, SessionId, SubmitError, WorkspaceMutation,
    WorkspaceRevision,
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
// Mirrors cm-session's eight active challenge routers. Each router permits one
// active challenge per exact session generation; its separate 17-entry
// generation history is not retained by this browser active-state map.
const MAX_ACTIVE_CHALLENGES: usize = 8;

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
    session_id: Option<CanonicalUuid>,
    session_generation: Option<u64>,
    challenge_id: Option<CanonicalUuid>,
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
    challenge_id: Option<CanonicalUuid>,
}

struct Shared {
    mailbox: ApplicationMailbox,
    by_wire_id: HashMap<CanonicalUuid, PendingRequest>,
    by_idempotency: HashMap<RequestId, CanonicalUuid>,
    workspace_transfers: HashMap<CanonicalUuid, PendingWorkspace>,
    session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
    challenge_ids: HashMap<CanonicalUuid, (ChallengeId, CanonicalUuid, u64)>,
    next_challenge_id: u64,
    next_session_id: u64,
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
        let next_session_id = session_ids
            .values()
            .map(|(id, _)| id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        Rc::new(Self {
            shared: RefCell::new(Shared {
                mailbox: ApplicationMailbox::default(),
                by_wire_id: HashMap::with_capacity(MAX_PENDING),
                by_idempotency: HashMap::with_capacity(MAX_PENDING),
                workspace_transfers: HashMap::with_capacity(MAX_PENDING),
                session_ids,
                challenge_ids: HashMap::new(),
                next_challenge_id: 1,
                next_session_id,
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
            ResultDto::SessionOpened { value } => {
                let mut shared = self.shared.borrow_mut();
                let local_id = allocate_session_id(&mut shared)?;
                let session = application_mapping::session_dto(&value, local_id)
                    .map_err(|_| WireAdapterError::InvalidControlMessage)?;
                if shared.session_ids.contains_key(&value.id) {
                    return Err(WireAdapterError::InvalidControlMessage);
                }
                shared
                    .session_ids
                    .insert(value.id, (local_id, value.generation.0));
                Ok(Ok(AppResult::SessionOpened(session)))
            }
            ResultDto::SessionAttached { value } => {
                let mut shared = self.shared.borrow_mut();
                let (local_id, previous_generation) = shared
                    .session_ids
                    .get(&value.id)
                    .copied()
                    .ok_or(WireAdapterError::StaleConnection)?;
                if pending.session_id.as_ref() != Some(&value.id)
                    || pending.session_generation != Some(previous_generation)
                {
                    return Err(WireAdapterError::InvalidControlMessage);
                }
                let session = application_mapping::session_dto(&value, local_id)
                    .map_err(|_| WireAdapterError::InvalidControlMessage)?;
                if previous_generation != value.generation.0 {
                    shared
                        .challenge_ids
                        .retain(|_, (_, wire_session, generation)| {
                            wire_session != &value.id || *generation == value.generation.0
                        });
                }
                shared
                    .session_ids
                    .insert(value.id, (local_id, value.generation.0));
                Ok(Ok(AppResult::SessionAttached(session)))
            }
            ResultDto::SessionClosed {} => {
                if let (Some(wire_id), Some(generation)) =
                    (pending.session_id, pending.session_generation)
                {
                    let mut shared = self.shared.borrow_mut();
                    if shared
                        .session_ids
                        .get(&wire_id)
                        .is_some_and(|(_, current)| *current == generation)
                    {
                        shared.session_ids.remove(&wire_id);
                        shared
                            .challenge_ids
                            .retain(|_, (_, session, active_generation)| {
                                session != &wire_id || *active_generation != generation
                            });
                    }
                }
                Ok(Ok(AppResult::SessionClosed))
            }
            ResultDto::SessionDetached {} => Ok(Ok(AppResult::SessionDetached)),
            ResultDto::SessionInputAccepted { sequence } => {
                Ok(Ok(AppResult::SessionInputAccepted {
                    sequence: sequence.0,
                }))
            }
            ResultDto::SessionResized { cols, rows } => {
                Ok(Ok(AppResult::SessionResized { cols, rows }))
            }
            ResultDto::ViewportSet {} => Ok(Ok(AppResult::ViewportSet)),
            ResultDto::ChallengeResponded {} => {
                let wire_id = pending
                    .challenge_id
                    .ok_or(WireAdapterError::InvalidControlMessage)?;
                let mut shared = self.shared.borrow_mut();
                let Some((_, session_id, generation)) = shared.challenge_ids.get(&wire_id) else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if pending.session_id.as_ref() != Some(session_id)
                    || pending.session_generation != Some(*generation)
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                shared.challenge_ids.remove(&wire_id);
                Ok(Ok(AppResult::ChallengeResponded))
            }
            // Sessions, secrets, import/export, and terminal data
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
                || (envelope.lease_generation.0 > shared.lease_generation
                    && !matches!(
                        &envelope.notification,
                        NotificationDto::ControlChanged { .. }
                    ))
            {
                return Err(WireAdapterError::StaleConnection);
            }
        }
        let mut shared = self.shared.borrow_mut();
        match envelope.notification {
            NotificationDto::SessionChanged {
                session_id,
                session_generation,
                status,
            } => {
                let (id, generation) = session_binding(&shared.session_ids, &session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                if generation != session_generation.0 {
                    return Err(WireAdapterError::StaleConnection);
                }
                let status = application_mapping::session_status(status);
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::SessionChanged {
                        session_id: id,
                        session_generation: generation,
                        status,
                    });
                if matches!(
                    status,
                    cm_core::ApplicationSessionStatus::Disconnected
                        | cm_core::ApplicationSessionStatus::Exited(_)
                        | cm_core::ApplicationSessionStatus::Failed(_)
                ) {
                    shared.session_ids.remove(&session_id);
                    shared
                        .challenge_ids
                        .retain(|_, (_, wire_session, _)| wire_session != &session_id);
                }
            }
            NotificationDto::SessionFailed {
                session_id,
                session_generation,
                reason,
            } => {
                let (id, generation) = session_binding(&shared.session_ids, &session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                if generation != session_generation.0 {
                    return Err(WireAdapterError::StaleConnection);
                }
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::SessionFailed {
                        session_id: id,
                        session_generation: generation,
                        reason: application_mapping::session_failure(reason),
                    });
                shared.session_ids.remove(&session_id);
                shared
                    .challenge_ids
                    .retain(|_, (_, wire_session, _)| wire_session != &session_id);
            }
            NotificationDto::ChallengeIssued { challenge } => {
                let (session_id, generation) =
                    session_binding(&shared.session_ids, &challenge.session_id)
                        .ok_or(WireAdapterError::StaleConnection)?;
                if generation != challenge.session_generation.0 {
                    return Err(WireAdapterError::StaleConnection);
                }
                let generation_already_active =
                    shared
                        .challenge_ids
                        .values()
                        .any(|(_, session, active_generation)| {
                            session == &challenge.session_id
                                && *active_generation == challenge.session_generation.0
                        });
                if shared.challenge_ids.contains_key(&challenge.challenge_id)
                    || shared.challenge_ids.len() >= MAX_ACTIVE_CHALLENGES
                    || generation_already_active
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let challenge_id = ChallengeId(shared.next_challenge_id);
                shared.next_challenge_id = shared
                    .next_challenge_id
                    .checked_add(1)
                    .ok_or(WireAdapterError::MailboxFailure)?;
                shared.challenge_ids.insert(
                    challenge.challenge_id,
                    (challenge_id, challenge.session_id, generation),
                );
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ChallengeIssued {
                        challenge: cm_core::application::ChallengeDto {
                            challenge_id,
                            session_id,
                            session_generation: generation,
                            remaining_ms: challenge.remaining_ms,
                            kind: application_mapping::challenge_kind(challenge.kind),
                        },
                    });
            }
            NotificationDto::ChallengeCancelled {
                session_id,
                session_generation,
                challenge_id,
            } => {
                let (local_session, generation) = session_binding(&shared.session_ids, &session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                let Some((local_challenge, bound_session, bound_generation)) =
                    shared.challenge_ids.get(&challenge_id).cloned()
                else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if generation != session_generation.0
                    || bound_session != session_id
                    || bound_generation != generation
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                shared.challenge_ids.remove(&challenge_id);
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ChallengeCancelled {
                        session_id: local_session,
                        session_generation: generation,
                        challenge_id: local_challenge,
                    });
            }
            NotificationDto::ControlChanged { control } => {
                let control = application_mapping::control(control);
                shared.control = control;
                if envelope.lease_generation.0 > shared.lease_generation {
                    shared.lease_generation = envelope.lease_generation.0;
                    shared.challenge_ids.clear();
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
            // Surface and clipboard records have no browser-owned consumer yet.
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
        let (epoch, lease, revision, original_idempotency, session_ids, challenge_ids, control) = {
            let shared = self.shared.borrow();
            (
                shared.gateway_epoch.clone(),
                shared.lease_generation,
                shared.workspace_revision,
                shared.by_idempotency.clone(),
                shared.session_ids.clone(),
                shared.challenge_ids.clone(),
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
            challenge_id: mapped_challenge_id,
        } = match wire_command(command, &original_idempotency, &session_ids, &challenge_ids) {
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
                kind: if matches!(&envelope.command, CommandDto::ListWorkspace {}) {
                    PendingKind::Workspace
                } else {
                    PendingKind::Simple
                },
                outcome_for,
                session_id: envelope.session_id.0.clone(),
                session_generation: envelope.session_generation.0.map(|generation| generation.0),
                challenge_id: mapped_challenge_id,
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
    challenge_ids: &HashMap<CanonicalUuid, (ChallengeId, CanonicalUuid, u64)>,
) -> Result<MappedCommand, AppError> {
    let mut session_id = None;
    let mut session_generation = None;
    let mut map_session = |local: SessionId, generation: u64| -> Result<(), AppError> {
        let (wire, registered_generation) = session_ids
            .iter()
            .find_map(|(wire, (id, generation))| {
                (*id == local).then_some((wire.clone(), *generation))
            })
            .ok_or(AppError::StaleSession)?;
        if registered_generation != generation {
            return Err(AppError::StaleSession);
        }
        session_id = Some(wire);
        session_generation = Some(generation);
        Ok(())
    };
    match command {
        AppCommand::ListWorkspace => Ok(MappedCommand {
            command: CommandDto::ListWorkspace {},
            expected_revision: None,
            session_id: None,
            session_generation: None,
            outcome_for: None,
            challenge_id: None,
        }),
        AppCommand::RequestControl => Ok(MappedCommand {
            command: CommandDto::RequestControl {},
            expected_revision: None,
            session_id: None,
            session_generation: None,
            outcome_for: None,
            challenge_id: None,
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
                challenge_id: None,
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
            challenge_id: None,
        }),
        AppCommand::OpenSession { target, size } => {
            use cm_core::SessionTarget as T;
            let target = match target {
                T::Saved(id) => cm_web_protocol::SessionTargetDto::Saved {
                    connection_id: DecimalI64(id.get()),
                },
                T::QuickConnect(connection) => cm_web_protocol::SessionTargetDto::QuickConnect {
                    connection: application_mapping::to_connection_dto(connection)
                        .map_err(|_| AppError::ResourceLimit)?,
                },
                T::GatewayTerminal => cm_web_protocol::SessionTargetDto::GatewayTerminal {},
            };
            Ok(MappedCommand {
                command: CommandDto::OpenSession {
                    target,
                    size: cm_web_protocol::TerminalSizeDto {
                        cols: size.cols,
                        rows: size.rows,
                    },
                },
                expected_revision: None,
                session_id: None,
                session_generation: None,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::CloseSession {
            session_id: local,
            session_generation: generation,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::CloseSession {},
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::DetachSession {
            session_id: local,
            session_generation: generation,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::DetachSession {},
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::AttachSession {
            session_id: local,
            session_generation: generation,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::AttachSession {},
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::ResizeSession {
            session_id: local,
            session_generation: generation,
            cols,
            rows,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::ResizeSession { cols, rows },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::SetViewport {
            session_id: local,
            session_generation: generation,
            offset,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::SetViewport { offset },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
        AppCommand::RespondChallenge {
            session_id: local,
            session_generation: generation,
            challenge_id: local_challenge,
            response,
        } => {
            map_session(local, generation)?;
            let (wire_challenge, bound_session, bound_generation) = challenge_ids
                .iter()
                .find_map(|(wire, (id, session, generation))| {
                    (*id == local_challenge).then_some((wire.clone(), session.clone(), *generation))
                })
                .ok_or(AppError::StaleSession)?;
            if Some(&bound_session) != session_id.as_ref() || bound_generation != generation {
                return Err(AppError::StaleSession);
            }
            use cm_core::ChallengeResponse as R;
            let response = match response {
                R::AcceptSshHostKey => cm_web_protocol::ChallengeResponseDto::AcceptSshHostKey {},
                R::RejectSshHostKey => cm_web_protocol::ChallengeResponseDto::RejectSshHostKey {},
                R::AcceptRdpCertificate => {
                    cm_web_protocol::ChallengeResponseDto::AcceptRdpCertificate {}
                }
                R::RejectRdpCertificate => {
                    cm_web_protocol::ChallengeResponseDto::RejectRdpCertificate {}
                }
                R::Cancel => cm_web_protocol::ChallengeResponseDto::Cancel {},
                R::Password(_) | R::PrivateKey { .. } | R::KeyboardInteractive(_) => {
                    return Err(AppError::CapabilityUnavailable {
                        capability: Capability::SecretStore,
                    });
                }
            };
            Ok(MappedCommand {
                command: CommandDto::RespondChallenge {
                    challenge_id: wire_challenge.clone(),
                    response,
                },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: Some(wire_challenge),
            })
        }
        AppCommand::Bootstrap => Err(AppError::ServiceStopping),
        AppCommand::ImportPreview { .. } => Err(AppError::CapabilityUnavailable {
            capability: Capability::Import,
        }),
        AppCommand::ExportSecretFree => Err(AppError::CapabilityUnavailable {
            capability: Capability::Export,
        }),
        AppCommand::SearchTerminal { .. } => Err(AppError::CapabilityUnavailable {
            capability: Capability::Search,
        }),
        AppCommand::ClipboardPasteText { .. } => Err(AppError::CapabilityUnavailable {
            capability: Capability::TextClipboard,
        }),
        // Input bytes and rendered surfaces still require the browser terminal
        // codec and transfer consumer; WIRE DTO presence alone is insufficient.
        AppCommand::SessionInput {
            session_id: local,
            session_generation: generation,
            input,
        } => {
            map_session(local, generation)?;
            let input = match input {
                cm_core::SessionInput::Key(event) => {
                    use cm_core::Key as K;
                    let key = match event.key {
                        K::Char(value) => cm_web_protocol::KeyDto::Char { value },
                        K::Enter => cm_web_protocol::KeyDto::Enter {},
                        K::Tab => cm_web_protocol::KeyDto::Tab {},
                        K::Backspace => cm_web_protocol::KeyDto::Backspace {},
                        K::Escape => cm_web_protocol::KeyDto::Escape {},
                        K::Up => cm_web_protocol::KeyDto::Up {},
                        K::Down => cm_web_protocol::KeyDto::Down {},
                        K::Left => cm_web_protocol::KeyDto::Left {},
                        K::Right => cm_web_protocol::KeyDto::Right {},
                        K::Home => cm_web_protocol::KeyDto::Home {},
                        K::End => cm_web_protocol::KeyDto::End {},
                        K::PageUp => cm_web_protocol::KeyDto::PageUp {},
                        K::PageDown => cm_web_protocol::KeyDto::PageDown {},
                        K::Insert => cm_web_protocol::KeyDto::Insert {},
                        K::Delete => cm_web_protocol::KeyDto::Delete {},
                        K::F(value) if (1..=24).contains(&value) => {
                            cm_web_protocol::KeyDto::F { value }
                        }
                        K::F(_) => {
                            return Err(AppError::Validation {
                                field: AppField::Input,
                            });
                        }
                    };
                    cm_web_protocol::SessionInputDto::Key {
                        event: cm_web_protocol::KeyEventDto {
                            key,
                            mods: cm_web_protocol::KeyModifiersDto {
                                ctrl: event.mods.ctrl,
                                alt: event.mods.alt,
                                shift: event.mods.shift,
                                sup: event.mods.sup,
                            },
                        },
                    }
                }
                cm_core::SessionInput::Mouse(event) => {
                    use cm_core::{MouseAction as A, MouseButton as B};
                    let button = match event.button {
                        B::Left => cm_web_protocol::MouseButtonDto::Left,
                        B::Middle => cm_web_protocol::MouseButtonDto::Middle,
                        B::Right => cm_web_protocol::MouseButtonDto::Right,
                        B::ScrollUp => cm_web_protocol::MouseButtonDto::ScrollUp,
                        B::ScrollDown => cm_web_protocol::MouseButtonDto::ScrollDown,
                    };
                    let action = match event.action {
                        A::Press => cm_web_protocol::MouseActionDto::Press,
                        A::Release => cm_web_protocol::MouseActionDto::Release,
                        A::Move => cm_web_protocol::MouseActionDto::Move,
                    };
                    cm_web_protocol::SessionInputDto::Mouse {
                        event: cm_web_protocol::MouseEventDto {
                            button,
                            action,
                            row: event.row,
                            col: event.col,
                            mods: cm_web_protocol::KeyModifiersDto {
                                ctrl: event.mods.ctrl,
                                alt: event.mods.alt,
                                shift: event.mods.shift,
                                sup: event.mods.sup,
                            },
                        },
                    }
                }
                cm_core::SessionInput::Scroll(offset) => {
                    cm_web_protocol::SessionInputDto::Scroll { offset }
                }
                cm_core::SessionInput::Paste(_) => {
                    return Err(AppError::CapabilityUnavailable {
                        capability: Capability::GatewayTerminal,
                    });
                }
                cm_core::SessionInput::Rdp(_) => {
                    return Err(AppError::CapabilityUnavailable {
                        capability: Capability::Rdp,
                    });
                }
                cm_core::SessionInput::RdpClipboard(_) => {
                    return Err(AppError::CapabilityUnavailable {
                        capability: Capability::TextClipboard,
                    });
                }
            };
            Ok(MappedCommand {
                command: CommandDto::SessionInput { input },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
            })
        }
    }
}

fn session_binding(
    sessions: &HashMap<CanonicalUuid, (SessionId, u64)>,
    wire_id: &CanonicalUuid,
) -> Option<(SessionId, u64)> {
    sessions.get(wire_id).copied()
}

fn allocate_session_id(shared: &mut Shared) -> Result<SessionId, WireAdapterError> {
    let id = shared.next_session_id;
    shared.next_session_id = id.checked_add(1).ok_or(WireAdapterError::MailboxFailure)?;
    Ok(SessionId(id))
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
    use std::{cell::RefCell, collections::HashMap, rc::Rc};

    use cm_core::application::{
        AppCommand, AppError, AppEvent, AppNotification, AppResult, ApplicationMailbox, RequestId,
        WorkspaceRevision,
    };
    use cm_web_protocol::{
        CanonicalUuid, ChallengeDto as WireChallenge, ChallengeKindDto as WireChallengeKind,
        ChallengeResponseDto, CommandDto, CredentialRefDto, DecimalI64, DecimalU64,
        ErrorDetailsDto, ErrorDto, NotificationDto, NotificationEnvelope, RequiredNullable,
        ResultDto, RetryHint, SecretOwnerDto, SecretPurposeDto, TransferEndpoint, TransferRegistry,
        TransferSocketContext, WireErrorCode,
    };

    use super::{
        BrowserApplication, BrowserTransport, MAX_PENDING, PendingKind, PendingRequest,
        PendingWorkspace, WireAdapterError, map_error, secret_ref_id, wire_command,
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

    #[test]
    fn session_commands_require_registered_wire_identity_and_matching_generation() {
        let wire = idempotency_id();
        let local = cm_core::SessionId(7);
        let sessions = HashMap::from([(wire.clone(), (local, 4))]);
        let mapped = wire_command(
            AppCommand::ResizeSession {
                session_id: local,
                session_generation: 4,
                cols: 100,
                rows: 40,
            },
            &HashMap::new(),
            &sessions,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(
            mapped.command,
            CommandDto::ResizeSession {
                cols: 100,
                rows: 40
            }
        );
        assert_eq!(mapped.session_id, Some(wire.clone()));
        assert_eq!(mapped.session_generation, Some(4));
        assert!(matches!(
            wire_command(
                AppCommand::CloseSession {
                    session_id: local,
                    session_generation: 3
                },
                &HashMap::new(),
                &sessions,
                &HashMap::new(),
            ),
            Err(AppError::StaleSession)
        ));
        assert!(matches!(
            wire_command(
                AppCommand::CloseSession {
                    session_id: cm_core::SessionId(8),
                    session_generation: 4
                },
                &HashMap::new(),
                &sessions,
                &HashMap::new(),
            ),
            Err(AppError::StaleSession)
        ));
    }

    #[test]
    fn session_input_maps_keys_mouse_transitions_and_scroll_without_client_sequence() {
        use cm_core::{
            Key, KeyEvent, KeyModifiers, MouseAction, MouseButton, MouseEvent, SessionInput,
        };
        use cm_web_protocol::{
            KeyDto, KeyEventDto, KeyModifiersDto, MouseActionDto, MouseButtonDto, MouseEventDto,
            SessionInputDto,
        };

        let wire = idempotency_id();
        let local = cm_core::SessionId(7);
        let sessions = HashMap::from([(wire.clone(), (local, 4))]);
        let mods = KeyModifiers {
            ctrl: true,
            alt: true,
            shift: false,
            sup: true,
        };
        let modifiers = KeyModifiersDto {
            ctrl: true,
            alt: true,
            shift: false,
            sup: true,
        };
        let map = |input| {
            wire_command(
                AppCommand::SessionInput {
                    session_id: local,
                    session_generation: 4,
                    input,
                },
                &HashMap::new(),
                &sessions,
                &HashMap::new(),
            )
            .unwrap()
        };

        let character = map(SessionInput::Key(KeyEvent {
            key: Key::Char('λ'),
            mods,
        }));
        assert_eq!(
            character.command,
            CommandDto::SessionInput {
                input: SessionInputDto::Key {
                    event: KeyEventDto {
                        key: KeyDto::Char { value: 'λ' },
                        mods: modifiers,
                    },
                },
            }
        );
        assert_eq!(character.session_id, Some(wire.clone()));
        assert_eq!(character.session_generation, Some(4));
        assert_eq!(character.outcome_for, None);
        let command_json = serde_json::to_value(&character.command).unwrap();
        assert!(command_json.get("sequence").is_none());
        assert!(command_json["input"].get("sequence").is_none());

        let function_key = map(SessionInput::Key(KeyEvent {
            key: Key::F(24),
            mods: KeyModifiers::default(),
        }));
        assert_eq!(
            function_key.command,
            CommandDto::SessionInput {
                input: SessionInputDto::Key {
                    event: KeyEventDto {
                        key: KeyDto::F { value: 24 },
                        mods: KeyModifiersDto {
                            ctrl: false,
                            alt: false,
                            shift: false,
                            sup: false,
                        },
                    },
                },
            }
        );
        let non_text = map(SessionInput::Key(KeyEvent {
            key: Key::PageDown,
            mods: KeyModifiers::default(),
        }));
        assert!(matches!(
            non_text.command,
            CommandDto::SessionInput {
                input: SessionInputDto::Key {
                    event: KeyEventDto {
                        key: KeyDto::PageDown {},
                        ..
                    }
                }
            }
        ));

        for (button, action, wire_button, wire_action) in [
            (
                MouseButton::Left,
                MouseAction::Press,
                MouseButtonDto::Left,
                MouseActionDto::Press,
            ),
            (
                MouseButton::Middle,
                MouseAction::Release,
                MouseButtonDto::Middle,
                MouseActionDto::Release,
            ),
            (
                MouseButton::ScrollDown,
                MouseAction::Move,
                MouseButtonDto::ScrollDown,
                MouseActionDto::Move,
            ),
        ] {
            let mapped = map(SessionInput::Mouse(MouseEvent {
                button,
                action,
                row: 17,
                col: 23,
                mods,
            }));
            assert_eq!(
                mapped.command,
                CommandDto::SessionInput {
                    input: SessionInputDto::Mouse {
                        event: MouseEventDto {
                            button: wire_button,
                            action: wire_action,
                            row: 17,
                            col: 23,
                            mods: modifiers,
                        },
                    },
                }
            );
        }

        assert_eq!(
            map(SessionInput::Scroll(321)).command,
            CommandDto::SessionInput {
                input: SessionInputDto::Scroll { offset: 321 },
            }
        );
    }

    #[test]
    fn session_input_rejects_unknown_and_stale_sessions_and_unavailable_consumers() {
        use cm_core::{Key, KeyEvent, KeyModifiers, SessionInput};

        let wire = idempotency_id();
        let local = cm_core::SessionId(7);
        let sessions = HashMap::from([(wire, (local, 4))]);
        let input = SessionInput::Key(KeyEvent {
            key: Key::Enter,
            mods: KeyModifiers::default(),
        });
        let map = |session_id, session_generation, input| {
            wire_command(
                AppCommand::SessionInput {
                    session_id,
                    session_generation,
                    input,
                },
                &HashMap::new(),
                &sessions,
                &HashMap::new(),
            )
        };
        assert!(matches!(
            map(cm_core::SessionId(8), 4, input.clone()),
            Err(AppError::StaleSession)
        ));
        assert!(matches!(
            map(local, 3, input.clone()),
            Err(AppError::StaleSession)
        ));
        assert!(matches!(
            map(local, 4, SessionInput::Paste(b"paste".to_vec())),
            Err(AppError::CapabilityUnavailable {
                capability: cm_core::application::Capability::GatewayTerminal,
            })
        ));
        assert!(matches!(
            map(local, 4, SessionInput::Rdp(Vec::new())),
            Err(AppError::CapabilityUnavailable {
                capability: cm_core::application::Capability::Rdp,
            })
        ));
        assert!(matches!(
            map(
                local,
                4,
                SessionInput::RdpClipboard(cm_core::RdpClipboardCommand::SetActive(true))
            ),
            Err(AppError::CapabilityUnavailable {
                capability: cm_core::application::Capability::TextClipboard,
            })
        ));
        assert!(matches!(
            map(
                local,
                4,
                SessionInput::Key(KeyEvent {
                    key: Key::F(25),
                    mods: KeyModifiers::default(),
                })
            ),
            Err(AppError::Validation {
                field: cm_core::application::AppField::Input,
            })
        ));
    }

    #[test]
    fn challenge_response_uses_bound_session_and_wire_challenge_identity() {
        let wire_session = idempotency_id();
        let wire_challenge: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        let local_session = cm_core::SessionId(7);
        let local_challenge = cm_core::ChallengeId(11);
        let sessions = HashMap::from([(wire_session.clone(), (local_session, 4))]);
        let challenges = HashMap::from([(
            wire_challenge.clone(),
            (local_challenge, wire_session.clone(), 4),
        )]);
        let mapped = wire_command(
            AppCommand::RespondChallenge {
                session_id: local_session,
                session_generation: 4,
                challenge_id: local_challenge,
                response: cm_core::ChallengeResponse::AcceptSshHostKey,
            },
            &HashMap::new(),
            &sessions,
            &challenges,
        )
        .unwrap();
        assert_eq!(mapped.session_id, Some(wire_session));
        assert_eq!(mapped.session_generation, Some(4));
        assert!(matches!(mapped.command, CommandDto::RespondChallenge {
            challenge_id, response: ChallengeResponseDto::AcceptSshHostKey {},
        } if challenge_id == wire_challenge));
        assert!(matches!(
            wire_command(
                AppCommand::RespondChallenge {
                    session_id: local_session,
                    session_generation: 5,
                    challenge_id: local_challenge,
                    response: cm_core::ChallengeResponse::Cancel,
                },
                &HashMap::new(),
                &sessions,
                &challenges,
            ),
            Err(AppError::StaleSession)
        ));
    }

    struct TestTransport;

    impl BrowserTransport for TestTransport {
        fn ready(&self) -> bool {
            true
        }
        fn send_text(&self, _: &[u8]) -> bool {
            true
        }
        fn send_binary(&self, _: &[u8]) -> bool {
            true
        }
        fn random_uuid(&self) -> Option<CanonicalUuid> {
            Some(idempotency_id())
        }
        fn now_ms(&self) -> u64 {
            0
        }
    }

    fn test_application(
        session_wire: CanonicalUuid,
        epoch: CanonicalUuid,
    ) -> Rc<BrowserApplication> {
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: 3,
            })
            .unwrap();
        let sessions = HashMap::from([(session_wire, (cm_core::SessionId(7), 4))]);
        BrowserApplication::new(
            cm_core::application::BootstrapDto {
                workspace_revision: WorkspaceRevision(0),
                control: cm_core::application::ApplicationControl::Available,
                capabilities: Vec::new(),
                workspace: cm_core::application::WorkspaceDto {
                    revision: WorkspaceRevision(0),
                    connections: Vec::new(),
                    groups: Vec::new(),
                    credentials: Vec::new(),
                    credential_folders: Vec::new(),
                },
                preferences: cm_core::application::GatewayPreferences {
                    theme: cm_core::ThemeMode::System,
                    accent_color: cm_core::AccentColor::System,
                    density: cm_core::Density::Cosy,
                    terminal_theme: cm_core::TerminalTheme::Dark,
                    bundled_font: cm_core::application::BundledFont::JetBrainsMonoNerdFontMono,
                    font_size: 12,
                    scrollback_limit: 1000,
                    always_show_scrollbar: false,
                    plain_copy_paste_shortcuts: false,
                    copy_on_select: false,
                    confirm_close_active_tab: true,
                },
                sessions: Vec::new(),
                limits: cm_core::application::EffectiveLimits {
                    max_sessions: 8,
                    max_rdp_sessions: 8,
                    max_rdp_width: 4096,
                    max_rdp_height: 4096,
                    max_rdp_aggregate_pixels: 1,
                    max_terminal_cols: 512,
                    max_terminal_rows: 256,
                    max_terminal_history_bytes: 1,
                    max_import_bytes: 1,
                    max_clipboard_bytes: 1,
                    max_secret_bytes: 1,
                },
            },
            sessions,
            epoch,
            3,
            Rc::new(TestTransport),
            Rc::new(RefCell::new(transfers)),
            socket,
        )
    }

    #[test]
    fn session_input_result_preserves_the_native_admission_sequence() {
        let wire_session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let app = test_application(wire_session.clone(), epoch);
        let pending = PendingRequest {
            local_id: request_id(),
            kind: PendingKind::Simple,
            outcome_for: None,
            session_id: Some(wire_session),
            session_generation: Some(4),
            challenge_id: None,
        };
        assert_eq!(
            app.map_result(
                idempotency_id(),
                pending,
                ResultDto::SessionInputAccepted {
                    sequence: DecimalU64(42),
                },
            )
            .unwrap(),
            Ok(AppResult::SessionInputAccepted { sequence: 42 })
        );
    }

    #[test]
    fn challenge_notifications_bind_one_active_challenge_to_a_live_generation() {
        let session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let app = test_application(session.clone(), epoch.clone());
        let issue = |challenge_id: CanonicalUuid, generation: u64| NotificationEnvelope {
            gateway_epoch: epoch.clone(),
            lease_generation: DecimalU64(3),
            notification: NotificationDto::ChallengeIssued {
                challenge: WireChallenge {
                    challenge_id,
                    session_id: session.clone(),
                    session_generation: DecimalU64(generation),
                    remaining_ms: 10_000,
                    kind: WireChallengeKind::Password {},
                },
            },
        };
        let first: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        assert_eq!(app.receive_notification(issue(first.clone(), 4)), Ok(()));
        assert!(
            matches!(app.shared.borrow_mut().mailbox.try_recv(), Some(AppEvent::Notification(
            AppNotification::ChallengeIssued { challenge }
        )) if challenge.session_id == cm_core::SessionId(7) && challenge.session_generation == 4)
        );
        assert_eq!(
            app.receive_notification(issue(idempotency_id(), 4)),
            Err(WireAdapterError::StaleConnection)
        );
        assert_eq!(
            app.receive_notification(issue(idempotency_id(), 3)),
            Err(WireAdapterError::StaleConnection)
        );

        let invalid_cancel = NotificationEnvelope {
            gateway_epoch: epoch.clone(),
            lease_generation: DecimalU64(3),
            notification: NotificationDto::ChallengeCancelled {
                session_id: session.clone(),
                session_generation: DecimalU64(3),
                challenge_id: first.clone(),
            },
        };
        assert_eq!(
            app.receive_notification(invalid_cancel),
            Err(WireAdapterError::StaleConnection)
        );
        assert!(app.shared.borrow().challenge_ids.contains_key(&first));

        let cancel = NotificationEnvelope {
            gateway_epoch: epoch.clone(),
            lease_generation: DecimalU64(3),
            notification: NotificationDto::ChallengeCancelled {
                session_id: session.clone(),
                session_generation: DecimalU64(4),
                challenge_id: first.clone(),
            },
        };
        assert_eq!(app.receive_notification(cancel), Ok(()));
        assert!(!app.shared.borrow().challenge_ids.contains_key(&first));
        assert_eq!(app.receive_notification(issue(idempotency_id(), 4)), Ok(()));
    }
}
