//! Browser-owned C1 `Application` adapter.
//!
//! This adapter stays on the browser event-loop thread. Its `ApplicationMailbox`
//! is the only C1 queue; WebSocket callbacks only parse, validate, and enqueue
//! bounded mailbox events. The shared UI root owns the sole 16 ms poll.

use std::{cell::RefCell, collections::HashMap, rc::Rc, sync::Arc};

use cm_core::GridSnapshot;
use cm_core::application::{
    AppCommand, AppError, AppEvent, AppField, AppNotification, AppResult, Application,
    ApplicationControl, ApplicationFailureKind, ApplicationMailbox, Capability, ChallengeId,
    MutationOutcome, MutationResult, RequestId, SessionId, SubmitError, WorkspaceMutation,
    WorkspaceRevision,
};
use cm_core::{StagingCredit, StagingReservation, StreamStagingBudget};
use cm_web_protocol::{
    AppFieldDto, ApplicationFailureKindDto, CanonicalUuid, CommandDto, CommandEnvelope,
    CredentialDto, CredentialFolderDto, CredentialRefDto, CredentialSecretIntentDto, DecimalI64,
    DecimalU64, ErrorDetailsDto, GroupDto, InlineSecretIntentDto, MutationOutcomeDto,
    MutationResultDto, NotificationDto, NotificationEnvelope, ReplyEnvelope, RequiredNullable,
    ResultDto, SecretChangeDto, TransferConsumer, TransferDirection, TransferKindDto,
    TransferPermit, TransferRegistry, TransferSessionBinding, TransferSocketId,
    WorkspaceMutationDto, parse_notification, parse_reply, parse_strict, serialize_control,
};

use crate::application_mapping;

const MAX_PENDING: usize = 64;
// Mirrors cm-session's eight active challenge routers. Each router permits one
// active challenge per exact session generation; its separate 17-entry
// generation history is not retained by this browser active-state map.
const MAX_ACTIVE_CHALLENGES: usize = 8;
const PENDING_TERMINAL_OWNER_BYTES: usize = std::mem::size_of::<PendingTerminalSurface>();
pub(crate) const PRESENTED_TERMINAL_OWNER_BYTES: usize =
    std::mem::size_of::<PresentedTerminalSurface>();

/// Minimal synchronous transport surface. Browser methods are invoked on the
/// JS event-loop thread; test transports can capture exact JSON bytes.
pub(crate) trait BrowserTransport {
    fn ready(&self) -> bool;
    fn send_text(&self, bytes: &[u8]) -> bool;
    fn send_binary(&self, bytes: &[u8]) -> bool;
    fn random_uuid(&self) -> Option<CanonicalUuid>;
    fn now_ms(&self) -> u64;
    fn close(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Workspace,
    RequestControl,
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
    lease_generation: u64,
}

#[derive(Debug, Clone)]
struct PendingWorkspace {
    local_id: RequestId,
    wire_id: CanonicalUuid,
    expected_revision: WorkspaceRevision,
}

#[derive(Debug)]
struct PendingTerminalSurface {
    local_session_id: SessionId,
    wire_session_id: CanonicalUuid,
    generation: u64,
    surface_sequence: u64,
    snapshot: Option<Arc<GridSnapshot>>,
    raw_reservation: Option<StagingReservation>,
    raw_credit: Option<StagingCredit>,
    decoded_credit: Option<StagingCredit>,
}

struct PresentedTerminalSurface {
    local_session_id: SessionId,
    generation: u64,
    snapshot: Arc<GridSnapshot>,
    _decoded_credit: StagingCredit,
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
    terminal_surfaces: HashMap<CanonicalUuid, PendingTerminalSurface>,
    presented_terminal_surfaces: HashMap<CanonicalUuid, PresentedTerminalSurface>,
    last_surface_sequence: HashMap<CanonicalUuid, (u64, u64)>,
    stream_budget: StreamStagingBudget,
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
    // Keep independently validated bootstrap, connection, transfer, and
    // shared-budget state explicit at this construction boundary.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        bootstrap: cm_core::application::BootstrapDto,
        session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        transport: Rc<dyn BrowserTransport>,
        transfers: Rc<RefCell<TransferRegistry>>,
        socket: TransferSocketId,
        stream_budget: StreamStagingBudget,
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
                terminal_surfaces: HashMap::new(),
                presented_terminal_surfaces: HashMap::new(),
                last_surface_sequence: HashMap::new(),
                stream_budget,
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

    pub(crate) fn terminal_surface_binding(
        &self,
        transfer_id: &CanonicalUuid,
    ) -> Result<TransferSessionBinding, WireAdapterError> {
        let shared = self.shared.borrow();
        let pending = shared
            .terminal_surfaces
            .get(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.snapshot.is_some()
            || shared
                .session_ids
                .get(&pending.wire_session_id)
                .is_none_or(|(_, generation)| *generation != pending.generation)
        {
            return Err(WireAdapterError::StaleConnection);
        }
        Ok(TransferSessionBinding {
            session_id: pending.wire_session_id.clone(),
            generation: pending.generation,
        })
    }

    /// Reserve the declared inbound byte extent before TransferRegistry makes
    /// its payload allocation. The reservation stays in the pending surface
    /// slot until the completed allocation's actual capacity is known.
    pub(crate) fn reserve_terminal_payload(
        &self,
        transfer_id: &CanonicalUuid,
        declared_bytes: usize,
    ) -> Result<(), WireAdapterError> {
        let mut shared = self.shared.borrow_mut();
        let budget = shared.stream_budget.clone();
        let pending = shared
            .terminal_surfaces
            .get_mut(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.raw_reservation.is_none() {
            let charge = declared_bytes
                .checked_add(PENDING_TERMINAL_OWNER_BYTES)
                .ok_or(WireAdapterError::InvalidTransfer)?;
            let reservation = budget
                .try_reserve(charge)
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            pending.raw_reservation = Some(reservation);
        }
        Ok(())
    }

    /// Reserve a conservative pre-decode upper bound before the CMTS decoder
    /// allocates cells/strings and the C1 mapper allocates its cell vector.
    pub(crate) fn reserve_terminal_decode(&self) -> Result<StagingReservation, WireAdapterError> {
        let max_cells = usize::from(cm_web_protocol::terminal::MAX_TERMINAL_ROWS)
            .checked_mul(usize::from(cm_web_protocol::terminal::MAX_TERMINAL_COLS))
            .and_then(|cells| cells.checked_mul(std::mem::size_of::<cm_core::Cell>()))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        let maximum = cm_web_protocol::terminal::MAX_TERMINAL_DECODED_OWNED_BYTES
            .checked_add(max_cells)
            .and_then(|bytes| bytes.checked_add(PRESENTED_TERMINAL_OWNER_BYTES))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        self.shared
            .borrow()
            .stream_budget
            .try_reserve(maximum)
            .map_err(|_| WireAdapterError::InvalidTransfer)
    }

    pub(crate) fn complete_terminal_surface(
        &self,
        transfer_id: &CanonicalUuid,
        snapshot: Arc<GridSnapshot>,
        raw_capacity: usize,
        decoded_credit: StagingCredit,
    ) -> Result<(), WireAdapterError> {
        let mut shared = self.shared.borrow_mut();
        let (local_session_id, generation) = {
            let pending = shared
                .terminal_surfaces
                .get(transfer_id)
                .ok_or(WireAdapterError::UnknownTransfer)?;
            if pending.snapshot.is_some()
                || shared
                    .session_ids
                    .get(&pending.wire_session_id)
                    .is_none_or(|(_, generation)| *generation != pending.generation)
            {
                return Err(WireAdapterError::StaleConnection);
            }
            (pending.local_session_id, pending.generation)
        };
        let pending = shared
            .terminal_surfaces
            .get_mut(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        let raw_reservation = pending
            .raw_reservation
            .as_mut()
            .ok_or(WireAdapterError::InvalidTransfer)?;
        raw_reservation
            .reconcile(
                raw_capacity
                    .checked_add(PENDING_TERMINAL_OWNER_BYTES)
                    .ok_or(WireAdapterError::InvalidTransfer)?,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let notification = AppNotification::TerminalSurface {
            session_id: local_session_id,
            session_generation: generation,
            surface: snapshot.clone(),
        };
        shared
            .mailbox
            .enqueue_notification(notification)
            .map_err(|_| WireAdapterError::MailboxFailure)?;
        shared
            .terminal_surfaces
            .get_mut(transfer_id)
            .expect("checked pending surface")
            .snapshot = Some(snapshot);
        let pending = shared
            .terminal_surfaces
            .get_mut(transfer_id)
            .expect("checked pending surface");
        pending.raw_credit = Some(
            pending
                .raw_reservation
                .take()
                .expect("raw reservation checked")
                .commit(),
        );
        pending.decoded_credit = Some(decoded_credit);
        Ok(())
    }

    pub(crate) fn cancel_terminal_surface(&self, transfer_id: &CanonicalUuid) {
        self.shared
            .borrow_mut()
            .terminal_surfaces
            .remove(transfer_id);
    }

    pub(crate) fn close_terminal_transfers(&self) {
        let _ = self
            .transfers
            .borrow_mut()
            .close_connection(self.socket, self.transport.now_ms());
        let mut shared = self.shared.borrow_mut();
        let presented = shared
            .presented_terminal_surfaces
            .values()
            .map(|surface| (surface.generation, Arc::as_ptr(&surface.snapshot) as usize))
            .collect::<Vec<_>>();
        shared.terminal_surfaces.retain(|_, pending| {
            let Some(snapshot) = pending.snapshot.as_ref() else {
                return false;
            };
            pending.raw_reservation.take();
            pending.raw_credit.take();
            let snapshot = Arc::as_ptr(snapshot) as usize;
            !presented.iter().any(|(surface_generation, surface)| {
                *surface_generation == pending.generation && *surface == snapshot
            })
        });
        shared.last_surface_sequence.clear();
    }

    pub(crate) fn retire_presented_terminal_surface(
        &self,
        session_id: SessionId,
        generation: u64,
        snapshot: Arc<GridSnapshot>,
    ) {
        let mut shared = self.shared.borrow_mut();
        let pending_transfer = shared
            .terminal_surfaces
            .iter()
            .find(|(_, pending)| {
                pending.local_session_id == session_id
                    && pending.generation == generation
                    && pending
                        .snapshot
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &snapshot))
            })
            .map(|(transfer_id, _)| transfer_id.clone());
        let presented_wire_session = shared
            .presented_terminal_surfaces
            .iter()
            .find(|(_, presented)| {
                presented.local_session_id == session_id
                    && presented.generation == generation
                    && Arc::ptr_eq(&presented.snapshot, &snapshot)
            })
            .map(|(wire_session, _)| wire_session.clone());
        drop(snapshot);
        if let Some(transfer_id) = pending_transfer {
            shared.terminal_surfaces.remove(&transfer_id);
        }
        if let Some(wire_session) = presented_wire_session {
            shared.presented_terminal_surfaces.remove(&wire_session);
        }
    }

    fn acknowledge_presented_terminal_surface(
        &self,
        local_session_id: SessionId,
        generation: u64,
        presented: &Arc<GridSnapshot>,
    ) -> Result<(), WireAdapterError> {
        let (transfer_id, wire_session_id, decoded_credit) = {
            let shared = self.shared.borrow();
            let Some((transfer_id, pending)) =
                shared.terminal_surfaces.iter().find(|(_, pending)| {
                    pending.local_session_id == local_session_id
                        && pending.generation == generation
                        && pending
                            .snapshot
                            .as_ref()
                            .is_some_and(|snapshot| Arc::ptr_eq(snapshot, presented))
                })
            else {
                return Ok(());
            };
            if shared
                .session_ids
                .get(&pending.wire_session_id)
                .is_none_or(|(_, current_generation)| *current_generation != generation)
                || shared.last_surface_sequence.get(&pending.wire_session_id)
                    != Some(&(generation, pending.surface_sequence))
            {
                return Err(WireAdapterError::StaleConnection);
            }
            (
                transfer_id.clone(),
                pending.wire_session_id.clone(),
                pending
                    .decoded_credit
                    .as_ref()
                    .ok_or(WireAdapterError::InvalidTransfer)?
                    .clone(),
            )
        };
        {
            let mut shared = self.shared.borrow_mut();
            shared.presented_terminal_surfaces.insert(
                wire_session_id.clone(),
                PresentedTerminalSurface {
                    local_session_id,
                    generation,
                    snapshot: presented.clone(),
                    _decoded_credit: decoded_credit,
                },
            );
        }
        let binding = TransferSessionBinding {
            session_id: wire_session_id.clone(),
            generation,
        };
        let now_ms = self.transport.now_ms();
        let (epoch, lease) = {
            let shared = self.shared.borrow();
            (shared.gateway_epoch.clone(), shared.lease_generation)
        };
        {
            let transfers = self.transfers.borrow();
            transfers
                .inspect_terminal_surface(
                    self.socket,
                    &transfer_id,
                    &epoch,
                    lease,
                    &binding,
                    now_ms,
                    |_, _| (),
                )
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
        }
        let mut transfers = self.transfers.borrow_mut();
        let prepare_now_ms = self.transport.now_ms();
        let ack = transfers
            .prepare_ack(self.socket, transfer_id.clone(), prepare_now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&ack))
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let sent_now_ms = self.transport.now_ms();
        transfers
            .outbound_record_sent(ack, sent_now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let completed = transfers
            .acknowledge_received(self.socket, transfer_id.clone(), sent_now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let validated = transfers
            .validate_completed(completed, Some(&binding))
            .map_err(|_| WireAdapterError::StaleConnection)?;
        if validated.transfer_id() != &transfer_id
            || validated.kind() != TransferKindDto::TerminalSnapshot
            || validated.consumer() != TransferConsumer::TerminalSurface
            || validated.request_id().is_some()
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        drop(validated);
        let mut shared = self.shared.borrow_mut();
        let _pending = shared
            .terminal_surfaces
            .remove(&transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        Ok(())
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

        let current_generation = self.shared.borrow().lease_generation;
        let generation_matches = match pending.kind {
            PendingKind::RequestControl => reply.lease_generation.0 >= pending.lease_generation,
            PendingKind::Workspace | PendingKind::Simple => {
                reply.lease_generation.0 == current_generation
            }
        };
        if !generation_matches {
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
        if (pending.kind == PendingKind::RequestControl)
            != matches!(&result, ResultDto::ControlTransferRequested {})
        {
            return Err(WireAdapterError::InvalidControlMessage);
        }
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
                    retire_terminal_surfaces(&mut shared, &value.id);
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
                        retire_terminal_surfaces(&mut shared, &wire_id);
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
                    retire_terminal_surfaces(&mut shared, &session_id);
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
                retire_terminal_surfaces(&mut shared, &session_id);
            }
            NotificationDto::TerminalSurface {
                session_id,
                session_generation,
                surface_sequence,
                transfer_id,
            } => {
                let (local_session_id, generation) =
                    session_binding(&shared.session_ids, &session_id)
                        .ok_or(WireAdapterError::StaleConnection)?;
                if generation != session_generation.0
                    || surface_sequence.0 == 0
                    || shared.terminal_surfaces.contains_key(&transfer_id)
                    || shared.terminal_surfaces.values().any(|pending| {
                        pending.wire_session_id == session_id && pending.generation == generation
                    })
                    || shared.last_surface_sequence.get(&session_id).is_some_and(
                        |(last_generation, last)| {
                            *last_generation == generation && surface_sequence.0 <= *last
                        },
                    )
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let permit = TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::TerminalSnapshot,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::TerminalSurface,
                    request_id: None,
                    lease_generation: shared.lease_generation,
                    session: Some(TransferSessionBinding {
                        session_id: session_id.clone(),
                        generation,
                    }),
                };
                self.transfers
                    .borrow_mut()
                    .register_permit(self.socket, permit, self.transport.now_ms())
                    .map_err(|_| WireAdapterError::InvalidTransfer)?;
                shared
                    .last_surface_sequence
                    .insert(session_id.clone(), (generation, surface_sequence.0));
                shared.terminal_surfaces.insert(
                    transfer_id,
                    PendingTerminalSurface {
                        local_session_id,
                        wire_session_id: session_id,
                        generation,
                        surface_sequence: surface_sequence.0,
                        snapshot: None,
                        raw_reservation: None,
                        raw_credit: None,
                        decoded_credit: None,
                    },
                );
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
                    let affected_sessions = shared
                        .terminal_surfaces
                        .values()
                        .map(|pending| pending.wire_session_id.clone())
                        .collect::<Vec<_>>();
                    for session_id in affected_sessions {
                        retire_terminal_surfaces(&mut shared, &session_id);
                    }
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
                } else if matches!(&envelope.command, CommandDto::RequestControl {}) {
                    PendingKind::RequestControl
                } else {
                    PendingKind::Simple
                },
                outcome_for,
                session_id: envelope.session_id.0.clone(),
                session_generation: envelope.session_generation.0.map(|generation| generation.0),
                challenge_id: mapped_challenge_id,
                lease_generation: lease,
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

impl cm_ui::TerminalPresentationObserver for BrowserApplication {
    fn presented(&self, session_id: SessionId, generation: u64, snapshot: &Arc<GridSnapshot>) {
        if self
            .acknowledge_presented_terminal_surface(session_id, generation, snapshot)
            .is_err()
        {
            self.transport.close();
            self.close_terminal_transfers();
        }
    }

    fn retired(&self, session_id: SessionId, generation: u64, snapshot: Arc<GridSnapshot>) {
        self.retire_presented_terminal_surface(session_id, generation, snapshot);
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

fn retire_terminal_surfaces(shared: &mut Shared, wire_session_id: &CanonicalUuid) {
    shared.terminal_surfaces.retain(|_, pending| {
        if &pending.wire_session_id != wire_session_id {
            return true;
        }
        pending.raw_reservation.take();
        pending.raw_credit.take();
        pending.snapshot.is_some()
    });
    shared.last_surface_sequence.remove(wire_session_id);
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
    use std::{cell::RefCell, collections::HashMap, rc::Rc, sync::Arc};

    use cm_core::StreamStagingBudget;
    use cm_core::application::{
        AppCommand, AppError, AppEvent, AppNotification, AppResult, Application,
        ApplicationMailbox, RequestId, WorkspaceRevision,
    };
    use cm_ui::TerminalPresentationObserver;
    use cm_web_protocol::{
        BinaryRecordHeader, BinaryRecordType, CanonicalUuid, ChallengeDto as WireChallenge,
        ChallengeKindDto as WireChallengeKind, ChallengeResponseDto, CommandDto, CommandEnvelope,
        CredentialRefDto, DecimalI64, DecimalU64, ErrorDetailsDto, ErrorDto, NotificationDto,
        NotificationEnvelope, ReplyEnvelope, RequiredNullable, ResultDto, RetryHint,
        SecretOwnerDto, SecretPurposeDto, TransferConsumer, TransferDirection, TransferEndpoint,
        TransferKindDto, TransferPermit, TransferProgress, TransferRegistry, TransferSocketContext,
        WireErrorCode, encode_binary_record_header, parse_binary_record,
    };

    use super::{
        BrowserApplication, BrowserTransport, MAX_PENDING, PENDING_TERMINAL_OWNER_BYTES,
        PRESENTED_TERMINAL_OWNER_BYTES, PendingKind, PendingRequest, PendingWorkspace,
        TransferSocketId, WireAdapterError, map_error, secret_ref_id, wire_command,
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

    #[derive(Default)]
    struct TestTransport {
        sent_binary: RefCell<Vec<Vec<u8>>>,
        sent_text: RefCell<Vec<Vec<u8>>>,
    }

    impl BrowserTransport for TestTransport {
        fn ready(&self) -> bool {
            true
        }
        fn send_text(&self, bytes: &[u8]) -> bool {
            self.sent_text.borrow_mut().push(bytes.to_vec());
            true
        }
        fn send_binary(&self, bytes: &[u8]) -> bool {
            self.sent_binary.borrow_mut().push(bytes.to_vec());
            true
        }
        fn random_uuid(&self) -> Option<CanonicalUuid> {
            Some(idempotency_id())
        }
        fn now_ms(&self) -> u64 {
            0
        }
    }

    struct TestApplication {
        app: Rc<BrowserApplication>,
        transport: Rc<TestTransport>,
        transfers: Rc<RefCell<TransferRegistry>>,
        socket: TransferSocketId,
        budget: StreamStagingBudget,
    }

    fn test_application(session_wire: CanonicalUuid, epoch: CanonicalUuid) -> TestApplication {
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: 3,
            })
            .unwrap();
        let sessions = HashMap::from([(session_wire, (cm_core::SessionId(7), 4))]);
        let transfers = Rc::new(RefCell::new(transfers));
        let transport = Rc::new(TestTransport::default());
        let budget = StreamStagingBudget::with_limit(128 * 1024 * 1024);
        let app = BrowserApplication::new(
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
            transport.clone(),
            transfers.clone(),
            socket,
            budget.clone(),
        );
        TestApplication {
            app,
            transport,
            transfers,
            socket,
            budget,
        }
    }

    #[test]
    fn control_request_reply_with_new_generation_does_not_grant_authority() {
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let fixture = test_application(idempotency_id(), epoch.clone());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ReadOnlyOtherApplication;

        let local_id = fixture.app.submit(AppCommand::RequestControl).unwrap();
        let outgoing = fixture.transport.sent_text.borrow();
        let command: CommandEnvelope = serde_json::from_slice(outgoing.last().unwrap()).unwrap();
        assert!(matches!(command.command, CommandDto::RequestControl {}));
        assert_eq!(command.lease_generation.0, 3);

        let reply = ReplyEnvelope {
            request_id: command.request_id,
            gateway_epoch: epoch,
            lease_generation: DecimalU64(4),
            result: RequiredNullable(Some(ResultDto::ControlTransferRequested {})),
            error: RequiredNullable(None),
        };
        fixture
            .app
            .receive_text(&cm_web_protocol::serialize_control(&reply).unwrap())
            .unwrap();

        let shared = fixture.app.shared.borrow();
        assert_eq!(shared.lease_generation, 3);
        assert_eq!(
            shared.control,
            cm_core::application::ApplicationControl::ReadOnlyOtherApplication
        );
        drop(shared);
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                request_id,
                result: Ok(AppResult::ControlTransferRequested),
            }) if request_id == local_id
        ));
    }

    #[test]
    fn control_request_reply_after_authoritative_notification_is_accepted() {
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let fixture = test_application(idempotency_id(), epoch.clone());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ReadOnlyOtherApplication;

        let local_id = fixture.app.submit(AppCommand::RequestControl).unwrap();
        let outgoing = fixture.transport.sent_text.borrow();
        let command: CommandEnvelope = serde_json::from_slice(outgoing.last().unwrap()).unwrap();
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch.clone(),
                lease_generation: DecimalU64(4),
                notification: NotificationDto::ControlChanged {
                    control: cm_web_protocol::ControlStateDto::ControlledByThisBrowser,
                },
            })
            .unwrap();
        let reply = ReplyEnvelope {
            request_id: command.request_id,
            gateway_epoch: epoch,
            lease_generation: DecimalU64(4),
            result: RequiredNullable(Some(ResultDto::ControlTransferRequested {})),
            error: RequiredNullable(None),
        };
        fixture
            .app
            .receive_text(&cm_web_protocol::serialize_control(&reply).unwrap())
            .unwrap();

        let shared = fixture.app.shared.borrow();
        assert_eq!(shared.lease_generation, 4);
        assert_eq!(
            shared.control,
            cm_core::application::ApplicationControl::ControlledByThisApplication
        );
        drop(shared);
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Notification(AppNotification::ControlChanged {
                control: cm_core::application::ApplicationControl::ControlledByThisApplication,
            }))
        ));
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                request_id,
                result: Ok(AppResult::ControlTransferRequested),
            }) if request_id == local_id
        ));
    }

    fn terminal_surface_envelope(
        session: CanonicalUuid,
        epoch: CanonicalUuid,
        transfer_id: CanonicalUuid,
        sequence: u64,
        generation: u64,
    ) -> NotificationEnvelope {
        NotificationEnvelope {
            gateway_epoch: epoch,
            lease_generation: DecimalU64(3),
            notification: NotificationDto::TerminalSurface {
                session_id: session,
                session_generation: DecimalU64(generation),
                surface_sequence: DecimalU64(sequence),
                transfer_id,
            },
        }
    }

    fn receive_terminal_bytes(
        fixture: &TestApplication,
        epoch: &CanonicalUuid,
        transfer_id: &CanonicalUuid,
        payload: &[u8],
        record_seq: u32,
    ) -> TransferProgress {
        let header = BinaryRecordHeader {
            kind: TransferKindDto::TerminalSnapshot,
            record_type: BinaryRecordType::Data { final_chunk: true },
            record_seq,
            gateway_epoch: epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 1,
            total_bytes: payload.len() as u32,
        };
        let mut bytes =
            encode_binary_record_header(&header, payload, TransferDirection::GatewayToBrowser)
                .unwrap()
                .to_vec();
        bytes.extend_from_slice(payload);
        let parsed = parse_binary_record(&bytes, TransferDirection::GatewayToBrowser).unwrap();
        assert_eq!(parsed.header.transfer_id, *transfer_id);
        fixture
            .app
            .reserve_terminal_payload(transfer_id, payload.len())
            .unwrap();
        assert_eq!(
            fixture.transfers.borrow_mut().receive_binary(
                fixture.socket,
                TransferDirection::GatewayToBrowser,
                &mut bytes,
                1,
            ),
            Ok(TransferProgress::AckRequired)
        );
        TransferProgress::AckRequired
    }

    #[test]
    fn terminal_snapshot_holds_raw_and_decoded_credits_until_presented_ack() {
        let session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let transfer = idempotency_id();
        let fixture = test_application(session.clone(), epoch.clone());
        assert_eq!(
            fixture.app.receive_notification(terminal_surface_envelope(
                session.clone(),
                epoch.clone(),
                transfer.clone(),
                1,
                4,
            )),
            Ok(())
        );
        let source = cm_core::GridSnapshot {
            size: cm_core::TerminalSize { rows: 1, cols: 1 },
            cells: vec![cm_core::Cell {
                grapheme: "λ".to_owned(),
                ..cm_core::Cell::default()
            }],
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
        let payload = crate::terminal_mapping::encode_grid_snapshot(&source).unwrap();
        assert_eq!(
            receive_terminal_bytes(&fixture, &epoch, &transfer, &payload, 0),
            TransferProgress::AckRequired
        );
        let session_binding = fixture.app.terminal_surface_binding(&transfer).unwrap();
        let mut decode_reservation = fixture.app.reserve_terminal_decode().unwrap();
        let (snapshot, raw_capacity, decoded_capacity) = fixture
            .transfers
            .borrow()
            .inspect_terminal_surface(
                fixture.socket,
                &transfer,
                &epoch,
                3,
                &session_binding,
                2,
                |bytes, raw_capacity| {
                    let (snapshot, decoded_capacity) =
                        crate::terminal_mapping::decode_grid_snapshot(bytes).unwrap();
                    (snapshot, raw_capacity, decoded_capacity)
                },
            )
            .unwrap();
        decode_reservation
            .reconcile(decoded_capacity + PRESENTED_TERMINAL_OWNER_BYTES)
            .unwrap();
        let decoded_credit = decode_reservation.commit();
        let snapshot = Arc::new(snapshot);
        fixture
            .app
            .complete_terminal_surface(&transfer, snapshot.clone(), raw_capacity, decoded_credit)
            .unwrap();
        assert!(
            fixture.budget.used_bytes()
                >= raw_capacity
                    + PENDING_TERMINAL_OWNER_BYTES
                    + decoded_capacity
                    + PRESENTED_TERMINAL_OWNER_BYTES
        );
        assert!(matches!(
            fixture.app.shared.borrow_mut().mailbox.try_recv(),
            Some(AppEvent::Notification(AppNotification::TerminalSurface {
                session_id: cm_core::SessionId(7),
                session_generation: 4,
                surface,
            })) if *surface == source
        ));
        let nonidentical = Arc::new(source.clone());
        fixture
            .app
            .presented(cm_core::SessionId(7), 4, &nonidentical);
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        fixture.app.presented(cm_core::SessionId(7), 4, &snapshot);
        fixture.app.presented(cm_core::SessionId(7), 4, &snapshot);
        assert_eq!(
            fixture.budget.used_bytes(),
            decoded_capacity + PRESENTED_TERMINAL_OWNER_BYTES
        );
        let frames = fixture.transport.sent_binary.borrow();
        assert_eq!(frames.len(), 1);
        assert_eq!(
            parse_binary_record(&frames[0], TransferDirection::BrowserToGateway)
                .unwrap()
                .header
                .record_type,
            BinaryRecordType::Ack
        );
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .presented_terminal_surfaces
                .contains_key(&session)
        );
        fixture.app.retired(cm_core::SessionId(7), 4, snapshot);
        assert_eq!(fixture.budget.used_bytes(), 0);
    }

    #[test]
    fn terminal_snapshot_after_control_transfer_uses_the_advanced_lease() {
        let session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let transfer = idempotency_id();
        let fixture = test_application(session.clone(), epoch.clone());

        // The workspace snapshot is the first inbound binary record on a new
        // browser socket. Consuming it advances the stream sequence that the
        // terminal record must continue after a later lease update.
        let workspace_transfer: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        fixture
            .transfers
            .borrow_mut()
            .register_permit(
                fixture.socket,
                TransferPermit {
                    transfer_id: workspace_transfer.clone(),
                    kind: TransferKindDto::WorkspaceSnapshot,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::WorkspaceSnapshot,
                    request_id: None,
                    lease_generation: 3,
                    session: None,
                },
                0,
            )
            .unwrap();
        let workspace_payload = br#"{"workspace":{"revision":"0","connections":[],"groups":[],"credentials":[],"credential_folders":[]}}"#;
        let workspace_header = BinaryRecordHeader {
            kind: TransferKindDto::WorkspaceSnapshot,
            record_type: BinaryRecordType::Data { final_chunk: true },
            record_seq: 0,
            gateway_epoch: epoch.clone(),
            transfer_id: workspace_transfer.clone(),
            chunk_index: 0,
            chunk_count: 1,
            total_bytes: workspace_payload.len() as u32,
        };
        let mut workspace_record = encode_binary_record_header(
            &workspace_header,
            workspace_payload,
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .to_vec();
        workspace_record.extend_from_slice(workspace_payload);
        assert_eq!(
            fixture.transfers.borrow_mut().receive_binary(
                fixture.socket,
                TransferDirection::GatewayToBrowser,
                &mut workspace_record,
                1,
            ),
            Ok(TransferProgress::AckRequired)
        );
        {
            let mut transfers = fixture.transfers.borrow_mut();
            let ack = transfers
                .prepare_ack(fixture.socket, workspace_transfer.clone(), 2)
                .unwrap();
            transfers.outbound_record_sent(ack, 2).unwrap();
            let completed = transfers
                .acknowledge_received(fixture.socket, workspace_transfer.clone(), 2)
                .unwrap();
            let _validated = transfers.validate_completed(completed, None).unwrap();
        }

        // Match the wasm receive_text order: update the socket authority, then
        // let the application consume ControlChanged and update its lease.
        fixture
            .transfers
            .borrow_mut()
            .update_context(
                fixture.socket,
                TransferSocketContext {
                    endpoint: TransferEndpoint::Browser,
                    gateway_epoch: epoch.clone(),
                    lease_generation: 4,
                },
                1,
            )
            .unwrap();
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch.clone(),
                lease_generation: DecimalU64(4),
                notification: NotificationDto::ControlChanged {
                    control: cm_web_protocol::ControlStateDto::ControlledByThisBrowser,
                },
            })
            .unwrap();
        let mut notification =
            terminal_surface_envelope(session.clone(), epoch.clone(), transfer.clone(), 1, 4);
        notification.lease_generation = DecimalU64(4);
        fixture.app.receive_notification(notification).unwrap();

        let source = cm_core::GridSnapshot {
            size: cm_core::TerminalSize { rows: 1, cols: 1 },
            cells: vec![cm_core::Cell {
                grapheme: "R".to_owned(),
                ..cm_core::Cell::default()
            }],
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
        let payload = crate::terminal_mapping::encode_grid_snapshot(&source).unwrap();
        receive_terminal_bytes(&fixture, &epoch, &transfer, &payload, 1);
        let binding = fixture.app.terminal_surface_binding(&transfer).unwrap();

        // The old lease must not inspect the newly permitted transfer.
        assert!(
            fixture
                .transfers
                .borrow()
                .inspect_terminal_surface(
                    fixture.socket,
                    &transfer,
                    &epoch,
                    3,
                    &binding,
                    2,
                    |_, _| (),
                )
                .is_err()
        );

        let mut decode_reservation = fixture.app.reserve_terminal_decode().unwrap();
        let (snapshot, raw_capacity, decoded_capacity) = fixture
            .transfers
            .borrow()
            .inspect_terminal_surface(
                fixture.socket,
                &transfer,
                &epoch,
                4,
                &binding,
                2,
                |bytes, raw_capacity| {
                    let (snapshot, decoded_capacity) =
                        crate::terminal_mapping::decode_grid_snapshot(bytes).unwrap();
                    (snapshot, raw_capacity, decoded_capacity)
                },
            )
            .unwrap();
        decode_reservation
            .reconcile(decoded_capacity + PRESENTED_TERMINAL_OWNER_BYTES)
            .unwrap();
        let snapshot = Arc::new(snapshot);
        fixture
            .app
            .complete_terminal_surface(
                &transfer,
                snapshot.clone(),
                raw_capacity,
                decode_reservation.commit(),
            )
            .unwrap();
        fixture.app.presented(cm_core::SessionId(7), 4, &snapshot);
        assert_eq!(fixture.transport.sent_binary.borrow().len(), 1);
        assert_eq!(
            parse_binary_record(
                &fixture.transport.sent_binary.borrow()[0],
                TransferDirection::BrowserToGateway,
            )
            .unwrap()
            .header
            .record_type,
            BinaryRecordType::Ack
        );
    }

    #[test]
    fn malformed_terminal_snapshot_is_never_acked() {
        let session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let transfer = idempotency_id();
        let fixture = test_application(session.clone(), epoch.clone());
        fixture
            .app
            .receive_notification(terminal_surface_envelope(
                session,
                epoch.clone(),
                transfer.clone(),
                1,
                4,
            ))
            .unwrap();
        receive_terminal_bytes(&fixture, &epoch, &transfer, b"not-a-CMTS-snapshot", 0);

        let binding = fixture.app.terminal_surface_binding(&transfer).unwrap();
        let decoded = fixture
            .transfers
            .borrow()
            .inspect_terminal_surface(
                fixture.socket,
                &transfer,
                &epoch,
                3,
                &binding,
                2,
                |bytes, _| crate::terminal_mapping::decode_grid_snapshot(bytes),
            )
            .unwrap();
        assert!(decoded.is_err());
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert!(fixture.app.shared.borrow_mut().mailbox.try_recv().is_none());
    }

    #[test]
    fn session_input_result_preserves_the_native_admission_sequence() {
        let wire_session = idempotency_id();
        let epoch: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000009\"").unwrap();
        let fixture = test_application(wire_session.clone(), epoch);
        let pending = PendingRequest {
            local_id: request_id(),
            kind: PendingKind::Simple,
            outcome_for: None,
            session_id: Some(wire_session),
            session_generation: Some(4),
            challenge_id: None,
            lease_generation: 3,
        };
        assert_eq!(
            fixture
                .app
                .map_result(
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
        let fixture = test_application(session.clone(), epoch.clone());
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
        assert_eq!(
            fixture.app.receive_notification(issue(first.clone(), 4)),
            Ok(())
        );
        assert!(
            matches!(fixture.app.shared.borrow_mut().mailbox.try_recv(), Some(AppEvent::Notification(
            AppNotification::ChallengeIssued { challenge }
        )) if challenge.session_id == cm_core::SessionId(7) && challenge.session_generation == 4)
        );
        assert_eq!(
            fixture.app.receive_notification(issue(idempotency_id(), 4)),
            Err(WireAdapterError::StaleConnection)
        );
        assert_eq!(
            fixture.app.receive_notification(issue(idempotency_id(), 3)),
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
            fixture.app.receive_notification(invalid_cancel),
            Err(WireAdapterError::StaleConnection)
        );
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .challenge_ids
                .contains_key(&first)
        );

        let cancel = NotificationEnvelope {
            gateway_epoch: epoch.clone(),
            lease_generation: DecimalU64(3),
            notification: NotificationDto::ChallengeCancelled {
                session_id: session.clone(),
                session_generation: DecimalU64(4),
                challenge_id: first.clone(),
            },
        };
        assert_eq!(fixture.app.receive_notification(cancel), Ok(()));
        assert!(
            !fixture
                .app
                .shared
                .borrow()
                .challenge_ids
                .contains_key(&first)
        );
        assert_eq!(
            fixture.app.receive_notification(issue(idempotency_id(), 4)),
            Ok(())
        );
    }
}
