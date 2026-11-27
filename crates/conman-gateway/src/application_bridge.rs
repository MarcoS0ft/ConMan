//! Bounded, move-only bridge between Send transport tasks and the local C1
//! owner. This module deliberately contains no WIRE conversion or fanout.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    marker::PhantomData,
    rc::Rc,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use crate::auth::{AuthManager, AuthSessionId};
use crate::secret_upload::QuickConnectReservationId;
use crate::session_registry::{SessionAlias, SessionOwner, SessionRegistry};
use crate::streaming::{
    rdp::{
        RdpAckResult, RdpFrameMetadata, RdpFrameProducer, RdpPrepareOutcome, RdpResyncOutcome,
        RdpStreamError, RdpStreamOutput,
    },
    terminal::{TerminalSessionKey, TerminalStreamRegistry},
};
use cm_app_service::{NativeApplicationService, PumpReport};
use cm_core::application::{
    AppCommand, AppError, AppNotification, AppResult, ApplicationDeliveryEvent,
    ApplicationDeliverySource, ApplicationSessionStatus, NotificationDelivery,
    OpenSessionAdmissionError, OpenSessionCancelReason, OpenSessionDispatchAuthority,
    OpenSessionDispatchState, OpenSessionDispatchTicket, OpenSessionReservation,
    OpenSessionRevocationHandle, QuickConnectSettings, RequestId, ResultClass, SessionId,
    SessionRetirement, SubmitError,
};
use cm_core::{StagingReservation, StreamStagingBudget};
use tokio::sync::{Notify, mpsc, oneshot};
use uuid::Uuid;

const IDEMPOTENCY_CAPACITY: usize = 1024;
const IDEMPOTENCY_TTL_MS: u64 = 600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    auth_session: Uuid,
    id: Uuid,
}

#[derive(Clone, Copy, Debug)]
struct IdempotencyEntry {
    descriptor: [u8; 32],
    created_ms: u64,
    request_id: Option<RequestId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdempotencyLookup {
    New,
    InFlight,
    Existing(RequestId),
    DescriptorMismatch,
    Capacity,
}

#[derive(Debug, Default)]
struct IdempotencyTable {
    entries: HashMap<IdempotencyKey, IdempotencyEntry>,
}

impl IdempotencyTable {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(IDEMPOTENCY_CAPACITY),
        }
    }

    fn prune(&mut self, now_ms: u64) {
        self.entries.retain(|_, entry| {
            entry.request_id.is_none()
                || now_ms.saturating_sub(entry.created_ms) < IDEMPOTENCY_TTL_MS
        });
    }

    fn reserve(
        &mut self,
        key: IdempotencyKey,
        descriptor: [u8; 32],
        now_ms: u64,
    ) -> IdempotencyLookup {
        self.prune(now_ms);
        if let Some(entry) = self.entries.get(&key) {
            if entry.descriptor != descriptor {
                return IdempotencyLookup::DescriptorMismatch;
            }
            return entry
                .request_id
                .map_or(IdempotencyLookup::InFlight, IdempotencyLookup::Existing);
        }
        if self.entries.len() >= IDEMPOTENCY_CAPACITY {
            return IdempotencyLookup::Capacity;
        }
        self.entries.insert(
            key,
            IdempotencyEntry {
                descriptor,
                created_ms: now_ms,
                request_id: None,
            },
        );
        IdempotencyLookup::New
    }

    fn assign(&mut self, key: IdempotencyKey, request_id: RequestId) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.request_id = Some(request_id);
        }
    }

    fn remove(&mut self, key: IdempotencyKey) {
        self.entries.remove(&key);
    }

    fn remove_unassigned(&mut self, key: IdempotencyKey, descriptor: [u8; 32]) {
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.descriptor == descriptor && entry.request_id.is_none())
        {
            self.entries.remove(&key);
        }
    }

    fn lookup(&mut self, key: IdempotencyKey, now_ms: u64) -> Option<RequestId> {
        self.prune(now_ms);
        self.entries.get(&key).and_then(|entry| entry.request_id)
    }
}

#[derive(Clone, Copy, Debug)]
struct IdempotencyReservation {
    key: IdempotencyKey,
}

/// Admission reservation held while a browser completes an authorized
/// password upload. It owns every bridge credit needed by the eventual
/// mutation; dropping it before submission releases those credits and its
/// unassigned idempotency slot.
pub(crate) struct MutationReservation {
    bridge: BridgeSender,
    key: RequestOwnerKey,
    idempotency: Option<IdempotencyReservation>,
    descriptor: [u8; 32],
    command_reservation: Option<ByteReservation>,
    result_reservation: Option<ByteReservation>,
    frame_reservation: Option<SlotReservation>,
    credit: Option<RequestCredit>,
    dispatch_guard: Option<DispatchGuard>,
}

impl std::fmt::Debug for MutationReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MutationReservation([bounded, request-bound])")
    }
}

impl MutationReservation {
    /// Revalidate captured auth/lease authority before exposing a secret
    /// upload permit. The owner thread repeats this check at native dispatch.
    pub(crate) fn validate_authority(&self) -> Result<(), DispatchFailure> {
        self.dispatch_guard
            .as_ref()
            .expect("reservation retains dispatch guard")
            .validate()
    }

    /// Submit the single fully constructed mutation using the resources
    /// reserved before the browser was told to upload its secret.
    pub(crate) fn submit(
        mut self,
        command: AppCommand,
    ) -> Result<BridgeSubmission, AdmissionError> {
        if !matches!(command, AppCommand::Mutate { .. }) {
            return Err(AdmissionError::WrongRequestKind);
        }
        let command_bytes = command
            .capacity_bytes()
            .map_err(|_| AdmissionError::ResourceLimit)?;
        if command_bytes > SECRET_MUTATION_COMMAND_BYTES {
            return Err(AdmissionError::ResourceLimit);
        }
        let binding = next_binding().ok_or(AdmissionError::Capacity)?;
        let delivery_live = Arc::new(AtomicBool::new(true));
        let (reply, response) = mpsc::channel(1);
        let request = BridgeRequest {
            key: self.key,
            binding,
            delivery_live: Arc::clone(&delivery_live),
            open_session: false,
            command,
            credit: self.credit.take().expect("reservation owns request credit"),
            command_reservation: self
                .command_reservation
                .take()
                .expect("reservation owns command bytes"),
            result_reservation: self
                .result_reservation
                .take()
                .expect("reservation owns result bytes"),
            frame_reservation: self
                .frame_reservation
                .take()
                .expect("reservation owns frame slot"),
            idempotency: self.idempotency,
            dispatch_guard: self.dispatch_guard.take(),
            control_claim: None,
            rdp_resync: None,
            local_completion: None,
            closing_wire_session_id: None,
            quick_connect: None,
            reply,
        };
        match self.bridge.ingress.try_send(request) {
            Ok(()) => {
                // The bridge request now owns the unassigned idempotency
                // entry; C1 acceptance assigns its request ID as usual.
                self.idempotency.take();
                self.bridge.wake.notify_one();
                Ok(BridgeSubmission {
                    response,
                    delivery: DeliveryHandle {
                        issuer: self.bridge.issuer,
                        key: self.key,
                        binding,
                        delivery_live,
                        receipt_sender: self.bridge.receipt_sender.clone(),
                        wake: Arc::clone(&self.bridge.wake),
                        armed: true,
                    },
                })
            }
            Err(mpsc::error::TrySendError::Full(request)) => {
                drop(request);
                Err(AdmissionError::Capacity)
            }
            Err(mpsc::error::TrySendError::Closed(request)) => {
                drop(request);
                Err(AdmissionError::Closed)
            }
        }
    }
}

impl Drop for MutationReservation {
    fn drop(&mut self) {
        if let Some(reservation) = self.idempotency.take() {
            self.bridge
                .idempotency
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove_unassigned(reservation.key, self.descriptor);
        }
    }
}

const REQUEST_CREDITS: usize = 64;
const BRIDGE_COMMAND_BYTES: usize = 32 * 1024 * 1024;
const GATEWAY_RESULT_BYTES: usize = 32 * 1024 * 1024;
const GATEWAY_FRAME_SLOTS: usize = 64;
const FRAME_SLOT_BYTES: usize = 1024 * 1024;
const WORKSPACE_TRANSFER_BYTES: usize = 16 * 1024 * 1024;
const SECRET_MUTATION_COMMAND_BYTES: usize = 80 * 1024;
const OWNER_PUMP_INTERVAL: std::time::Duration = std::time::Duration::from_millis(16);
const WAKE_TURN_BUDGET: usize = 64;
const MAX_NOTIFICATION_WRITERS: usize = 16;
const MAX_NATIVE_SESSION_CANCELLATIONS: usize = 8;
const NOTIFICATION_QUEUE_CAPACITY: usize = 8;
const SYNTHETIC_NOTIFICATION_BYTES: usize = 128;
const MAX_PREOPEN_NOTIFICATIONS: usize = 64;
const MAX_CANCELLED_PREOPEN_SESSIONS: usize = REQUEST_CREDITS;
const MAX_RDP_STREAM_SESSIONS: usize = 8;
const MAX_QUICK_CONNECT_RESERVATIONS: usize = 8;
// A retirement may remain queued after its service slot is freed, while a
// replacement allocation occupies that slot. Hold both bounded populations.
const MAX_PENDING_GATE_RETIREMENTS: usize = cm_app_service::MAX_SERVICE_SESSIONS * 2;

static NEXT_ISSUER: AtomicU64 = AtomicU64::new(1);
static NEXT_BINDING: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RequestOwnerKey {
    Wire {
        gateway_epoch: u64,
        socket_instance: u64,
        auth_session: AuthSessionId,
        lease_generation: u64,
        request_id: Uuid,
    },
    Bootstrap {
        gateway_epoch: u64,
        socket_instance: u64,
        auth_session: AuthSessionId,
        handshake_id: u64,
    },
}

impl std::fmt::Debug for RequestOwnerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestOwnerKey([socket, session and request redacted])")
    }
}

impl RequestOwnerKey {
    pub(crate) fn wire(
        epoch: u64,
        socket: u64,
        session: AuthSessionId,
        lease_generation: u64,
        request: Uuid,
    ) -> Self {
        Self::Wire {
            gateway_epoch: epoch,
            socket_instance: socket,
            auth_session: session,
            lease_generation,
            request_id: request,
        }
    }

    pub(crate) fn bootstrap(
        epoch: u64,
        socket: u64,
        session: AuthSessionId,
        handshake: u64,
    ) -> Self {
        Self::Bootstrap {
            gateway_epoch: epoch,
            socket_instance: socket,
            auth_session: session,
            handshake_id: handshake,
        }
    }

    fn epoch(self) -> u64 {
        match self {
            Self::Wire { gateway_epoch, .. } | Self::Bootstrap { gateway_epoch, .. } => {
                gateway_epoch
            }
        }
    }

    fn session_owner(self) -> Option<SessionOwner> {
        match self {
            Self::Wire {
                socket_instance,
                auth_session,
                lease_generation,
                ..
            } => Some(SessionOwner {
                auth_session_id: auth_session.as_uuid(),
                socket_instance,
                lease_generation,
            }),
            Self::Bootstrap { .. } => None,
        }
    }

    fn valid_for(self, command: &AppCommand) -> bool {
        match self {
            Self::Wire { .. } => !matches!(command, AppCommand::Bootstrap),
            Self::Bootstrap { .. } => matches!(command, AppCommand::Bootstrap),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    WrongEpoch,
    WrongRequestKind,
    Duplicate,
    Capacity,
    ResourceLimit,
    Closed,
    IdempotencyConflict,
}

pub(crate) enum IdempotentSubmission {
    Submitted(BridgeSubmission),
    Existing(RequestId),
}

pub(crate) struct MutationAdmission {
    pub(crate) auth_session: Uuid,
    pub(crate) idempotency_id: Uuid,
    pub(crate) descriptor: [u8; 32],
    pub(crate) now_ms: u64,
    pub(crate) dispatch_guard: DispatchGuard,
}

#[derive(Debug)]
pub(crate) enum ReservedMutation {
    Reserved(Box<MutationReservation>),
    Existing(RequestId),
    InFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    Submit(SubmitError),
    Dispatch(DispatchFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchFailure {
    Unauthorized,
    Capacity,
    NotController,
    StaleSession,
    Disconnected,
}

pub(crate) type QuickConnectGateRegistration = Box<dyn Send>;
type DispatchValidator = dyn Fn() -> Result<(), DispatchFailure> + Send + Sync;
type QuickConnectGateRegistrar = dyn Fn(OpenSessionRevocationHandle) -> Result<QuickConnectGateRegistration, DispatchFailure>
    + Send
    + Sync;

#[derive(Clone)]
pub(crate) struct DispatchGuard {
    validate: Arc<DispatchValidator>,
    register_gate: Option<Arc<QuickConnectGateRegistrar>>,
}

impl DispatchGuard {
    pub(crate) fn new(
        check: impl Fn() -> Result<(), DispatchFailure> + Send + Sync + 'static,
    ) -> Self {
        Self {
            validate: Arc::new(check),
            register_gate: None,
        }
    }

    pub(crate) fn with_quick_connect_registration(
        check: impl Fn() -> Result<(), DispatchFailure> + Send + Sync + 'static,
        register: impl Fn(
            OpenSessionRevocationHandle,
        ) -> Result<QuickConnectGateRegistration, DispatchFailure>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            validate: Arc::new(check),
            register_gate: Some(Arc::new(register)),
        }
    }

    fn validate(&self) -> Result<(), DispatchFailure> {
        (self.validate)()
    }

    fn register_quick_connect_gate(
        &self,
        handle: OpenSessionRevocationHandle,
    ) -> Result<QuickConnectGateRegistration, DispatchFailure> {
        self.register_gate
            .as_ref()
            .ok_or(DispatchFailure::Unauthorized)?(handle)
    }
}

impl std::fmt::Debug for DispatchGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DispatchGuard([authority redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeFailure {
    Submit(SubmitError),
    Dispatch(DispatchFailure),
}

pub(crate) enum BridgeResponse {
    Rejected(Rejection),
    RdpResync {
        outcome: cm_web_protocol::RdpFrameResyncOutcomeDto,
        cancel_transfer_id: Option<cm_web_protocol::CanonicalUuid>,
        writer_receipt: WriterReceipt,
    },
    Completed {
        result: Box<Result<AppResult, AppError>>,
        session_wire_id: Option<cm_web_protocol::CanonicalUuid>,
        writer_receipt: WriterReceipt,
    },
}

type Completion = (
    Box<Result<AppResult, AppError>>,
    Option<cm_web_protocol::CanonicalUuid>,
    CompletionReceipt,
);

impl BridgeResponse {
    pub(crate) fn into_rdp_resync(
        self,
    ) -> Result<
        (
            cm_web_protocol::RdpFrameResyncOutcomeDto,
            Option<cm_web_protocol::CanonicalUuid>,
            CompletionReceipt,
        ),
        BridgeFailure,
    > {
        match self {
            Self::Rejected(Rejection::Submit(error)) => Err(BridgeFailure::Submit(error)),
            Self::Rejected(Rejection::Dispatch(error)) => Err(BridgeFailure::Dispatch(error)),
            Self::RdpResync {
                outcome,
                cancel_transfer_id,
                writer_receipt,
            } => Ok((
                outcome,
                cancel_transfer_id,
                CompletionReceipt(Some(writer_receipt)),
            )),
            Self::Completed { .. } => Err(BridgeFailure::Submit(SubmitError::ResourceLimit)),
        }
    }

    pub(crate) fn into_completion(self) -> Result<Completion, BridgeFailure> {
        match self {
            Self::Rejected(Rejection::Submit(error)) => Err(BridgeFailure::Submit(error)),
            Self::Rejected(Rejection::Dispatch(error)) => Err(BridgeFailure::Dispatch(error)),
            Self::RdpResync { .. } => Err(BridgeFailure::Submit(SubmitError::ResourceLimit)),
            Self::Completed {
                result,
                session_wire_id,
                writer_receipt,
            } => Ok((
                result,
                session_wire_id,
                CompletionReceipt(Some(writer_receipt)),
            )),
        }
    }
}

pub(crate) struct CompletionReceipt(Option<WriterReceipt>);

impl CompletionReceipt {
    pub(crate) fn written(mut self) {
        if let Some(receipt) = self.0.take() {
            receipt.send(DeliveryOutcome::Written);
        }
    }
}

impl std::fmt::Debug for BridgeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(_) => f.write_str("BridgeResponse::Rejected([details redacted])"),
            Self::Completed { .. } => f
                .debug_struct("BridgeResponse::Completed")
                .field("result", &"[redacted]")
                .field("writer_receipt", &"[bound]")
                .finish(),
            Self::RdpResync { .. } => {
                f.write_str("BridgeResponse::RdpResync([typed, receipt-bound])")
            }
        }
    }
}

struct BridgeRequest {
    key: RequestOwnerKey,
    binding: u64,
    delivery_live: Arc<AtomicBool>,
    command: AppCommand,
    open_session: bool,
    credit: RequestCredit,
    command_reservation: ByteReservation,
    result_reservation: ByteReservation,
    frame_reservation: SlotReservation,
    idempotency: Option<IdempotencyReservation>,
    dispatch_guard: Option<DispatchGuard>,
    control_claim: Option<OwnerControlClaim>,
    rdp_resync: Option<OwnerRdpResync>,
    local_completion: Option<OwnerLocalCompletion>,
    closing_wire_session_id: Option<cm_web_protocol::CanonicalUuid>,
    quick_connect: Option<QuickConnectRequestId>,
    reply: mpsc::Sender<BridgeResponse>,
}

#[derive(Clone)]
struct QuickConnectRequestId {
    reservation_id: QuickConnectReservationId,
    transfer_id: cm_web_protocol::CanonicalUuid,
}

enum QuickConnectControl {
    Reserve {
        key: RequestOwnerKey,
        target: QuickConnectSettings,
        transfer_id: cm_web_protocol::CanonicalUuid,
        dispatch_guard: DispatchGuard,
        reply: oneshot::Sender<Result<QuickConnectReservationId, QuickConnectAdmissionError>>,
    },
    CancelReserved {
        key: RequestOwnerKey,
        reservation_id: QuickConnectReservationId,
        reply: oneshot::Sender<Result<(), OpenSessionAdmissionError>>,
    },
    RevokeOwner {
        owner: SessionOwner,
        reason: OpenSessionCancelReason,
        reply: oneshot::Sender<()>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickConnectAdmissionError {
    Service(OpenSessionAdmissionError),
    Dispatch(DispatchFailure),
    Capacity,
    ServiceStopping,
}

struct ReservedQuickConnect {
    key: RequestOwnerKey,
    service_reservation: OpenSessionReservation,
    target: QuickConnectSettings,
    transfer_id: cm_web_protocol::CanonicalUuid,
    dispatch_guard: DispatchGuard,
    dispatch_authority: OpenSessionDispatchAuthority,
    gate_registration: QuickConnectGateRegistration,
    expires_at: Instant,
}

#[derive(Default)]
struct AdmissionOptions {
    dispatch_guard: Option<DispatchGuard>,
    control_claim: Option<OwnerControlClaim>,
    rdp_resync: Option<OwnerRdpResync>,
    local_completion: Option<OwnerLocalCompletion>,
    closing_wire_session_id: Option<cm_web_protocol::CanonicalUuid>,
    quick_connect: Option<QuickConnectRequestId>,
}

type OwnerControlClaimCallback = dyn FnOnce(&mut dyn FnMut()) -> Result<(), DispatchFailure> + Send;

pub(crate) struct OwnerControlClaim(Box<OwnerControlClaimCallback>);

pub(crate) struct OwnerLocalCompletion(
    Box<dyn FnOnce() -> Result<AppResult, DispatchFailure> + Send>,
);

pub(crate) type OwnerRdpResyncResult = Result<
    (
        cm_web_protocol::RdpFrameResyncOutcomeDto,
        Option<cm_web_protocol::CanonicalUuid>,
    ),
    DispatchFailure,
>;

pub(crate) struct OwnerRdpResync(Box<dyn FnOnce() -> OwnerRdpResyncResult + Send>);

impl OwnerControlClaim {
    pub(crate) fn new(
        claim: impl FnOnce(&mut dyn FnMut()) -> Result<(), DispatchFailure> + Send + 'static,
    ) -> Self {
        Self(Box::new(claim))
    }
}

impl OwnerLocalCompletion {
    pub(crate) fn new(
        complete: impl FnOnce() -> Result<AppResult, DispatchFailure> + Send + 'static,
    ) -> Self {
        Self(Box::new(complete))
    }
}

impl OwnerRdpResync {
    pub(crate) fn new(resync: impl FnOnce() -> OwnerRdpResyncResult + Send + 'static) -> Self {
        Self(Box::new(resync))
    }
}

impl std::fmt::Debug for BridgeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeRequest([command, payload, owner details redacted])")
    }
}

/// Send-only ingress handle. The channel is bounded to the same global
/// request-credit ceiling; admission is nonblocking.
#[derive(Clone)]
pub(crate) struct BridgeSender {
    epoch: u64,
    issuer: u64,
    ingress: mpsc::Sender<BridgeRequest>,
    quick_connect_controls: mpsc::Sender<QuickConnectControl>,
    receipt_sender: mpsc::Sender<BoundWriterReceipt>,
    wake: Arc<Notify>,
    credits: Arc<CreditPool>,
    command_pool: BytePool,
    result_pool: BytePool,
    frame_pool: SlotPool,
    closed: Arc<AtomicBool>,
    idempotency: Arc<Mutex<IdempotencyTable>>,
    sessions: Arc<Mutex<SessionRegistry>>,
    retention_auth: Arc<Mutex<Option<AuthManager>>>,
    notification_writers: Arc<Mutex<NotificationWriters>>,
    synthetic_notification_pool: BytePool,
    native_session_cancellations: Arc<NativeSessionCancellationQueue>,
}

impl std::fmt::Debug for BridgeSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeSender([bounded])")
    }
}

pub(crate) struct BridgeSubmission {
    pub(crate) response: mpsc::Receiver<BridgeResponse>,
    pub(crate) delivery: DeliveryHandle,
}

/// Minimal server-owned IDs needed to project a credited notification into
/// WIRE. Payload strings remain borrowed from the sole `NotificationDelivery`.
pub(crate) enum NotificationIdentity {
    None,
    Session {
        session_id: cm_web_protocol::CanonicalUuid,
    },
    Challenge {
        session_id: cm_web_protocol::CanonicalUuid,
        challenge_id: cm_web_protocol::CanonicalUuid,
    },
}

pub(crate) struct QueuedNotification {
    pub(crate) delivery: Option<NotificationDelivery>,
    pub(crate) identity: NotificationIdentity,
    pub(crate) lease_generation: u64,
    pub(crate) control_state: Option<cm_web_protocol::ControlStateDto>,
    pub(crate) stream_timeout: Option<StreamTimeoutNotification>,
    _synthetic_credit: Option<ByteReservation>,
}

/// A fixed-schema gateway stream failure for one validated native session.
pub(crate) struct StreamTimeoutNotification {
    pub(crate) owner: SessionOwner,
    pub(crate) core_session_id: SessionId,
    pub(crate) wire_session_id: cm_web_protocol::CanonicalUuid,
    pub(crate) generation: u64,
}

pub(crate) struct NotificationRegistration {
    pub(crate) receiver: mpsc::Receiver<QueuedNotification>,
}

struct NotificationWriter {
    owner: SessionOwner,
    sender: mpsc::Sender<QueuedNotification>,
}

struct NotificationWriters {
    writers: [Option<NotificationWriter>; MAX_NOTIFICATION_WRITERS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NativeSessionCancellation {
    owner: SessionOwner,
    session_id: SessionId,
    generation: u64,
    action: NativeSessionRecoveryAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeSessionRecoveryAction {
    Cancel,
    RefreshSurface,
}

#[derive(Debug)]
struct NativeSessionCancellationQueue {
    entries: Mutex<[Option<NativeSessionCancellation>; MAX_NATIVE_SESSION_CANCELLATIONS]>,
}

impl NativeSessionCancellationQueue {
    fn new() -> Self {
        Self {
            entries: Mutex::new([None; MAX_NATIVE_SESSION_CANCELLATIONS]),
        }
    }

    fn request(
        &self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
        action: NativeSessionRecoveryAction,
    ) -> bool {
        let requested = NativeSessionCancellation {
            owner,
            session_id,
            generation,
            action,
        };
        let mut entries = lock(&self.entries);
        if let Some(existing) = entries.iter_mut().flatten().find(|entry| {
            entry.owner == owner && entry.session_id == session_id && entry.generation == generation
        }) {
            if action == NativeSessionRecoveryAction::Cancel {
                existing.action = NativeSessionRecoveryAction::Cancel;
            }
            return true;
        }
        let Some(slot) = entries.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *slot = Some(requested);
        true
    }

    fn take(&self) -> Option<NativeSessionCancellation> {
        let mut entries = lock(&self.entries);
        let index = entries.iter().position(Option::is_some)?;
        entries[index].take()
    }
}

impl NotificationWriters {
    fn new() -> Self {
        Self {
            writers: std::array::from_fn(|_| None),
        }
    }

    pub(crate) fn register(
        &mut self,
        owner: SessionOwner,
    ) -> Result<NotificationRegistration, AdmissionError> {
        if self
            .writers
            .iter()
            .flatten()
            .any(|writer| writer.owner == owner)
        {
            return Err(AdmissionError::Duplicate);
        }
        let slot = self
            .writers
            .iter_mut()
            .find(|writer| writer.is_none())
            .ok_or(AdmissionError::Capacity)?;
        let (sender, receiver) = mpsc::channel(NOTIFICATION_QUEUE_CAPACITY);
        *slot = Some(NotificationWriter { owner, sender });
        Ok(NotificationRegistration { receiver })
    }

    fn sender(&self, owner: SessionOwner) -> Option<mpsc::Sender<QueuedNotification>> {
        self.writers
            .iter()
            .flatten()
            .find(|writer| writer.owner == owner && !writer.sender.is_closed())
            .map(|writer| writer.sender.clone())
    }

    fn active_owner(&self) -> Option<SessionOwner> {
        self.writers
            .iter()
            .flatten()
            .find(|writer| !writer.sender.is_closed())
            .map(|writer| writer.owner)
    }

    fn take_closed(&mut self) -> [Option<SessionOwner>; MAX_NOTIFICATION_WRITERS] {
        std::array::from_fn(|index| {
            let writer = self.writers[index].as_ref()?;
            if !writer.sender.is_closed() {
                return None;
            }
            self.writers[index].take().map(|writer| writer.owner)
        })
    }
}

impl std::fmt::Debug for BridgeSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeSubmission([bounded, receipt-bound])")
    }
}

impl BridgeSender {
    #[cfg(test)]
    pub(crate) fn result_pool_used(&self) -> usize {
        self.result_pool.used()
    }

    pub(crate) fn register_notification_writer(
        &self,
        owner: SessionOwner,
    ) -> Result<NotificationRegistration, AdmissionError> {
        lock(&self.notification_writers).register(owner)
    }

    pub(crate) fn notify_control_changed(&self, owner: SessionOwner) -> bool {
        let sender = lock(&self.notification_writers).sender(owner);
        let Some(sender) = sender else {
            return false;
        };
        sender
            .try_send(QueuedNotification {
                delivery: None,
                identity: NotificationIdentity::None,
                lease_generation: owner.lease_generation,
                control_state: Some(cm_web_protocol::ControlStateDto::ControlledByThisBrowser),
                stream_timeout: None,
                _synthetic_credit: None,
            })
            .is_ok()
    }

    /// Queue the existing WIRE SessionFailed timeout outcome for the exact
    /// still-active session and its current browser owner.
    pub(crate) fn notify_stream_timeout(
        &self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
        wire_session_id: cm_web_protocol::CanonicalUuid,
    ) -> bool {
        let matches = {
            let sessions = lock(&self.sessions);
            sessions.active_owner_for_core(session_id, generation) == Some(owner)
                && sessions.wire_for_core(session_id, generation) == Some(wire_session_id.clone())
        };
        if !matches {
            return false;
        }
        let Some(credit) = self
            .synthetic_notification_pool
            .reserve(SYNTHETIC_NOTIFICATION_BYTES)
        else {
            return false;
        };
        let sender = lock(&self.notification_writers).sender(owner);
        let Some(sender) = sender else {
            return false;
        };
        sender
            .try_send(QueuedNotification {
                delivery: None,
                identity: NotificationIdentity::Session {
                    session_id: wire_session_id.clone(),
                },
                lease_generation: owner.lease_generation,
                control_state: None,
                stream_timeout: Some(StreamTimeoutNotification {
                    owner,
                    core_session_id: session_id,
                    wire_session_id,
                    generation,
                }),
                _synthetic_credit: Some(credit),
            })
            .is_ok()
    }

    pub(crate) fn session_registry(&self) -> Arc<Mutex<SessionRegistry>> {
        Arc::clone(&self.sessions)
    }

    pub(crate) fn retain_transport_loss(
        &self,
        owner: SessionOwner,
        now: std::time::Instant,
        auth: AuthManager,
    ) -> [Option<crate::session_registry::SessionAlias>;
        crate::session_registry::MAX_LIVE_SESSION_BINDINGS] {
        self.set_retention_auth_manager(auth);
        let mut sessions = lock(&self.sessions);
        let retained = sessions.retain_transport_loss(owner, now);
        if retained.iter().any(Option::is_some) {
            sessions.purge_close_receipts_for_owner(owner);
        }
        retained
    }

    pub(crate) fn set_retention_auth_manager(&self, auth: AuthManager) {
        *lock(&self.retention_auth) = Some(auth);
    }

    /// Revoke retained sessions immediately after authenticated logout. The
    /// bounded native cancellation queue is serviced by the existing owner.
    pub(crate) fn revoke_retained_auth(&self, auth_session_id: Uuid) -> bool {
        let aliases = lock(&self.sessions).revoke_retained_auth(auth_session_id);
        let mut queued_any = false;
        for alias in aliases.into_iter().flatten() {
            if self.native_session_cancellations.request(
                alias.owner,
                alias.core_id,
                alias.generation,
                NativeSessionRecoveryAction::Cancel,
            ) {
                lock(&self.sessions).invalidate(alias.core_id, alias.generation);
                lock(&self.sessions).mark_close_acknowledgeable(alias.core_id, alias.generation);
                queued_any = true;
            }
        }
        if queued_any {
            self.wake.notify_one();
        }
        queued_any
    }

    /// Queue one exact native session cancellation for the owner thread. The
    /// queue is bounded by the Core session registry's eight live slots and
    /// deduplicates repeated timeout/close actions.
    pub(crate) fn request_session_cancel(
        &self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
    ) -> Result<(), SessionCancelRequestError> {
        let mut sessions = lock(&self.sessions);
        if sessions.active_owner_for_core(session_id, generation) != Some(owner) {
            return Err(SessionCancelRequestError::StaleBinding);
        }
        if !self.native_session_cancellations.request(
            owner,
            session_id,
            generation,
            NativeSessionRecoveryAction::Cancel,
        ) {
            return Err(SessionCancelRequestError::Capacity);
        }
        // The bounded cancel has been accepted. Revoke command authority now,
        // before the native worker can report completion or a close arrives.
        sessions.invalidate(session_id, generation);
        sessions.mark_close_acknowledgeable(session_id, generation);
        drop(sessions);
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) fn request_session_refresh(
        &self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
    ) -> Result<(), SessionCancelRequestError> {
        self.request_session_recovery(
            owner,
            session_id,
            generation,
            NativeSessionRecoveryAction::RefreshSurface,
        )
    }

    fn request_session_recovery(
        &self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
        action: NativeSessionRecoveryAction,
    ) -> Result<(), SessionCancelRequestError> {
        if lock(&self.sessions).active_owner_for_core(session_id, generation) != Some(owner) {
            return Err(SessionCancelRequestError::StaleBinding);
        }
        if !self
            .native_session_cancellations
            .request(owner, session_id, generation, action)
        {
            return Err(SessionCancelRequestError::Capacity);
        }
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) fn try_admit(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
    ) -> Result<BridgeSubmission, AdmissionError> {
        self.try_admit_inner(key, command, None, AdmissionOptions::default())
    }

    pub(crate) fn try_admit_guarded(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        dispatch_guard: DispatchGuard,
    ) -> Result<BridgeSubmission, AdmissionError> {
        self.try_admit_inner(
            key,
            command,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) async fn reserve_quick_connect(
        &self,
        key: RequestOwnerKey,
        target: QuickConnectSettings,
        transfer_id: cm_web_protocol::CanonicalUuid,
        dispatch_guard: DispatchGuard,
    ) -> Result<QuickConnectReservationId, QuickConnectAdmissionError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(QuickConnectAdmissionError::ServiceStopping);
        }
        let (reply, response) = oneshot::channel();
        self.quick_connect_controls
            .try_send(QuickConnectControl::Reserve {
                key,
                target,
                transfer_id,
                dispatch_guard,
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => QuickConnectAdmissionError::Capacity,
                mpsc::error::TrySendError::Closed(_) => QuickConnectAdmissionError::ServiceStopping,
            })?;
        self.wake.notify_one();
        response
            .await
            .unwrap_or(Err(QuickConnectAdmissionError::ServiceStopping))
    }

    pub(crate) async fn cancel_reserved_quick_connect(
        &self,
        key: RequestOwnerKey,
        reservation_id: QuickConnectReservationId,
    ) -> Result<(), OpenSessionAdmissionError> {
        let (reply, response) = oneshot::channel();
        self.quick_connect_controls
            .send(QuickConnectControl::CancelReserved {
                key,
                reservation_id,
                reply,
            })
            .await
            .map_err(|_| OpenSessionAdmissionError::ServiceStopping)?;
        self.wake.notify_one();
        response
            .await
            .unwrap_or(Err(OpenSessionAdmissionError::ServiceStopping))
    }

    /// Revoke all pre-handoff gates for this exact authenticated socket before
    /// its lease owner is dropped or advanced.
    pub(crate) async fn revoke_quick_connect_owner(
        &self,
        owner: SessionOwner,
        reason: OpenSessionCancelReason,
    ) -> Result<(), OpenSessionAdmissionError> {
        let (reply, response) = oneshot::channel();
        self.quick_connect_controls
            .send(QuickConnectControl::RevokeOwner {
                owner,
                reason,
                reply,
            })
            .await
            .map_err(|_| OpenSessionAdmissionError::ServiceStopping)?;
        self.wake.notify_one();
        response
            .await
            .map_err(|_| OpenSessionAdmissionError::ServiceStopping)
    }

    pub(crate) fn try_admit_reserved_quick_connect(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        dispatch_guard: DispatchGuard,
        reservation_id: QuickConnectReservationId,
        transfer_id: cm_web_protocol::CanonicalUuid,
    ) -> Result<BridgeSubmission, AdmissionError> {
        if !matches!(
            &command,
            AppCommand::OpenSession {
                target: cm_core::application::SessionTarget::QuickConnect { .. },
                ..
            }
        ) {
            return Err(AdmissionError::WrongRequestKind);
        }
        self.try_admit_inner(
            key,
            command,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                quick_connect: Some(QuickConnectRequestId {
                    reservation_id,
                    transfer_id,
                }),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) fn try_admit_local_completion(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        dispatch_guard: DispatchGuard,
        completion: OwnerLocalCompletion,
    ) -> Result<BridgeSubmission, AdmissionError> {
        self.try_admit_inner(
            key,
            command,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                local_completion: Some(completion),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) fn try_admit_session_close(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        dispatch_guard: DispatchGuard,
        wire_session_id: cm_web_protocol::CanonicalUuid,
    ) -> Result<BridgeSubmission, AdmissionError> {
        if !matches!(&command, AppCommand::CloseSession { .. }) {
            return Err(AdmissionError::WrongRequestKind);
        }
        self.try_admit_inner(
            key,
            command,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                closing_wire_session_id: Some(wire_session_id),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) fn try_admit_control_claim(
        &self,
        key: RequestOwnerKey,
        dispatch_guard: DispatchGuard,
        claim: OwnerControlClaim,
    ) -> Result<BridgeSubmission, AdmissionError> {
        self.try_admit_inner(
            key,
            AppCommand::RequestControl,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                control_claim: Some(claim),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) fn try_admit_rdp_resync(
        &self,
        key: RequestOwnerKey,
        dispatch_guard: DispatchGuard,
        resync: OwnerRdpResync,
    ) -> Result<BridgeSubmission, AdmissionError> {
        self.try_admit_inner(
            key,
            AppCommand::RequestControl,
            None,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                rdp_resync: Some(resync),
                ..AdmissionOptions::default()
            },
        )
    }

    pub(crate) fn resolve_idempotency(
        &self,
        auth_session: Uuid,
        id: Uuid,
        now_ms: u64,
    ) -> Option<RequestId> {
        self.idempotency
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lookup(IdempotencyKey { auth_session, id }, now_ms)
    }

    pub(crate) fn try_admit_mutation(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        admission: MutationAdmission,
    ) -> Result<IdempotentSubmission, AdmissionError> {
        let MutationAdmission {
            auth_session,
            idempotency_id,
            descriptor,
            now_ms,
            dispatch_guard,
        } = admission;
        let idempotency_key = IdempotencyKey {
            auth_session,
            id: idempotency_id,
        };
        let reservation = {
            let mut table = self
                .idempotency
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match table.reserve(idempotency_key, descriptor, now_ms) {
                IdempotencyLookup::New => Some(IdempotencyReservation {
                    key: idempotency_key,
                }),
                IdempotencyLookup::Existing(request_id) => {
                    return Ok(IdempotentSubmission::Existing(request_id));
                }
                IdempotencyLookup::InFlight => return Err(AdmissionError::Capacity),
                IdempotencyLookup::DescriptorMismatch => {
                    return Err(AdmissionError::IdempotencyConflict);
                }
                IdempotencyLookup::Capacity => return Err(AdmissionError::Capacity),
            }
        };
        match self.try_admit_inner(
            key,
            command,
            reservation,
            AdmissionOptions {
                dispatch_guard: Some(dispatch_guard),
                ..AdmissionOptions::default()
            },
        ) {
            Ok(submission) => Ok(IdempotentSubmission::Submitted(submission)),
            Err(error) => {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(idempotency_key);
                Err(error)
            }
        }
    }

    /// Reserve idempotency and all bounded bridge resources for a saved
    /// password mutation before its browser transfer is announced. The
    /// reservation fixes its maximum command allocation internally.
    pub(crate) fn try_reserve_mutation(
        &self,
        key: RequestOwnerKey,
        admission: MutationAdmission,
    ) -> Result<ReservedMutation, AdmissionError> {
        let MutationAdmission {
            auth_session,
            idempotency_id,
            descriptor,
            now_ms,
            dispatch_guard,
        } = admission;
        if self.closed.load(Ordering::Acquire) {
            return Err(AdmissionError::Closed);
        }
        if key.epoch() != self.epoch {
            return Err(AdmissionError::WrongEpoch);
        }
        if !matches!(key, RequestOwnerKey::Wire { .. }) {
            return Err(AdmissionError::WrongRequestKind);
        }

        let idempotency_key = IdempotencyKey {
            auth_session,
            id: idempotency_id,
        };
        let idempotency = {
            let mut table = self
                .idempotency
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match table.reserve(idempotency_key, descriptor, now_ms) {
                IdempotencyLookup::New => IdempotencyReservation {
                    key: idempotency_key,
                },
                IdempotencyLookup::Existing(request_id) => {
                    return Ok(ReservedMutation::Existing(request_id));
                }
                IdempotencyLookup::InFlight => return Ok(ReservedMutation::InFlight),
                IdempotencyLookup::Capacity => return Err(AdmissionError::Capacity),
                IdempotencyLookup::DescriptorMismatch => {
                    return Err(AdmissionError::IdempotencyConflict);
                }
            }
        };

        let reserved = (|| {
            let credit = self.credits.acquire(key)?;
            let command_reservation = self
                .command_pool
                .reserve(SECRET_MUTATION_COMMAND_BYTES)
                .ok_or(AdmissionError::ResourceLimit)?;
            let result_reservation = self
                .result_pool
                .reserve(
                    result_reservation_bytes(ResultClass::Standard)
                        .ok_or(AdmissionError::ResourceLimit)?,
                )
                .ok_or(AdmissionError::ResourceLimit)?;
            let frame_reservation = self
                .frame_pool
                .reserve()
                .ok_or(AdmissionError::ResourceLimit)?;
            Ok::<_, AdmissionError>((
                credit,
                command_reservation,
                result_reservation,
                frame_reservation,
            ))
        })();
        let (credit, command_reservation, result_reservation, frame_reservation) = match reserved {
            Ok(value) => value,
            Err(error) => {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove_unassigned(idempotency.key, descriptor);
                return Err(error);
            }
        };
        Ok(ReservedMutation::Reserved(Box::new(MutationReservation {
            bridge: self.clone(),
            key,
            idempotency: Some(idempotency),
            descriptor,
            command_reservation: Some(command_reservation),
            result_reservation: Some(result_reservation),
            frame_reservation: Some(frame_reservation),
            credit: Some(credit),
            dispatch_guard: Some(dispatch_guard),
        })))
    }

    fn try_admit_inner(
        &self,
        key: RequestOwnerKey,
        command: AppCommand,
        idempotency: Option<IdempotencyReservation>,
        options: AdmissionOptions,
    ) -> Result<BridgeSubmission, AdmissionError> {
        let AdmissionOptions {
            dispatch_guard,
            control_claim,
            rdp_resync,
            local_completion,
            closing_wire_session_id,
            quick_connect,
        } = options;
        if self.closed.load(Ordering::Acquire) {
            return Err(AdmissionError::Closed);
        }
        if key.epoch() != self.epoch {
            return Err(AdmissionError::WrongEpoch);
        }
        if !key.valid_for(&command) {
            return Err(AdmissionError::WrongRequestKind);
        }

        let command_bytes = command
            .capacity_bytes()
            .map_err(|_| AdmissionError::ResourceLimit)?;
        let result_bytes = result_reservation_bytes(command.result_class())
            .ok_or(AdmissionError::ResourceLimit)?;
        let credit = self.credits.acquire(key)?;
        let command_reservation = self
            .command_pool
            .reserve(command_bytes)
            .ok_or(AdmissionError::ResourceLimit)?;
        let result_reservation = self
            .result_pool
            .reserve(result_bytes)
            .ok_or(AdmissionError::ResourceLimit)?;
        let frame_reservation = self
            .frame_pool
            .reserve()
            .ok_or(AdmissionError::ResourceLimit)?;
        let binding = next_binding().ok_or(AdmissionError::Capacity)?;
        let delivery_live = Arc::new(AtomicBool::new(true));
        let (reply, response) = mpsc::channel(1);
        let (key, credit) = (key, credit);
        let request = BridgeRequest {
            key,
            binding,
            delivery_live: Arc::clone(&delivery_live),
            open_session: matches!(&command, AppCommand::OpenSession { .. }),
            command,
            credit,
            command_reservation,
            result_reservation,
            frame_reservation,
            idempotency,
            dispatch_guard,
            control_claim,
            rdp_resync,
            local_completion,
            closing_wire_session_id,
            quick_connect,
            reply,
        };

        match self.ingress.try_send(request) {
            Ok(()) => {
                self.wake.notify_one();
                Ok(BridgeSubmission {
                    response,
                    delivery: DeliveryHandle {
                        issuer: self.issuer,
                        key,
                        binding,
                        delivery_live,
                        receipt_sender: self.receipt_sender.clone(),
                        wake: Arc::clone(&self.wake),
                        armed: true,
                    },
                })
            }
            Err(mpsc::error::TrySendError::Full(request)) => {
                drop(request);
                Err(AdmissionError::Capacity)
            }
            Err(mpsc::error::TrySendError::Closed(request)) => {
                drop(request);
                Err(AdmissionError::Closed)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionCancelRequestError {
    StaleBinding,
    Capacity,
}

fn result_reservation_bytes(class: ResultClass) -> Option<usize> {
    let transfer = if matches!(class, ResultClass::Workspace) {
        WORKSPACE_TRANSFER_BYTES
    } else {
        0
    };
    class.limit().checked_add(transfer)
}

fn next_binding() -> Option<u64> {
    NEXT_BINDING
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .ok()
}

struct CreditPool {
    issuer: u64,
    active: Mutex<HashSet<RequestOwnerKey>>,
}

impl CreditPool {
    fn acquire(self: &Arc<Self>, key: RequestOwnerKey) -> Result<RequestCredit, AdmissionError> {
        let mut active = lock(&self.active);
        if active.contains(&key) {
            return Err(AdmissionError::Duplicate);
        }
        if active.len() >= REQUEST_CREDITS {
            return Err(AdmissionError::Capacity);
        }
        active.insert(key);
        Ok(RequestCredit {
            pool: Arc::clone(self),
            key,
        })
    }
}

struct RequestCredit {
    pool: Arc<CreditPool>,
    key: RequestOwnerKey,
}

impl std::fmt::Debug for RequestCredit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestCredit([issuer and owner bound])")
    }
}

impl Drop for RequestCredit {
    fn drop(&mut self) {
        let removed = lock(&self.pool.active).remove(&self.key);
        debug_assert!(removed, "request credit is released exactly once");
    }
}

#[derive(Clone)]
struct BytePool {
    used: Arc<Mutex<usize>>,
    limit: usize,
}

impl BytePool {
    fn new(limit: usize) -> Self {
        Self {
            used: Arc::new(Mutex::new(0)),
            limit,
        }
    }

    fn reserve(&self, bytes: usize) -> Option<ByteReservation> {
        let mut used = lock(&self.used);
        let next = used.checked_add(bytes)?;
        if next > self.limit {
            return None;
        }
        *used = next;
        Some(ByteReservation {
            pool: self.clone(),
            bytes,
        })
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        *lock(&self.used)
    }
}

struct ByteReservation {
    pool: BytePool,
    bytes: usize,
}

impl std::fmt::Debug for ByteReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ByteReservation([bounded])")
    }
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        let mut used = lock(&self.pool.used);
        debug_assert!(
            *used >= self.bytes,
            "reservation accounting cannot underflow"
        );
        *used = used.saturating_sub(self.bytes);
    }
}

#[derive(Clone)]
struct SlotPool {
    used: Arc<Mutex<usize>>,
    limit: usize,
}

impl SlotPool {
    fn new(limit: usize) -> Self {
        Self {
            used: Arc::new(Mutex::new(0)),
            limit,
        }
    }

    fn reserve(&self) -> Option<SlotReservation> {
        let mut used = lock(&self.used);
        let next = used.checked_add(FRAME_SLOT_BYTES)?;
        if next > self.limit {
            return None;
        }
        *used = next;
        Some(SlotReservation {
            pool: self.clone(),
            bytes: FRAME_SLOT_BYTES,
        })
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        *lock(&self.used)
    }
}

struct SlotReservation {
    pool: SlotPool,
    bytes: usize,
}

impl std::fmt::Debug for SlotReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FrameReservation([bounded])")
    }
}

impl Drop for SlotReservation {
    fn drop(&mut self) {
        let mut used = lock(&self.pool.used);
        debug_assert!(
            *used >= self.bytes,
            "frame-slot accounting cannot underflow"
        );
        *used = used.saturating_sub(self.bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeliveryOutcome {
    Written,
    Disconnected,
}

struct BoundWriterReceipt {
    issuer: u64,
    key: RequestOwnerKey,
    binding: u64,
    outcome: DeliveryOutcome,
}

impl std::fmt::Debug for BoundWriterReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundWriterReceipt([issuer, socket, session and request bound])")
    }
}

/// Socket-lifetime capability returned only to the trusted server task. Drop
/// settles a live or pending request as disconnected; browser input cannot
/// construct or submit this receipt.
pub(crate) struct DeliveryHandle {
    issuer: u64,
    key: RequestOwnerKey,
    binding: u64,
    delivery_live: Arc<AtomicBool>,
    receipt_sender: mpsc::Sender<BoundWriterReceipt>,
    wake: Arc<Notify>,
    armed: bool,
}

impl std::fmt::Debug for DeliveryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeliveryHandle([server-only, bound])")
    }
}

impl DeliveryHandle {
    #[cfg(test)]
    fn written(mut self, receipt: WriterReceipt) -> bool {
        if self.issuer != receipt.issuer
            || self.key != receipt.key
            || self.binding != receipt.binding
            || !Arc::ptr_eq(&self.delivery_live, &receipt.delivery_live)
        {
            return false;
        }
        self.armed = false;
        receipt.send(DeliveryOutcome::Written);
        true
    }

    #[cfg(test)]
    fn disconnect(mut self) {
        self.armed = false;
        self.send(DeliveryOutcome::Disconnected);
    }

    fn send(&self, outcome: DeliveryOutcome) {
        if self
            .delivery_live
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        send_receipt(
            &self.receipt_sender,
            BoundWriterReceipt {
                issuer: self.issuer,
                key: self.key,
                binding: self.binding,
                outcome,
            },
            &self.wake,
        );
    }
}

impl Drop for DeliveryHandle {
    fn drop(&mut self) {
        if self.armed {
            self.send(DeliveryOutcome::Disconnected);
        }
    }
}

/// One-use capability created for a completion and delivered only to its
/// trusted socket writer. It is minted after C1 completion and therefore
/// cannot settle a request before it is actually writable.
pub(crate) struct WriterReceipt {
    issuer: u64,
    key: RequestOwnerKey,
    binding: u64,
    delivery_live: Arc<AtomicBool>,
    receipt_sender: mpsc::Sender<BoundWriterReceipt>,
    wake: Arc<Notify>,
}

impl std::fmt::Debug for WriterReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriterReceipt([server-only, bound])")
    }
}

impl WriterReceipt {
    fn send(self, outcome: DeliveryOutcome) {
        if self
            .delivery_live
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        send_receipt(
            &self.receipt_sender,
            BoundWriterReceipt {
                issuer: self.issuer,
                key: self.key,
                binding: self.binding,
                outcome,
            },
            &self.wake,
        );
    }
}

fn send_receipt(
    sender: &mpsc::Sender<BoundWriterReceipt>,
    receipt: BoundWriterReceipt,
    wake: &Notify,
) {
    match sender.try_send(receipt) {
        Ok(()) => wake.notify_one(),
        Err(mpsc::error::TrySendError::Closed(_)) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug_assert!(false, "bounded receipt capacity covers one per credit");
        }
    }
}

struct PendingRequest {
    key: RequestOwnerKey,
    binding: u64,
    delivery_live: Arc<AtomicBool>,
    request_id: RequestId,
    open_session: bool,
    state: PendingState,
    session: Option<(SessionId, u64)>,
    closing_session: Option<(SessionId, u64, cm_web_protocol::CanonicalUuid)>,
    responded_challenge: Option<PendingChallengeResponse>,
    quick_connect_ticket: Option<OpenSessionTicket>,
    _credit: RequestCredit,
    _result_reservation: ByteReservation,
    _frame_reservation: SlotReservation,
    reply: mpsc::Sender<BridgeResponse>,
}

#[derive(Clone, Copy)]
struct PendingChallengeResponse {
    session_id: SessionId,
    generation: u64,
    owner: SessionOwner,
    consumed: crate::session_registry::ConsumedChallengeBinding,
}

struct OpenSessionTicket {
    ticket: OpenSessionDispatchTicket,
    cancellation: Option<OpenSessionCancelReason>,
    gate_registration: Option<QuickConnectGateRegistration>,
}

struct QuickConnectSession {
    owner: SessionOwner,
    session_id: SessionId,
    generation: u64,
    _gate_registration: QuickConnectGateRegistration,
}

struct PendingGateRetirement {
    ticket: OpenSessionDispatchTicket,
    _gate_registration: QuickConnectGateRegistration,
    exact_session: Option<(SessionId, u64)>,
}

struct LocalControlPending {
    binding: u64,
    delivery_live: Arc<AtomicBool>,
    _credit: RequestCredit,
    _result_reservation: ByteReservation,
    _frame_reservation: SlotReservation,
}

struct HeldSessionNotification {
    session_id: SessionId,
    generation: u64,
    delivery: NotificationDelivery,
}

impl std::fmt::Debug for PendingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingRequest([command/result/owner details redacted])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingState {
    C1Accepted,
    DisconnectedAwaitingCompletion,
    Writing,
}

/// Event-loop-local bridge owner. The `Rc` marker deliberately keeps this
/// value (and its native application facade) on its construction thread.
pub(crate) struct BridgeOwner<A: ApplicationDeliverySource> {
    epoch: u64,
    issuer: u64,
    delivery_source: A,
    ingress: mpsc::Receiver<BridgeRequest>,
    quick_connect_controls: mpsc::Receiver<QuickConnectControl>,
    receipts: mpsc::Receiver<BoundWriterReceipt>,
    receipt_sender: mpsc::Sender<BoundWriterReceipt>,
    wake: Arc<Notify>,
    closed: Arc<AtomicBool>,
    idempotency: Arc<Mutex<IdempotencyTable>>,
    sessions: Arc<Mutex<SessionRegistry>>,
    retention_auth: Arc<Mutex<Option<AuthManager>>>,
    notification_writers: Arc<Mutex<NotificationWriters>>,
    native_session_cancellations: Arc<NativeSessionCancellationQueue>,
    terminal_stream: Arc<Mutex<TerminalStreamRegistry>>,
    rdp_stream: Arc<Mutex<RdpFrameStreamRegistry>>,
    native_retirements: u64,
    last_native_retirement_summary: u64,
    preopen_notifications: [Option<HeldSessionNotification>; MAX_PREOPEN_NOTIFICATIONS],
    cancelled_preopen_sessions: [Option<(SessionId, u64)>; MAX_CANCELLED_PREOPEN_SESSIONS],
    cancelled_preopen_overflow: bool,
    pending: HashMap<RequestOwnerKey, PendingRequest>,
    quick_connect_reservations: HashMap<QuickConnectReservationId, ReservedQuickConnect>,
    quick_connect_sessions:
        [Option<QuickConnectSession>; crate::session_registry::MAX_LIVE_SESSION_BINDINGS],
    pending_gate_retirements: [Option<PendingGateRetirement>; MAX_PENDING_GATE_RETIREMENTS],
    overflow_gate_retirement: Option<PendingGateRetirement>,
    local_control_pending: HashMap<RequestOwnerKey, LocalControlPending>,
    by_request_id: HashMap<RequestId, RequestOwnerKey>,
    _local: PhantomData<Rc<()>>,
}

impl<A: ApplicationDeliverySource> std::fmt::Debug for BridgeOwner<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeOwner([local, owner-bound state redacted])")
    }
}

fn terminal_session_key(
    owner: SessionOwner,
    wire_session_id: cm_web_protocol::CanonicalUuid,
    session_generation: u64,
) -> TerminalSessionKey {
    TerminalSessionKey {
        auth_session_id: owner.auth_session_id,
        socket_instance: owner.socket_instance,
        lease_generation: owner.lease_generation,
        wire_session_id,
        session_generation,
    }
}

struct RdpStreamSlot {
    key: TerminalSessionKey,
    core_session_id: SessionId,
    producer: RdpFrameProducer,
    latest_receipt: Option<NotificationDelivery>,
    inflight_receipt: Option<NotificationDelivery>,
    inflight: Option<(cm_web_protocol::CanonicalUuid, RdpFrameMetadata)>,
}

/// Fixed-cardinality owner for each exact RDP session's latest source frame,
/// producer state, and presentation-gated notification receipts.
pub(crate) struct RdpFrameStreamRegistry {
    budget: StreamStagingBudget,
    slots: [Option<RdpStreamSlot>; MAX_RDP_STREAM_SESSIONS],
    round_robin: usize,
    last_diagnostic: Option<std::time::Instant>,
    diagnostic_counts: RdpOverloadCounts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RdpOverloadCounts {
    stored_latest: u64,
    stored_replaced: u64,
    awaiting_ack: u64,
    rate_limited: u64,
}

impl RdpOverloadCounts {
    fn has_overload(self) -> bool {
        self.stored_replaced != 0 || self.awaiting_ack != 0 || self.rate_limited != 0
    }

    fn has_activity(self) -> bool {
        self.stored_latest != 0 || self.has_overload()
    }

    fn reset(&mut self) {
        *self = Self::default();
    }

    fn record(&mut self, outcome: crate::streaming::rdp::RdpOfferResult) {
        match outcome {
            crate::streaming::rdp::RdpOfferResult::StoredLatest { replaced } => {
                self.stored_latest = self.stored_latest.saturating_add(1);
                if replaced {
                    self.stored_replaced = self.stored_replaced.saturating_add(1);
                }
            }
            crate::streaming::rdp::RdpOfferResult::AwaitingAck => {
                self.awaiting_ack = self.awaiting_ack.saturating_add(1);
            }
            crate::streaming::rdp::RdpOfferResult::RateLimited => {
                self.rate_limited = self.rate_limited.saturating_add(1);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RdpOverloadSummary {
    counts: RdpOverloadCounts,
    active_streams: usize,
    ledger_used: usize,
    ledger_peak: usize,
    ledger_limit: usize,
}

impl RdpOverloadSummary {
    pub(crate) fn emit(self, final_summary: bool) {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "rdp_stream_overload phase={} stored_latest={} stored_replaced={} awaiting_ack={} rate_limited={} active_streams={} ledger_used={} ledger_peak={} ledger_limit={}",
            if final_summary { "final" } else { "periodic" },
            self.counts.stored_latest,
            self.counts.stored_replaced,
            self.counts.awaiting_ack,
            self.counts.rate_limited,
            self.active_streams,
            self.ledger_used,
            self.ledger_peak,
            self.ledger_limit,
        );
    }
}

impl RdpFrameStreamRegistry {
    pub(crate) fn new(budget: StreamStagingBudget) -> Self {
        Self {
            budget,
            slots: std::array::from_fn(|_| None),
            round_robin: 0,
            last_diagnostic: None,
            diagnostic_counts: RdpOverloadCounts::default(),
        }
    }

    fn binding_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Reserve bytes for one WebSocket record copy from the same path ledger
    /// that owns the native source, codec, and transfer allocations.
    pub(crate) fn reserve_record_copy(
        &self,
        bytes: usize,
    ) -> Result<StagingReservation, cm_core::StreamStagingBudgetError> {
        self.budget.try_reserve(bytes)
    }

    fn register(
        &mut self,
        key: TerminalSessionKey,
        core_session_id: SessionId,
    ) -> Result<(), RdpStreamError> {
        if self.slots.iter().flatten().any(|slot| {
            slot.core_session_id == core_session_id
                || (slot.key.wire_session_id == key.wire_session_id
                    && slot.key.session_generation == key.session_generation)
        }) {
            return Err(RdpStreamError::StaleGeneration);
        }
        let Some(index) = self.slots.iter().position(Option::is_none) else {
            return Err(RdpStreamError::ResourceLimit);
        };
        let producer =
            RdpFrameProducer::new(core_session_id, key.session_generation, self.budget.clone());
        self.slots[index] = Some(RdpStreamSlot {
            key,
            core_session_id,
            producer,
            latest_receipt: None,
            inflight_receipt: None,
            inflight: None,
        });
        Ok(())
    }

    pub(crate) fn offer(
        &mut self,
        key: &TerminalSessionKey,
        delivery: NotificationDelivery,
    ) -> Result<(), RdpStreamError> {
        let (session_id, generation, frame) = match delivery.notification() {
            AppNotification::RdpFrame {
                session_id,
                session_generation,
                frame,
            } => (*session_id, *session_generation, Arc::clone(frame)),
            _ => return Err(RdpStreamError::InvalidDimensions),
        };
        let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.key == *key)
        else {
            return Err(RdpStreamError::StaleGeneration);
        };
        if slot.core_session_id != session_id || slot.key.session_generation != generation {
            return Err(RdpStreamError::StaleGeneration);
        }
        let credit = delivery.staging_credit();
        let outcome = slot
            .producer
            .offer(generation, frame, credit, std::time::Instant::now())?;
        self.diagnostic_counts.record(outcome);
        match outcome {
            crate::streaming::rdp::RdpOfferResult::StoredLatest { .. } => {
                // Newest wins; replacing this receipt releases only the
                // previous delivery's inline charge while source Arc credit
                // remains paired with the producer's retained frame.
                slot.latest_receipt = Some(delivery);
            }
            crate::streaming::rdp::RdpOfferResult::AwaitingAck => {
                slot.latest_receipt = Some(delivery);
            }
            crate::streaming::rdp::RdpOfferResult::RateLimited => {
                // Newest wins; replacing this receipt releases only the
                // previous delivery's inline charge while source Arc credit
                // remains paired with the producer's retained frame.
                slot.latest_receipt = Some(delivery);
            }
        }
        Ok(())
    }

    pub(crate) fn prepare_next(
        &mut self,
        owner: SessionOwner,
        transfer_id: cm_web_protocol::CanonicalUuid,
        now: std::time::Instant,
    ) -> Result<Option<RdpFrameAnnouncement>, RdpStreamError> {
        for step in 0..MAX_RDP_STREAM_SESSIONS {
            let index = (self.round_robin + step) % MAX_RDP_STREAM_SESSIONS;
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            if !key_owned_by(&slot.key, owner) || slot.inflight.is_some() {
                continue;
            }
            let transfer = match slot.producer.prepare_next(now)? {
                RdpPrepareOutcome::Prepared(transfer) => transfer,
                RdpPrepareOutcome::Unchanged => {
                    // prepare_next clears the source frame when it matches the
                    // acknowledged baseline. Release its matching delivery
                    // receipt as well, or the inline notification credit stays
                    // pinned until another frame or session teardown.
                    drop(slot.latest_receipt.take());
                    continue;
                }
                RdpPrepareOutcome::Deferred | RdpPrepareOutcome::Idle => continue,
            };
            let metadata = transfer.metadata;
            slot.inflight = Some((transfer_id.clone(), metadata));
            // Reconnect deliberately replays the producer's retained source
            // frame after clearing the acknowledged baseline. Its original
            // notification receipt may already have been released on ACK, so
            // the cached-frame path must not require a second receipt.
            slot.inflight_receipt = slot.latest_receipt.take();
            self.round_robin = (index + 1) % MAX_RDP_STREAM_SESSIONS;
            return Ok(Some(RdpFrameAnnouncement {
                key: slot.key.clone(),
                transfer_id,
                metadata,
                payload: transfer.into_payload(),
            }));
        }
        Ok(None)
    }

    /// Start the ACK timeout only after the final DATA record for this exact
    /// transfer has been successfully written to the socket.
    pub(crate) fn mark_transfer_sent(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &cm_web_protocol::CanonicalUuid,
        metadata: RdpFrameMetadata,
        now: std::time::Instant,
    ) -> Result<(), RdpStreamError> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.key == *key)
        else {
            return Err(RdpStreamError::StaleGeneration);
        };
        if slot.inflight.as_ref() != Some(&(transfer_id.clone(), metadata)) {
            return Err(RdpStreamError::InvalidAck);
        }
        slot.producer.mark_transfer_sent(metadata, now)
    }

    pub(crate) fn acknowledge(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &cm_web_protocol::CanonicalUuid,
        metadata: RdpFrameMetadata,
        now: std::time::Instant,
    ) -> Result<RdpAckResult, RdpStreamError> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.key == *key)
        else {
            return Err(RdpStreamError::StaleGeneration);
        };
        if slot.inflight.as_ref() != Some(&(transfer_id.clone(), metadata)) {
            return Err(RdpStreamError::InvalidAck);
        }
        let result = slot.producer.acknowledge(metadata, now)?;
        if result == RdpAckResult::Accepted {
            slot.inflight = None;
            drop(slot.inflight_receipt.take());
        }
        Ok(result)
    }

    /// Settle a peer cancellation for an exact wire transfer while retaining
    /// the producer candidate so the following typed resync can target it.
    pub(crate) fn transfer_cancelled(
        &mut self,
        key: &TerminalSessionKey,
        transfer_id: &cm_web_protocol::CanonicalUuid,
    ) -> Result<(), RdpStreamError> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.key == *key)
        else {
            return Err(RdpStreamError::StaleGeneration);
        };
        if slot
            .inflight
            .as_ref()
            .is_none_or(|(id, _)| id != transfer_id)
        {
            return Err(RdpStreamError::InvalidAck);
        }
        slot.inflight = None;
        if slot.latest_receipt.is_none() {
            slot.latest_receipt = slot.inflight_receipt.take();
        } else {
            drop(slot.inflight_receipt.take());
        }
        Ok(())
    }

    pub(crate) fn inflight_transfer_id(
        &self,
        key: &TerminalSessionKey,
    ) -> Option<cm_web_protocol::CanonicalUuid> {
        self.slots
            .iter()
            .flatten()
            .find(|slot| slot.key == *key)
            .and_then(|slot| slot.inflight.as_ref().map(|(id, _)| id.clone()))
    }

    pub(crate) fn close(&mut self, key: &TerminalSessionKey) -> bool {
        let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.key == *key))
        else {
            return false;
        };
        self.slots[index].take();
        true
    }

    pub(crate) fn unregister(&mut self, key: &TerminalSessionKey) -> bool {
        self.close(key)
    }

    pub(crate) fn rebind_retained(&mut self, alias: SessionAlias) -> Result<(), RdpStreamError> {
        let Some(slot) = self.slots.iter_mut().flatten().find(|slot| {
            slot.core_session_id == alias.core_id
                && slot.key.wire_session_id.0 == alias.wire_id
                && slot.key.session_generation == alias.generation
                && slot.key.auth_session_id == alias.owner.auth_session_id
        }) else {
            return Err(RdpStreamError::StaleGeneration);
        };
        slot.producer.reset_for_reconnect()?;
        slot.inflight = None;
        drop(slot.inflight_receipt.take());
        slot.key.socket_instance = alias.owner.socket_instance;
        slot.key.lease_generation = alias.owner.lease_generation;
        Ok(())
    }

    pub(crate) fn can_rebind_retained(&self, alias: SessionAlias) -> bool {
        self.slots.iter().flatten().any(|slot| {
            slot.core_session_id == alias.core_id
                && slot.key.wire_session_id.0 == alias.wire_id
                && slot.key.session_generation == alias.generation
                && slot.key.auth_session_id == alias.owner.auth_session_id
                && slot.producer.can_reset_for_reconnect()
        })
    }

    pub(crate) fn timeout_for_owner(
        &mut self,
        owner: SessionOwner,
        now: std::time::Instant,
    ) -> Result<Vec<RdpRecoveryAction>, RdpStreamError> {
        let mut actions = Vec::new();
        actions
            .try_reserve_exact(MAX_RDP_STREAM_SESSIONS)
            .map_err(|_| RdpStreamError::ResourceLimit)?;
        for index in 0..MAX_RDP_STREAM_SESSIONS {
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            if !key_owned_by(&slot.key, owner) {
                continue;
            }
            match slot.producer.timeout(now)? {
                RdpStreamOutput::Noop => {}
                RdpStreamOutput::Abort { epoch, sequence } => {
                    let Some((transfer_id, metadata)) = slot.inflight.take() else {
                        return Err(RdpStreamError::InvalidAck);
                    };
                    if metadata.epoch != epoch || metadata.sequence != sequence {
                        return Err(RdpStreamError::InvalidAck);
                    }
                    if slot.latest_receipt.is_none() {
                        slot.latest_receipt = slot.inflight_receipt.take();
                    } else {
                        drop(slot.inflight_receipt.take());
                    }
                    actions.push(RdpRecoveryAction::CancelTransfer {
                        key: slot.key.clone(),
                        transfer_id,
                    });
                }
                RdpStreamOutput::Closed => {
                    let key = slot.key.clone();
                    let session_id = slot.core_session_id;
                    let generation = slot.key.session_generation;
                    self.slots[index].take();
                    actions.push(RdpRecoveryAction::CancelSession {
                        key,
                        session_id,
                        generation,
                    });
                }
            }
        }
        Ok(actions)
    }

    pub(crate) fn request_keyframe(
        &mut self,
        key: &TerminalSessionKey,
        epoch: u64,
        sequence: u64,
        reason: cm_web_protocol::RdpResyncReasonDto,
        now: std::time::Instant,
    ) -> Result<RdpResyncDispatch, RdpStreamError> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|slot| slot.key == *key)
        else {
            return Err(RdpStreamError::StaleGeneration);
        };
        let outcome = slot
            .producer
            .request_keyframe(epoch, sequence, reason, now)?;
        let (outcome, cancel_transfer_id) = match outcome {
            RdpResyncOutcome::KeyframeQueued => (
                cm_web_protocol::RdpFrameResyncOutcomeDto::KeyframeQueued,
                slot.inflight.as_ref().map(|(id, _)| id.clone()),
            ),
            RdpResyncOutcome::AlreadyPending => (
                cm_web_protocol::RdpFrameResyncOutcomeDto::AlreadyPending,
                None,
            ),
            RdpResyncOutcome::Stale => (cm_web_protocol::RdpFrameResyncOutcomeDto::Stale, None),
        };
        Ok(RdpResyncDispatch {
            outcome,
            cancel_transfer_id,
        })
    }

    pub(crate) fn diagnostic_summary_if_due(
        &mut self,
        now: std::time::Instant,
    ) -> Option<RdpOverloadSummary> {
        if !self.diagnostic_counts.has_overload() {
            return None;
        }
        if self.last_diagnostic.is_some_and(|last| {
            now.saturating_duration_since(last) < std::time::Duration::from_secs(30)
        }) {
            return None;
        }
        self.last_diagnostic = Some(now);
        Some(self.take_diagnostic_summary())
    }

    fn take_diagnostic_summary(&mut self) -> RdpOverloadSummary {
        let counts = self.diagnostic_counts;
        self.diagnostic_counts.reset();
        RdpOverloadSummary {
            counts,
            active_streams: self.slots.iter().flatten().count(),
            ledger_used: self.budget.used_bytes(),
            ledger_peak: self.budget.peak_bytes(),
            ledger_limit: self.budget.limit_bytes(),
        }
    }
}

impl Drop for RdpFrameStreamRegistry {
    fn drop(&mut self) {
        if self.diagnostic_counts.has_activity() {
            self.take_diagnostic_summary().emit(true);
        }
    }
}

pub(crate) struct RdpResyncDispatch {
    pub(crate) outcome: cm_web_protocol::RdpFrameResyncOutcomeDto,
    pub(crate) cancel_transfer_id: Option<cm_web_protocol::CanonicalUuid>,
}

fn key_owned_by(key: &TerminalSessionKey, owner: SessionOwner) -> bool {
    key.auth_session_id == owner.auth_session_id
        && key.socket_instance == owner.socket_instance
        && key.lease_generation == owner.lease_generation
}

pub(crate) struct RdpFrameAnnouncement {
    pub(crate) key: TerminalSessionKey,
    pub(crate) transfer_id: cm_web_protocol::CanonicalUuid,
    pub(crate) metadata: RdpFrameMetadata,
    pub(crate) payload: cm_web_protocol::TransferPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RdpRecoveryAction {
    CancelTransfer {
        key: TerminalSessionKey,
        transfer_id: cm_web_protocol::CanonicalUuid,
    },
    CancelSession {
        key: TerminalSessionKey,
        session_id: SessionId,
        generation: u64,
    },
}

#[cfg(test)]
pub(crate) fn bridge_channel<A: ApplicationDeliverySource>(
    gateway_epoch: u64,
    delivery_source: A,
) -> Result<(BridgeSender, BridgeOwner<A>), AdmissionError> {
    let staging = cm_core::StreamStagingBudget::native_gateway();
    bridge_channel_with_streams(
        gateway_epoch,
        delivery_source,
        Arc::new(Mutex::new(TerminalStreamRegistry::new(staging.clone()))),
        Arc::new(Mutex::new(RdpFrameStreamRegistry::new(staging))),
    )
}

pub(crate) fn bridge_channel_with_streams<A: ApplicationDeliverySource>(
    gateway_epoch: u64,
    delivery_source: A,
    terminal_stream: Arc<Mutex<TerminalStreamRegistry>>,
    rdp_stream: Arc<Mutex<RdpFrameStreamRegistry>>,
) -> Result<(BridgeSender, BridgeOwner<A>), AdmissionError> {
    let issuer = NEXT_ISSUER
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| AdmissionError::Capacity)?;
    let credits = Arc::new(CreditPool {
        issuer,
        active: Mutex::new(HashSet::with_capacity(REQUEST_CREDITS)),
    });
    let command_pool = BytePool::new(BRIDGE_COMMAND_BYTES);
    let result_pool = BytePool::new(GATEWAY_RESULT_BYTES);
    let frame_pool = SlotPool::new(GATEWAY_FRAME_SLOTS * FRAME_SLOT_BYTES);
    let closed = Arc::new(AtomicBool::new(false));
    let (ingress_tx, ingress_rx) = mpsc::channel(REQUEST_CREDITS);
    let (quick_connect_tx, quick_connect_rx) = mpsc::channel(REQUEST_CREDITS);
    let (receipt_tx, receipt_rx) = mpsc::channel(REQUEST_CREDITS);
    let wake = Arc::new(Notify::new());
    let idempotency = Arc::new(Mutex::new(IdempotencyTable::new()));
    let sessions = Arc::new(Mutex::new(SessionRegistry::new()));
    let retention_auth = Arc::new(Mutex::new(None));
    let notification_writers = Arc::new(Mutex::new(NotificationWriters::new()));
    let synthetic_notification_pool = BytePool::new(
        SYNTHETIC_NOTIFICATION_BYTES * MAX_NOTIFICATION_WRITERS * NOTIFICATION_QUEUE_CAPACITY,
    );
    let native_session_cancellations = Arc::new(NativeSessionCancellationQueue::new());

    Ok((
        BridgeSender {
            epoch: gateway_epoch,
            issuer,
            ingress: ingress_tx,
            quick_connect_controls: quick_connect_tx,
            receipt_sender: receipt_tx.clone(),
            wake: Arc::clone(&wake),
            credits: Arc::clone(&credits),
            command_pool,
            result_pool,
            frame_pool,
            closed: Arc::clone(&closed),
            idempotency: Arc::clone(&idempotency),
            sessions: Arc::clone(&sessions),
            retention_auth: Arc::clone(&retention_auth),
            notification_writers: Arc::clone(&notification_writers),
            synthetic_notification_pool,
            native_session_cancellations: Arc::clone(&native_session_cancellations),
        },
        BridgeOwner {
            epoch: gateway_epoch,
            issuer,
            delivery_source,
            ingress: ingress_rx,
            quick_connect_controls: quick_connect_rx,
            receipts: receipt_rx,
            receipt_sender: receipt_tx,
            wake,
            closed,
            idempotency,
            sessions,
            retention_auth,
            notification_writers,
            native_session_cancellations,
            terminal_stream,
            rdp_stream,
            native_retirements: 0,
            last_native_retirement_summary: 0,
            preopen_notifications: std::array::from_fn(|_| None),
            cancelled_preopen_sessions: [None; MAX_CANCELLED_PREOPEN_SESSIONS],
            cancelled_preopen_overflow: false,
            pending: HashMap::with_capacity(REQUEST_CREDITS),
            quick_connect_reservations: HashMap::with_capacity(MAX_QUICK_CONNECT_RESERVATIONS),
            quick_connect_sessions: std::array::from_fn(|_| None),
            pending_gate_retirements: std::array::from_fn(|_| None),
            overflow_gate_retirement: None,
            local_control_pending: HashMap::with_capacity(REQUEST_CREDITS),
            by_request_id: HashMap::with_capacity(REQUEST_CREDITS),
            _local: PhantomData,
        },
    ))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BridgePumpReport {
    service: PumpReport,
    bridge_operations: usize,
    requests_submitted: usize,
    completions_delivered: usize,
    receipts_settled: usize,
}

impl BridgePumpReport {
    fn total_operations(self) -> usize {
        self.service.dispatched + self.service.completed + self.bridge_operations
    }
}

impl<A: ApplicationDeliverySource> BridgeOwner<A> {
    pub(crate) fn begin_shutdown(&mut self, service: &mut NativeApplicationService) {
        self.stop_ingress();
        service.begin_shutdown();
    }

    fn stop_ingress(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.revoke_all_quick_connects(OpenSessionCancelReason::EpochChanged);
        self.ingress.close();
        while let Ok(request) = self.ingress.try_recv() {
            if let Some(quick_connect) = request.quick_connect.as_ref() {
                let _ =
                    self.cancel_reserved_quick_connect(quick_connect.reservation_id, request.key);
            }
            request.delivery_live.store(false, Ordering::Release);
            let _ = request
                .reply
                .try_send(BridgeResponse::Rejected(Rejection::Submit(
                    SubmitError::Closed,
                )));
        }
    }

    fn process_quick_connect_control(&mut self, control: QuickConnectControl) {
        match control {
            QuickConnectControl::Reserve {
                key,
                target,
                transfer_id,
                dispatch_guard,
                reply,
            } => {
                let result = if self.closed.load(Ordering::Acquire) {
                    Err(QuickConnectAdmissionError::ServiceStopping)
                } else if key.epoch() != self.epoch {
                    Err(QuickConnectAdmissionError::Dispatch(
                        DispatchFailure::StaleSession,
                    ))
                } else if !matches!(key, RequestOwnerKey::Wire { .. })
                    || self.quick_connect_reservations.len() >= MAX_QUICK_CONNECT_RESERVATIONS
                {
                    Err(QuickConnectAdmissionError::Capacity)
                } else if let Err(failure) = dispatch_guard.validate() {
                    Err(QuickConnectAdmissionError::Dispatch(failure))
                } else {
                    let dispatch_authority = OpenSessionDispatchAuthority::new();
                    match dispatch_guard
                        .register_quick_connect_gate(dispatch_authority.revocation_handle())
                    {
                        Err(failure) => Err(QuickConnectAdmissionError::Dispatch(failure)),
                        Ok(gate_registration) => {
                            let reservation = self.delivery_source.reserve_open_session(
                                target.clone(),
                                std::time::Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
                            );
                            match reservation {
                                Ok(service_reservation) => match next_binding() {
                                    Some(value) => {
                                        let id = QuickConnectReservationId::new(value);
                                        let previous = self.quick_connect_reservations.insert(
                                            id,
                                            ReservedQuickConnect {
                                                key,
                                                service_reservation,
                                                target,
                                                transfer_id,
                                                dispatch_guard,
                                                dispatch_authority,
                                                gate_registration,
                                                expires_at: Instant::now()
                                                    + std::time::Duration::from_millis(
                                                        cm_web_protocol::PERMIT_TTL_MS,
                                                    ),
                                            },
                                        );
                                        debug_assert!(previous.is_none());
                                        Ok(id)
                                    }
                                    None => {
                                        let _ = self
                                            .delivery_source
                                            .cancel_reserved_open_session(service_reservation);
                                        Err(QuickConnectAdmissionError::Capacity)
                                    }
                                },
                                Err(error) => Err(QuickConnectAdmissionError::Service(error)),
                            }
                        }
                    }
                };
                if let Err(result) = reply.send(result)
                    && let Ok(reservation_id) = result
                    && let Some(reservation) =
                        self.quick_connect_reservations.remove(&reservation_id)
                {
                    let _ = self
                        .delivery_source
                        .cancel_reserved_open_session(reservation.service_reservation);
                }
            }
            QuickConnectControl::CancelReserved {
                key,
                reservation_id,
                reply,
            } => {
                let result = self.cancel_reserved_quick_connect(reservation_id, key);
                let _ = reply.send(result);
            }
            QuickConnectControl::RevokeOwner {
                owner,
                reason,
                reply,
            } => {
                self.revoke_quick_connect_owner(owner, reason);
                let _ = reply.send(());
            }
        }
    }

    fn cancel_reserved_quick_connect(
        &mut self,
        reservation_id: QuickConnectReservationId,
        key: RequestOwnerKey,
    ) -> Result<(), OpenSessionAdmissionError> {
        if self
            .quick_connect_reservations
            .get(&reservation_id)
            .is_none_or(|reservation| reservation.key != key)
        {
            return Err(OpenSessionAdmissionError::StaleReservation);
        }
        let reservation = self
            .quick_connect_reservations
            .remove(&reservation_id)
            .expect("reservation was checked above");
        self.delivery_source
            .cancel_reserved_open_session(reservation.service_reservation)
    }

    fn expire_quick_connect_reservations(&mut self, now: Instant) {
        let mut expired = [None; MAX_QUICK_CONNECT_RESERVATIONS];
        let mut expired_len = 0;
        for (id, reservation) in &self.quick_connect_reservations {
            if reservation.expires_at <= now && expired_len < expired.len() {
                expired[expired_len] = Some(*id);
                expired_len += 1;
            }
        }
        for id in expired.into_iter().flatten() {
            if let Some(reservation) = self.quick_connect_reservations.remove(&id) {
                let _ = self
                    .delivery_source
                    .cancel_reserved_open_session(reservation.service_reservation);
            }
        }
    }

    fn revoke_quick_connect_owner(&mut self, owner: SessionOwner, reason: OpenSessionCancelReason) {
        let mut reserved = [None; MAX_QUICK_CONNECT_RESERVATIONS];
        let mut reserved_len = 0;
        for (id, value) in &self.quick_connect_reservations {
            if value.key.session_owner() == Some(owner) && reserved_len < reserved.len() {
                reserved[reserved_len] = Some(*id);
                reserved_len += 1;
            }
        }
        for id in reserved.into_iter().flatten() {
            if let Some(value) = self.quick_connect_reservations.remove(&id) {
                let _ = self
                    .delivery_source
                    .cancel_reserved_open_session(value.service_reservation);
            }
        }
        for pending in self.pending.values_mut() {
            if pending.key.session_owner() == Some(owner)
                && let Some(open) = pending.quick_connect_ticket.as_mut()
            {
                let _ = self
                    .delivery_source
                    .cancel_queued_open_session(&open.ticket, reason);
                open.cancellation = Some(reason);
            }
        }
        // Only the bounded Quick Connect set is revoked here. Saved sessions
        // keep their existing owner/disconnect grace behavior.
        let mut matching = self
            .quick_connect_sessions
            .iter()
            .flatten()
            .filter(|session| session.owner == owner)
            .map(|session| (session.session_id, session.generation));
        let sessions =
            std::array::from_fn::<_, MAX_QUICK_CONNECT_RESERVATIONS, _>(|_| matching.next());
        for (session_id, generation) in sessions.into_iter().flatten() {
            self.cancel_session(session_id, generation);
        }
    }

    fn revoke_all_quick_connects(&mut self, reason: OpenSessionCancelReason) {
        let reservations = std::mem::take(&mut self.quick_connect_reservations);
        for (_, value) in reservations {
            let _ = self
                .delivery_source
                .cancel_reserved_open_session(value.service_reservation);
        }
        for pending in self.pending.values_mut() {
            if let Some(open) = pending.quick_connect_ticket.as_mut() {
                let _ = self
                    .delivery_source
                    .cancel_queued_open_session(&open.ticket, reason);
                open.cancellation = Some(reason);
            }
        }
        let mut sessions = self
            .quick_connect_sessions
            .iter()
            .flatten()
            .map(|session| (session.session_id, session.generation));
        let sessions =
            std::array::from_fn::<_, MAX_QUICK_CONNECT_RESERVATIONS, _>(|_| sessions.next());
        for (session_id, generation) in sessions.into_iter().flatten() {
            self.cancel_session(session_id, generation);
        }
    }

    fn retain_gate_until_exact_retirement(
        &mut self,
        ticket: OpenSessionDispatchTicket,
        gate_registration: QuickConnectGateRegistration,
        exact_session: Option<(SessionId, u64)>,
    ) {
        if let Some(slot) = self
            .pending_gate_retirements
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(PendingGateRetirement {
                ticket,
                _gate_registration: gate_registration,
                exact_session,
            });
        } else {
            // The main table is bounded by eight current C1 allocations plus
            // eight already-published retirement notices. If that proven bound
            // is violated, close bridge ingress and retain one invariant alarm
            // in owned storage; never drop a still-live auth gate.
            self.stop_ingress();
            if self.overflow_gate_retirement.is_some() {
                // There can be at most MAX_SERVICE_SESSIONS live allocations
                // and the normal table already owns the entire published
                // retirement queue. A second overflow contradicts those
                // service bounds, so terminate rather than release a live gate.
                std::process::abort();
            }
            self.overflow_gate_retirement = Some(PendingGateRetirement {
                ticket,
                _gate_registration: gate_registration,
                exact_session,
            });
        }
    }

    fn poll_gate_retirements(&mut self) {
        for slot in &mut self.pending_gate_retirements {
            if slot.as_ref().is_some_and(|pending| {
                pending.exact_session.is_none()
                    && pending.ticket.state() == OpenSessionDispatchState::CancelledAfterHandoff
            }) {
                *slot = None;
            }
        }
        if self
            .overflow_gate_retirement
            .as_ref()
            .is_some_and(|pending| {
                pending.exact_session.is_none()
                    && pending.ticket.state() == OpenSessionDispatchState::CancelledAfterHandoff
            })
        {
            self.overflow_gate_retirement = None;
        }
    }

    fn release_exact_gate_retirement(&mut self, session_id: SessionId, generation: u64) {
        for slot in &mut self.pending_gate_retirements {
            if slot
                .as_ref()
                .is_some_and(|pending| pending.exact_session == Some((session_id, generation)))
            {
                *slot = None;
                break;
            }
        }
        if self
            .overflow_gate_retirement
            .as_ref()
            .is_some_and(|pending| pending.exact_session == Some((session_id, generation)))
        {
            self.overflow_gate_retirement = None;
        }
    }

    fn track_quick_connect_session(
        &mut self,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
        gate_registration: QuickConnectGateRegistration,
    ) -> Result<(), QuickConnectGateRegistration> {
        if self
            .quick_connect_sessions
            .iter()
            .flatten()
            .any(|session| session.session_id == session_id && session.generation == generation)
        {
            return Err(gate_registration);
        }
        let Some(slot) = self
            .quick_connect_sessions
            .iter_mut()
            .find(|slot| slot.is_none())
        else {
            return Err(gate_registration);
        };
        *slot = Some(QuickConnectSession {
            owner,
            session_id,
            generation,
            _gate_registration: gate_registration,
        });
        Ok(())
    }

    fn register_pending_quick_connect_session(
        &mut self,
        key: RequestOwnerKey,
        owner: SessionOwner,
        session_id: SessionId,
        generation: u64,
    ) -> bool {
        let open = self
            .pending
            .get_mut(&key)
            .and_then(|pending| pending.quick_connect_ticket.take());
        let Some(mut open) = open else {
            return false;
        };
        let Some(gate_registration) = open.gate_registration.take() else {
            return false;
        };
        match self.track_quick_connect_session(owner, session_id, generation, gate_registration) {
            Ok(()) => true,
            Err(gate_registration) => {
                self.retain_gate_until_exact_retirement(
                    open.ticket,
                    gate_registration,
                    Some((session_id, generation)),
                );
                false
            }
        }
    }

    fn retain_pending_gate_if_retiring(&mut self, key: RequestOwnerKey) {
        let open = self
            .pending
            .get_mut(&key)
            .and_then(|pending| pending.quick_connect_ticket.take());
        let Some(mut open) = open else {
            return;
        };
        let Some(gate_registration) = open.gate_registration.take() else {
            return;
        };
        if open.ticket.state() == OpenSessionDispatchState::Retiring {
            self.retain_gate_until_exact_retirement(open.ticket, gate_registration, None);
        }
    }

    fn retain_pending_gate_until_exact_retirement(
        &mut self,
        key: RequestOwnerKey,
        session_id: SessionId,
        generation: u64,
    ) {
        let open = self
            .pending
            .get_mut(&key)
            .and_then(|pending| pending.quick_connect_ticket.take());
        let Some(mut open) = open else {
            return;
        };
        let Some(gate_registration) = open.gate_registration.take() else {
            return;
        };
        self.retain_gate_until_exact_retirement(
            open.ticket,
            gate_registration,
            Some((session_id, generation)),
        );
    }

    fn forget_quick_connect_session(&mut self, session_id: SessionId, generation: u64) {
        if let Some(slot) = self.quick_connect_sessions.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|session| {
                session.session_id == session_id && session.generation == generation
            })
        }) {
            *slot = None;
        }
    }

    fn poll_quick_connect_cancellations(&mut self) {
        let mut retiring = Vec::new();
        let mut terminal = Vec::new();
        for (key, pending) in &mut self.pending {
            let Some(open) = pending.quick_connect_ticket.as_mut() else {
                continue;
            };
            if let Some(reason) = open.cancellation {
                let _ = self
                    .delivery_source
                    .cancel_queued_open_session(&open.ticket, reason);
            }
            match open.ticket.state() {
                OpenSessionDispatchState::Retiring => retiring.push(*key),
                OpenSessionDispatchState::CancelledBeforeProviderHandoff
                | OpenSessionDispatchState::CancelledAfterHandoff => terminal.push(*key),
                _ => {}
            }
        }
        for key in retiring {
            self.retain_pending_gate_if_retiring(key);
        }
        for key in terminal {
            if let Some(pending) = self.pending.get_mut(&key) {
                // The provider ticket has reached a cancellation terminal
                // state. Dropping the registration now releases its auth gate.
                pending.quick_connect_ticket = None;
            }
        }
    }

    /// Run on the local application owner thread. The caller owns service
    /// finalization after the stop signal; this loop never starts a second
    /// service pump within a tick.
    pub(crate) async fn pump_interval_loop(
        &mut self,
        service: &mut NativeApplicationService,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut interval = tokio::time::interval(OWNER_PUMP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => {
                    self.begin_shutdown(service);
                    return;
                }
                _ = interval.tick() => {
                    // Ticks always win over a pending coalesced wake, so a
                    // continuously busy transport cannot delay C1 pumping.
                    self.pump(service);
                }
                _ = self.wake.notified() => {
                    self.process_wake_turn();
                }
            }
        }
    }

    /// Ingress and terminal delivery can be settled as soon as their bounded
    /// channel reports activity. This turn does not pump the native service or
    /// collect C1 completions; those remain tick-driven. The bounded channels
    /// retain every event while Notify coalesces arbitrarily many wakeups.
    pub(crate) fn process_wake_turn(&mut self) -> usize {
        self.expire_quick_connect_reservations(Instant::now());
        self.expire_retained_sessions(std::time::Instant::now());
        self.poll_gate_retirements();
        self.poll_quick_connect_cancellations();
        let mut processed = 0;
        while processed < WAKE_TURN_BUDGET {
            if let Some(cancellation) = self.native_session_cancellations.take() {
                processed += 1;
                let owner_matches = {
                    let sessions = lock(&self.sessions);
                    match cancellation.action {
                        NativeSessionRecoveryAction::Cancel => {
                            sessions
                                .owner_for_core(cancellation.session_id, cancellation.generation)
                                == Some(cancellation.owner)
                        }
                        NativeSessionRecoveryAction::RefreshSurface => {
                            sessions.active_owner_for_core(
                                cancellation.session_id,
                                cancellation.generation,
                            ) == Some(cancellation.owner)
                        }
                    }
                };
                let writer_available = lock(&self.notification_writers)
                    .sender(cancellation.owner)
                    .is_some();
                if owner_matches
                    && (cancellation.action == NativeSessionRecoveryAction::Cancel
                        || writer_available)
                {
                    match cancellation.action {
                        NativeSessionRecoveryAction::Cancel => {
                            if self
                                .delivery_source
                                .cancel_session(cancellation.session_id, cancellation.generation)
                                .is_ok()
                            {
                                lock(&self.sessions).mark_close_acknowledgeable(
                                    cancellation.session_id,
                                    cancellation.generation,
                                );
                            }
                        }
                        NativeSessionRecoveryAction::RefreshSurface => {
                            let _ = self.delivery_source.request_surface_resync(
                                cancellation.session_id,
                                cancellation.generation,
                            );
                        }
                    }
                }
                continue;
            }
            if let Ok(control) = self.quick_connect_controls.try_recv() {
                processed += 1;
                self.process_quick_connect_control(control);
                continue;
            }
            if let Ok(request) = self.ingress.try_recv() {
                processed += 1;
                self.submit_request(request, &mut BridgePumpReport::default());
                continue;
            }
            if let Ok(receipt) = self.receipts.try_recv() {
                processed += 1;
                self.settle_receipt(receipt);
                continue;
            }
            if self.flush_one_preopen_notification() {
                processed += 1;
                continue;
            }
            break;
        }
        if !self.ingress.is_empty()
            || !self.quick_connect_controls.is_empty()
            || !self.receipts.is_empty()
        {
            self.wake.notify_one();
        }
        processed
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.pending.is_empty()
            && self.local_control_pending.is_empty()
            && self.ingress.is_empty()
            && self.quick_connect_controls.is_empty()
            && self.quick_connect_reservations.is_empty()
            && self.preopen_notifications.iter().all(Option::is_none)
    }

    /// Run one bounded owner turn. G2a's service and this bridge share a
    /// 64-operation ceiling; service work is charged first, then at most the
    /// remaining operations are spent on bridge admission, receipts, and C1
    /// event consumption.
    pub(crate) fn pump(&mut self, service: &mut NativeApplicationService) -> BridgePumpReport {
        self.pump_after(service.pump())
    }

    pub(crate) fn pump_after(&mut self, service_report: PumpReport) -> BridgePumpReport {
        self.expire_quick_connect_reservations(Instant::now());
        self.expire_retained_sessions(std::time::Instant::now());
        self.poll_gate_retirements();
        self.poll_quick_connect_cancellations();
        self.cancel_sessions_for_closed_writers();
        let used = (service_report.dispatched + service_report.completed).min(REQUEST_CREDITS);
        let mut remaining = REQUEST_CREDITS - used;
        let mut report = BridgePumpReport {
            service: service_report,
            ..BridgePumpReport::default()
        };

        while remaining > 0 {
            if let Some(cancellation) = self.native_session_cancellations.take() {
                remaining -= 1;
                report.bridge_operations += 1;
                let owner_matches = {
                    let sessions = lock(&self.sessions);
                    match cancellation.action {
                        NativeSessionRecoveryAction::Cancel => {
                            sessions
                                .owner_for_core(cancellation.session_id, cancellation.generation)
                                == Some(cancellation.owner)
                        }
                        NativeSessionRecoveryAction::RefreshSurface => {
                            sessions.active_owner_for_core(
                                cancellation.session_id,
                                cancellation.generation,
                            ) == Some(cancellation.owner)
                        }
                    }
                };
                let writer_available = lock(&self.notification_writers)
                    .sender(cancellation.owner)
                    .is_some();
                if owner_matches
                    && (cancellation.action == NativeSessionRecoveryAction::Cancel
                        || writer_available)
                {
                    match cancellation.action {
                        NativeSessionRecoveryAction::Cancel => {
                            if self
                                .delivery_source
                                .cancel_session(cancellation.session_id, cancellation.generation)
                                .is_ok()
                            {
                                lock(&self.sessions).mark_close_acknowledgeable(
                                    cancellation.session_id,
                                    cancellation.generation,
                                );
                            }
                        }
                        NativeSessionRecoveryAction::RefreshSurface => {
                            let _ = self.delivery_source.request_surface_resync(
                                cancellation.session_id,
                                cancellation.generation,
                            );
                        }
                    }
                }
                continue;
            }
            // Consume completed opens before their retirement evidence so a
            // same-turn SessionOpened result installs the exact binding that
            // the following notice retires. Both queues still precede any
            // replacement Quick Connect reservation or open.
            if let Some(event) = self.delivery_source.try_recv_delivery() {
                remaining -= 1;
                report.bridge_operations += 1;
                self.consume_event(event, &mut report);
                continue;
            }
            if let Some(retirement) = self.delivery_source.try_recv_retired_session() {
                remaining -= 1;
                report.bridge_operations += 1;
                self.consume_retirement(retirement);
                continue;
            }
            if let Ok(control) = self.quick_connect_controls.try_recv() {
                remaining -= 1;
                report.bridge_operations += 1;
                self.process_quick_connect_control(control);
                continue;
            }
            if let Ok(request) = self.ingress.try_recv() {
                remaining -= 1;
                report.bridge_operations += 1;
                self.submit_request(request, &mut report);
                continue;
            }
            if let Ok(receipt) = self.receipts.try_recv() {
                remaining -= 1;
                report.bridge_operations += 1;
                if self.settle_receipt(receipt) {
                    report.receipts_settled += 1;
                }
                continue;
            }
            if self.flush_one_preopen_notification() {
                remaining -= 1;
                report.bridge_operations += 1;
                continue;
            }
            break;
        }
        debug_assert!(report.total_operations() <= REQUEST_CREDITS);
        // The native owner interval is the bounded retry point for retirement
        // summaries whose stream credits drain after the binding retirement.
        self.emit_native_retirement_summary(false);
        report
    }

    fn consume_retirement(&mut self, retirement: SessionRetirement) {
        self.release_exact_gate_retirement(retirement.session_id, retirement.session_generation);
        self.forget_quick_connect_session(retirement.session_id, retirement.session_generation);
        let session_key = {
            let mut sessions = lock(&self.sessions);
            let owner =
                sessions.owner_for_core(retirement.session_id, retirement.session_generation);
            let wire_id =
                sessions.wire_for_core(retirement.session_id, retirement.session_generation);
            sessions.retire(retirement.session_id, retirement.session_generation);
            owner.zip(wire_id)
        };
        if let Some((owner, wire_id)) = session_key {
            let key = terminal_session_key(owner, wire_id, retirement.session_generation);
            let mut stream = lock(&self.terminal_stream);
            let _ = stream.close(&key);
            let _ = stream.unregister(&key);
            drop(stream);
            let _ = lock(&self.rdp_stream).unregister(&key);
        }
        self.native_retirements = self.native_retirements.saturating_add(1);
    }

    fn emit_native_retirement_summary(&mut self, final_summary: bool) {
        if self.native_retirements == 0
            || self.native_retirements == self.last_native_retirement_summary
        {
            return;
        }
        let sessions = lock(&self.sessions).len();
        let terminal = lock(&self.terminal_stream).binding_count();
        let rdp = lock(&self.rdp_stream);
        let rdp_bindings = rdp.binding_count();
        let budget = &rdp.budget;
        if sessions != 0 || terminal != 0 || rdp_bindings != 0 {
            return;
        }
        if budget.used_bytes() != 0 {
            return;
        }
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "native_retirement_summary phase={} total={} session_bindings={} terminal_bindings={} rdp_bindings={} ledger_used={} ledger_peak={} ledger_limit={}",
            if final_summary { "final" } else { "quiescent" },
            self.native_retirements,
            sessions,
            terminal,
            rdp_bindings,
            budget.used_bytes(),
            budget.peak_bytes(),
            budget.limit_bytes(),
        );
        self.last_native_retirement_summary = self.native_retirements;
    }

    fn submit_request(&mut self, request: BridgeRequest, report: &mut BridgePumpReport) {
        let BridgeRequest {
            key,
            binding,
            delivery_live,
            command,
            open_session,
            credit,
            command_reservation,
            result_reservation,
            frame_reservation,
            idempotency,
            dispatch_guard,
            control_claim,
            rdp_resync,
            local_completion,
            closing_wire_session_id,
            quick_connect,
            reply,
        } = request;
        debug_assert_eq!(credit.pool.issuer, self.issuer);
        if key.epoch() != self.epoch {
            if let Some(open) = quick_connect.as_ref() {
                let _ = self.cancel_reserved_quick_connect(open.reservation_id, key);
            }
            if let Some(reservation) = idempotency {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(reservation.key);
            }
            delivery_live.store(false, Ordering::Release);
            let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::StaleSession,
            )));
            drop((
                credit,
                command_reservation,
                result_reservation,
                frame_reservation,
            ));
            return;
        }
        if !delivery_live.load(Ordering::Acquire) {
            if let Some(open) = quick_connect.as_ref() {
                let _ = self.cancel_reserved_quick_connect(open.reservation_id, key);
            }
            if let Some(reservation) = idempotency {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(reservation.key);
            }
            let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::Disconnected,
            )));
            drop((
                credit,
                command_reservation,
                result_reservation,
                frame_reservation,
            ));
            return;
        }
        if let Some(guard) = dispatch_guard
            && let Err(failure) = guard.validate()
        {
            if let Some(open) = quick_connect.as_ref() {
                let _ = self.cancel_reserved_quick_connect(open.reservation_id, key);
            }
            if let Some(reservation) = idempotency {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(reservation.key);
            }
            delivery_live.store(false, Ordering::Release);
            let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(failure)));
            drop((
                credit,
                command_reservation,
                result_reservation,
                frame_reservation,
            ));
            return;
        }
        if let Some(resync) = rdp_resync {
            let (outcome, cancel_transfer_id) = match (resync.0)() {
                Ok(value) => value,
                Err(failure) => {
                    delivery_live.store(false, Ordering::Release);
                    let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(failure)));
                    drop((
                        credit,
                        command_reservation,
                        result_reservation,
                        frame_reservation,
                    ));
                    return;
                }
            };
            let response = BridgeResponse::RdpResync {
                outcome,
                cancel_transfer_id,
                writer_receipt: WriterReceipt {
                    issuer: self.issuer,
                    key,
                    binding,
                    delivery_live: Arc::clone(&delivery_live),
                    receipt_sender: self.receipt_sender.clone(),
                    wake: Arc::clone(&self.wake),
                },
            };
            let previous = self.local_control_pending.insert(
                key,
                LocalControlPending {
                    binding,
                    delivery_live: Arc::clone(&delivery_live),
                    _credit: credit,
                    _result_reservation: result_reservation,
                    _frame_reservation: frame_reservation,
                },
            );
            debug_assert!(previous.is_none());
            drop(command_reservation);
            if let Err(error) = reply.try_send(response) {
                drop(error.into_inner());
                if let Some(pending) = self.local_control_pending.remove(&key) {
                    pending.delivery_live.store(false, Ordering::Release);
                }
            }
            return;
        }
        if let Some(completion) = local_completion {
            debug_assert!(idempotency.is_none());
            let result = match (completion.0)() {
                Ok(result) => result,
                Err(failure) => {
                    delivery_live.store(false, Ordering::Release);
                    let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(failure)));
                    drop((
                        credit,
                        command_reservation,
                        result_reservation,
                        frame_reservation,
                    ));
                    return;
                }
            };
            let response = BridgeResponse::Completed {
                result: Box::new(Ok(result)),
                session_wire_id: None,
                writer_receipt: WriterReceipt {
                    issuer: self.issuer,
                    key,
                    binding,
                    delivery_live: Arc::clone(&delivery_live),
                    receipt_sender: self.receipt_sender.clone(),
                    wake: Arc::clone(&self.wake),
                },
            };
            let previous = self.local_control_pending.insert(
                key,
                LocalControlPending {
                    binding,
                    delivery_live: Arc::clone(&delivery_live),
                    _credit: credit,
                    _result_reservation: result_reservation,
                    _frame_reservation: frame_reservation,
                },
            );
            debug_assert!(previous.is_none());
            drop(command_reservation);
            if let Err(error) = reply.try_send(response) {
                drop(error.into_inner());
                if let Some(pending) = self.local_control_pending.remove(&key) {
                    pending.delivery_live.store(false, Ordering::Release);
                }
            }
            return;
        }
        if let Some(claim) = control_claim {
            let mut revoke =
                || self.revoke_all_quick_connects(OpenSessionCancelReason::ControlTransferred);
            let result = (claim.0)(&mut revoke).map(|()| AppResult::ControlTransferRequested);
            if let Some(reservation) = idempotency {
                self.idempotency
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(reservation.key);
            }
            let response = match result {
                Ok(result) => BridgeResponse::Completed {
                    result: Box::new(Ok(result)),
                    session_wire_id: None,
                    writer_receipt: WriterReceipt {
                        issuer: self.issuer,
                        key,
                        binding,
                        delivery_live: Arc::clone(&delivery_live),
                        receipt_sender: self.receipt_sender.clone(),
                        wake: Arc::clone(&self.wake),
                    },
                },
                Err(failure) => BridgeResponse::Rejected(Rejection::Dispatch(failure)),
            };
            if matches!(&response, BridgeResponse::Completed { .. }) {
                let previous = self.local_control_pending.insert(
                    key,
                    LocalControlPending {
                        binding,
                        delivery_live: Arc::clone(&delivery_live),
                        _credit: credit,
                        _result_reservation: result_reservation,
                        _frame_reservation: frame_reservation,
                    },
                );
                debug_assert!(previous.is_none());
                drop(command_reservation);
                if let Err(error) = reply.try_send(response) {
                    drop(error.into_inner());
                    if let Some(pending) = self.local_control_pending.remove(&key) {
                        pending.delivery_live.store(false, Ordering::Release);
                    }
                }
            } else {
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(response);
                drop((
                    credit,
                    command_reservation,
                    result_reservation,
                    frame_reservation,
                ));
            }
            return;
        }
        let closing_session = match (&command, closing_wire_session_id.as_ref()) {
            (
                AppCommand::CloseSession {
                    session_id,
                    session_generation,
                },
                Some(wire_id),
            ) => Some((*session_id, *session_generation, wire_id.clone())),
            _ => None,
        };
        let close_ack_previous =
            closing_session
                .as_ref()
                .and_then(|(session_id, generation, wire_id)| {
                    key.session_owner().and_then(|owner| {
                        lock(&self.sessions).mark_close_dispatched(
                            wire_id,
                            *session_id,
                            *generation,
                            owner,
                        )
                    })
                });
        if closing_wire_session_id.is_some() && close_ack_previous.is_none() {
            delivery_live.store(false, Ordering::Release);
            let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::StaleSession,
            )));
            drop((
                credit,
                command_reservation,
                result_reservation,
                frame_reservation,
            ));
            return;
        }
        // A validated response consumes its exact alias before the application
        // service can publish the next challenge. Completion handling is too
        // late because notification delivery is pumped before request replies.
        let mut consumed_challenge = None;
        if quick_connect.is_none()
            && let AppCommand::RespondChallenge {
                session_id,
                session_generation,
                challenge_id,
                ..
            } = &command
        {
            let Some(owner) = key.session_owner() else {
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                    DispatchFailure::StaleSession,
                )));
                drop((
                    credit,
                    command_reservation,
                    result_reservation,
                    frame_reservation,
                ));
                return;
            };
            match lock(&self.sessions).consume_challenge_for_response(
                *session_id,
                *session_generation,
                owner,
                *challenge_id,
            ) {
                Ok(consumed) => {
                    consumed_challenge = Some((*session_id, *session_generation, owner, consumed))
                }
                Err(_) => {
                    delivery_live.store(false, Ordering::Release);
                    let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                        DispatchFailure::StaleSession,
                    )));
                    drop((
                        credit,
                        command_reservation,
                        result_reservation,
                        frame_reservation,
                    ));
                    return;
                }
            }
        }
        let (submitted, quick_connect_ticket) = if let Some(open) = quick_connect {
            let Some(reservation) = self.quick_connect_reservations.remove(&open.reservation_id)
            else {
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                    DispatchFailure::StaleSession,
                )));
                drop((
                    credit,
                    command_reservation,
                    result_reservation,
                    frame_reservation,
                ));
                return;
            };
            let ReservedQuickConnect {
                key: reservation_key,
                service_reservation,
                target: reserved_target,
                transfer_id: reserved_transfer_id,
                dispatch_guard: reservation_guard,
                dispatch_authority,
                gate_registration,
                expires_at: _,
            } = reservation;
            let target_matches = matches!(
                &command,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::QuickConnect { target, auth },
                    ..
                } if target == &reserved_target && target.matches_auth(auth)
            );
            if reservation_key != key || reserved_transfer_id != open.transfer_id || !target_matches
            {
                let _ = self
                    .delivery_source
                    .cancel_reserved_open_session(service_reservation);
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(
                    DispatchFailure::StaleSession,
                )));
                drop((
                    credit,
                    command_reservation,
                    result_reservation,
                    frame_reservation,
                ));
                return;
            }
            if let Err(failure) = reservation_guard.validate() {
                let _ = self
                    .delivery_source
                    .cancel_reserved_open_session(service_reservation);
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Dispatch(failure)));
                drop((
                    credit,
                    command_reservation,
                    result_reservation,
                    frame_reservation,
                ));
                return;
            }
            match self.delivery_source.submit_reserved_open_session(
                service_reservation,
                command,
                dispatch_authority,
            ) {
                Ok((request_id, ticket)) => (
                    Ok(request_id),
                    Some(OpenSessionTicket {
                        ticket,
                        cancellation: None,
                        gate_registration: Some(gate_registration),
                    }),
                ),
                Err(error) => {
                    drop(gate_registration);
                    delivery_live.store(false, Ordering::Release);
                    let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Submit(
                        open_session_admission_submit_error(error),
                    )));
                    drop((
                        credit,
                        command_reservation,
                        result_reservation,
                        frame_reservation,
                    ));
                    return;
                }
            }
        } else {
            (self.delivery_source.submit(command), None)
        };
        drop(command_reservation);
        match submitted {
            Ok(request_id) => {
                if let Some(reservation) = idempotency {
                    self.idempotency
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .assign(reservation.key, request_id);
                }
                let previous = self.pending.insert(
                    key,
                    PendingRequest {
                        key,
                        binding,
                        delivery_live,
                        request_id,
                        open_session,
                        state: PendingState::C1Accepted,
                        session: None,
                        closing_session,
                        responded_challenge: consumed_challenge.map(
                            |(session_id, generation, owner, consumed)| PendingChallengeResponse {
                                session_id,
                                generation,
                                owner,
                                consumed,
                            },
                        ),
                        quick_connect_ticket,
                        _credit: credit,
                        _result_reservation: result_reservation,
                        _frame_reservation: frame_reservation,
                        reply,
                    },
                );
                debug_assert!(previous.is_none());
                let previous = self.by_request_id.insert(request_id, key);
                debug_assert!(previous.is_none());
                report.requests_submitted += 1;
            }
            Err(error) => {
                if let Some((session_id, generation, owner, consumed)) = consumed_challenge {
                    let _ = lock(&self.sessions).restore_challenge_after_failed_dispatch(
                        session_id, generation, owner, consumed,
                    );
                }
                if let Some(previous) = close_ack_previous
                    && let Some((session_id, generation, wire_id)) = closing_session.as_ref()
                {
                    let mut sessions = lock(&self.sessions);
                    sessions.restore_close_acknowledgeable(*session_id, *generation, previous);
                    if !previous && let Some(owner) = key.session_owner() {
                        sessions.discard_close_receipt(wire_id, *generation, owner);
                    }
                }
                if let Some(reservation) = idempotency {
                    self.idempotency
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(reservation.key);
                }
                delivery_live.store(false, Ordering::Release);
                let _ = reply.try_send(BridgeResponse::Rejected(Rejection::Submit(error)));
                drop((credit, result_reservation, frame_reservation));
            }
        }
    }

    fn consume_event(&mut self, event: ApplicationDeliveryEvent, report: &mut BridgePumpReport) {
        let receipt_sender = self.receipt_sender.clone();
        match event {
            ApplicationDeliveryEvent::Completed { request_id, result } => {
                let Some(key) = self.by_request_id.get(&request_id).copied() else {
                    self.cancel_open_result(&result);
                    drop(result);
                    self.clear_preopen_cancellations_after_open_completions();
                    return;
                };
                let Some(pending) = self.pending.get(&key) else {
                    self.cancel_open_result(&result);
                    drop(result);
                    self.by_request_id.remove(&request_id);
                    self.clear_preopen_cancellations_after_open_completions();
                    return;
                };
                if pending.request_id != request_id
                    || pending.state == PendingState::DisconnectedAwaitingCompletion
                {
                    self.cancel_open_result(&result);
                    drop(result);
                    self.remove_pending(key);
                    self.clear_preopen_cancellations_after_open_completions();
                    return;
                }

                let mut result = result;
                let closing_session = self
                    .pending
                    .get(&key)
                    .and_then(|pending| pending.closing_session.clone());
                if matches!(&result, Err(AppError::StaleSession))
                    && let Some((session_id, generation, wire_id)) = closing_session.clone()
                {
                    let mut sessions = lock(&self.sessions);
                    if sessions.close_acknowledgeable(session_id, generation)
                        && sessions.consume_live_close_ack(session_id, generation)
                    {
                        result = Ok(AppResult::SessionClosed);
                    } else if let Some(owner) = key.session_owner()
                        && let Ok(receipt) = sessions.lookup_retired_close(
                            &wire_id,
                            generation,
                            crate::session_registry::SessionOwner {
                                auth_session_id: owner.auth_session_id,
                                socket_instance: owner.socket_instance,
                                lease_generation: owner.lease_generation,
                            },
                        )
                        && receipt.core_id == session_id
                        && sessions
                            .consume_retired_close(
                                &wire_id,
                                generation,
                                crate::session_registry::SessionOwner {
                                    auth_session_id: owner.auth_session_id,
                                    socket_instance: owner.socket_instance,
                                    lease_generation: owner.lease_generation,
                                },
                            )
                            .is_ok()
                    {
                        result = Ok(AppResult::SessionClosed);
                    }
                }
                let mut session_wire_id = None;
                if let Ok(AppResult::SessionOpened(session)) = &result {
                    let quick_connect_revoked = self
                        .pending
                        .get(&key)
                        .and_then(|pending| pending.quick_connect_ticket.as_ref())
                        .is_some_and(|open| open.cancellation.is_some());
                    let preopen_session_cancelled =
                        self.preopen_session_was_cancelled(session.id, session.generation);
                    if quick_connect_revoked || preopen_session_cancelled {
                        self.cancel_held_session(session.id, session.generation);
                        self.cancel_session(session.id, session.generation);
                        if quick_connect_revoked {
                            self.retain_pending_gate_until_exact_retirement(
                                key,
                                session.id,
                                session.generation,
                            );
                        }
                        result = if quick_connect_revoked {
                            Err(AppError::SessionFailed {
                                reason: cm_core::application::SessionFailureKind::Cancelled,
                            })
                        } else {
                            Err(AppError::ResourceLimit)
                        };
                    } else {
                        let quick_connect = self
                            .pending
                            .get(&key)
                            .is_some_and(|pending| pending.quick_connect_ticket.is_some());
                        let owner = key.session_owner();
                        let wire_id = owner.and_then(|owner| {
                            self.notification_writers
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .sender(owner)
                                .map(|_| owner)
                        });
                        let wire_id = wire_id.zip(crate::runtime::wire_uuid_from_random().ok());
                        let registered = wire_id.as_ref().is_some_and(|(owner, wire_id)| {
                            if lock(&self.sessions)
                                .register_with_rdp_resize_ready(
                                    wire_id,
                                    session.id,
                                    session.generation,
                                    *owner,
                                    session.kind,
                                    session.rdp_resize_ready,
                                )
                                .is_err()
                            {
                                return false;
                            }
                            let terminal_key =
                                terminal_session_key(*owner, wire_id.clone(), session.generation);
                            if lock(&self.terminal_stream)
                                .register(terminal_key, session.id)
                                .is_err()
                            {
                                return false;
                            }
                            if session.kind == cm_core::ConnectionKind::Rdp {
                                let rdp_key = terminal_session_key(
                                    *owner,
                                    wire_id.clone(),
                                    session.generation,
                                );
                                return lock(&self.rdp_stream)
                                    .register(rdp_key, session.id)
                                    .is_ok();
                            }
                            true
                        });
                        let tracked = !quick_connect
                            || wire_id.as_ref().is_some_and(|(owner, _)| {
                                self.register_pending_quick_connect_session(
                                    key,
                                    *owner,
                                    session.id,
                                    session.generation,
                                )
                            });
                        if registered && tracked {
                            session_wire_id = wire_id.map(|(_, wire_id)| wire_id);
                            if let Some(pending) = self.pending.get_mut(&key) {
                                pending.session = Some((session.id, session.generation));
                            }
                        } else {
                            self.cancel_held_session(session.id, session.generation);
                            self.cancel_session(session.id, session.generation);
                            result = Err(AppError::ResourceLimit);
                        }
                    }
                }
                if matches!(&result, Ok(AppResult::SessionClosed))
                    && let Some((session_id, generation, _)) = closing_session
                {
                    {
                        let mut sessions = lock(&self.sessions);
                        sessions.invalidate(session_id, generation);
                        sessions.mark_close_acknowledgeable(session_id, generation);
                        sessions.consume_live_close_ack(session_id, generation);
                    }
                    self.close_session_stream(session_id, generation);
                }

                let Some(pending) = self.pending.get_mut(&key) else {
                    self.cancel_open_result(&result);
                    drop(result);
                    self.by_request_id.remove(&request_id);
                    self.clear_preopen_cancellations_after_open_completions();
                    return;
                };

                let challenge_response_remains_retryable = matches!(
                    &result,
                    Err(AppError::Validation { .. } | AppError::ResourceLimit)
                );
                if challenge_response_remains_retryable
                    && let Some(challenge) = pending.responded_challenge.take()
                {
                    // These Core errors occur before consuming the active
                    // challenge. Restore only if no newer challenge has
                    // occupied this exact session slot.
                    let _ = lock(&self.sessions).restore_challenge_after_failed_dispatch(
                        challenge.session_id,
                        challenge.generation,
                        challenge.owner,
                        challenge.consumed,
                    );
                }

                pending.state = PendingState::Writing;
                let response = BridgeResponse::Completed {
                    result: Box::new(result),
                    session_wire_id,
                    writer_receipt: WriterReceipt {
                        issuer: self.issuer,
                        key,
                        binding: pending.binding,
                        delivery_live: Arc::clone(&pending.delivery_live),
                        receipt_sender: receipt_sender.clone(),
                        wake: Arc::clone(&self.wake),
                    },
                };
                match pending.reply.try_send(response) {
                    Ok(()) => report.completions_delivered += 1,
                    Err(error) => {
                        drop(error.into_inner());
                        if let Some((session_id, generation)) = pending.session {
                            self.cancel_held_session(session_id, generation);
                            self.cancel_session(session_id, generation);
                        }
                        self.remove_pending(key);
                    }
                }
                self.clear_preopen_cancellations_after_open_completions();
            }
            ApplicationDeliveryEvent::Notification(delivery) => self.route_notification(delivery),
        }
    }

    fn has_pending_open_for(&self, session: Option<(SessionId, u64)>) -> bool {
        self.pending.values().any(|pending| {
            pending.open_session
                && match (pending.session, session, pending.state) {
                    (Some(opened), Some(target), PendingState::Writing) => opened == target,
                    (
                        None,
                        _,
                        PendingState::C1Accepted | PendingState::DisconnectedAwaitingCompletion,
                    ) => true,
                    _ => false,
                }
        })
    }

    fn mark_preopen_session_cancelled(&mut self, session_id: SessionId, generation: u64) {
        if self
            .cancelled_preopen_sessions
            .contains(&Some((session_id, generation)))
        {
            return;
        }
        if let Some(slot) = self
            .cancelled_preopen_sessions
            .iter_mut()
            .find(|entry| entry.is_none())
        {
            *slot = Some((session_id, generation));
        } else {
            // This can only occur if the source violates its 64-delivery
            // ceiling or an invariant permits more than 64 admitted opens.
            // Conservatively deny every still-pending open completion.
            self.cancelled_preopen_overflow = true;
        }
    }

    fn preopen_session_was_cancelled(&self, session_id: SessionId, generation: u64) -> bool {
        self.cancelled_preopen_overflow
            || self
                .cancelled_preopen_sessions
                .contains(&Some((session_id, generation)))
    }

    fn has_incomplete_open_completion(&self) -> bool {
        self.pending.values().any(|pending| {
            pending.open_session
                && matches!(
                    pending.state,
                    PendingState::C1Accepted | PendingState::DisconnectedAwaitingCompletion
                )
        })
    }

    fn clear_preopen_cancellations_after_open_completions(&mut self) {
        if !self.has_incomplete_open_completion() {
            self.cancelled_preopen_sessions.fill(None);
            self.cancelled_preopen_overflow = false;
        }
    }

    fn hold_preopen_notification(
        &mut self,
        session_id: SessionId,
        generation: u64,
        delivery: NotificationDelivery,
    ) {
        if let Some(slot) = self
            .preopen_notifications
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(HeldSessionNotification {
                session_id,
                generation,
                delivery,
            });
        } else {
            self.mark_preopen_session_cancelled(session_id, generation);
            self.cancel_held_session(session_id, generation);
            self.cancel_session(session_id, generation);
            drop(delivery);
        }
    }

    fn cancel_held_session(&mut self, session_id: SessionId, generation: u64) {
        for slot in &mut self.preopen_notifications {
            if slot
                .as_ref()
                .is_some_and(|held| held.session_id == session_id && held.generation == generation)
            {
                *slot = None;
            }
        }
    }

    /// Move at most one held delivery per bridge operation. A completion may
    /// register its Core generation before its WIRE reply is written; matching
    /// notifications stay credited until that one-use writer receipt arrives.
    fn flush_one_preopen_notification(&mut self) -> bool {
        let index = self.preopen_notifications.iter().position(|slot| {
            let Some(held) = slot else { return false };
            let key = Some((held.session_id, held.generation));
            let registered = lock(&self.sessions)
                .owner_for_core(held.session_id, held.generation)
                .is_some();
            if registered {
                !self.has_pending_open_for(key)
            } else {
                !self.has_pending_open_for(None)
            }
        });
        let Some(index) = index else { return false };
        let Some(held) = self.preopen_notifications[index].take() else {
            return false;
        };
        let registered = lock(&self.sessions)
            .owner_for_core(held.session_id, held.generation)
            .is_some();
        if registered {
            self.route_notification(held.delivery);
        } else {
            self.cancel_session(held.session_id, held.generation);
            drop(held.delivery);
        }
        true
    }

    fn cancel_open_result(&mut self, result: &Result<AppResult, AppError>) {
        if let Ok(AppResult::SessionOpened(session)) = result {
            self.cancel_held_session(session.id, session.generation);
            self.cancel_session(session.id, session.generation);
        }
    }

    fn cancel_session(&mut self, session_id: SessionId, generation: u64) {
        self.close_session_stream(session_id, generation);
        if self
            .delivery_source
            .cancel_session(session_id, generation)
            .is_ok()
        {
            lock(&self.sessions).mark_close_acknowledgeable(session_id, generation);
        }
    }

    fn close_session_stream(&mut self, session_id: SessionId, generation: u64) {
        let binding = {
            let mut sessions = lock(&self.sessions);
            let owner = sessions.owner_for_core(session_id, generation);
            let wire_id = sessions.wire_for_core(session_id, generation);
            sessions.invalidate(session_id, generation);
            owner.zip(wire_id)
        };
        if let Some((owner, wire_id)) = binding {
            let key = terminal_session_key(owner, wire_id, generation);
            let _ = lock(&self.terminal_stream).close(&key);
            let _ = lock(&self.rdp_stream).close(&key);
        }
    }

    fn cancel_sessions_for_closed_writers(&mut self) {
        let closed = lock(&self.notification_writers).take_closed();
        for owner in closed.into_iter().flatten() {
            let sessions = lock(&self.sessions).unretained_sessions_for_owner(owner);
            for (session_id, generation) in sessions.into_iter().flatten() {
                self.cancel_session(session_id, generation);
            }
            lock(&self.sessions).purge_close_receipts_for_owner(owner);
        }
    }

    fn expire_retained_sessions(&mut self, now: std::time::Instant) {
        let expired = lock(&self.sessions).expire_retained(now);
        for alias in expired.into_iter().flatten() {
            self.cancel_session(alias.core_id, alias.generation);
        }

        let auth_manager = lock(&self.retention_auth).clone();
        let Some(auth_manager) = auth_manager else {
            return;
        };
        let retained_auth = lock(&self.sessions).retained_auth_sessions();
        for auth_session_id in retained_auth.into_iter().flatten() {
            if auth_manager.is_session_active(AuthSessionId::from_uuid(auth_session_id)) {
                continue;
            }
            let revoked = lock(&self.sessions).revoke_retained_auth(auth_session_id);
            for alias in revoked.into_iter().flatten() {
                self.cancel_session(alias.core_id, alias.generation);
            }
        }
    }

    fn route_notification(&mut self, delivery: NotificationDelivery) {
        if let Some((session_id, generation)) = notification_session_key(delivery.notification()) {
            let registered = lock(&self.sessions)
                .owner_for_core(session_id, generation)
                .is_some();
            let should_hold = if registered {
                self.has_pending_open_for(Some((session_id, generation)))
            } else {
                self.has_pending_open_for(None)
            };
            if should_hold {
                self.hold_preopen_notification(session_id, generation, delivery);
                return;
            }
            if !registered {
                self.cancel_session(session_id, generation);
                return;
            }
        }
        if let AppNotification::TerminalSurface {
            session_id,
            session_generation,
            ..
        } = delivery.notification()
        {
            let (session_id, generation) = (*session_id, *session_generation);
            let binding = {
                let sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(session_id, generation);
                let wire_id = sessions.wire_for_core(session_id, generation);
                owner.zip(wire_id)
            };
            let Some((owner, wire_id)) = binding else {
                self.cancel_session(session_id, generation);
                return;
            };
            let Ok(transfer_id) = crate::runtime::wire_uuid_from_random() else {
                self.cancel_session(session_id, generation);
                return;
            };
            let key = terminal_session_key(owner, wire_id, generation);
            if lock(&self.terminal_stream)
                .enqueue(&key, transfer_id, delivery)
                .is_err()
            {
                self.cancel_session(session_id, generation);
            }
            return;
        }
        if let AppNotification::RdpFrame {
            session_id,
            session_generation,
            ..
        } = delivery.notification()
        {
            let (session_id, generation) = (*session_id, *session_generation);
            let binding = {
                let sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(session_id, generation);
                let wire_id = sessions.wire_for_core(session_id, generation);
                owner.zip(wire_id)
            };
            let Some((owner, wire_id)) = binding else {
                self.cancel_session(session_id, generation);
                return;
            };
            let key = terminal_session_key(owner, wire_id, generation);
            if lock(&self.rdp_stream).offer(&key, delivery).is_err() {
                self.cancel_session(session_id, generation);
            }
            return;
        }
        let mut session_to_cancel = None;
        let mut session_to_invalidate = None;
        let (owner, identity) = match delivery.notification() {
            AppNotification::RdpResizeReady {
                session_id,
                session_generation,
            } => {
                let (session_id, generation) = (*session_id, *session_generation);
                let marked_ready =
                    { lock(&self.sessions).mark_rdp_resize_ready(session_id, generation) };
                match marked_ready {
                    Ok(true) => {}
                    // SessionOpened is authoritative; duplicate edges are
                    // idempotent and need not be delivered twice.
                    Ok(false) => return,
                    Err(_) => {
                        self.cancel_session(session_id, generation);
                        return;
                    }
                }
                session_to_cancel = Some((session_id, generation));
                let binding = {
                    let sessions = lock(&self.sessions);
                    sessions
                        .owner_for_core(session_id, generation)
                        .zip(sessions.wire_for_core(session_id, generation))
                };
                match binding {
                    Some((owner, session_id)) => {
                        (Some(owner), NotificationIdentity::Session { session_id })
                    }
                    None => {
                        self.cancel_session(session_id, generation);
                        return;
                    }
                }
            }
            AppNotification::SessionChanged {
                session_id,
                session_generation,
                status,
            } => {
                session_to_cancel = Some((*session_id, *session_generation));
                if terminal_status(*status) {
                    session_to_invalidate = Some((*session_id, *session_generation));
                }
                let sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(*session_id, *session_generation);
                let wire_id = sessions.wire_for_core(*session_id, *session_generation);
                match (owner, wire_id) {
                    (Some(owner), Some(session_id)) => {
                        (Some(owner), NotificationIdentity::Session { session_id })
                    }
                    _ => (None, NotificationIdentity::None),
                }
            }
            AppNotification::SurfaceResyncRequired {
                session_id,
                session_generation,
            } => {
                session_to_cancel = Some((*session_id, *session_generation));
                let sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(*session_id, *session_generation);
                let wire_id = sessions.wire_for_core(*session_id, *session_generation);
                match (owner, wire_id) {
                    (Some(owner), Some(session_id)) => {
                        (Some(owner), NotificationIdentity::Session { session_id })
                    }
                    _ => (None, NotificationIdentity::None),
                }
            }
            AppNotification::ChallengeIssued { challenge } => {
                session_to_cancel = Some((challenge.session_id, challenge.session_generation));
                let owner_and_session = {
                    let sessions = lock(&self.sessions);
                    sessions
                        .owner_for_core(challenge.session_id, challenge.session_generation)
                        .zip(
                            sessions
                                .wire_for_core(challenge.session_id, challenge.session_generation),
                        )
                };
                let Some((owner, session_id)) = owner_and_session else {
                    self.cancel_session(challenge.session_id, challenge.session_generation);
                    return;
                };
                let Ok(challenge_id) = crate::runtime::wire_uuid_from_random() else {
                    self.cancel_session(challenge.session_id, challenge.session_generation);
                    return;
                };
                let challenge_registration = lock(&self.sessions).register_challenge(
                    challenge.session_id,
                    challenge.session_generation,
                    owner,
                    &challenge_id,
                    challenge.challenge_id,
                    match &challenge.kind {
                        cm_core::application::ChallengeKind::KeyboardInteractive(prompts) => {
                            Some(prompts.len())
                        }
                        _ => None,
                    },
                );
                if challenge_registration == Err(crate::session_registry::RegistryError::Inactive) {
                    // A retained session has no live prompt authority. Drop
                    // this notification instead of replaying the prompt or
                    // treating normal native progress as a session failure.
                    return;
                }
                if challenge_registration.is_err() {
                    self.cancel_session(challenge.session_id, challenge.session_generation);
                    return;
                }
                (
                    Some(owner),
                    NotificationIdentity::Challenge {
                        session_id,
                        challenge_id,
                    },
                )
            }
            AppNotification::ChallengeCancelled {
                session_id,
                session_generation,
                challenge_id,
            } => {
                let (owner, wire_id, challenge_wire_id) = {
                    let mut sessions = lock(&self.sessions);
                    let owner = sessions.owner_for_core(*session_id, *session_generation);
                    let wire_id = sessions.wire_for_core(*session_id, *session_generation);
                    let challenge_wire_id = sessions.cancel_challenge_and_get_wire(
                        *session_id,
                        *session_generation,
                        *challenge_id,
                    );
                    (owner, wire_id, challenge_wire_id)
                };
                match (owner, wire_id, challenge_wire_id) {
                    (Some(owner), Some(session_id), Some(challenge_id)) => (
                        Some(owner),
                        NotificationIdentity::Challenge {
                            session_id,
                            challenge_id,
                        },
                    ),
                    _ => (None, NotificationIdentity::None),
                }
            }
            AppNotification::SessionFailed {
                session_id,
                session_generation,
                ..
            } => {
                session_to_invalidate = Some((*session_id, *session_generation));
                let sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(*session_id, *session_generation);
                let wire_id = sessions.wire_for_core(*session_id, *session_generation);
                match (owner, wire_id) {
                    (Some(owner), Some(session_id)) => {
                        (Some(owner), NotificationIdentity::Session { session_id })
                    }
                    _ => (None, NotificationIdentity::None),
                }
            }
            AppNotification::ApplicationFailure { .. } | AppNotification::ControlChanged { .. } => {
                (
                    lock(&self.notification_writers).active_owner(),
                    NotificationIdentity::None,
                )
            }
            // The stream owns its payload route.
            AppNotification::TerminalSurface { .. } | AppNotification::RdpFrame { .. } => return,
            AppNotification::RemoteClipboardOfferedText {
                session_id,
                session_generation,
                ..
            } => {
                let sessions = lock(&self.sessions);
                match (
                    sessions.owner_for_core(*session_id, *session_generation),
                    sessions.wire_for_core(*session_id, *session_generation),
                ) {
                    (Some(owner), Some(session_id)) => {
                        (Some(owner), NotificationIdentity::Session { session_id })
                    }
                    _ => return,
                }
            }
        };

        if let Some((session_id, generation)) = session_to_invalidate {
            let binding = {
                let mut sessions = lock(&self.sessions);
                let owner = sessions.owner_for_core(session_id, generation);
                let wire_id = sessions.wire_for_core(session_id, generation);
                sessions.invalidate(session_id, generation);
                sessions.mark_close_acknowledgeable(session_id, generation);
                owner.zip(wire_id)
            };
            if let Some((owner, wire_id)) = binding {
                let key = terminal_session_key(owner, wire_id, generation);
                let _ = lock(&self.terminal_stream).close(&key);
                let _ = lock(&self.rdp_stream).close(&key);
            }
        }
        let Some(owner) = owner else {
            if let Some((session_id, generation)) = session_to_cancel {
                self.cancel_session(session_id, generation);
            }
            return;
        };
        let sender = lock(&self.notification_writers).sender(owner);
        let Some(sender) = sender else {
            if let Some((session_id, generation)) = session_to_cancel {
                let retained =
                    lock(&self.sessions).is_retained_session(owner, session_id, generation);
                if retained {
                    if matches!(
                        delivery.notification(),
                        AppNotification::SurfaceResyncRequired { .. }
                    ) {
                        let _ = self
                            .delivery_source
                            .request_surface_resync(session_id, generation);
                    }
                } else {
                    self.cancel_session(session_id, generation);
                }
            }
            return;
        };
        let queued = QueuedNotification {
            delivery: Some(delivery),
            identity,
            lease_generation: owner.lease_generation,
            control_state: None,
            stream_timeout: None,
            _synthetic_credit: None,
        };
        if let Err(error) = sender.try_send(queued) {
            drop(error.into_inner());
            if let Some((session_id, generation)) = session_to_cancel {
                let retained =
                    lock(&self.sessions).is_retained_session(owner, session_id, generation);
                if !retained {
                    self.cancel_session(session_id, generation);
                }
            }
        }
    }

    fn settle_receipt(&mut self, receipt: BoundWriterReceipt) -> bool {
        if receipt.issuer != self.issuer || receipt.key.epoch() != self.epoch {
            return false;
        }
        if let Some(pending) = self.local_control_pending.get(&receipt.key)
            && pending.binding == receipt.binding
        {
            let pending = self.local_control_pending.remove(&receipt.key).unwrap();
            pending.delivery_live.store(false, Ordering::Release);
            return true;
        }
        let Some(pending) = self.pending.get_mut(&receipt.key) else {
            return false;
        };
        if pending.binding != receipt.binding || pending.key != receipt.key {
            return false;
        }

        match (pending.state, receipt.outcome) {
            (PendingState::C1Accepted, DeliveryOutcome::Disconnected) => {
                pending.state = PendingState::DisconnectedAwaitingCompletion;
                true
            }
            (PendingState::Writing, outcome) => {
                let cancel_session = (outcome == DeliveryOutcome::Disconnected)
                    .then_some(pending.session)
                    .flatten();
                self.remove_pending(receipt.key);
                if let Some((session_id, generation)) = cancel_session {
                    self.cancel_held_session(session_id, generation);
                    self.cancel_session(session_id, generation);
                }
                true
            }
            (PendingState::DisconnectedAwaitingCompletion, _) => false,
            (PendingState::C1Accepted, DeliveryOutcome::Written) => false,
        }
    }

    fn remove_pending(&mut self, key: RequestOwnerKey) {
        if let Some(pending) = self.pending.remove(&key) {
            pending.delivery_live.store(false, Ordering::Release);
            self.by_request_id.remove(&pending.request_id);
            drop(pending);
        }
    }
}

fn terminal_status(status: ApplicationSessionStatus) -> bool {
    matches!(
        status,
        ApplicationSessionStatus::Disconnected
            | ApplicationSessionStatus::Exited(_)
            | ApplicationSessionStatus::Failed(_)
    )
}

fn open_session_admission_submit_error(error: OpenSessionAdmissionError) -> SubmitError {
    match error {
        OpenSessionAdmissionError::ServiceStopping => SubmitError::Closed,
        OpenSessionAdmissionError::ResourceLimit
        | OpenSessionAdmissionError::Expired
        | OpenSessionAdmissionError::StaleReservation
        | OpenSessionAdmissionError::WrongTarget
        | OpenSessionAdmissionError::DispatchTicketUsed => SubmitError::ResourceLimit,
    }
}

fn notification_session_key(notification: &AppNotification) -> Option<(SessionId, u64)> {
    match notification {
        AppNotification::SessionChanged {
            session_id,
            session_generation,
            ..
        }
        | AppNotification::SurfaceResyncRequired {
            session_id,
            session_generation,
        }
        | AppNotification::SessionFailed {
            session_id,
            session_generation,
            ..
        }
        | AppNotification::RdpResizeReady {
            session_id,
            session_generation,
        }
        | AppNotification::ChallengeCancelled {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation)),
        AppNotification::ChallengeIssued { challenge } => {
            Some((challenge.session_id, challenge.session_generation))
        }
        AppNotification::RdpFrame {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation)),
        AppNotification::RemoteClipboardOfferedText {
            session_id,
            session_generation,
            ..
        } => Some((*session_id, *session_generation)),
        AppNotification::ApplicationFailure { .. }
        | AppNotification::ControlChanged { .. }
        | AppNotification::TerminalSurface { .. } => None,
    }
}

impl<A: ApplicationDeliverySource> Drop for BridgeOwner<A> {
    fn drop(&mut self) {
        self.emit_native_retirement_summary(true);
        self.stop_ingress();
        debug_assert!(
            self.pending.is_empty() && self.local_control_pending.is_empty(),
            "owner shutdown must consume accepted completions before dropping"
        );
    }
}

/// Spawn a dedicated current-thread Tokio runtime and LocalSet. The future is
/// constructed inside that thread and need not be `Send`, allowing it to own
/// the native application facade and bridge actor locally.
pub(crate) fn spawn_owner_thread<F, Fut>(
    name: &'static str,
    make_local_future: F,
) -> io::Result<JoinHandle<()>>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + 'static,
{
    thread::Builder::new().name(name.to_owned()).spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("create owner current-thread runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, make_local_future());
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_app_service::{
        NativeApplicationDeliverySource, NativeBackendEvent, NativeCommandBackend,
        NativeSessionAllocation, OpenSessionExecutionContext, ShutdownProgress,
    };
    use cm_core::StagedArc;
    use cm_core::application::{
        AppEvent, AppNotification, Application, ApplicationDeliveryEvent,
        ApplicationDeliverySource, ApplicationMailbox, CriticalOverflow, ImportFormat,
        OpenSessionAdmissionError, OpenSessionCancelReason, OpenSessionCancelStatus,
        OpenSessionDispatchAuthority, OpenSessionDispatchTicket, OpenSessionReservation,
        OpenSessionReservationToken, QuickConnectSettings, RequestId, SessionCancelError,
        SessionId, SessionRetirement, SubmitError,
    };
    use cm_core::session::FrameUpdate;
    use cm_platform::{WorkspaceGuard, WorkspaceLockError};
    use std::{
        cell::{Cell, RefCell},
        path::PathBuf,
        rc::Rc,
        sync::atomic::{AtomicU64, AtomicUsize},
        sync::mpsc as std_mpsc,
        thread,
        time::{Duration, Instant},
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn rdp_frame_delivery(
        staging: &StreamStagingBudget,
        fill: u8,
    ) -> (
        cm_core::application::NotificationBudget,
        NotificationDelivery,
    ) {
        let frame = FrameUpdate {
            width: 64,
            height: 64,
            rgba: vec![fill; 64 * 64 * 4],
        };
        let credit_bytes = std::mem::size_of::<FrameUpdate>()
            + 2 * std::mem::size_of::<usize>()
            + frame.rgba.capacity();
        let credit = staging.try_reserve(credit_bytes).unwrap().commit();
        let budget =
            cm_core::application::NotificationBudget::with_stream_staging_budget(staging.clone());
        let delivery = budget
            .prepare_staged_frame(SessionId(7), 9, StagedArc::new(frame, credit))
            .unwrap();
        (budget, delivery)
    }

    fn rdp_stream_key(owner: SessionOwner) -> TerminalSessionKey {
        TerminalSessionKey {
            auth_session_id: owner.auth_session_id,
            socket_instance: owner.socket_instance,
            lease_generation: owner.lease_generation,
            wire_session_id: cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xD00D)),
            session_generation: 9,
        }
    }

    fn test_dispatch_guard() -> DispatchGuard {
        DispatchGuard::with_quick_connect_registration(|| Ok(()), |_| Ok(Box::new(())))
    }

    #[test]
    fn rdp_overload_diagnostics_are_bounded_and_rate_limited() {
        let now = std::time::Instant::now();
        let budget = StreamStagingBudget::with_limit(4096);
        let mut registry = RdpFrameStreamRegistry::new(budget.clone());
        registry.diagnostic_counts.stored_latest = u64::MAX;
        registry.diagnostic_counts.awaiting_ack = 1;
        registry
            .diagnostic_counts
            .record(crate::streaming::rdp::RdpOfferResult::StoredLatest { replaced: true });
        registry
            .diagnostic_counts
            .record(crate::streaming::rdp::RdpOfferResult::RateLimited);
        let first = registry.diagnostic_summary_if_due(now).unwrap();
        assert_eq!(first.counts.stored_latest, u64::MAX);
        assert_eq!(first.counts.stored_replaced, 1);
        assert_eq!(first.counts.awaiting_ack, 1);
        assert_eq!(first.counts.rate_limited, 1);
        assert_eq!(first.active_streams, 0);
        assert_eq!(first.ledger_used, 0);
        assert_eq!(first.ledger_peak, 0);
        assert_eq!(first.ledger_limit, 4096);

        registry
            .diagnostic_counts
            .record(crate::streaming::rdp::RdpOfferResult::AwaitingAck);
        assert!(
            registry
                .diagnostic_summary_if_due(now + std::time::Duration::from_secs(29))
                .is_none()
        );
        let second = registry
            .diagnostic_summary_if_due(now + std::time::Duration::from_secs(30))
            .unwrap();
        assert_eq!(second.counts.awaiting_ack, 1);
    }

    #[test]
    fn synthetic_stream_timeout_uses_exact_bounded_writer_and_releases_credit() {
        let (sender, _owner_thread) = bridge_channel(49, LocalApplication::new()).unwrap();
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(61),
            socket_instance: 62,
            lease_generation: 63,
        };
        let stale_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(64),
            ..owner
        };
        let mut writer = sender.register_notification_writer(owner).unwrap();
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(65));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(66),
                67,
                owner,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();

        assert!(!sender.notify_stream_timeout(stale_owner, SessionId(66), 67, wire_id.clone()));
        assert!(!sender.notify_stream_timeout(owner, SessionId(66), 68, wire_id.clone()));
        for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
            assert!(sender.notify_stream_timeout(owner, SessionId(66), 67, wire_id.clone()));
        }
        assert!(!sender.notify_stream_timeout(owner, SessionId(66), 67, wire_id.clone()));
        assert_eq!(
            sender.synthetic_notification_pool.used(),
            NOTIFICATION_QUEUE_CAPACITY * SYNTHETIC_NOTIFICATION_BYTES,
        );
        for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
            let queued = writer.receiver.try_recv().unwrap();
            let timeout = queued.stream_timeout.unwrap();
            assert_eq!(timeout.owner, owner);
            assert_eq!(timeout.core_session_id, SessionId(66));
            assert_eq!(timeout.generation, 67);
            assert_eq!(timeout.wire_session_id, wire_id);
            assert!(queued.delivery.is_none());
        }
        assert_eq!(sender.synthetic_notification_pool.used(), 0);
    }

    #[test]
    fn cancelled_rdp_transfer_retains_receipt_for_resync_without_new_frame() {
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(1),
            socket_instance: 2,
            lease_generation: 3,
        };
        let key = rdp_stream_key(owner);
        let staging = StreamStagingBudget::native_gateway();
        let mut registry = RdpFrameStreamRegistry::new(staging.clone());
        registry.register(key.clone(), SessionId(7)).unwrap();
        let (budget, delivery) = rdp_frame_delivery(&staging, 0x7f);
        registry.offer(&key, delivery).unwrap();
        let now = std::time::Instant::now();
        let transfer_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xA11CE));
        let announced = registry
            .prepare_next(owner, transfer_id.clone(), now)
            .unwrap()
            .unwrap();
        let metadata = announced.metadata;
        drop(announced.payload);
        assert_eq!(budget.retained_records(), 1);

        let resync = registry
            .request_keyframe(
                &key,
                metadata.epoch,
                metadata.sequence,
                cm_web_protocol::RdpResyncReasonDto::DecodeFailure,
                now,
            )
            .unwrap();
        assert_eq!(resync.cancel_transfer_id, Some(transfer_id.clone()));
        registry.transfer_cancelled(&key, &transfer_id).unwrap();
        assert_eq!(budget.retained_records(), 1);

        let replacement = registry
            .prepare_next(
                owner,
                cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xA11CF)),
                now + std::time::Duration::from_millis(40),
            )
            .unwrap()
            .expect("the retained exact source frame can produce its replacement keyframe");
        assert_eq!(replacement.metadata.base_sequence, None);
        assert_eq!(budget.retained_records(), 1);
    }

    #[test]
    fn unchanged_rdp_frame_releases_its_notification_receipt() {
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(11),
            socket_instance: 12,
            lease_generation: 13,
        };
        let key = rdp_stream_key(owner);
        let staging = StreamStagingBudget::native_gateway();
        let mut registry = RdpFrameStreamRegistry::new(staging.clone());
        registry.register(key.clone(), SessionId(7)).unwrap();
        let (first_budget, first) = rdp_frame_delivery(&staging, 0x42);
        registry.offer(&key, first).unwrap();
        let now = std::time::Instant::now();
        let transfer_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xB00B));
        let first = registry
            .prepare_next(owner, transfer_id.clone(), now)
            .unwrap()
            .unwrap();
        let metadata = first.metadata;
        drop(first.payload);
        registry
            .mark_transfer_sent(&key, &transfer_id, metadata, now)
            .unwrap();
        assert_eq!(first_budget.retained_records(), 1);
        assert_eq!(
            registry
                .acknowledge(
                    &key,
                    &transfer_id,
                    metadata,
                    now + std::time::Duration::from_millis(1),
                )
                .unwrap(),
            RdpAckResult::Accepted
        );
        assert_eq!(first_budget.retained_records(), 0);

        let (unchanged_budget, unchanged) = rdp_frame_delivery(&staging, 0x42);
        registry.offer(&key, unchanged).unwrap();
        assert!(
            registry
                .prepare_next(
                    owner,
                    cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xB00C)),
                    now + std::time::Duration::from_millis(40),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(unchanged_budget.retained_records(), 0);
    }

    #[test]
    fn retained_rdp_frame_replays_after_reconnect_without_old_receipt() {
        let old_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(21),
            socket_instance: 22,
            lease_generation: 23,
        };
        let new_owner = SessionOwner {
            socket_instance: 24,
            lease_generation: 25,
            ..old_owner
        };
        let old_key = rdp_stream_key(old_owner);
        let staging = StreamStagingBudget::native_gateway();
        let mut registry = RdpFrameStreamRegistry::new(staging.clone());
        registry.register(old_key.clone(), SessionId(7)).unwrap();
        let (budget, delivery) = rdp_frame_delivery(&staging, 0x53);
        registry.offer(&old_key, delivery).unwrap();

        let now = std::time::Instant::now();
        let transfer_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xB10B));
        let first = registry
            .prepare_next(old_owner, transfer_id.clone(), now)
            .unwrap()
            .unwrap();
        let metadata = first.metadata;
        drop(first.payload);
        registry
            .mark_transfer_sent(&old_key, &transfer_id, metadata, now)
            .unwrap();
        assert_eq!(
            registry
                .acknowledge(
                    &old_key,
                    &transfer_id,
                    metadata,
                    now + std::time::Duration::from_millis(1),
                )
                .unwrap(),
            RdpAckResult::Accepted
        );
        assert_eq!(budget.retained_records(), 0);

        registry
            .rebind_retained(SessionAlias {
                wire_id: old_key.wire_session_id.0,
                core_id: SessionId(7),
                generation: 9,
                owner: new_owner,
                kind: cm_core::ConnectionKind::Rdp,
                rdp_resize_ready: true,
            })
            .unwrap();
        let new_key = rdp_stream_key(new_owner);
        let replay = registry
            .prepare_next(
                new_owner,
                cm_web_protocol::CanonicalUuid(Uuid::from_u128(0xB10C)),
                now + std::time::Duration::from_millis(40),
            )
            .unwrap()
            .expect("the retained source frame must replay as a fresh keyframe");
        // Reconnect advances the stream epoch, and the first replay also
        // establishes the source frame's dimensions in the fresh producer.
        assert_eq!(replay.metadata.epoch, metadata.epoch + 2);
        assert_eq!(replay.metadata.base_sequence, None);
        assert_eq!(replay.key, new_key);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn native_session_cancellation_queue_is_bounded_and_deduplicated() {
        let queue = NativeSessionCancellationQueue::new();
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(1),
            socket_instance: 2,
            lease_generation: 3,
        };
        for index in 0..MAX_NATIVE_SESSION_CANCELLATIONS {
            assert!(queue.request(
                owner,
                SessionId(index as u64 + 1),
                7,
                NativeSessionRecoveryAction::Cancel,
            ));
        }
        assert!(queue.request(
            owner,
            SessionId(1),
            7,
            NativeSessionRecoveryAction::RefreshSurface,
        ));
        assert!(!queue.request(owner, SessionId(99), 7, NativeSessionRecoveryAction::Cancel,));
        for index in 0..MAX_NATIVE_SESSION_CANCELLATIONS {
            assert_eq!(
                queue.take(),
                Some(NativeSessionCancellation {
                    owner,
                    session_id: SessionId(index as u64 + 1),
                    generation: 7,
                    action: NativeSessionRecoveryAction::Cancel,
                })
            );
        }
        assert!(queue.take().is_none());
        assert!(queue.request(owner, SessionId(99), 7, NativeSessionRecoveryAction::Cancel,));
    }

    #[test]
    fn native_session_recovery_admission_requires_exact_owner_binding() {
        let (sender, _owner) = bridge_channel(44, LocalApplication::new()).unwrap();
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(12),
            socket_instance: 13,
            lease_generation: 14,
        };
        let stale_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(15),
            ..owner
        };
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(16));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(17),
                18,
                owner,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();

        assert_eq!(
            sender.request_session_cancel(stale_owner, SessionId(17), 18),
            Err(SessionCancelRequestError::StaleBinding)
        );
        assert_eq!(
            sender.request_session_refresh(owner, SessionId(17), 19),
            Err(SessionCancelRequestError::StaleBinding)
        );
        assert_eq!(
            sender.request_session_refresh(owner, SessionId(17), 18),
            Ok(())
        );
        assert_eq!(
            sender.native_session_cancellations.take(),
            Some(NativeSessionCancellation {
                owner,
                session_id: SessionId(17),
                generation: 18,
                action: NativeSessionRecoveryAction::RefreshSurface,
            })
        );
    }

    #[test]
    fn owner_thread_drops_recovery_after_binding_is_retired() {
        let application = LocalApplication::new();
        let observed_cancellations = Rc::clone(&application.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(45, application).unwrap();
        let owner_id = SessionOwner {
            auth_session_id: Uuid::from_u128(22),
            socket_instance: 23,
            lease_generation: 24,
        };
        let _writer = sender.register_notification_writer(owner_id).unwrap();
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(25));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(26),
                27,
                owner_id,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        sender
            .request_session_cancel(owner_id, SessionId(26), 27)
            .unwrap();
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retire(SessionId(26), 27);
        assert_eq!(
            sender.request_session_cancel(owner_id, SessionId(26), 27),
            Err(SessionCancelRequestError::StaleBinding)
        );

        assert_eq!(owner.process_wake_turn(), 1);
        assert!(observed_cancellations.borrow().is_empty());
    }

    #[test]
    fn owner_pump_drops_recovery_after_binding_is_retired() {
        let application = LocalApplication::new();
        let observed_cancellations = Rc::clone(&application.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(48, application).unwrap();
        let owner_id = SessionOwner {
            auth_session_id: Uuid::from_u128(52),
            socket_instance: 53,
            lease_generation: 54,
        };
        let _writer = sender.register_notification_writer(owner_id).unwrap();
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(55));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(56),
                57,
                owner_id,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        sender
            .request_session_cancel(owner_id, SessionId(56), 57)
            .unwrap();
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retire(SessionId(56), 57);

        let report = owner.pump_after(PumpReport::default());
        assert_eq!(report.bridge_operations, 1);
        assert!(observed_cancellations.borrow().is_empty());
    }

    #[test]
    fn owner_thread_dispatches_exact_live_session_recovery_nonblocking() {
        let application = LocalApplication::new();
        let observed_cancellations = Rc::clone(&application.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(46, application).unwrap();
        let owner_id = SessionOwner {
            auth_session_id: Uuid::from_u128(32),
            socket_instance: 33,
            lease_generation: 34,
        };
        let _writer = sender.register_notification_writer(owner_id).unwrap();
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(35));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(36),
                37,
                owner_id,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        sender
            .request_session_cancel(owner_id, SessionId(36), 37)
            .unwrap();
        assert_eq!(
            sender
                .session_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .resolve(&wire_id, 37, owner_id, true),
            Err(crate::session_registry::RegistryError::Inactive)
        );
        assert!(
            sender
                .session_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_acknowledgeable(SessionId(36), 37)
        );

        assert_eq!(owner.process_wake_turn(), 1);
        assert_eq!(
            observed_cancellations.borrow().as_slice(),
            &[(SessionId(36), 37)]
        );
    }

    #[test]
    fn owner_local_control_claim_returns_typed_result_without_c1_submission() {
        let application = LocalApplication::new();
        let mailbox = Rc::clone(&application.mailbox);
        let (sender, mut owner) = bridge_channel(47, application).unwrap();
        let key = RequestOwnerKey::wire(
            47,
            48,
            AuthSessionId::from_uuid(Uuid::from_u128(49)),
            50,
            Uuid::from_u128(51),
        );
        let mut submission = sender
            .try_admit_control_claim(
                key,
                DispatchGuard::new(|| Ok(())),
                OwnerControlClaim::new(|revoke| {
                    revoke();
                    Ok(())
                }),
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        assert!(mailbox.borrow_mut().take_command().is_none());
        let response = submission.response.try_recv().unwrap();
        let (result, session_wire_id, receipt) = response.into_completion().unwrap();
        assert_eq!(*result, Ok(AppResult::ControlTransferRequested));
        assert!(session_wire_id.is_none());
        receipt.written();
        owner.pump_after(PumpReport::default());
        assert!(owner.local_control_pending.is_empty());
    }

    #[test]
    fn stale_close_completion_consumes_only_exact_retired_or_inactive_evidence() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(471, app).unwrap();
        let session_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(472),
            socket_instance: 473,
            lease_generation: 474,
        };
        let first_wire = cm_web_protocol::CanonicalUuid(Uuid::from_u128(475));
        let second_wire = cm_web_protocol::CanonicalUuid(Uuid::from_u128(476));
        {
            let mut sessions = lock(&owner.sessions);
            sessions
                .register_with_rdp_resize_ready(
                    &first_wire,
                    SessionId(477),
                    1,
                    session_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            sessions
                .register_with_rdp_resize_ready(
                    &second_wire,
                    SessionId(478),
                    2,
                    session_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
        }

        let first_key = RequestOwnerKey::wire(
            471,
            session_owner.socket_instance,
            AuthSessionId::from_uuid(session_owner.auth_session_id),
            session_owner.lease_generation,
            Uuid::from_u128(479),
        );
        let mut first = sender
            .try_admit_session_close(
                first_key,
                AppCommand::CloseSession {
                    session_id: SessionId(477),
                    session_generation: 1,
                },
                DispatchGuard::new(|| Ok(())),
                first_wire.clone(),
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        let first_request_id = owner.pending[&first_key].request_id;
        assert!(lock(&owner.sessions).retire(SessionId(477), 1));
        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id: first_request_id,
                result: Err(AppError::StaleSession),
            },
            &mut BridgePumpReport::default(),
        );
        let (result, _, receipt) = first
            .response
            .try_recv()
            .unwrap()
            .into_completion()
            .unwrap();
        assert_eq!(*result, Ok(AppResult::SessionClosed));
        receipt.written();
        owner.process_wake_turn();
        drop(first.delivery);

        let second_key = RequestOwnerKey::wire(
            471,
            session_owner.socket_instance,
            AuthSessionId::from_uuid(session_owner.auth_session_id),
            session_owner.lease_generation,
            Uuid::from_u128(480),
        );
        let mut second = sender
            .try_admit_session_close(
                second_key,
                AppCommand::CloseSession {
                    session_id: SessionId(478),
                    session_generation: 2,
                },
                DispatchGuard::new(|| Ok(())),
                second_wire,
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        let second_request_id = owner.pending[&second_key].request_id;
        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id: second_request_id,
                result: Err(AppError::StaleSession),
            },
            &mut BridgePumpReport::default(),
        );
        let (result, _, receipt) = second
            .response
            .try_recv()
            .unwrap()
            .into_completion()
            .unwrap();
        assert_eq!(*result, Err(AppError::StaleSession));
        receipt.written();
        owner.process_wake_turn();
        drop(second.delivery);
    }

    #[test]
    fn owner_local_rdp_resync_returns_typed_outcome_without_c1_submission() {
        let application = LocalApplication::new();
        let mailbox = Rc::clone(&application.mailbox);
        let (sender, mut owner) = bridge_channel(470, application).unwrap();
        let key = RequestOwnerKey::wire(
            470,
            471,
            AuthSessionId::from_uuid(Uuid::from_u128(472)),
            473,
            Uuid::from_u128(474),
        );
        let transfer_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(475));
        let dispatched_transfer_id = transfer_id.clone();
        let mut submission = sender
            .try_admit_rdp_resync(
                key,
                DispatchGuard::new(|| Ok(())),
                OwnerRdpResync::new(move || {
                    Ok((
                        cm_web_protocol::RdpFrameResyncOutcomeDto::KeyframeQueued,
                        Some(dispatched_transfer_id),
                    ))
                }),
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        assert!(mailbox.borrow_mut().take_command().is_none());
        let response = submission.response.try_recv().unwrap();
        let (outcome, cancel_transfer_id, receipt) = response.into_rdp_resync().unwrap();
        assert_eq!(
            outcome,
            cm_web_protocol::RdpFrameResyncOutcomeDto::KeyframeQueued
        );
        assert_eq!(cancel_transfer_id, Some(transfer_id));
        receipt.written();
        owner.pump_after(PumpReport::default());
        assert!(owner.local_control_pending.is_empty());
    }

    #[test]
    fn local_rdp_resync_revalidates_dispatch_before_registry_callback() {
        let (sender, mut owner) = bridge_channel(476, LocalApplication::new()).unwrap();
        let callback_ran = Arc::new(AtomicBool::new(false));
        let callback_observed = Arc::clone(&callback_ran);
        let key = RequestOwnerKey::wire(
            476,
            477,
            AuthSessionId::from_uuid(Uuid::from_u128(478)),
            479,
            Uuid::from_u128(480),
        );
        let mut submission = sender
            .try_admit_rdp_resync(
                key,
                DispatchGuard::new(|| Err(DispatchFailure::StaleSession)),
                OwnerRdpResync::new(move || {
                    callback_observed.store(true, Ordering::Release);
                    Ok((
                        cm_web_protocol::RdpFrameResyncOutcomeDto::KeyframeQueued,
                        None,
                    ))
                }),
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        assert!(!callback_ran.load(Ordering::Acquire));
        assert!(matches!(
            submission.response.try_recv().unwrap(),
            BridgeResponse::Rejected(Rejection::Dispatch(DispatchFailure::StaleSession))
        ));
        assert!(owner.local_control_pending.is_empty());
    }

    #[test]
    fn disconnected_queued_control_claim_does_not_run_owner_callback() {
        let (sender, mut owner) = bridge_channel(48, LocalApplication::new()).unwrap();
        let socket_live = Arc::new(AtomicBool::new(true));
        let callback_ran = Arc::new(AtomicBool::new(false));
        let guard_live = Arc::clone(&socket_live);
        let callback_observed = Arc::clone(&callback_ran);
        let key = RequestOwnerKey::wire(
            48,
            49,
            AuthSessionId::from_uuid(Uuid::from_u128(50)),
            51,
            Uuid::from_u128(52),
        );
        let mut submission = sender
            .try_admit_control_claim(
                key,
                DispatchGuard::new(move || {
                    if !guard_live.load(Ordering::Acquire) {
                        return Err(DispatchFailure::Unauthorized);
                    }
                    Ok(())
                }),
                OwnerControlClaim::new(move |revoke| {
                    callback_observed.store(true, Ordering::Release);
                    revoke();
                    Ok(())
                }),
            )
            .unwrap();
        socket_live.store(false, Ordering::Release);
        owner.pump_after(PumpReport::default());
        assert!(!callback_ran.load(Ordering::Acquire));
        assert!(matches!(
            submission.response.try_recv().unwrap(),
            BridgeResponse::Rejected(Rejection::Dispatch(DispatchFailure::Unauthorized))
        ));
    }

    #[test]
    fn gateway_control_change_notification_is_bound_to_exact_new_owner() {
        let (sender, _owner) = bridge_channel(49, LocalApplication::new()).unwrap();
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(50),
            socket_instance: 51,
            lease_generation: 52,
        };
        let mut registration = sender.register_notification_writer(owner).unwrap();
        assert!(sender.notify_control_changed(owner));
        let notification = registration.receiver.try_recv().unwrap();
        assert_eq!(notification.lease_generation, 52);
        assert_eq!(
            notification.control_state,
            Some(cm_web_protocol::ControlStateDto::ControlledByThisBrowser)
        );
        assert!(notification.delivery.is_none());

        let sibling = SessionOwner {
            lease_generation: 53,
            ..owner
        };
        assert!(!sender.notify_control_changed(sibling));
    }

    #[test]
    fn owner_thread_routes_surface_refresh_for_exact_live_binding() {
        let application = LocalApplication::new();
        let observed_refreshes = Rc::clone(&application.resynced_sessions);
        let (sender, mut owner) = bridge_channel(47, application).unwrap();
        let owner_id = SessionOwner {
            auth_session_id: Uuid::from_u128(42),
            socket_instance: 43,
            lease_generation: 44,
        };
        let _writer = sender.register_notification_writer(owner_id).unwrap();
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(45));
        sender
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &wire_id,
                SessionId(46),
                47,
                owner_id,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .unwrap();
        sender
            .request_session_refresh(owner_id, SessionId(46), 47)
            .unwrap();

        assert_eq!(owner.process_wake_turn(), 1);
        assert_eq!(
            observed_refreshes.borrow().as_slice(),
            &[(SessionId(46), 47)]
        );
    }

    #[test]
    fn quick_connect_owner_revocation_preserves_saved_session_bindings() {
        struct DropProbe(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let application = LocalApplication::new();
        let cancelled = Rc::clone(&application.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(48, application).unwrap();
        let socket_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(70),
            socket_instance: 71,
            lease_generation: 72,
        };
        let saved_wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(73));
        let quick_wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(74));
        {
            let sessions = sender.session_registry();
            let mut sessions = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .register_with_rdp_resize_ready(
                    &saved_wire_id,
                    SessionId(75),
                    76,
                    socket_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            sessions
                .register_with_rdp_resize_ready(
                    &quick_wire_id,
                    SessionId(77),
                    78,
                    socket_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
        }
        let gate_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(
            owner
                .track_quick_connect_session(
                    socket_owner,
                    SessionId(77),
                    78,
                    Box::new(DropProbe(Arc::clone(&gate_dropped))),
                )
                .is_ok()
        );

        owner.revoke_quick_connect_owner(socket_owner, OpenSessionCancelReason::SocketClosed);

        assert!(!gate_dropped.load(Ordering::Acquire));
        assert_eq!(cancelled.borrow().as_slice(), &[(SessionId(77), 78)]);
        owner.forget_quick_connect_session(SessionId(77), 78);
        assert!(gate_dropped.load(Ordering::Acquire));
        let sessions = sender.session_registry();
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            sessions.owner_for_core(SessionId(75), 76),
            Some(socket_owner)
        );
        assert_eq!(
            sessions.active_owner_for_core(SessionId(77), 78),
            None,
            "socket close removes Quick Connect input authority immediately"
        );
        assert_eq!(
            sessions.owner_for_core(SessionId(77), 78),
            Some(socket_owner),
            "the invalidated binding remains until native retirement evidence"
        );
        assert!(owner.quick_connect_sessions.iter().all(Option::is_none));
    }

    #[test]
    fn control_transfer_revokes_only_bounded_quick_connect_state() {
        let application = LocalApplication::new();
        let observed = application.clone();
        let cancelled = Rc::clone(&application.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(49, application).unwrap();
        let socket_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(80),
            socket_instance: 81,
            lease_generation: 82,
        };
        let saved_wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(83));
        let quick_wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(84));
        {
            let sessions = sender.session_registry();
            let mut sessions = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .register_with_rdp_resize_ready(
                    &saved_wire_id,
                    SessionId(85),
                    86,
                    socket_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            sessions
                .register_with_rdp_resize_ready(
                    &quick_wire_id,
                    SessionId(87),
                    88,
                    socket_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
        }
        assert!(
            owner
                .track_quick_connect_session(socket_owner, SessionId(87), 88, Box::new(()))
                .is_ok()
        );

        let target = QuickConnectSettings::Ssh {
            host: "ssh.example.test".to_owned(),
            port: 22,
            username: "alice".to_owned(),
        };
        let reservation = observed
            .reserve_open_session(target.clone(), Duration::from_secs(5))
            .unwrap();
        let key = RequestOwnerKey::wire(
            49,
            socket_owner.socket_instance,
            AuthSessionId::from_uuid(socket_owner.auth_session_id),
            socket_owner.lease_generation,
            Uuid::from_u128(89),
        );
        let reservation_id = QuickConnectReservationId::new(90);
        owner.quick_connect_reservations.insert(
            reservation_id,
            ReservedQuickConnect {
                key,
                service_reservation: reservation,
                target,
                transfer_id: cm_web_protocol::CanonicalUuid(Uuid::from_u128(91)),
                dispatch_guard: DispatchGuard::new(|| Ok(())),
                dispatch_authority: OpenSessionDispatchAuthority::new(),
                gate_registration: Box::new(()),
                expires_at: Instant::now() + Duration::from_secs(5),
            },
        );

        owner.revoke_all_quick_connects(OpenSessionCancelReason::ControlTransferred);

        assert!(owner.quick_connect_reservations.is_empty());
        assert!(observed.open_reservations.borrow().is_empty());
        assert_eq!(cancelled.borrow().as_slice(), &[(SessionId(87), 88)]);
        let sessions = sender.session_registry();
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            sessions.owner_for_core(SessionId(85), 86),
            Some(socket_owner)
        );
        assert_eq!(
            sessions.active_owner_for_core(SessionId(87), 88),
            None,
            "revocation immediately removes Quick Connect input authority"
        );
        assert_eq!(
            sessions.owner_for_core(SessionId(87), 88),
            Some(socket_owner),
            "the invalidated binding remains until native retirement evidence"
        );
    }

    #[test]
    fn quick_connect_reservation_expiry_releases_gateway_and_service_slots() {
        let application = LocalApplication::new();
        let observed = application.clone();
        let (_sender, mut owner) = bridge_channel(49, application).unwrap();
        let key = RequestOwnerKey::wire(
            49,
            81,
            AuthSessionId::from_uuid(Uuid::from_u128(80)),
            82,
            Uuid::from_u128(89),
        );
        let (reply, response) = tokio::sync::oneshot::channel();
        owner.process_quick_connect_control(QuickConnectControl::Reserve {
            key,
            target: QuickConnectSettings::Ssh {
                host: "ssh.example.test".to_owned(),
                port: 22,
                username: "alice".to_owned(),
            },
            transfer_id: cm_web_protocol::CanonicalUuid(Uuid::from_u128(91)),
            dispatch_guard: test_dispatch_guard(),
            reply,
        });
        assert!(response.blocking_recv().unwrap().is_ok());
        assert_eq!(owner.quick_connect_reservations.len(), 1);
        assert_eq!(observed.open_reservations.borrow().len(), 1);

        owner.expire_quick_connect_reservations(
            Instant::now() + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
        );

        assert!(owner.quick_connect_reservations.is_empty());
        assert!(observed.open_reservations.borrow().is_empty());
    }

    #[test]
    fn queued_retirements_are_drained_before_replacement_quick_connect_reservations() {
        struct DropProbe(Arc<AtomicUsize>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let application = LocalApplication::new();
        let observed = application.clone();
        let (sender, mut owner) = bridge_channel(50, application.clone()).unwrap();
        let released = Arc::new(AtomicUsize::new(0));
        let mut old_sessions = Vec::new();

        // Model the service's eight published retirement notices: each has
        // freed a C1 slot, but the bridge still owns the exact Quick Connect
        // authorization until it consumes that notice.
        for index in 0..cm_app_service::MAX_SERVICE_SESSIONS {
            let session_id = SessionId(100 + index as u64);
            let generation = 200 + index as u64;
            let authority = OpenSessionDispatchAuthority::new();
            let ticket = authority.take_ticket().unwrap();
            owner.pending_gate_retirements[index] = Some(PendingGateRetirement {
                ticket,
                _gate_registration: Box::new(DropProbe(Arc::clone(&released))),
                exact_session: Some((session_id, generation)),
            });
            application
                .retirements
                .borrow_mut()
                .push_back(SessionRetirement {
                    session_id,
                    session_generation: generation,
                });
            old_sessions.push((session_id, generation));
        }

        let mut responses = Vec::new();
        for index in 0..cm_app_service::MAX_SERVICE_SESSIONS {
            let request_id = Uuid::from_u128(300 + index as u128);
            let auth_session = AuthSessionId::from_uuid(Uuid::from_u128(400 + index as u128));
            let key = RequestOwnerKey::wire(50, 500 + index as u64, auth_session, 600, request_id);
            let released = Arc::clone(&released);
            let guard = DispatchGuard::with_quick_connect_registration(
                move || {
                    if released.load(Ordering::Acquire) == cm_app_service::MAX_SERVICE_SESSIONS {
                        Ok(())
                    } else {
                        Err(DispatchFailure::StaleSession)
                    }
                },
                |_| Ok(Box::new(())),
            );
            let (reply, response) = tokio::sync::oneshot::channel();
            sender
                .quick_connect_controls
                .try_send(QuickConnectControl::Reserve {
                    key,
                    target: QuickConnectSettings::Ssh {
                        host: format!("ssh-{index}.example.test"),
                        port: 22,
                        username: "alice".to_owned(),
                    },
                    transfer_id: cm_web_protocol::CanonicalUuid(Uuid::from_u128(
                        700 + index as u128,
                    )),
                    dispatch_guard: guard,
                    reply,
                })
                .unwrap();
            responses.push(response);
        }

        owner.pump_after(PumpReport::default());

        assert_eq!(
            released.load(Ordering::Acquire),
            cm_app_service::MAX_SERVICE_SESSIONS
        );
        assert!(old_sessions.iter().all(|(id, generation)| {
            !owner
                .pending_gate_retirements
                .iter()
                .flatten()
                .any(|pending| pending.exact_session == Some((*id, *generation)))
        }));
        for response in responses {
            assert!(response.blocking_recv().unwrap().is_ok());
        }
        assert_eq!(
            owner.quick_connect_reservations.len(),
            cm_app_service::MAX_SERVICE_SESSIONS
        );
        assert_eq!(
            observed.open_reservations.borrow().len(),
            cm_app_service::MAX_SERVICE_SESSIONS
        );
        owner.revoke_all_quick_connects(OpenSessionCancelReason::ControlTransferred);
        assert!(owner.quick_connect_reservations.is_empty());
    }

    #[test]
    fn gate_retirement_overflow_is_owned_closed_and_released_by_exact_notice() {
        struct DropProbe(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let application = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(51, application.clone()).unwrap();
        for index in 0..MAX_PENDING_GATE_RETIREMENTS {
            let authority = OpenSessionDispatchAuthority::new();
            owner.pending_gate_retirements[index] = Some(PendingGateRetirement {
                ticket: authority.take_ticket().unwrap(),
                _gate_registration: Box::new(()),
                exact_session: Some((SessionId(800 + index as u64), 900 + index as u64)),
            });
        }

        let gate_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let authority = OpenSessionDispatchAuthority::new();
        let session = SessionId(1000);
        let generation = 1001;
        owner.retain_gate_until_exact_retirement(
            authority.take_ticket().unwrap(),
            Box::new(DropProbe(Arc::clone(&gate_dropped))),
            Some((session, generation)),
        );

        assert!(owner.closed.load(Ordering::Acquire));
        assert!(owner.overflow_gate_retirement.is_some());
        assert!(!gate_dropped.load(Ordering::Acquire));
        assert_eq!(
            sender
                .try_admit(
                    key(51, 1010),
                    AppCommand::OpenSession {
                        target: cm_core::application::SessionTarget::GatewayTerminal,
                        size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                    },
                )
                .err(),
            Some(AdmissionError::Closed)
        );

        application
            .retirements
            .borrow_mut()
            .push_back(SessionRetirement {
                session_id: session,
                session_generation: generation,
            });
        owner.pump_after(PumpReport::default());
        assert!(owner.overflow_gate_retirement.is_none());
        assert!(gate_dropped.load(Ordering::Acquire));
    }

    #[test]
    fn same_turn_quick_connect_completion_precedes_its_exact_retirement() {
        struct DropProbe(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let application = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(52, application.clone()).unwrap();
        let socket_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(510),
            socket_instance: 511,
            lease_generation: 512,
        };
        let _writer = sender
            .register_notification_writer(socket_owner)
            .expect("register socket writer");
        let key = RequestOwnerKey::wire(
            52,
            socket_owner.socket_instance,
            AuthSessionId::from_uuid(socket_owner.auth_session_id),
            socket_owner.lease_generation,
            Uuid::from_u128(513),
        );
        let target = QuickConnectSettings::Ssh {
            host: "ssh.example.test".to_owned(),
            port: 22,
            username: "alice".to_owned(),
        };
        let transfer_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(514));
        let gate_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate_flag = Arc::clone(&gate_dropped);
        let (reply, response) = tokio::sync::oneshot::channel();
        owner.process_quick_connect_control(QuickConnectControl::Reserve {
            key,
            target: target.clone(),
            transfer_id: transfer_id.clone(),
            dispatch_guard: DispatchGuard::with_quick_connect_registration(
                || Ok(()),
                move |_| Ok(Box::new(DropProbe(Arc::clone(&gate_flag)))),
            ),
            reply,
        });
        let reservation_id = response.blocking_recv().unwrap().unwrap();

        let command = AppCommand::OpenSession {
            target: cm_core::application::SessionTarget::QuickConnect {
                target,
                auth: cm_core::application::QuickConnectAuth::SshPassword(cm_core::Secret::new(
                    b"password".to_vec(),
                )),
            },
            size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
        };
        let mut submission = sender
            .try_admit_reserved_quick_connect(
                key,
                command,
                DispatchGuard::new(|| Ok(())),
                reservation_id,
                transfer_id,
            )
            .unwrap();
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&key].request_id;
        let session_id = SessionId(515);
        let generation = 516;
        let result_reserved = application
            .mailbox
            .borrow_mut()
            .reserve_result(request_id, ResultClass::Standard)
            .is_ok();
        let completion_enqueued = application
            .mailbox
            .borrow_mut()
            .enqueue_completion(
                request_id,
                Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: session_id,
                    generation,
                    saved_connection_id: None,
                    kind: cm_core::ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connected,
                    rdp_resize_ready: false,
                })),
            )
            .is_ok();
        // Model service ordering: the open completion is queued before the
        // same allocation's exact retirement notice becomes visible.
        application
            .retirements
            .borrow_mut()
            .push_back(SessionRetirement {
                session_id,
                session_generation: generation,
            });

        owner.pump_after(PumpReport::default());

        let gate_released_before_cleanup = gate_dropped.load(Ordering::Acquire);
        let quick_connect_binding_retired = owner.quick_connect_sessions.iter().all(|slot| {
            slot.as_ref().is_none_or(|session| {
                session.session_id != session_id || session.generation != generation
            })
        });
        let sessions = sender.session_registry();
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry_binding_retired = sessions.owner_for_core(session_id, generation).is_none();
        drop(sessions);

        let response = submission
            .response
            .try_recv()
            .ok()
            .and_then(|response| response.into_completion().ok());
        let opened_successfully = response
            .as_ref()
            .is_some_and(|(result, _, _)| matches!(**result, Ok(AppResult::SessionOpened(_))));
        if let Some((_, _, receipt)) = response {
            receipt.written();
        }
        owner.pump_after(PumpReport::default());
        let pending_cleared = if owner.pending.contains_key(&key) {
            owner.remove_pending(key);
            false
        } else {
            true
        };

        assert!(result_reserved);
        assert!(completion_enqueued);
        assert!(opened_successfully);
        assert!(gate_released_before_cleanup);
        assert!(quick_connect_binding_retired);
        assert!(registry_binding_retired);
        assert!(pending_cleared);
    }

    #[test]
    fn abandoned_quick_connect_reserve_reply_compensates_service_reservation() {
        let application = LocalApplication::new();
        let observed = application.clone();
        let (_sender, mut owner) = bridge_channel(49, application).unwrap();
        let (reply, response) = tokio::sync::oneshot::channel();
        drop(response);
        owner.process_quick_connect_control(QuickConnectControl::Reserve {
            key: RequestOwnerKey::wire(
                49,
                81,
                AuthSessionId::from_uuid(Uuid::from_u128(80)),
                82,
                Uuid::from_u128(89),
            ),
            target: QuickConnectSettings::Ssh {
                host: "ssh.example.test".to_owned(),
                port: 22,
                username: "alice".to_owned(),
            },
            transfer_id: cm_web_protocol::CanonicalUuid(Uuid::from_u128(91)),
            dispatch_guard: test_dispatch_guard(),
            reply,
        });

        assert!(owner.quick_connect_reservations.is_empty());
        assert!(observed.open_reservations.borrow().is_empty());
    }

    #[derive(Clone)]
    struct LocalApplication {
        mailbox: Rc<RefCell<ApplicationMailbox>>,
        closed: Rc<Cell<bool>>,
        cancelled_sessions: Rc<RefCell<Vec<(SessionId, u64)>>>,
        resynced_sessions: Rc<RefCell<Vec<(SessionId, u64)>>>,
        retirements: Rc<RefCell<std::collections::VecDeque<SessionRetirement>>>,
        open_reservations: Rc<RefCell<HashMap<OpenSessionReservationToken, QuickConnectSettings>>>,
    }

    impl LocalApplication {
        fn new() -> Self {
            Self {
                mailbox: Rc::new(RefCell::new(ApplicationMailbox::default())),
                closed: Rc::new(Cell::new(false)),
                cancelled_sessions: Rc::new(RefCell::new(Vec::new())),
                resynced_sessions: Rc::new(RefCell::new(Vec::new())),
                retirements: Rc::new(RefCell::new(std::collections::VecDeque::new())),
                open_reservations: Rc::new(RefCell::new(HashMap::with_capacity(8))),
            }
        }

        fn complete_one(&self, backend: &mut impl NativeCommandBackend) -> Option<PumpReport> {
            let (id, command) = self.mailbox.borrow_mut().take_command()?;
            self.mailbox
                .borrow_mut()
                .reserve_result(id, command.result_class())
                .expect("reserve C1 result before execution");
            let result = backend.execute(id, None, command, OpenSessionExecutionContext::default());
            self.mailbox
                .borrow_mut()
                .enqueue_completion(id, result)
                .expect("complete C1 request");
            Some(PumpReport {
                dispatched: 1,
                completed: 1,
                closed: false,
            })
        }
    }

    impl Application for LocalApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            if self.closed.get() {
                return Err(SubmitError::Closed);
            }
            self.mailbox.borrow_mut().accept(command)
        }
        fn try_recv(&self) -> Option<AppEvent> {
            self.mailbox.borrow_mut().try_recv()
        }
    }

    impl ApplicationDeliverySource for LocalApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            if self.closed.get() {
                return Err(SubmitError::Closed);
            }
            self.mailbox.borrow_mut().accept(command)
        }

        fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent> {
            self.mailbox.borrow_mut().try_recv_delivery()
        }

        fn reserve_open_session(
            &self,
            target: QuickConnectSettings,
            _lifetime: Duration,
        ) -> Result<OpenSessionReservation, OpenSessionAdmissionError> {
            let mut reservations = self.open_reservations.borrow_mut();
            if reservations.len() >= 8 {
                return Err(OpenSessionAdmissionError::ResourceLimit);
            }
            let raw = NEXT_TEMP.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            let token = OpenSessionReservationToken::new(
                std::num::NonZeroU64::new(raw).ok_or(OpenSessionAdmissionError::ResourceLimit)?,
            );
            if reservations.insert(token, target.clone()).is_some() {
                return Err(OpenSessionAdmissionError::ResourceLimit);
            }
            Ok(OpenSessionReservation::from_service_token(token, target))
        }

        fn submit_reserved_open_session(
            &self,
            reservation: OpenSessionReservation,
            command: AppCommand,
            authority: OpenSessionDispatchAuthority,
        ) -> Result<(RequestId, OpenSessionDispatchTicket), OpenSessionAdmissionError> {
            let (token, target) = reservation.into_service_parts();
            if self.open_reservations.borrow_mut().remove(&token).as_ref() != Some(&target) {
                return Err(OpenSessionAdmissionError::StaleReservation);
            }
            if !matches!(
                &command,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::QuickConnect { target: command_target, auth },
                    ..
                } if command_target == &target && target.matches_auth(auth)
            ) {
                return Err(OpenSessionAdmissionError::WrongTarget);
            }
            let ticket = authority.take_ticket()?;
            let request_id =
                self.mailbox
                    .borrow_mut()
                    .accept(command)
                    .map_err(|error| match error {
                        SubmitError::Closed => OpenSessionAdmissionError::ServiceStopping,
                        SubmitError::QueueFull
                        | SubmitError::ResourceLimit
                        | SubmitError::RequestIdsExhausted => {
                            OpenSessionAdmissionError::ResourceLimit
                        }
                    })?;
            Ok((request_id, ticket))
        }

        fn cancel_reserved_open_session(
            &self,
            reservation: OpenSessionReservation,
        ) -> Result<(), OpenSessionAdmissionError> {
            let (token, _) = reservation.into_service_parts();
            self.open_reservations
                .borrow_mut()
                .remove(&token)
                .map(|_| ())
                .ok_or(OpenSessionAdmissionError::StaleReservation)
        }

        fn cancel_queued_open_session(
            &self,
            ticket: &OpenSessionDispatchTicket,
            reason: OpenSessionCancelReason,
        ) -> Result<OpenSessionCancelStatus, OpenSessionAdmissionError> {
            Ok(ticket.request_cancel(reason))
        }

        fn try_recv_retired_session(&self) -> Option<SessionRetirement> {
            self.retirements.borrow_mut().pop_front()
        }

        fn cancel_session(
            &self,
            session_id: SessionId,
            session_generation: u64,
        ) -> Result<(), SessionCancelError> {
            self.cancelled_sessions
                .borrow_mut()
                .push((session_id, session_generation));
            Err(SessionCancelError::NotFound)
        }

        fn request_surface_resync(
            &self,
            session_id: SessionId,
            session_generation: u64,
        ) -> Result<(), cm_core::application::SessionResyncError> {
            self.resynced_sessions
                .borrow_mut()
                .push((session_id, session_generation));
            Err(cm_core::application::SessionResyncError::NotFound)
        }
    }

    struct ObservedApplication {
        inner: NativeApplicationDeliverySource,
        submitted: std_mpsc::SyncSender<()>,
    }

    impl ApplicationDeliverySource for ObservedApplication {
        fn submit(&self, command: AppCommand) -> Result<RequestId, SubmitError> {
            let request_id = self.inner.submit(command)?;
            let _ = self.submitted.try_send(());
            Ok(request_id)
        }

        fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent> {
            self.inner.try_recv_delivery()
        }

        fn reserve_open_session(
            &self,
            target: QuickConnectSettings,
            lifetime: Duration,
        ) -> Result<OpenSessionReservation, OpenSessionAdmissionError> {
            self.inner.reserve_open_session(target, lifetime)
        }

        fn submit_reserved_open_session(
            &self,
            reservation: OpenSessionReservation,
            command: AppCommand,
            authority: OpenSessionDispatchAuthority,
        ) -> Result<(RequestId, OpenSessionDispatchTicket), OpenSessionAdmissionError> {
            self.inner
                .submit_reserved_open_session(reservation, command, authority)
        }

        fn cancel_reserved_open_session(
            &self,
            reservation: OpenSessionReservation,
        ) -> Result<(), OpenSessionAdmissionError> {
            self.inner.cancel_reserved_open_session(reservation)
        }

        fn cancel_queued_open_session(
            &self,
            ticket: &OpenSessionDispatchTicket,
            reason: OpenSessionCancelReason,
        ) -> Result<OpenSessionCancelStatus, OpenSessionAdmissionError> {
            self.inner.cancel_queued_open_session(ticket, reason)
        }

        fn try_recv_retired_session(&self) -> Option<SessionRetirement> {
            self.inner.try_recv_retired_session()
        }

        fn cancel_session(
            &self,
            session_id: SessionId,
            session_generation: u64,
        ) -> Result<(), SessionCancelError> {
            self.inner.cancel_session(session_id, session_generation)
        }

        fn request_surface_resync(
            &self,
            session_id: SessionId,
            session_generation: u64,
        ) -> Result<(), cm_core::application::SessionResyncError> {
            self.inner
                .request_surface_resync(session_id, session_generation)
        }
    }

    struct ImmediateBackend;
    impl NativeCommandBackend for ImmediateBackend {
        fn execute(
            &mut self,
            _id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    struct CountingBackend(Arc<AtomicUsize>);

    impl NativeCommandBackend for CountingBackend {
        fn execute(
            &mut self,
            _id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    struct BlockingBackend {
        started: std_mpsc::SyncSender<()>,
        release: std_mpsc::Receiver<()>,
    }

    impl NativeCommandBackend for BlockingBackend {
        fn execute(
            &mut self,
            _id: RequestId,
            _session: Option<NativeSessionAllocation>,
            _command: AppCommand,
            _context: OpenSessionExecutionContext,
        ) -> Result<AppResult, AppError> {
            let _ = self.started.send(());
            let _ = self.release.recv_timeout(Duration::from_secs(10));
            Ok(AppResult::SessionClosed)
        }

        fn try_recv_retired_session(&mut self) -> Option<NativeSessionAllocation> {
            None
        }

        fn try_recv_event(&mut self) -> Option<NativeBackendEvent> {
            None
        }

        fn handle_notification_overflow(
            &mut self,
            _overflow: CriticalOverflow,
        ) -> Option<CriticalOverflow> {
            None
        }

        fn fail_closed_notification_overflow(&mut self) {}
    }

    struct TempWorkspace(PathBuf);

    impl TempWorkspace {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "conman-g3a-guard-{}",
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).expect("create test workspace");
            Self(path)
        }

        fn canonical(&self) -> PathBuf {
            std::fs::canonicalize(&self.0).expect("canonical workspace")
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn key(epoch: u64, n: u128) -> RequestOwnerKey {
        RequestOwnerKey::Wire {
            gateway_epoch: epoch,
            socket_instance: 17,
            auth_session: AuthSessionId::from_uuid(Uuid::from_u128(23)),
            lease_generation: 1,
            request_id: Uuid::from_u128(n),
        }
    }

    #[test]
    fn idempotency_table_is_session_bound_descriptor_checked_and_ttl_bounded() {
        let mut table = IdempotencyTable::new();
        let session = Uuid::from_u128(1);
        let id = Uuid::from_u128(2);
        let key = IdempotencyKey {
            auth_session: session,
            id,
        };
        let descriptor = [3; 32];
        assert_eq!(table.reserve(key, descriptor, 10), IdempotencyLookup::New);
        assert_eq!(
            table.reserve(key, descriptor, 11),
            IdempotencyLookup::InFlight
        );
        assert_eq!(
            table.reserve(key, [4; 32], 12),
            IdempotencyLookup::DescriptorMismatch
        );
        assert_eq!(
            table.reserve(
                IdempotencyKey {
                    auth_session: Uuid::from_u128(9),
                    id
                },
                descriptor,
                12
            ),
            IdempotencyLookup::New
        );

        let application = LocalApplication::new();
        let request_id = Application::submit(&application, AppCommand::RequestControl).unwrap();
        table.assign(key, request_id);
        assert_eq!(
            table.reserve(key, descriptor, 13),
            IdempotencyLookup::Existing(request_id)
        );
        assert_eq!(table.lookup(key, 600_010), None);
        assert_eq!(
            table.reserve(key, descriptor, 600_010),
            IdempotencyLookup::New
        );
    }

    fn reserve_secret_mutation(
        sender: &BridgeSender,
        request: u128,
        idempotency: u128,
    ) -> Result<ReservedMutation, AdmissionError> {
        sender.try_reserve_mutation(
            key(sender.epoch, request),
            MutationAdmission {
                auth_session: Uuid::from_u128(23),
                idempotency_id: Uuid::from_u128(idempotency),
                descriptor: [idempotency as u8; 32],
                now_ms: 10,
                dispatch_guard: DispatchGuard::new(|| Ok(())),
            },
        )
    }

    fn saved_password_upload_envelope() -> cm_web_protocol::CommandEnvelope {
        let id = |value| cm_web_protocol::CanonicalUuid(Uuid::from_u128(value));
        cm_web_protocol::CommandEnvelope {
            request_id: id(1),
            gateway_epoch: id(92),
            lease_generation: cm_web_protocol::DecimalU64(3),
            session_id: cm_web_protocol::RequiredNullable(None),
            session_generation: cm_web_protocol::RequiredNullable(None),
            expected_revision: cm_web_protocol::RequiredNullable(Some(
                cm_web_protocol::DecimalU64(4),
            )),
            idempotency_id: cm_web_protocol::RequiredNullable(Some(id(101))),
            command: cm_web_protocol::CommandDto::Mutate {
                operation: cm_web_protocol::WorkspaceMutationDto::UpsertCredential {
                    value: cm_web_protocol::CredentialDto {
                        id: cm_web_protocol::DecimalI64(6),
                        name: "saved password".to_owned(),
                        kind: cm_web_protocol::CredentialKindDto::Password,
                        folder_id: cm_web_protocol::RequiredNullable(None),
                        username: cm_web_protocol::RequiredNullable(None),
                    },
                    secret_intent: cm_web_protocol::CredentialSecretIntentDto {
                        password: cm_web_protocol::SecretChangeDto::Replace { transfer_id: id(8) },
                        ssh_key: cm_web_protocol::SecretChangeDto::Clear {},
                        ssh_passphrase: cm_web_protocol::SecretChangeDto::Clear {},
                    },
                },
            },
        }
    }

    #[test]
    fn expiring_pending_secret_upload_drops_bridge_and_idempotency_credits() {
        let app = LocalApplication::new();
        let (sender, _owner) = bridge_channel(92, app).unwrap();
        let ReservedMutation::Reserved(reservation) =
            reserve_secret_mutation(&sender, 1, 101).unwrap()
        else {
            panic!("new mutation must be reserved");
        };
        let now = tokio::time::Instant::now();
        let pending = crate::secret_upload::PendingSecretUpload::new(
            saved_password_upload_envelope(),
            3,
            now,
            *reservation,
        )
        .expect("saved password replacement matches the upload lane");
        assert!(
            !pending.is_expired(now + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS - 1))
        );
        assert!(pending.is_expired(now + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS)));
        assert_eq!(
            pending.permit().request_id,
            Some(cm_web_protocol::CanonicalUuid(Uuid::from_u128(1)))
        );
        assert_eq!(sender.command_pool.used(), SECRET_MUTATION_COMMAND_BYTES);
        drop(pending);
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
        assert_eq!(
            sender.resolve_idempotency(Uuid::from_u128(23), Uuid::from_u128(101), 11),
            None
        );
    }

    #[test]
    fn stale_secret_upload_authority_is_rejected_before_ready_and_releases_reservation() {
        let app = LocalApplication::new();
        let (sender, _owner) = bridge_channel(94, app).unwrap();
        let active = Arc::new(AtomicBool::new(true));
        let check = Arc::clone(&active);
        let ReservedMutation::Reserved(reservation) = sender
            .try_reserve_mutation(
                key(94, 1),
                MutationAdmission {
                    auth_session: Uuid::from_u128(23),
                    idempotency_id: Uuid::from_u128(103),
                    descriptor: [103; 32],
                    now_ms: 10,
                    dispatch_guard: DispatchGuard::new(move || {
                        if check.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(DispatchFailure::NotController)
                        }
                    }),
                },
            )
            .unwrap()
        else {
            panic!("new mutation must reserve bridge resources");
        };
        assert_eq!(reservation.validate_authority(), Ok(()));
        active.store(false, Ordering::Release);
        assert_eq!(
            reservation.validate_authority(),
            Err(DispatchFailure::NotController)
        );
        drop(reservation);
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
        assert_eq!(
            sender.resolve_idempotency(Uuid::from_u128(23), Uuid::from_u128(103), 11),
            None
        );
    }

    #[test]
    fn pending_secret_mutation_reserves_bridge_credits_before_transfer_and_drop_releases_them() {
        let app = LocalApplication::new();
        let (sender, _owner) = bridge_channel(92, app).unwrap();
        let ReservedMutation::Reserved(reservation) =
            reserve_secret_mutation(&sender, 1, 101).unwrap()
        else {
            panic!("new mutation must own the reserved bridge slot");
        };
        assert_eq!(lock(&sender.credits.active).len(), 1);
        assert_eq!(sender.command_pool.used(), SECRET_MUTATION_COMMAND_BYTES);
        assert_eq!(
            sender.result_pool.used(),
            result_reservation_bytes(ResultClass::Standard).unwrap()
        );
        assert_eq!(sender.frame_pool.used(), FRAME_SLOT_BYTES);
        assert!(matches!(
            reserve_secret_mutation(&sender, 2, 101),
            Ok(ReservedMutation::InFlight)
        ));

        drop(reservation);
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
        assert_eq!(
            sender.resolve_idempotency(Uuid::from_u128(23), Uuid::from_u128(101), 11),
            None
        );
        assert!(matches!(
            reserve_secret_mutation(&sender, 3, 101),
            Ok(ReservedMutation::Reserved(_))
        ));
    }

    #[test]
    fn reserved_secret_mutation_is_consumed_once_into_normal_bridge_ingress() {
        let app = LocalApplication::new();
        let native_app = app.clone();
        let (sender, mut owner) = bridge_channel(93, app).unwrap();
        let ReservedMutation::Reserved(reservation) =
            reserve_secret_mutation(&sender, 1, 102).unwrap()
        else {
            panic!("new mutation must be reserved");
        };
        let reserved_command = sender.command_pool.used();
        let command = AppCommand::Mutate {
            meta: cm_core::MutationMeta {
                expected_revision: cm_core::WorkspaceRevision(0),
            },
            operation: cm_core::WorkspaceMutation::DeleteCredential {
                id: cm_core::CredentialId::new(7),
            },
        };
        assert!(command.capacity_bytes().unwrap() <= reserved_command);
        let mut submission = (*reservation).submit(command).unwrap();
        assert_eq!(sender.command_pool.used(), reserved_command);
        owner.process_wake_turn();
        assert!(
            sender
                .resolve_idempotency(Uuid::from_u128(23), Uuid::from_u128(102), 11)
                .is_some()
        );
        assert_eq!(lock(&sender.credits.active).len(), 1);
        let mut backend = ImmediateBackend;
        native_app
            .complete_one(&mut backend)
            .expect("C1 command accepted");
        owner.pump_after(PumpReport::default());
        let response = submission.response.try_recv().unwrap();
        let (result, session_wire_id, receipt) = response.into_completion().unwrap();
        assert_eq!(*result, Ok(AppResult::SessionClosed));
        assert!(session_wire_id.is_none());
        assert_eq!(lock(&sender.credits.active).len(), 1);
        receipt.written();
        owner.process_wake_turn();
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
        drop(submission.delivery);
        drop(native_app);
    }

    #[test]
    fn c1_acceptance_publishes_native_request_id_before_completion() {
        let app = LocalApplication::new();
        let native_app = app.clone();
        let (sender, mut owner) = bridge_channel(31, app).unwrap();
        let auth_session = Uuid::from_u128(23);
        let idempotency_id = Uuid::from_u128(5);
        let first_key = key(31, 101);
        let submitted = sender
            .try_admit_mutation(
                first_key,
                AppCommand::RequestControl,
                MutationAdmission {
                    auth_session,
                    idempotency_id,
                    descriptor: [8; 32],
                    now_ms: 100,
                    dispatch_guard: DispatchGuard::new(|| Ok(())),
                },
            )
            .unwrap();
        let IdempotentSubmission::Submitted(submission) = submitted else {
            panic!("first idempotency tuple must reserve ingress");
        };
        owner.process_wake_turn();
        let request_id = sender
            .resolve_idempotency(auth_session, idempotency_id, 101)
            .expect("owner-thread C1 acceptance publishes its native request ID");
        let duplicate = sender
            .try_admit_mutation(
                key(31, 102),
                AppCommand::RequestControl,
                MutationAdmission {
                    auth_session,
                    idempotency_id,
                    descriptor: [8; 32],
                    now_ms: 102,
                    dispatch_guard: DispatchGuard::new(|| Ok(())),
                },
            )
            .unwrap();
        assert!(matches!(duplicate, IdempotentSubmission::Existing(id) if id == request_id));
        drop(submission);
        let mut backend = ImmediateBackend;
        native_app
            .complete_one(&mut backend)
            .expect("execute accepted C1 request");
        owner.pump_after(PumpReport::default());
    }

    #[test]
    fn revoked_dispatch_authority_rejects_queued_mutation_before_c1() {
        let app = LocalApplication::new();
        let completion_app = app.clone();
        let (sender, mut owner) = bridge_channel(33, app).unwrap();
        let enabled = Arc::new(AtomicBool::new(true));
        let pending = Arc::clone(&enabled);
        let guard = DispatchGuard::new(move || {
            if pending.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(DispatchFailure::NotController)
            }
        });
        let rejected_key = key(33, 501);
        let session = Uuid::from_u128(502);
        let idempotency = Uuid::from_u128(503);
        let queued = sender
            .try_admit_mutation(
                rejected_key,
                AppCommand::RequestControl,
                MutationAdmission {
                    auth_session: session,
                    idempotency_id: idempotency,
                    descriptor: [9; 32],
                    now_ms: 1,
                    dispatch_guard: guard.clone(),
                },
            )
            .unwrap();
        // Simulate logout or controller-socket loss after transport ingress
        // but before the owner reaches C1.
        enabled.store(false, Ordering::Release);
        owner.process_wake_turn();
        let IdempotentSubmission::Submitted(mut queued) = queued else {
            panic!("first request should enter the bounded bridge");
        };
        assert!(matches!(
            queued.response.try_recv(),
            Ok(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::NotController
            )))
        ));
        assert_eq!(sender.resolve_idempotency(session, idempotency, 2), None);

        // The same idempotency tuple can be admitted after authority is valid
        // again, proving the terminal rejection did not leave an in-flight
        // reservation behind.
        enabled.store(true, Ordering::Release);
        let accepted = sender
            .try_admit_mutation(
                key(33, 502),
                AppCommand::RequestControl,
                MutationAdmission {
                    auth_session: session,
                    idempotency_id: idempotency,
                    descriptor: [9; 32],
                    now_ms: 3,
                    dispatch_guard: guard,
                },
            )
            .unwrap();
        let IdempotentSubmission::Submitted(mut accepted) = accepted else {
            panic!("valid dispatch should be admitted");
        };
        owner.process_wake_turn();
        assert!(
            sender
                .resolve_idempotency(session, idempotency, 4)
                .is_some()
        );
        let mut backend = ImmediateBackend;
        completion_app.complete_one(&mut backend).unwrap();
        owner.pump_after(PumpReport::default());
        let response = accepted.response.try_recv().unwrap();
        let (_, _, receipt) = response.into_completion().unwrap();
        receipt.written();
        owner.process_wake_turn();
    }

    #[test]
    fn guarded_external_command_checks_authority_at_owner_dispatch() {
        let app = LocalApplication::new();
        let inspect = app.clone();
        let (sender, mut owner) = bridge_channel(331, app).unwrap();
        let active = Arc::new(AtomicBool::new(true));
        let active_at_dispatch = Arc::clone(&active);
        let guard = DispatchGuard::new(move || {
            active_at_dispatch
                .load(Ordering::Acquire)
                .then_some(())
                .ok_or(DispatchFailure::Unauthorized)
        });

        let mut revoked = sender
            .try_admit_guarded(key(331, 1), AppCommand::RequestControl, guard.clone())
            .unwrap();
        active.store(false, Ordering::Release);
        owner.process_wake_turn();
        assert_eq!(inspect.mailbox.borrow().accepted_count(), 0);
        assert!(matches!(
            revoked.response.try_recv(),
            Ok(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::Unauthorized
            )))
        ));

        active.store(true, Ordering::Release);
        let mut accepted = sender
            .try_admit_guarded(key(331, 2), AppCommand::RequestControl, guard)
            .unwrap();
        owner.process_wake_turn();
        assert_eq!(inspect.mailbox.borrow().accepted_count(), 1);
        let mut backend = ImmediateBackend;
        inspect.complete_one(&mut backend).unwrap();
        owner.pump_after(PumpReport::default());
        let response = accepted.response.try_recv().unwrap();
        let (_, _, receipt) = response.into_completion().unwrap();
        receipt.written();
        owner.process_wake_turn();
    }

    #[test]
    fn disconnected_writer_rejects_queued_mutation_before_c1() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(34, app).unwrap();
        let session = Uuid::from_u128(602);
        let idempotency = Uuid::from_u128(603);
        let IdempotentSubmission::Submitted(mut submission) = sender
            .try_admit_mutation(
                key(34, 601),
                AppCommand::RequestControl,
                MutationAdmission {
                    auth_session: session,
                    idempotency_id: idempotency,
                    descriptor: [7; 32],
                    now_ms: 1,
                    dispatch_guard: DispatchGuard::new(|| Ok(())),
                },
            )
            .unwrap()
        else {
            panic!("request should enter the bounded bridge");
        };
        drop(submission.delivery);
        owner.process_wake_turn();
        assert!(matches!(
            submission.response.try_recv(),
            Ok(BridgeResponse::Rejected(Rejection::Dispatch(
                DispatchFailure::Disconnected
            )))
        ));
        assert_eq!(sender.resolve_idempotency(session, idempotency, 2), None);
    }
    fn admit(sender: &BridgeSender, epoch: u64, n: u128) -> BridgeSubmission {
        sender
            .try_admit(key(epoch, n), AppCommand::RequestControl)
            .expect("admit request")
    }
    fn pump(owner: &mut BridgeOwner<LocalApplication>) -> BridgePumpReport {
        owner.pump_after(PumpReport::default())
    }

    #[test]
    fn send_ingress_is_send_and_native_owner_is_rc_local() {
        fn assert_send<T: Send>() {}
        assert_send::<BridgeSender>();
        let app = LocalApplication::new();
        let (_sender, owner) = bridge_channel(1, app).unwrap();
        let _owner = owner; // LocalApplication and BridgeOwner contain Rc markers.
    }

    #[test]
    fn owner_runtime_is_dedicated_current_thread_and_accepts_local_tasks() {
        let main_thread = thread::current().id();
        let (observed_tx, observed_rx) = std_mpsc::sync_channel(1);
        let owner_thread = spawn_owner_thread("g3a-local-owner-test", move || async move {
            let local_thread = thread::current().id();
            let local_state = Rc::new(Cell::new(73));
            tokio::task::spawn_local(async move {
                observed_tx
                    .send((local_thread, local_state.get()))
                    .expect("return local-task evidence");
            })
            .await
            .expect("join local task");
        })
        .expect("spawn local owner runtime");
        let (owner_thread_id, value) = observed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("local task ran");
        owner_thread.join().expect("owner thread exits");
        assert_ne!(owner_thread_id, main_thread);
        assert_eq!(value, 73);
    }

    #[test]
    fn workspace_reservation_is_32_mib_and_frame_is_reserved_before_ingress() {
        let app = LocalApplication::new();
        let (sender, owner) = bridge_channel(7, app).unwrap();
        let command = AppCommand::Bootstrap;
        let command_bytes = command.capacity_bytes().unwrap();
        let submission = sender
            .try_admit(
                RequestOwnerKey::Bootstrap {
                    gateway_epoch: 7,
                    socket_instance: 17,
                    auth_session: AuthSessionId::from_uuid(Uuid::from_u128(23)),
                    handshake_id: 1,
                },
                command,
            )
            .unwrap();
        assert_eq!(
            result_reservation_bytes(ResultClass::Workspace),
            Some(32 * 1024 * 1024)
        );
        assert_eq!(sender.result_pool.used(), 32 * 1024 * 1024);
        assert_eq!(sender.command_pool.used(), command_bytes);
        assert_eq!(sender.frame_pool.used(), FRAME_SLOT_BYTES);
        assert_eq!(lock(&sender.credits.active).len(), 1);
        drop(submission);
        drop(owner); // queued, unsubmitted request releases all owned reservations
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
        assert!(lock(&sender.credits.active).is_empty());
    }

    #[test]
    fn shutdown_closes_ingress_rejects_queued_requests_and_suppresses_late_receipts() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(71, app).unwrap();
        let mut queued = admit(&sender, 71, 1);
        assert_eq!(lock(&sender.credits.active).len(), 1);
        assert!(sender.command_pool.used() > 0);

        owner.stop_ingress();
        assert!(
            sender
                .try_admit(key(71, 2), AppCommand::RequestControl)
                .is_err()
        );
        assert!(matches!(
            queued.response.try_recv(),
            Ok(BridgeResponse::Rejected(Rejection::Submit(
                SubmitError::Closed
            )))
        ));
        drop(queued.delivery);
        assert_eq!(owner.process_wake_turn(), 0);
        assert!(owner.pending.is_empty());
        assert!(owner.ingress.is_empty());
        assert!(owner.receipts.is_empty());
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
    }

    #[test]
    fn concurrent_ingress_close_settles_every_successful_admission() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(72, app).unwrap();
        let first = admit(&sender, 72, 99);
        let concurrent_sender = sender.clone();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let thread_barrier = Arc::clone(&barrier);
        let (submission_tx, submission_rx) = std_mpsc::channel();
        let producer = thread::spawn(move || {
            thread_barrier.wait();
            for index in 1..=32u128 {
                if let Ok(submission) =
                    concurrent_sender.try_admit(key(72, index), AppCommand::RequestControl)
                {
                    submission_tx
                        .send(submission)
                        .expect("test receiver remains available");
                } else {
                    break;
                }
            }
        });

        barrier.wait();
        owner.stop_ingress();
        producer.join().expect("producer exits after close race");
        let mut accepted = vec![first];
        accepted.extend(submission_rx);
        assert!(!accepted.is_empty());
        for submission in &mut accepted {
            assert!(matches!(
                submission.response.try_recv(),
                Ok(BridgeResponse::Rejected(Rejection::Submit(
                    SubmitError::Closed
                )))
            ));
        }
        drop(accepted); // stale delivery capabilities cannot enqueue receipts
        assert_eq!(owner.process_wake_turn(), 0);
        assert!(owner.pending.is_empty());
        assert!(owner.ingress.is_empty());
        assert!(owner.receipts.is_empty());
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
    }

    #[test]
    fn command_bytes_are_checked_and_aggregate_budget_rejects_without_leaks() {
        let app = LocalApplication::new();
        let (sender, owner) = bridge_channel(8, app).unwrap();
        let oversized = AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename: "large.json".into(),
            bytes: cm_core::Secret::new(vec![0; 17 * 1024 * 1024]),
        };
        assert_eq!(
            sender.try_admit(key(8, 1), oversized).unwrap_err(),
            AdmissionError::ResourceLimit
        );
        assert_eq!(sender.command_pool.used(), 0);
        assert!(lock(&sender.credits.active).is_empty());
        let import = || AppCommand::ImportPreview {
            format: ImportFormat::ConManJson,
            filename: "bounded.json".into(),
            bytes: cm_core::Secret::new(vec![0; 16 * 1024 * 1024]),
        };
        let first = sender.try_admit(key(8, 2), import()).unwrap();
        let charged = sender.command_pool.used();
        assert!(charged > 16 * 1024 * 1024);
        assert_eq!(
            sender.try_admit(key(8, 3), import()).unwrap_err(),
            AdmissionError::ResourceLimit
        );
        assert_eq!(sender.command_pool.used(), charged);
        assert_eq!(lock(&sender.credits.active).len(), 1);
        drop(first);
        drop(owner);
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert!(lock(&sender.credits.active).is_empty());
    }

    #[test]
    fn one_global_pool_spans_bridge_queued_c1_accepted_completed_and_disconnected() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(9, app.clone()).unwrap();
        let mut backend = ImmediateBackend;

        let completed = admit(&sender, 9, 1);
        let BridgeSubmission {
            mut response,
            delivery: completed_delivery,
        } = completed;
        pump(&mut owner); // submit first request
        let work = app.complete_one(&mut backend).unwrap();
        owner.pump_after(work);
        let writer_receipt = match response.try_recv().unwrap() {
            BridgeResponse::Completed { writer_receipt, .. } => writer_receipt,
            BridgeResponse::Rejected(_) => panic!("first request should be accepted"),
            BridgeResponse::RdpResync { .. } => panic!("unexpected RDP resync response"),
        };
        let completed_key = key(9, 1);
        let completed_binding = owner.pending[&completed_key].binding;
        assert_eq!(owner.pending[&completed_key].state, PendingState::Writing);

        let disconnected = admit(&sender, 9, 2);
        let BridgeSubmission {
            response: disconnected_response,
            delivery: disconnected_delivery,
        } = disconnected;
        pump(&mut owner); // C1 accepts second request
        disconnected_delivery.disconnect();
        pump(&mut owner);
        let disconnected_key = key(9, 2);
        assert_eq!(
            owner.pending[&disconnected_key].state,
            PendingState::DisconnectedAwaitingCompletion
        );
        drop(disconnected_response);

        let accepted = admit(&sender, 9, 3);
        let BridgeSubmission {
            response: accepted_response,
            delivery: accepted_delivery,
        } = accepted;
        pump(&mut owner); // C1 accepts third request
        let accepted_key = key(9, 3);
        assert_eq!(owner.pending[&accepted_key].state, PendingState::C1Accepted);
        let queued = (4..=REQUEST_CREDITS as u128)
            .map(|n| admit(&sender, 9, n))
            .collect::<Vec<_>>();
        assert_eq!(owner.ingress.len(), REQUEST_CREDITS - 3);
        assert_eq!(lock(&sender.credits.active).len(), REQUEST_CREDITS);
        assert_eq!(sender.frame_pool.used(), REQUEST_CREDITS * FRAME_SLOT_BYTES);
        assert_eq!(
            sender
                .try_admit(key(9, 1000), AppCommand::RequestControl)
                .unwrap_err(),
            AdmissionError::Capacity
        );

        assert!(!owner.settle_receipt(BoundWriterReceipt {
            issuer: owner.issuer + 1,
            key: completed_key,
            binding: completed_binding,
            outcome: DeliveryOutcome::Written
        }));
        assert!(!owner.settle_receipt(BoundWriterReceipt {
            issuer: owner.issuer,
            key: completed_key,
            binding: completed_binding + 1,
            outcome: DeliveryOutcome::Written
        }));
        assert!(completed_delivery.written(writer_receipt));
        pump(&mut owner);
        assert!(!owner.settle_receipt(BoundWriterReceipt {
            issuer: owner.issuer,
            key: completed_key,
            binding: completed_binding,
            outcome: DeliveryOutcome::Written
        }));

        owner.stop_ingress();
        app.closed.set(true);
        drop(accepted_delivery);
        drop(accepted_response);
        drop(queued);
        drop(response);

        let deadline = Instant::now() + Duration::from_secs(3);
        while !owner.is_drained() && Instant::now() < deadline {
            let mut work = PumpReport::default();
            if let Some(completed) = app.complete_one(&mut backend) {
                work.dispatched += completed.dispatched;
                work.completed += completed.completed;
            }
            let report = owner.pump_after(work);
            assert!(report.total_operations() <= REQUEST_CREDITS);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(owner.is_drained());
        assert!(lock(&sender.credits.active).is_empty());
        assert_eq!(sender.command_pool.used(), 0);
        assert_eq!(sender.result_pool.used(), 0);
        assert_eq!(sender.frame_pool.used(), 0);
    }

    #[test]
    fn service_and_bridge_share_the_64_operation_pump_ceiling() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(10, app).unwrap();
        let queued = (1..=REQUEST_CREDITS as u128)
            .map(|n| admit(&sender, 10, n))
            .collect::<Vec<_>>();
        let report = owner.pump_after(PumpReport {
            dispatched: 40,
            completed: 24,
            closed: false,
        });
        assert_eq!(report.bridge_operations, 0);
        assert_eq!(report.total_operations(), REQUEST_CREDITS);
        drop(queued);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ingress_and_writer_receipts_wake_before_the_next_service_tick() {
        let workspace = TempWorkspace::new();
        let guard = WorkspaceGuard::acquire(&workspace.canonical())
            .expect("acquire isolated test workspace");
        let mut service = NativeApplicationService::start(
            guard,
            cm_core::StreamStagingBudget::native_gateway(),
            || Ok(ImmediateBackend),
        )
        .expect("start test service");
        let (submitted_tx, submitted_rx) = std_mpsc::sync_channel(1);
        let app = ObservedApplication {
            inner: service.delivery_source(),
            submitted: submitted_tx,
        };
        let (sender, mut owner) = bridge_channel(21, app).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let local = tokio::task::LocalSet::new();

        local
            .run_until(async move {
                let owner_task = tokio::task::spawn_local(async move {
                    owner.pump_interval_loop(&mut service, stop_rx).await;
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !owner.is_drained() && Instant::now() < deadline {
                        owner.pump(&mut service);
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    assert!(owner.is_drained());
                    let deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match service.poll_shutdown() {
                            ShutdownProgress::WorkerFinished | ShutdownProgress::Finished => break,
                            ShutdownProgress::Running if Instant::now() < deadline => {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                            ShutdownProgress::Running => panic!("service did not stop"),
                        }
                    }
                    service.finish_shutdown().expect("finish service shutdown");
                });

                // Let the loop consume its immediate first tick; the next one
                // is 16 ms away. Admission must reach Application::submit on
                // the coalesced wake path before that cadence boundary.
                tokio::time::sleep(Duration::from_millis(2)).await;
                let mut submission = admit(&sender, 21, 1);
                tokio::time::timeout(OWNER_PUMP_INTERVAL / 2, async {
                    loop {
                        if submitted_rx.try_recv().is_ok() {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("ingress wake submits before the next service tick");

                let response =
                    tokio::time::timeout(OWNER_PUMP_INTERVAL * 4, submission.response.recv())
                        .await
                        .expect("service ticks continue while the request completes")
                        .expect("completion is delivered");
                let BridgeResponse::Completed { writer_receipt, .. } = response else {
                    panic!("request should complete through C1");
                };
                assert!(submission.delivery.written(writer_receipt));
                tokio::time::timeout(OWNER_PUMP_INTERVAL / 2, async {
                    while !lock(&sender.credits.active).is_empty() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("writer receipt settles before the next service tick");
                assert_eq!(sender.frame_pool.used(), 0);

                let _ = stop_tx.send(());
                owner_task.await.expect("owner loop and shutdown complete");
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn continuous_coalesced_wakes_do_not_starve_service_ticks() {
        let workspace = TempWorkspace::new();
        let owner_path = workspace.canonical();
        let executions = Arc::new(AtomicUsize::new(0));
        let observed_executions = Arc::clone(&executions);
        let guard = WorkspaceGuard::acquire(&owner_path).expect("acquire isolated test workspace");
        let mut service = NativeApplicationService::start(
            guard,
            cm_core::StreamStagingBudget::native_gateway(),
            move || Ok(CountingBackend(observed_executions)),
        )
        .expect("start counting test backend");
        let (sender, mut owner) = bridge_channel(22, service.delivery_source()).unwrap();
        let wake_storm = Arc::clone(&owner.wake);
        let observed_executions = Arc::clone(&executions);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let local = tokio::task::LocalSet::new();

        local
            .run_until(async move {
                let storm = tokio::task::spawn_local(async move {
                    loop {
                        wake_storm.notify_one();
                        tokio::task::yield_now().await;
                    }
                });
                let owner_task = tokio::task::spawn_local(async move {
                    owner.pump_interval_loop(&mut service, stop_rx).await;
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !owner.is_drained() && Instant::now() < deadline {
                        let report = owner.pump(&mut service);
                        assert!(report.total_operations() <= REQUEST_CREDITS);
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    assert!(owner.is_drained());
                    let shutdown_deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match service.poll_shutdown() {
                            ShutdownProgress::WorkerFinished | ShutdownProgress::Finished => break,
                            ShutdownProgress::Running if Instant::now() < shutdown_deadline => {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                            ShutdownProgress::Running => panic!("service did not stop"),
                        }
                    }
                    service.finish_shutdown().expect("finish service shutdown");
                });

                let submission = admit(&sender, 22, 1);
                tokio::time::timeout(Duration::from_millis(250), async {
                    while observed_executions.load(Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("coalesced wake traffic does not starve the 16 ms service tick");

                storm.abort();
                drop(submission); // settle the completed request's socket receipt
                let _ = stop_tx.send(());
                owner_task.await.expect("owner loop and shutdown complete");
            })
            .await;
        assert_eq!(executions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn native_service_keeps_real_workspace_guard_through_disconnect_and_backend_teardown() {
        let workspace = TempWorkspace::new();
        let canonical = workspace.canonical();
        let (started_tx, started_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let (locked_tx, locked_rx) = std_mpsc::sync_channel(1);
        let (released_tx, released_rx) = std_mpsc::sync_channel(1);
        let owner_path = canonical.clone();
        let owner_thread = spawn_owner_thread("g3a-guard-owner-test", move || async move {
            tokio::task::spawn_local(async move {
                let guard = WorkspaceGuard::acquire(&owner_path)
                    .expect("host acquires workspace guard on owner thread");
                let mut service = NativeApplicationService::start(
                    guard,
                    cm_core::StreamStagingBudget::native_gateway(),
                    move || {
                        Ok(BlockingBackend {
                            started: started_tx,
                            release: release_rx,
                        })
                    },
                )
                .expect("start test-only fake backend");
                let (sender, mut owner) = bridge_channel(12, service.delivery_source()).unwrap();
                let submission = admit(&sender, 12, 1);
                let _ = owner.pump(&mut service); // move bridge request into C1
                let _ = owner.pump(&mut service); // dispatch to blocking test backend
                started_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("native worker entered test backend");

                drop(submission); // server-side lifetime capability reports disconnect
                let _ = owner.pump(&mut service);
                assert_eq!(
                    owner.pending[&key(12, 1)].state,
                    PendingState::DisconnectedAwaitingCompletion
                );
                owner.begin_shutdown(&mut service);
                let locked = matches!(
                    WorkspaceGuard::acquire(&owner_path),
                    Err(WorkspaceLockError::AlreadyOwned)
                );
                locked_tx.send(locked).expect("report held guard state");

                // The test coordinator releases the fake native operation only
                // after it observes the real workspace lock still held.
                let deadline = Instant::now() + Duration::from_secs(3);
                while !owner.is_drained() && Instant::now() < deadline {
                    let report = owner.pump(&mut service);
                    assert!(report.total_operations() <= REQUEST_CREDITS);
                    thread::sleep(Duration::from_millis(1));
                }
                assert!(
                    owner.is_drained(),
                    "late completion is consumed after disconnect"
                );

                let shutdown_deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    match service.poll_shutdown() {
                        ShutdownProgress::WorkerFinished | ShutdownProgress::Finished => break,
                        ShutdownProgress::Running if Instant::now() < shutdown_deadline => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        ShutdownProgress::Running => panic!("native worker did not stop"),
                    }
                }
                service.finish_shutdown().expect("finish native shutdown");
                released_tx
                    .send(WorkspaceGuard::acquire(&owner_path).is_ok())
                    .expect("report released guard state");
            })
            .await
            .expect("local owner test completed");
        })
        .expect("spawn dedicated owner runtime");

        assert!(
            locked_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("owner reports in-flight guard")
        );
        release_tx.send(()).expect("allow fake backend to return");
        assert!(
            released_rx
                .recv_timeout(Duration::from_secs(4))
                .expect("owner reports final guard release")
        );
        owner_thread.join().expect("owner thread exits cleanly");
    }

    #[test]
    fn owner_consumes_and_releases_credited_notification_delivery() {
        let app = LocalApplication::new();
        let (_sender, mut owner) = bridge_channel(32, app.clone()).unwrap();
        let budget = cm_core::application::NotificationBudget::new();
        let delivery = budget
            .prepare(AppNotification::RemoteClipboardOfferedText {
                session_id: SessionId(7),
                session_generation: 3,
                revision: 1,
                text: std::sync::Arc::new("bounded clipboard notification".to_owned()),
            })
            .expect("reserve credited notification");

        assert_eq!(budget.retained_records(), 1);
        owner.route_notification(delivery);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn credited_session_notification_is_single_owner_and_held_until_writer_drop() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(32, app.clone()).unwrap();
        let primary = SessionOwner {
            auth_session_id: Uuid::from_u128(101),
            socket_instance: 7,
            lease_generation: 4,
        };
        let other = SessionOwner {
            auth_session_id: Uuid::from_u128(102),
            socket_instance: 8,
            lease_generation: 4,
        };
        let mut primary_writer = sender
            .register_notification_writer(primary)
            .expect("register owner writer");
        let mut other_writer = sender
            .register_notification_writer(other)
            .expect("register unrelated writer");
        let session_id = SessionId(7);
        let wire_id = cm_web_protocol::CanonicalUuid(Uuid::from_u128(201));
        lock(&owner.sessions)
            .register_with_rdp_resize_ready(
                &wire_id,
                session_id,
                9,
                primary,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .expect("register successful session identity");
        let budget = cm_core::application::NotificationBudget::new();
        let delivery = budget
            .prepare(AppNotification::SessionChanged {
                session_id,
                session_generation: 9,
                status: ApplicationSessionStatus::Connected,
            })
            .expect("reserve credited session notification");
        assert_eq!(budget.retained_records(), 1);

        owner.route_notification(delivery);
        assert_eq!(budget.retained_records(), 1);

        let queued = primary_writer
            .receiver
            .try_recv()
            .expect("only registered owning writer receives notification");
        assert!(matches!(
            queued.identity,
            NotificationIdentity::Session { .. }
        ));
        assert_eq!(queued.lease_generation, primary.lease_generation);
        assert!(other_writer.receiver.try_recv().is_err());
        assert_eq!(budget.retained_records(), 1);
        drop(queued);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn dropping_notification_writer_cancels_only_its_registered_session_generation() {
        let app = LocalApplication::new();
        let observed_cancellations = Rc::clone(&app.cancelled_sessions);
        let (sender, mut owner) = bridge_channel(49, app).unwrap();
        let disconnected_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(501),
            socket_instance: 51,
            lease_generation: 5,
        };
        let live_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(502),
            socket_instance: 52,
            lease_generation: 5,
        };
        let disconnected_writer = sender
            .register_notification_writer(disconnected_owner)
            .expect("register disconnected socket writer");
        let live_writer = sender
            .register_notification_writer(live_owner)
            .expect("register sibling socket writer");
        let disconnected_session = SessionId(701);
        let disconnected_generation = 12;
        let disconnected_wire = cm_web_protocol::CanonicalUuid(Uuid::from_u128(511));
        let live_session = SessionId(702);
        let live_generation = 13;
        let live_wire = cm_web_protocol::CanonicalUuid(Uuid::from_u128(512));
        let disconnected_key = TerminalSessionKey {
            auth_session_id: disconnected_owner.auth_session_id,
            socket_instance: disconnected_owner.socket_instance,
            lease_generation: disconnected_owner.lease_generation,
            wire_session_id: disconnected_wire.clone(),
            session_generation: disconnected_generation,
        };
        let live_key = TerminalSessionKey {
            auth_session_id: live_owner.auth_session_id,
            socket_instance: live_owner.socket_instance,
            lease_generation: live_owner.lease_generation,
            wire_session_id: live_wire.clone(),
            session_generation: live_generation,
        };
        {
            let sessions = sender.session_registry();
            let mut sessions = lock(&sessions);
            sessions
                .register_with_rdp_resize_ready(
                    &disconnected_wire,
                    disconnected_session,
                    disconnected_generation,
                    disconnected_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .expect("register exact disconnected session generation");
            sessions
                .register_with_rdp_resize_ready(
                    &live_wire,
                    live_session,
                    live_generation,
                    live_owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .expect("register sibling live session");
        }
        {
            let mut terminal = lock(&owner.terminal_stream);
            terminal
                .register(disconnected_key.clone(), disconnected_session)
                .expect("register disconnected terminal stream");
            terminal
                .register(live_key.clone(), live_session)
                .expect("register sibling terminal stream");
        }

        drop(disconnected_writer);
        owner.pump_after(PumpReport::default());

        assert_eq!(
            observed_cancellations.borrow().as_slice(),
            &[(disconnected_session, disconnected_generation)],
            "the owner pump cancels the exact registered generation only"
        );
        {
            let sessions = sender.session_registry();
            let sessions = lock(&sessions);
            assert_eq!(
                sessions.resolve(
                    &disconnected_wire,
                    disconnected_generation,
                    disconnected_owner,
                    true,
                ),
                Err(crate::session_registry::RegistryError::Inactive)
            );
            assert_eq!(
                sessions.resolve(
                    &disconnected_wire,
                    disconnected_generation + 1,
                    disconnected_owner,
                    true,
                ),
                Err(crate::session_registry::RegistryError::NotFound),
                "a different session generation is not addressable"
            );
            assert!(
                sessions
                    .resolve(&live_wire, live_generation, live_owner, true)
                    .is_ok()
            );
        }
        {
            let mut terminal = lock(&owner.terminal_stream);
            terminal
                .unregister(&disconnected_key)
                .expect("disconnect closed the exact terminal stream");
            assert_eq!(
                terminal.unregister(&live_key),
                Err(crate::streaming::terminal::TerminalStreamError::NotReady),
                "the sibling owner's terminal stream remains live"
            );
        }
        assert!(!live_writer.receiver.is_closed());
        let sessions = sender.session_registry();
        assert!(
            lock(&sessions)
                .resolve(&live_wire, live_generation, live_owner, true)
                .is_ok()
        );
    }

    #[test]
    fn notification_writer_registry_has_a_fixed_socket_ceiling() {
        let mut writers = NotificationWriters::new();
        let mut registrations = Vec::new();
        for index in 0..MAX_NOTIFICATION_WRITERS {
            registrations.push(
                writers
                    .register(SessionOwner {
                        auth_session_id: Uuid::from_u128(index as u128 + 1),
                        socket_instance: index as u64 + 1,
                        lease_generation: 1,
                    })
                    .expect("bounded socket registration"),
            );
        }
        assert_eq!(
            writers.writers.iter().flatten().count(),
            MAX_NOTIFICATION_WRITERS
        );
        assert!(matches!(
            writers.register(SessionOwner {
                auth_session_id: Uuid::from_u128(100),
                socket_instance: 100,
                lease_generation: 1,
            }),
            Err(AdmissionError::Capacity)
        ));
        drop(registrations);
        let closed = writers.take_closed();
        assert_eq!(closed.iter().flatten().count(), MAX_NOTIFICATION_WRITERS);
        assert!(writers.writers.iter().all(Option::is_none));
    }

    #[test]
    fn preopen_status_waits_for_successful_open_reply_receipt() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(41, app).unwrap();
        let request_key = key(41, 301);
        let owner_id = request_key.session_owner().expect("wire owner");
        let mut writer = sender
            .register_notification_writer(owner_id)
            .expect("register session owner writer");
        let mut submission = sender
            .try_admit(
                request_key,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::GatewayTerminal,
                    size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                },
            )
            .expect("accept open request");
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&request_key].request_id;
        assert!(owner.pending[&request_key].open_session);

        let budget = cm_core::application::NotificationBudget::new();
        let notification = budget
            .prepare(AppNotification::SessionChanged {
                session_id: SessionId(70),
                session_generation: 11,
                status: ApplicationSessionStatus::Connected,
            })
            .expect("credit notification delivered before C1 open completion");
        owner.consume_event(
            ApplicationDeliveryEvent::Notification(notification),
            &mut BridgePumpReport::default(),
        );
        assert!(writer.receiver.try_recv().is_err());
        assert_eq!(budget.retained_records(), 1);
        assert_eq!(owner.preopen_notifications.iter().flatten().count(), 1);

        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id,
                result: Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(70),
                    generation: 11,
                    saved_connection_id: None,
                    kind: cm_core::ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connected,
                    rdp_resize_ready: false,
                })),
            },
            &mut BridgePumpReport::default(),
        );
        assert!(writer.receiver.try_recv().is_err());
        assert_eq!(budget.retained_records(), 1);
        let response = submission.response.try_recv().expect("real open response");
        let (result, session_wire_id, receipt) = response.into_completion().unwrap();
        assert!(matches!(*result, Ok(AppResult::SessionOpened(_))));
        assert!(session_wire_id.is_some());

        receipt.written();
        owner.process_wake_turn();
        let queued = writer
            .receiver
            .try_recv()
            .expect("notification follows written open reply");
        assert!(matches!(
            queued.identity,
            NotificationIdentity::Session { .. }
        ));
        assert_eq!(budget.retained_records(), 1);
        drop(queued);
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn preopen_rdp_resize_ready_updates_exact_registered_generation_once() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(42, app).unwrap();
        let request_key = key(42, 302);
        let owner_id = request_key.session_owner().expect("wire owner");
        let mut writer = sender
            .register_notification_writer(owner_id)
            .expect("register session owner writer");
        let mut submission = sender
            .try_admit(
                request_key,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::Saved(cm_core::ConnectionId::new(
                        5,
                    )),
                    size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                },
            )
            .expect("accept RDP open request");
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&request_key].request_id;

        let session_id = SessionId(72);
        let generation = 15;
        let budget = cm_core::application::NotificationBudget::new();
        let ready = budget
            .prepare(AppNotification::RdpResizeReady {
                session_id,
                session_generation: generation,
            })
            .expect("critical readiness notification");
        owner.consume_event(
            ApplicationDeliveryEvent::Notification(ready),
            &mut BridgePumpReport::default(),
        );
        assert!(writer.receiver.try_recv().is_err());
        assert_eq!(owner.preopen_notifications.iter().flatten().count(), 1);

        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id,
                result: Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: session_id,
                    generation,
                    saved_connection_id: None,
                    kind: cm_core::ConnectionKind::Rdp,
                    status: ApplicationSessionStatus::Connected,
                    rdp_resize_ready: false,
                })),
            },
            &mut BridgePumpReport::default(),
        );
        let response = submission.response.try_recv().expect("open response");
        let (_result, _wire_id, receipt) = response.into_completion().unwrap();
        receipt.written();
        owner.process_wake_turn();

        let resolved = {
            let sessions = lock(&owner.sessions);
            let wire_id = sessions
                .wire_for_core(session_id, generation)
                .expect("registered exact wire session");
            sessions.resolve(&wire_id, generation, owner_id, true)
        };
        assert!(resolved.is_ok_and(|resolved| resolved.rdp_resize_ready));
        let queued = writer
            .receiver
            .try_recv()
            .expect("ready edge follows the open reply");
        assert!(matches!(
            queued.delivery.as_ref().map(NotificationDelivery::notification),
            Some(AppNotification::RdpResizeReady { session_id: actual, session_generation })
                if *actual == session_id && *session_generation == generation
        ));
        drop(queued);

        let duplicate = budget
            .prepare(AppNotification::RdpResizeReady {
                session_id,
                session_generation: generation,
            })
            .expect("duplicate event is independently credited");
        owner.route_notification(duplicate);
        assert!(writer.receiver.try_recv().is_err());
        assert_eq!(budget.retained_records(), 0);
    }

    #[test]
    fn failed_open_drains_bounded_preopen_holds_and_cancels_each_exact_key() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(42, app.clone()).unwrap();
        let request_key = key(42, 302);
        let mut submission = sender
            .try_admit(
                request_key,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::GatewayTerminal,
                    size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                },
            )
            .expect("accept open request");
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&request_key].request_id;
        let mut budgets = Vec::new();
        for raw_id in 1..=MAX_PREOPEN_NOTIFICATIONS {
            let budget = cm_core::application::NotificationBudget::new();
            let delivery = budget
                .prepare(AppNotification::SessionChanged {
                    session_id: SessionId(raw_id as u64),
                    session_generation: 11,
                    status: ApplicationSessionStatus::Connecting,
                })
                .expect("credit bounded preopen notification");
            owner.consume_event(
                ApplicationDeliveryEvent::Notification(delivery),
                &mut BridgePumpReport::default(),
            );
            budgets.push((budget, SessionId(raw_id as u64)));
        }
        assert_eq!(owner.preopen_notifications.iter().flatten().count(), 64);

        let overflow_budget = cm_core::application::NotificationBudget::new();
        let overflow = overflow_budget
            .prepare(AppNotification::RdpResizeReady {
                session_id: SessionId(65),
                session_generation: 12,
            })
            .expect("readiness overflow candidate independently");
        owner.consume_event(
            ApplicationDeliveryEvent::Notification(overflow),
            &mut BridgePumpReport::default(),
        );
        assert_eq!(overflow_budget.retained_records(), 0);
        assert_eq!(
            app.cancelled_sessions.borrow().as_slice(),
            &[(SessionId(65), 12)]
        );

        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id,
                result: Err(AppError::ResourceLimit),
            },
            &mut BridgePumpReport::default(),
        );
        owner.process_wake_turn();
        assert!(owner.preopen_notifications.iter().all(Option::is_none));
        assert!(
            budgets
                .iter()
                .all(|(budget, _)| budget.retained_records() == 0)
        );
        let mut cancelled = app.cancelled_sessions.borrow().clone();
        cancelled.sort_by_key(|(id, generation)| (id.0, *generation));
        assert_eq!(cancelled.len(), 65);
        assert_eq!(cancelled.first(), Some(&(SessionId(1), 11)));
        assert_eq!(cancelled.last(), Some(&(SessionId(65), 12)));

        let response = submission.response.try_recv().expect("failed open reply");
        let (result, session_wire_id, receipt) = response.into_completion().unwrap();
        assert!(matches!(*result, Err(AppError::ResourceLimit)));
        assert!(session_wire_id.is_none());
        receipt.written();
        owner.process_wake_turn();
        drop(submission.delivery);
    }

    #[test]
    fn disconnected_open_completion_cancels_exact_generation_before_registration() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(43, app.clone()).unwrap();
        let request_key = key(43, 303);
        let submission = sender
            .try_admit(
                request_key,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::GatewayTerminal,
                    size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                },
            )
            .expect("accept open request");
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&request_key].request_id;
        drop(submission.response);
        drop(submission.delivery);
        owner.process_wake_turn();
        assert_eq!(
            owner.pending[&request_key].state,
            PendingState::DisconnectedAwaitingCompletion
        );

        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id,
                result: Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(71),
                    generation: 12,
                    saved_connection_id: None,
                    kind: cm_core::ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connecting,
                    rdp_resize_ready: false,
                })),
            },
            &mut BridgePumpReport::default(),
        );
        assert!(!owner.pending.contains_key(&request_key));
        assert_eq!(
            app.cancelled_sessions.borrow().as_slice(),
            &[(SessionId(71), 12)]
        );
        assert!(
            lock(&owner.sessions)
                .wire_for_core(SessionId(71), 12)
                .is_none()
        );
    }

    #[test]
    fn retirement_summary_requires_consumed_retirement_and_all_bindings_empty() {
        let application = LocalApplication::new();
        let native_application = application.clone();
        let retirements = Rc::clone(&application.retirements);
        let (sender, mut owner) = bridge_channel(481, application).unwrap();
        let socket_owner = SessionOwner {
            auth_session_id: Uuid::from_u128(482),
            socket_instance: 483,
            lease_generation: 484,
        };
        let wire_ids = [
            cm_web_protocol::CanonicalUuid(Uuid::from_u128(485)),
            cm_web_protocol::CanonicalUuid(Uuid::from_u128(486)),
        ];
        let keys = [
            terminal_session_key(socket_owner, wire_ids[0].clone(), 1),
            terminal_session_key(socket_owner, wire_ids[1].clone(), 2),
        ];
        let pending_transfer_credit = lock(&owner.rdp_stream)
            .budget
            .try_reserve(1)
            .unwrap()
            .commit();
        {
            let mut sessions = lock(&owner.sessions);
            let mut terminal = lock(&owner.terminal_stream);
            let mut rdp = lock(&owner.rdp_stream);
            for index in 0..2 {
                let core_id = SessionId(487 + index as u64);
                let generation = index as u64 + 1;
                sessions
                    .register_with_rdp_resize_ready(
                        &wire_ids[index],
                        core_id,
                        generation,
                        socket_owner,
                        cm_core::ConnectionKind::Ssh,
                        false,
                    )
                    .unwrap();
                terminal.register(keys[index].clone(), core_id).unwrap();
                rdp.register(keys[index].clone(), core_id).unwrap();
            }
        }

        let ReservedMutation::Reserved(reservation) =
            reserve_secret_mutation(&sender, 1, 489).unwrap()
        else {
            panic!("new request should reserve bridge credits");
        };
        let mut submission = (*reservation)
            .submit(AppCommand::Mutate {
                meta: cm_core::MutationMeta {
                    expected_revision: cm_core::WorkspaceRevision(0),
                },
                operation: cm_core::WorkspaceMutation::DeleteCredential {
                    id: cm_core::CredentialId::new(7),
                },
            })
            .unwrap();
        owner.process_wake_turn();
        native_application
            .complete_one(&mut ImmediateBackend)
            .expect("native application emits SessionClosed result");
        owner.pump_after(PumpReport::default());
        let (result, _, receipt) = submission
            .response
            .try_recv()
            .expect("completed request")
            .into_completion()
            .unwrap();
        assert_eq!(*result, Ok(AppResult::SessionClosed));
        receipt.written();
        owner.process_wake_turn();
        drop(submission.delivery);
        owner.process_wake_turn();
        assert_eq!(owner.native_retirements, 0);

        let closed_budget = cm_core::application::NotificationBudget::new();
        let session_closed = closed_budget
            .prepare(AppNotification::SessionChanged {
                session_id: SessionId(487),
                session_generation: 1,
                status: ApplicationSessionStatus::Disconnected,
            })
            .unwrap();
        owner.consume_event(
            ApplicationDeliveryEvent::Notification(session_closed),
            &mut BridgePumpReport::default(),
        );
        assert_eq!(owner.native_retirements, 0);
        owner.emit_native_retirement_summary(false);
        assert_eq!(owner.last_native_retirement_summary, 0);

        retirements.borrow_mut().push_back(SessionRetirement {
            session_id: SessionId(487),
            session_generation: 1,
        });
        owner.pump_after(PumpReport::default());
        assert_eq!(owner.native_retirements, 1);
        assert_eq!(owner.last_native_retirement_summary, 0);
        assert_eq!(lock(&owner.sessions).len(), 1);
        assert_eq!(lock(&owner.terminal_stream).binding_count(), 1);
        assert_eq!(lock(&owner.rdp_stream).binding_count(), 1);

        retirements.borrow_mut().push_back(SessionRetirement {
            session_id: SessionId(488),
            session_generation: 2,
        });
        owner.pump_after(PumpReport::default());
        assert_eq!(owner.native_retirements, 2);
        assert_eq!(owner.last_native_retirement_summary, 0);
        assert_eq!(lock(&owner.rdp_stream).budget.used_bytes(), 1);
        assert_eq!(lock(&owner.sessions).len(), 0);
        assert_eq!(lock(&owner.terminal_stream).binding_count(), 0);
        assert_eq!(lock(&owner.rdp_stream).binding_count(), 0);

        drop(pending_transfer_credit);
        assert_eq!(lock(&owner.rdp_stream).budget.used_bytes(), 0);
        owner.pump_after(PumpReport::default());
        assert_eq!(owner.native_retirements, 2);
        assert_eq!(owner.last_native_retirement_summary, 2);
        owner.pump_after(PumpReport::default());
        assert_eq!(owner.last_native_retirement_summary, 2);
    }

    #[test]
    fn overflow_cancel_survives_retirement_and_rejects_late_open_success() {
        let app = LocalApplication::new();
        let (sender, mut owner) = bridge_channel(44, app.clone()).unwrap();
        let request_key = key(44, 304);
        let socket_owner = request_key.session_owner().expect("wire owner");
        let mut writer = sender
            .register_notification_writer(socket_owner)
            .expect("register socket writer");
        let mut submission = sender
            .try_admit(
                request_key,
                AppCommand::OpenSession {
                    target: cm_core::application::SessionTarget::GatewayTerminal,
                    size: cm_core::terminal::TerminalSize { rows: 24, cols: 80 },
                },
            )
            .expect("accept open request");
        owner.pump_after(PumpReport::default());
        let request_id = owner.pending[&request_key].request_id;

        for raw_id in 1..=MAX_PREOPEN_NOTIFICATIONS {
            let budget = cm_core::application::NotificationBudget::new();
            let delivery = budget
                .prepare(AppNotification::SessionChanged {
                    session_id: SessionId(raw_id as u64),
                    session_generation: 13,
                    status: ApplicationSessionStatus::Connecting,
                })
                .expect("credit held notification");
            owner.consume_event(
                ApplicationDeliveryEvent::Notification(delivery),
                &mut BridgePumpReport::default(),
            );
        }

        let overflow_budget = cm_core::application::NotificationBudget::new();
        let overflow = overflow_budget
            .prepare(AppNotification::SessionChanged {
                session_id: SessionId(65),
                session_generation: 14,
                status: ApplicationSessionStatus::Connected,
            })
            .expect("credit the overflow delivery");
        owner.consume_event(
            ApplicationDeliveryEvent::Notification(overflow),
            &mut BridgePumpReport::default(),
        );
        assert!(
            owner
                .cancelled_preopen_sessions
                .contains(&Some((SessionId(65), 14)))
        );

        app.retirements.borrow_mut().push_back(SessionRetirement {
            session_id: SessionId(65),
            session_generation: 14,
        });
        owner.pump_after(PumpReport::default());
        assert!(
            owner
                .cancelled_preopen_sessions
                .contains(&Some((SessionId(65), 14)))
        );

        owner.consume_event(
            ApplicationDeliveryEvent::Completed {
                request_id,
                result: Ok(AppResult::SessionOpened(cm_core::application::SessionDto {
                    id: SessionId(65),
                    generation: 14,
                    saved_connection_id: None,
                    kind: cm_core::ConnectionKind::Ssh,
                    status: ApplicationSessionStatus::Connected,
                    rdp_resize_ready: false,
                })),
            },
            &mut BridgePumpReport::default(),
        );
        assert!(owner.preopen_notifications.iter().all(Option::is_some));
        assert!(
            !owner
                .cancelled_preopen_sessions
                .contains(&Some((SessionId(65), 14)))
        );
        assert!(
            lock(&owner.sessions)
                .wire_for_core(SessionId(65), 14)
                .is_none()
        );
        assert!(writer.receiver.try_recv().is_err());
        assert!(
            app.cancelled_sessions
                .borrow()
                .iter()
                .filter(|entry| **entry == (SessionId(65), 14))
                .count()
                >= 2
        );

        let response = submission
            .response
            .try_recv()
            .expect("typed failed open reply");
        let (result, session_wire_id, receipt) = response.into_completion().unwrap();
        assert!(matches!(*result, Err(AppError::ResourceLimit)));
        assert!(session_wire_id.is_none());
        receipt.written();
        owner.process_wake_turn();
        owner.process_wake_turn();
        assert!(owner.preopen_notifications.iter().all(Option::is_none));
        assert_eq!(lock(&owner.sessions).len(), 0);
        assert!(writer.receiver.try_recv().is_err());
        drop(submission.delivery);
    }
}
