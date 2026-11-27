//! HTTP/WSS transport for the finite browser package and WIRE1 endpoints.

use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        DefaultBodyLimit, Extension, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cm_core::application::AppCommand;
use cm_web_protocol::{
    AssetManifestDto, AuthFailureCodeDto, AuthFailureDto, BinaryRecordType, CanonicalUuid,
    CommandEnvelope, ControlStateDto, DecimalU64, ErrorDto, LoginResponseDto, LogoutResponseDto,
    MAX_BINARY_PAYLOAD_BYTES, NotificationDto, NotificationEnvelope, ReplyEnvelope,
    RequiredNullable, ResultDto, SCHEMA_VERSION, SensitiveHexToken, TransferConsumer,
    TransferDirection, TransferEndpoint, TransferError, TransferKindDto, TransferPayload,
    TransferPermit, TransferProgress, TransferRegistry, TransferSessionBinding,
    TransferSocketContext, WireErrorCode, WsTicketResponseDto, parse_binary_record, parse_login,
    parse_ws_authenticate, parse_ws_ticket_request,
};
use http_body_util::BodyExt;
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::Instant,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    application_bridge::{
        AdmissionError, BridgeSender, BridgeSubmission, DispatchFailure, DispatchGuard,
        MutationAdmission, OwnerLocalCompletion, RdpFrameStreamRegistry, RequestOwnerKey,
        ReservedMutation,
    },
    assets::VerifiedPackage,
    auth::{
        AuthError, AuthManager, AuthSessionId, LoginSuccess, PendingWebSocket, SESSION_COOKIE_NAME,
    },
    clipboard_transfer::ClipboardSessionKey,
    session_registry::{ResolvedSession, SessionOwner},
    streaming::terminal::{TerminalSessionKey, TerminalStreamRegistry},
};

pub(crate) const MAX_HTTP_CONNECTIONS: usize = 64;
pub(crate) const MAX_ACTIVE_HTTP_REQUESTS: usize = 32;
const MAX_HTTP_BODY: usize = 1024 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_BUFFER: usize = 16 * 1024;
const TRANSFER_MAINTENANCE_INTERVAL: Duration = Duration::from_millis(25);
const STREAM_CHUNK_FASTLANE_BURST: usize = 4;
const MAX_CONTROL_MESSAGES_BEFORE_MEDIA: usize = 8;
const STREAM_CHUNK_CREDIT_PER_TICK: usize = 1;

struct PendingTerminalPaste {
    request_id: CanonicalUuid,
    gateway_epoch: CanonicalUuid,
    transfer_id: CanonicalUuid,
    key: ClipboardSessionKey,
    kind: cm_core::ConnectionKind,
    expires_at: Instant,
}

impl PendingTerminalPaste {
    fn new(
        envelope: &CommandEnvelope,
        key: ClipboardSessionKey,
        kind: cm_core::ConnectionKind,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        transfer_id: CanonicalUuid,
        now: Instant,
    ) -> Option<Self> {
        if envelope.validate().is_err()
            || envelope.gateway_epoch != gateway_epoch
            || envelope.lease_generation.0 != lease_generation
            || key.owner.lease_generation != lease_generation
            || envelope.session_id.0.as_ref() != Some(&key.wire_session_id)
            || envelope.session_generation.0.map(|value| value.0) != Some(key.generation)
            || !matches!(
                &envelope.command,
                cm_web_protocol::CommandDto::SessionInput {
                    input: cm_web_protocol::SessionInputDto::Paste { transfer_id: id }
                } if id == &transfer_id
            )
        {
            return None;
        }
        Some(Self {
            request_id: envelope.request_id.clone(),
            gateway_epoch,
            transfer_id,
            key,
            kind,
            expires_at: now + crate::clipboard_transfer::CLIPBOARD_TTL,
        })
    }

    fn permit(&self) -> TransferPermit {
        TransferPermit {
            transfer_id: self.transfer_id.clone(),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::TerminalPaste,
            request_id: Some(self.request_id.clone()),
            lease_generation: self.key.owner.lease_generation,
            session: Some(TransferSessionBinding {
                session_id: self.key.wire_session_id.clone(),
                generation: self.key.generation,
            }),
        }
    }

    fn ready_notification(&self) -> NotificationDto {
        NotificationDto::ClipboardUploadReady {
            request_id: self.request_id.clone(),
            transfer_id: self.transfer_id.clone(),
            session_id: self.key.wire_session_id.clone(),
            session_generation: DecimalU64(self.key.generation),
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

enum PendingTextPaste {
    ExistingRdpClipboardPaste(crate::clipboard_transfer::PendingClipboardPaste),
    Terminal(PendingTerminalPaste),
}

impl PendingTextPaste {
    fn request_id(&self) -> &CanonicalUuid {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => &pending.request_id,
            Self::Terminal(pending) => &pending.request_id,
        }
    }

    fn gateway_epoch(&self) -> &CanonicalUuid {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => &pending.gateway_epoch,
            Self::Terminal(pending) => &pending.gateway_epoch,
        }
    }

    fn transfer_id(&self) -> &CanonicalUuid {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => &pending.transfer_id,
            Self::Terminal(pending) => &pending.transfer_id,
        }
    }

    fn key(&self) -> &ClipboardSessionKey {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => &pending.key,
            Self::Terminal(pending) => &pending.key,
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => pending.is_expired(now),
            Self::Terminal(pending) => pending.is_expired(now),
        }
    }

    fn permit(&self) -> TransferPermit {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => pending.permit(),
            Self::Terminal(pending) => pending.permit(),
        }
    }

    fn ready_notification(&self) -> NotificationDto {
        match self {
            Self::ExistingRdpClipboardPaste(pending) => pending.ready_notification(),
            Self::Terminal(pending) => pending.ready_notification(),
        }
    }

    fn consumer(&self) -> TransferConsumer {
        match self {
            Self::ExistingRdpClipboardPaste(_) => TransferConsumer::ClipboardPaste,
            Self::Terminal(_) => TransferConsumer::TerminalPaste,
        }
    }
}

tokio::task_local! {
    static WS_TRANSPORT_WRITE_FAILURE_AT: Cell<Option<std::time::Instant>>;
}

fn record_ws_transport_write_failure() {
    let _ = WS_TRANSPORT_WRITE_FAILURE_AT.try_with(|failed_at| {
        if failed_at.get().is_none() {
            failed_at.set(Some(std::time::Instant::now()));
        }
    });
}

fn ws_transport_write_failure_at() -> Option<std::time::Instant> {
    WS_TRANSPORT_WRITE_FAILURE_AT
        .try_with(Cell::get)
        .ok()
        .flatten()
}

#[derive(Clone)]
pub(crate) struct HttpState {
    pub auth: AuthManager,
    pub package: Arc<VerifiedPackage>,
    pub external_origin: Arc<str>,
    pub external_authority: Arc<str>,
    pub bridge: BridgeSender,
    pub gateway_epoch: CanonicalUuid,
    pub lease: Arc<GatewayLease>,
    pub transfers: Arc<Mutex<TransferRegistry>>,
    pub terminal_stream: Arc<Mutex<TerminalStreamRegistry>>,
    pub rdp_stream: Arc<Mutex<RdpFrameStreamRegistry>>,
    pub stream_staging_budget: cm_core::StreamStagingBudget,
    pub bridge_epoch: u64,
    pub(crate) requests: Arc<Semaphore>,
    pub(crate) connection_permit: Option<ConnectionPermit>,
    pub(crate) ready: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) shutdown: tokio::sync::watch::Receiver<bool>,
}

#[derive(Clone)]
pub(crate) struct ConnectionPermit {
    _permit: Arc<OwnedSemaphorePermit>,
}

struct PendingTerminalTransfer {
    key: TerminalSessionKey,
    remaining_chunks: usize,
    expires_at: Instant,
}

struct PendingRdpTransfer {
    key: TerminalSessionKey,
    metadata: crate::streaming::rdp::RdpFrameMetadata,
    remaining_chunks: usize,
    retiring: bool,
    expires_at: Instant,
    assembly_deadline: Instant,
}

struct QueuedWorkspaceTransfer {
    chunk_count: usize,
    expires_at: Instant,
}

struct PendingWorkspaceTransfer {
    remaining_chunks: usize,
    expires_at: Instant,
}

struct PendingImportUpload {
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    filename: String,
    format: cm_web_protocol::ImportFormatDto,
    lease_generation: u64,
    expires_at: Instant,
}

struct PendingKeyboardInteractive {
    envelope: CommandEnvelope,
    transfer_ids: Vec<CanonicalUuid>,
    next_index: usize,
    answers: Vec<cm_core::Secret>,
    total_bytes: usize,
    session: TransferSessionBinding,
    session_check: SessionDispatchCheck,
    challenge_id: cm_core::application::ChallengeId,
    lease_generation: u64,
    expires_at: Instant,
}

impl PendingKeyboardInteractive {
    fn current_transfer_id(&self) -> Option<&CanonicalUuid> {
        self.transfer_ids.get(self.next_index)
    }

    fn permit(&self) -> Option<TransferPermit> {
        Some(TransferPermit {
            transfer_id: self.current_transfer_id()?.clone(),
            kind: TransferKindDto::SecretPassword,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::KeyboardInteractiveAnswer,
            request_id: Some(self.envelope.request_id.clone()),
            lease_generation: self.lease_generation,
            session: Some(self.session.clone()),
        })
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

struct ImportUploadRequest {
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    filename: String,
    format: cm_web_protocol::ImportFormatDto,
    lease_generation: u64,
}

struct ImportUploadDataContext<'a> {
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending_slot: &'a mut Option<PendingImportUpload>,
    preview_slot: &'a mut ImportPreviewSlot,
    import_enabled: bool,
    transfer_id: CanonicalUuid,
}

impl PendingImportUpload {
    fn permit(&self) -> TransferPermit {
        TransferPermit {
            transfer_id: self.transfer_id.clone(),
            kind: TransferKindDto::Import,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::ImportPreview,
            request_id: Some(self.request_id.clone()),
            lease_generation: self.lease_generation,
            session: None,
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

const IMPORT_PREVIEW_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, PartialEq, Eq)]
struct ImportPreviewOwner {
    auth_session_id: Uuid,
    socket_instance: u64,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
}

struct ImportPreviewBinding {
    wire_id: CanonicalUuid,
    backend_id: cm_core::application::PreviewId,
    backend_revision: u64,
    workspace_revision: u64,
    owner: ImportPreviewOwner,
    expires_at: Instant,
}

/// One opaque browser preview alias per authenticated socket. Kept inert until
/// the C1 preview/commit implementation is qualified and enabled.
#[derive(Default)]
struct ImportPreviewSlot(Option<ImportPreviewBinding>);

#[allow(dead_code)]
impl ImportPreviewSlot {
    fn store(
        &mut self,
        wire_id: CanonicalUuid,
        backend_id: cm_core::application::PreviewId,
        backend_revision: u64,
        workspace_revision: u64,
        owner: ImportPreviewOwner,
        now: Instant,
    ) {
        self.0 = Some(ImportPreviewBinding {
            wire_id,
            backend_id,
            backend_revision,
            workspace_revision,
            owner,
            expires_at: now + IMPORT_PREVIEW_TTL,
        });
    }

    fn resolve(
        &mut self,
        wire_id: &CanonicalUuid,
        backend_revision: u64,
        workspace_revision: u64,
        owner: &ImportPreviewOwner,
        now: Instant,
    ) -> Option<cm_core::application::PreviewId> {
        let binding = self.0.as_ref()?;
        if now >= binding.expires_at || binding.workspace_revision != workspace_revision {
            self.0 = None;
            return None;
        }
        (binding.wire_id == *wire_id
            && binding.backend_revision == backend_revision
            && binding.owner == *owner)
            .then_some(binding.backend_id)
    }

    fn clear(&mut self) {
        self.0 = None;
    }

    fn clear_if_workspace_revision_changed(&mut self, current_revision: u64) {
        if self
            .0
            .as_ref()
            .is_some_and(|binding| binding.workspace_revision != current_revision)
        {
            self.clear();
        }
    }
}

#[derive(Clone, Copy)]
enum GatewaySocketFailureStage {
    TerminalTick,
    RdpTick,
    WorkspaceTick,
    ClipboardTick,
    IncomingBinaryRejected,
    TerminalAckSettlement,
    RdpAckSettlement,
    NotificationFailure,
    TerminalDataCommit,
    TerminalCancelPrepare,
    TerminalCancelWrite,
    TerminalCancelCommit,
    TerminalCancelProducerSettle,
    TerminalRefreshCapacity,
}

impl GatewaySocketFailureStage {
    fn label(self) -> &'static str {
        match self {
            Self::TerminalTick => "terminal_tick",
            Self::RdpTick => "rdp_tick",
            Self::WorkspaceTick => "workspace_tick",
            Self::ClipboardTick => "clipboard_tick",
            Self::IncomingBinaryRejected => "incoming_binary_rejected",
            Self::TerminalAckSettlement => "terminal_ack_settlement",
            Self::RdpAckSettlement => "rdp_ack_settlement",
            Self::NotificationFailure => "notification_failure",
            Self::TerminalDataCommit => "terminal_data_commit",
            Self::TerminalCancelPrepare => "terminal_cancel_prepare",
            Self::TerminalCancelWrite => "terminal_cancel_write",
            Self::TerminalCancelCommit => "terminal_cancel_commit",
            Self::TerminalCancelProducerSettle => "terminal_cancel_producer_settle",
            Self::TerminalRefreshCapacity => "terminal_refresh_capacity",
        }
    }
}

fn report_gateway_socket_failure(reported: &mut bool, stage: GatewaySocketFailureStage) {
    if !*reported {
        *reported = true;
        eprintln!("gateway_socket_failure stage={}", stage.label());
    }
}

#[derive(Clone)]
struct SessionDispatchCheck {
    wire_session_id: CanonicalUuid,
    generation: u64,
    owner: SessionOwner,
    core_session_id: cm_core::application::SessionId,
    require_input: bool,
    challenge: Option<(CanonicalUuid, cm_core::application::ChallengeId)>,
}

struct ExternalDispatchContext {
    auth: AuthManager,
    lease: Arc<GatewayLease>,
    sessions: Arc<Mutex<crate::session_registry::SessionRegistry>>,
    auth_session_id: AuthSessionId,
    socket_instance: u64,
    expected_generation: u64,
    socket_live: Arc<std::sync::atomic::AtomicBool>,
    owner_required: bool,
    session_check: Option<SessionDispatchCheck>,
}

const WS_MESSAGE_WRITE_DEADLINE: Duration = Duration::from_secs(30);

impl std::fmt::Debug for ConnectionPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectionPermit([shared])")
    }
}

impl std::fmt::Debug for HttpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpState")
            .field("package", &self.package)
            .finish_non_exhaustive()
    }
}

/// One process-wide browser authority owner. Once an authenticated socket has
/// owned the lease, disconnect releases active control but deliberately keeps
/// the identity tombstone: reconnect and unrelated logins never take control
/// implicitly.
pub(crate) struct GatewayLease {
    state: Mutex<LeaseState>,
    next_socket: AtomicU64,
    changed: watch::Sender<u64>,
}

#[derive(Default)]
struct LeaseState {
    generation: u64,
    owner: Option<AuthSessionId>,
    active_socket: Option<u64>,
    exhausted: bool,
}

pub(crate) struct SocketAuthority {
    lease: Arc<GatewayLease>,
    pub(crate) socket_instance: u64,
    pub(crate) auth_session_id: AuthSessionId,
    pub(crate) lease_generation: u64,
}

impl std::fmt::Debug for SocketAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketAuthority")
            .field("socket_instance", &self.socket_instance)
            .field("lease_generation", &self.lease_generation)
            .finish_non_exhaustive()
    }
}

impl GatewayLease {
    pub(crate) fn new() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            state: Mutex::new(LeaseState::default()),
            next_socket: AtomicU64::new(1),
            changed,
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn validate_dispatch(
        &self,
        auth_session_id: AuthSessionId,
        socket_instance: u64,
        expected_generation: u64,
    ) -> Result<(), DispatchFailure> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != expected_generation {
            return Err(DispatchFailure::StaleSession);
        }
        if state.owner == Some(auth_session_id) && state.active_socket == Some(socket_instance) {
            Ok(())
        } else {
            Err(DispatchFailure::NotController)
        }
    }

    pub(crate) fn open_socket(
        self: &Arc<Self>,
        auth_session_id: AuthSessionId,
    ) -> Result<SocketAuthority, ()> {
        let socket_instance = self
            .next_socket
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| ())?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.exhausted {
            return Err(());
        }
        if state.owner.is_none() && state.generation == 0 {
            state.owner = Some(auth_session_id);
            state.generation = 1;
            state.active_socket = Some(socket_instance);
            self.changed.send_replace(1);
        }
        Ok(SocketAuthority {
            lease: Arc::clone(self),
            socket_instance,
            auth_session_id,
            lease_generation: state.generation,
        })
    }

    fn claim_inactive_socket(
        &self,
        auth_session_id: AuthSessionId,
        socket_instance: u64,
        expected_generation: u64,
        before_advance: &mut dyn FnMut(),
    ) -> Result<u64, DispatchFailure> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.exhausted || state.generation != expected_generation {
            return Err(DispatchFailure::StaleSession);
        }
        if state.active_socket == Some(socket_instance) && state.owner == Some(auth_session_id) {
            return Ok(state.generation);
        }
        if state.active_socket.is_some() {
            return Err(DispatchFailure::NotController);
        }
        let Some(generation) = state.generation.checked_add(1) else {
            state.exhausted = true;
            return Err(DispatchFailure::StaleSession);
        };
        before_advance();
        state.owner = Some(auth_session_id);
        state.active_socket = Some(socket_instance);
        state.generation = generation;
        self.changed.send_replace(generation);
        Ok(generation)
    }
}

impl SocketAuthority {
    /// Reclaim an inactive lease only for its original authentication
    /// session. The callback rebinds the fixed session registry while this
    /// lease lock still excludes command dispatch and before the new socket is
    /// exposed to bootstrap.
    fn reclaim_inactive_socket(
        &mut self,
        before_advance: &mut dyn FnMut(u64) -> Result<(), DispatchFailure>,
    ) -> Result<bool, DispatchFailure> {
        let mut state = self
            .lease
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.owner != Some(self.auth_session_id) || state.active_socket.is_some() {
            return Ok(false);
        }
        if state.exhausted || state.generation != self.lease_generation {
            return Err(DispatchFailure::StaleSession);
        }
        let Some(generation) = state.generation.checked_add(1) else {
            state.exhausted = true;
            return Err(DispatchFailure::StaleSession);
        };
        before_advance(generation)?;
        state.active_socket = Some(self.socket_instance);
        state.generation = generation;
        self.lease.changed.send_replace(generation);
        self.lease_generation = generation;
        Ok(true)
    }

    fn current_context(&self) -> (u64, ControlStateDto) {
        let state = self
            .lease
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let control = if state.owner == Some(self.auth_session_id)
            && state.active_socket == Some(self.socket_instance)
        {
            ControlStateDto::ControlledByThisBrowser
        } else if state.owner.is_some() {
            ControlStateDto::ReadOnlyOtherBrowser
        } else {
            ControlStateDto::Available
        };
        (state.generation, control)
    }

    fn adopt_claim(&mut self) -> bool {
        let state = self
            .lease
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.owner == Some(self.auth_session_id)
            && state.active_socket == Some(self.socket_instance)
        {
            self.lease_generation = state.generation;
            true
        } else {
            false
        }
    }
}

impl Drop for SocketAuthority {
    fn drop(&mut self) {
        let mut state = self
            .lease
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.owner == Some(self.auth_session_id)
            && state.active_socket == Some(self.socket_instance)
        {
            state.active_socket = None;
            if let Some(generation) = state.generation.checked_add(1) {
                state.generation = generation;
                self.lease.changed.send_replace(generation);
            } else {
                state.exhausted = true;
            }
        }
    }
}

pub(crate) fn router(state: HttpState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/api/v1/manifest", get(manifest))
        .route(
            "/api/v1/login",
            post(login).layer(DefaultBodyLimit::max(crate::auth::MAX_LOGIN_BODY_BYTES)),
        )
        .route(
            "/api/v1/session/resume",
            post(resume_session).layer(DefaultBodyLimit::max(0)),
        )
        .route(
            "/api/v1/logout",
            post(logout).layer(DefaultBodyLimit::max(0)),
        )
        .route(
            "/api/v1/ws-ticket",
            post(ws_ticket).layer(DefaultBodyLimit::max(crate::auth::MAX_LOGIN_BODY_BYTES)),
        )
        .route("/api/v1/ws", get(websocket))
        .fallback(asset)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            attach_connection_permit,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            validate_host_origin,
        ))
        .with_state(state)
}

pub(crate) async fn serve_listener(
    listener: TcpListener,
    state: HttpState,
    shutdown: tokio::sync::watch::Receiver<bool>,
    connections: Arc<Semaphore>,
) -> std::io::Result<()> {
    let mut shutdown = shutdown;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { break; }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else { drop(stream); continue; };
                let mut connection_state = state.clone();
                connection_state.connection_permit = Some(ConnectionPermit {
                    _permit: Arc::new(permit),
                });
                let service = TowerToHyperService::new(router(connection_state));
                tasks.spawn(async move {
                    let io = TokioIo::new(stream);
                    let mut builder = http1::Builder::new();
                    builder.keep_alive(true).max_headers(MAX_HEADER_COUNT).max_header_size(MAX_HEADER_BUFFER)
                        .max_buf_size(MAX_HEADER_BUFFER)
                        .header_read_timeout(Duration::from_secs(5))
                        .timer(hyper_util::rt::TokioTimer::new());
                    let _ = builder.serve_connection(io, service).with_upgrades().await;
                });
            }
        }
    }
    if tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(())
}

async fn validate_host_origin(
    State(state): State<HttpState>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let host_values = request.headers().get_all(header::HOST);
    let host_allowed = host_values.iter().count() == 1
        && host_values
            .iter()
            .next()
            .and_then(|value| value.to_str().ok())
            == Some(state.external_authority.as_ref());
    let is_api = request.uri().path().starts_with("/api/v1/");
    let origin_values = request.headers().get_all(header::ORIGIN);
    let public_manifest =
        request.method() == Method::GET && request.uri().path() == "/api/v1/manifest";
    let origin_allowed = if !is_api {
        true
    } else if public_manifest {
        origin_values.iter().count() == 0
            || (origin_values.iter().count() == 1
                && origin_values
                    .iter()
                    .next()
                    .and_then(|value| value.to_str().ok())
                    == Some(state.external_origin.as_ref()))
    } else {
        origin_values.iter().count() == 1
            && origin_values
                .iter()
                .next()
                .and_then(|value| value.to_str().ok())
                == Some(state.external_origin.as_ref())
    };
    if !host_allowed || !origin_allowed {
        return apply_connection_policy(error_response(StatusCode::FORBIDDEN, "origin_denied"));
    }
    let Ok(_request_permit) = Arc::clone(&state.requests).try_acquire_owned() else {
        return apply_connection_policy(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
        ));
    };
    let path = request.uri().path().to_owned();
    let is_index = path == "/";
    let is_api = path.starts_with("/api/v1/");
    let deadline = if path == "/api/v1/login" {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(10)
    };
    let mut response = match tokio::time::timeout(deadline, next.run(request)).await {
        Ok(response) => response,
        Err(_) => error_response(StatusCode::GATEWAY_TIMEOUT, "rate_limited"),
    };
    apply_connection_policy_in_place(&mut response);
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("x-frame-options", HeaderValue::from_static("DENY"));
    response
        .headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if is_api || path == "/healthz" {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
            .headers_mut()
            .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    } else if is_index {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        let policy = format!(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss://{}; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            state.external_authority
        );
        if let Ok(value) = HeaderValue::from_str(&policy) {
            response
                .headers_mut()
                .insert("content-security-policy", value);
        }
    } else {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    let (parts, body) = response.into_parts();
    let body = body.map_frame(move |frame| {
        let _retain_request_slot_until_body_drop = &_request_permit;
        frame
    });
    Response::from_parts(parts, Body::new(body))
}

fn apply_connection_policy(mut response: Response) -> Response {
    apply_connection_policy_in_place(&mut response);
    response
}

fn apply_connection_policy_in_place(response: &mut Response) {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}
async fn health(State(state): State<HttpState>) -> Response {
    let ready = state.ready.load(Ordering::Acquire);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(HealthResponse {
            status: if ready { "ok" } else { "starting" },
        }),
    )
        .into_response()
}

fn json_request_headers(headers: &HeaderMap) -> bool {
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .next()
            .is_some()
    {
        return false;
    }
    let Some(content_type) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let mut parts = content_type.split(';');
    if !parts
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(charset) => {
            parts.next().is_none()
                && (charset.trim().eq_ignore_ascii_case("charset=utf-8")
                    || charset.trim().eq_ignore_ascii_case("charset=\"utf-8\""))
        }
    }
}

async fn attach_connection_permit(
    State(state): State<HttpState>,
    mut request: axum::http::Request<Body>,
    next: Next,
) -> Response {
    if let Some(permit) = state.connection_permit {
        request.extensions_mut().insert(permit);
    }
    next.run(request).await
}

async fn manifest(State(state): State<HttpState>) -> Json<AssetManifestDto> {
    Json(state.package.manifest().clone())
}

async fn login(State(state): State<HttpState>, headers: HeaderMap, body: Bytes) -> Response {
    if !json_request_headers(&headers) {
        return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    if body.len() > crate::auth::MAX_LOGIN_BODY_BYTES {
        return protocol_error(cm_web_protocol::ProtocolError::MessageTooLarge);
    }
    let mut body = body.to_vec();
    let request = match parse_login(&body, state.package.build_id()) {
        Ok(request) => request,
        Err(error) => {
            body.fill(0);
            return protocol_error(error);
        }
    };
    body.fill(0);
    let mut password = request.password.into_zeroizing();
    let password_for_auth = std::mem::take(&mut *password);
    let existing_cookie = cookie_value(&headers);
    let result = state
        .auth
        .login("owner", password_for_auth, existing_cookie)
        .await;
    match result {
        Ok(success) => login_success(success, state.package.build_id().clone()),
        Err(error) => auth_error(error),
    }
}

async fn resume_session(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !body.is_empty() {
        return protocol_error(cm_web_protocol::ProtocolError::InvalidRequest);
    }
    let Some(cookie) = cookie_value(&headers) else {
        return auth_error(AuthError::Unauthorized);
    };
    let mut csrf_token = match state.auth.resume_session(cookie) {
        Ok(value) => value,
        Err(error) => return auth_error(error),
    };
    let csrf_token = match SensitiveHexToken::try_from(std::mem::take(&mut *csrf_token)) {
        Ok(value) => value,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    Json(LoginResponseDto {
        csrf_token,
        build_id: state.package.build_id().clone(),
        schema: SCHEMA_VERSION,
    })
    .into_response()
}

fn login_success(mut success: LoginSuccess, build_id: cm_web_protocol::BuildId) -> Response {
    let cookie = Zeroizing::new(success.set_cookie_header());
    let csrf = match SensitiveHexToken::try_from(std::mem::take(&mut success.csrf_token)) {
        Ok(value) => value,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    let body = LoginResponseDto {
        csrf_token: csrf,
        build_id,
        schema: SCHEMA_VERSION,
    };
    let mut response = Json(body).into_response();
    match HeaderValue::from_str(&cookie) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
            response
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

async fn logout(State(state): State<HttpState>, headers: HeaderMap, body: Bytes) -> Response {
    if !body.is_empty() {
        return protocol_error(cm_web_protocol::ProtocolError::InvalidRequest);
    }
    let Some(cookie) = cookie_value(&headers) else {
        return auth_error(AuthError::Unauthorized);
    };
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let auth_session_id = match state.auth.authenticate_http_session(cookie, csrf, true) {
        Ok(auth_session_id) => auth_session_id,
        Err(error) => return auth_error(error),
    };
    if let Err(error) = state.auth.logout(cookie, csrf.unwrap_or_default()) {
        return auth_error(error);
    }
    state.bridge.revoke_retained_auth(auth_session_id.as_uuid());
    let mut response = Json(LogoutResponseDto { logged_out: true }).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-conman_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    response
}

async fn ws_ticket(State(state): State<HttpState>, headers: HeaderMap, body: Bytes) -> Response {
    if !json_request_headers(&headers) {
        return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    if body.len() > crate::auth::MAX_LOGIN_BODY_BYTES {
        return protocol_error(cm_web_protocol::ProtocolError::MessageTooLarge);
    }
    let Some(cookie) = cookie_value(&headers) else {
        return auth_error(AuthError::Unauthorized);
    };
    let Some(csrf) = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
    else {
        return auth_error(AuthError::InvalidCsrf);
    };
    let request = match parse_ws_ticket_request(&body, state.package.build_id()) {
        Ok(value) => value,
        Err(error) => return protocol_error(error),
    };
    drop(request);
    match state.auth.issue_ticket(cookie, csrf) {
        Ok(ticket) => match SensitiveHexToken::try_from(ticket) {
            Ok(ticket) => Json(WsTicketResponseDto {
                ticket,
                expires_in_seconds: 30,
            })
            .into_response(),
            Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        },
        Err(error) => auth_error(error),
    }
}

async fn websocket(
    State(state): State<HttpState>,
    connection_permit: Option<Extension<ConnectionPermit>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(Extension(connection_permit)) = connection_permit else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "rate_limited");
    };
    let Some(cookie) = cookie_value(&headers) else {
        return auth_error(AuthError::Unauthorized);
    };
    let pending = match state.auth.reserve_websocket(cookie) {
        Ok(value) => value,
        Err(error) => return auth_error(error),
    };
    upgrade
        .max_frame_size(cm_web_protocol::MAX_CONTROL_JSON_BYTES)
        .max_message_size(cm_web_protocol::MAX_CONTROL_JSON_BYTES)
        .on_upgrade(move |socket| websocket_session(socket, pending, state, connection_permit))
}

async fn websocket_session(
    socket: WebSocket,
    pending: PendingWebSocket,
    state: HttpState,
    connection_permit: ConnectionPermit,
) {
    WS_TRANSPORT_WRITE_FAILURE_AT
        .scope(
            Cell::new(None),
            websocket_session_inner(socket, pending, state, connection_permit),
        )
        .await;
}

async fn websocket_session_inner(
    mut socket: WebSocket,
    pending: PendingWebSocket,
    state: HttpState,
    _connection_permit: ConnectionPermit,
) {
    let first = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await;
    let Ok(Some(Ok(Message::Text(text)))) = first else {
        return;
    };
    if text.len() > 256 {
        let _ = send_auth_failure(&mut socket).await;
        return;
    }
    let request = match parse_ws_authenticate(text.as_bytes(), state.package.build_id()) {
        Ok(value) => value,
        Err(_) => {
            let _ = send_auth_failure(&mut socket).await;
            return;
        }
    };
    let ticket = request.ticket.into_zeroizing();
    let Ok(mut authenticated) = pending.authenticate(&ticket) else {
        let _ = send_auth_failure(&mut socket).await;
        return;
    };
    let auth_session_id = authenticated.auth_session_id();
    let authenticated_socket = authenticated.dispatch_token();
    let Ok(mut authority) = state.lease.open_socket(auth_session_id) else {
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    let mut retained_aliases = [None; crate::session_registry::MAX_LIVE_SESSION_BINDINGS];
    let socket_instance = authority.socket_instance;
    let reclaimed = authority.reclaim_inactive_socket(&mut |generation| {
        let new_owner = SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance,
            lease_generation: generation,
        };
        let now = std::time::Instant::now();
        let session_registry = state.bridge.session_registry();
        let mut sessions = session_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let preview = sessions.preview_reattach_retained(auth_session_id.as_uuid(), new_owner, now);
        let mut terminal = state
            .terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rdp = state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if preview.iter().flatten().any(|alias| {
            !terminal.can_rebind_retained(*alias)
                || (alias.kind == cm_core::ConnectionKind::Rdp && !rdp.can_rebind_retained(*alias))
        }) {
            return Err(DispatchFailure::StaleSession);
        }
        retained_aliases = sessions.reattach_retained(auth_session_id.as_uuid(), new_owner, now);
        for alias in retained_aliases.iter().flatten().copied() {
            terminal
                .rebind_retained(alias)
                .map_err(|_| DispatchFailure::StaleSession)?;
            if alias.kind == cm_core::ConnectionKind::Rdp {
                rdp.rebind_retained(alias)
                    .map_err(|_| DispatchFailure::StaleSession)?;
            }
        }
        Ok(())
    });
    if reclaimed.is_err() {
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    }
    let (lease_generation, control_state) = authority.current_context();
    let mut notification_owner = (control_state == ControlStateDto::ControlledByThisBrowser)
        .then_some(SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation,
        });
    let mut notifications = match notification_owner {
        Some(owner) => match state.bridge.register_notification_writer(owner) {
            Ok(registration) => Some(registration.receiver),
            Err(_) => {
                let _ = send_ws_message(&mut socket, Message::Close(None)).await;
                return;
            }
        },
        None => None,
    };
    let mut lease_changes = state.lease.subscribe();
    let mut shutdown = state.shutdown.clone();
    let transfer_socket_result = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers.open_connection(TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation,
        })
    };
    let Ok(transfer_socket) = transfer_socket_result else {
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };

    // The first application operation is the actual C1 bootstrap. Its
    // correlation key is internal and never derived from a browser request ID.
    let bootstrap_key = RequestOwnerKey::bootstrap(
        state.bridge_epoch,
        authority.socket_instance,
        auth_session_id,
        authority.socket_instance,
    );
    let mut submission = match state.bridge.try_admit(bootstrap_key, AppCommand::Bootstrap) {
        Ok(submission) => submission,
        Err(_) => {
            close_transfer_socket(&state, transfer_socket);
            let _ = send_ws_message(&mut socket, Message::Close(None)).await;
            return;
        }
    };
    let _delivery = submission.delivery;
    let response = tokio::time::timeout(Duration::from_secs(10), submission.response.recv()).await;
    let Ok(Some(response)) = response else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    let Ok((result, _session_wire_id, receipt)) = response.into_completion() else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    let Ok(result) = *result else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_auth_failure(&mut socket).await;
        return;
    };
    let transfer_id = match crate::runtime::wire_uuid_from_random() {
        Ok(value) => value,
        Err(_) => {
            close_transfer_socket(&state, transfer_socket);
            let _ = send_ws_message(&mut socket, Message::Close(None)).await;
            return;
        }
    };
    let original_request_id = match crate::runtime::wire_uuid_from_random() {
        Ok(value) => value,
        Err(_) => {
            close_transfer_socket(&state, transfer_socket);
            let _ = send_ws_message(&mut socket, Message::Close(None)).await;
            return;
        }
    };
    let (mut lease_generation, current_control) = authority.current_context();
    let mapped = crate::wire_mapping::map_result(
        result,
        crate::wire_mapping::ResultContext {
            build_id: state.package.build_id().clone(),
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation,
            control_state: current_control,
            transfer_id: Some(transfer_id),
            delivery: crate::wire_mapping::ResultDelivery::InitialAuthentication,
            session_wire_id: None,
            session_aliases: notification_owner
                .map(|owner| {
                    state
                        .bridge
                        .session_registry()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .bindings_for_owner(owner)
                        .into_iter()
                        .flatten()
                        .collect()
                })
                .unwrap_or_default(),
            original_request_id,
        },
    );
    let Ok(crate::wire_mapping::MappedResult::AuthenticatedBootstrap {
        value,
        transfer_id,
        payload,
    }) = mapped
    else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    let import_enabled = value
        .bootstrap
        .capabilities
        .contains(&cm_web_protocol::CapabilityDto::Import);
    let export_enabled = value
        .bootstrap
        .capabilities
        .contains(&cm_web_protocol::CapabilityDto::Export);
    let quick_connect_enabled = value
        .bootstrap
        .capabilities
        .contains(&cm_web_protocol::CapabilityDto::QuickConnectPassword);
    let Some(bootstrap_transfer) = queue_workspace_transfer(
        &state,
        transfer_socket,
        transfer_id.clone(),
        lease_generation,
        None,
        payload,
    ) else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    let Some(text) = encode_json_bounded(&value, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        close_transfer_socket(&state, transfer_socket);
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
        return;
    };
    if send_ws_message(&mut socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        close_transfer_socket(&state, transfer_socket);
        return;
    }
    receipt.written();
    // Bootstrap stays a hard ACK barrier before the command/media loop starts.
    if !send_bootstrap_workspace_transfer(
        &mut socket,
        &state,
        transfer_socket,
        transfer_id,
        bootstrap_transfer,
    )
    .await
    {
        close_transfer_socket(&state, transfer_socket);
        return;
    }
    // Bootstrap ACK is the barrier before fresh native terminal state is
    // requested under the replacement lease. Rebound terminal streams discard
    // old socket ACK state, so they must not depend on new output arriving on
    // its own to produce the first post-reconnect snapshot.
    if let Some(owner) = notification_owner {
        for alias in retained_aliases.iter().flatten().copied() {
            if matches!(
                alias.kind,
                cm_core::ConnectionKind::Ssh
                    | cm_core::ConnectionKind::Telnet
                    | cm_core::ConnectionKind::LocalTerminal
            ) && state
                .bridge
                .request_session_refresh(owner, alias.core_id, alias.generation)
                .is_err()
            {
                close_transfer_socket(&state, transfer_socket);
                return;
            }
        }
    }
    let mut terminal_transfers: HashMap<CanonicalUuid, PendingTerminalTransfer> =
        HashMap::with_capacity(8);
    let mut workspace_transfers: HashMap<CanonicalUuid, PendingWorkspaceTransfer> =
        HashMap::with_capacity(cm_web_protocol::MAX_CONNECTION_PERMITS);
    let mut workspace_send_order = VecDeque::with_capacity(cm_web_protocol::MAX_CONNECTION_PERMITS);
    let mut secret_uploads: HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload> =
        HashMap::with_capacity(crate::secret_upload::MAX_PENDING_PER_SOCKET);
    let mut pending_keyboard_interactive: Option<PendingKeyboardInteractive> = None;
    let mut quick_connect_uploads: HashMap<
        CanonicalUuid,
        crate::secret_upload::PendingQuickConnectUpload,
    > = HashMap::with_capacity(crate::secret_upload::MAX_PENDING_PER_SOCKET);
    let mut import_preview = ImportPreviewSlot::default();
    let mut pending_import_upload: Option<PendingImportUpload> = None;
    let mut terminal_send_order = VecDeque::with_capacity(8);
    let mut rdp_transfers: HashMap<CanonicalUuid, PendingRdpTransfer> = HashMap::with_capacity(1);
    let mut rdp_send_order = VecDeque::with_capacity(1);
    let mut pending_text_paste: Option<PendingTextPaste> = None;
    let mut clipboard_offers =
        crate::clipboard_transfer::ClipboardOffers::new(state.stream_staging_budget.clone());
    let mut maintenance = tokio::time::interval_at(
        Instant::now() + TRANSFER_MAINTENANCE_INTERVAL,
        TRANSFER_MAINTENANCE_INTERVAL,
    );
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut chunk_fastlane_burst = 0usize;
    let mut control_messages_since_media = 0usize;
    let mut gateway_failure_reported = false;
    let mut retain_on_transport_loss = false;
    let mut transport_loss_at = None;
    let mut force_close_sessions = false;
    loop {
        tokio::select! {
            biased;
            reason = authenticated.revoked() => {
                let _ = reason;
                force_close_sessions = true;
                break;
            }
            changed = lease_changes.changed() => {
                if changed.is_err() {
                    force_close_sessions = true;
                    break;
                }
                let changed_generation = *lease_changes.borrow();
                if changed_generation == lease_generation {
                    continue;
                }
                force_close_sessions = true;
                if let Some(pending) = pending_keyboard_interactive.take() {
                    if let Some(transfer_id) = pending.current_transfer_id() {
                        let _ = state.transfers.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .cancel_keyboard_interactive_permit(transfer_socket, transfer_id, monotonic_ms());
                    }
                    let _ = send_wire_reply(
                        &mut socket, &pending.envelope.request_id, &state.gateway_epoch,
                        pending.lease_generation, None,
                        Some(wire_error(WireErrorCode::LeaseRevoked, "request authority is no longer valid")),
                    ).await;
                }
                // Retire Quick Connect ownership while the old generation is
                // still the socket's current owner. The bridge owns the
                // reservation table and queued open tickets, so revoke there
                // before adopting the replacement lease context.
                let old_owner = SessionOwner {
                    auth_session_id: auth_session_id.as_uuid(),
                    socket_instance: authority.socket_instance,
                    lease_generation,
                };
                let _ = state
                    .bridge
                    .revoke_quick_connect_owner(
                        old_owner,
                        cm_core::application::OpenSessionCancelReason::LeaseAdvanced,
                    )
                    .await;
                for (_, upload) in quick_connect_uploads.drain() {
                    let _ = send_wire_reply(
                        &mut socket,
                        &upload.envelope.request_id,
                        &state.gateway_epoch,
                        upload.lease_generation,
                        None,
                        Some(wire_error(
                            WireErrorCode::LeaseRevoked,
                            "request authority is no longer valid",
                        )),
                    )
                    .await;
                }
                import_preview.clear();
                if !secret_uploads.is_empty() {
                    // A pending password upload was authorized for the exact
                    // old lease. Tear it down with its socket and reservation.
                    for upload in secret_uploads.values() {
                        if !send_wire_reply(
                            &mut socket,
                            &upload.envelope.request_id,
                            &state.gateway_epoch,
                            upload.lease_generation,
                            None,
                            Some(wire_error(
                                WireErrorCode::LeaseRevoked,
                                "request authority is no longer valid",
                            )),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    break;
                }
                if let Some(pending) = pending_text_paste.take() {
                    let _ = send_wire_reply(
                        &mut socket,
                        pending.request_id(),
                        &state.gateway_epoch,
                        lease_generation,
                        None,
                        Some(wire_error(WireErrorCode::LeaseRevoked, "request authority is no longer valid")),
                    ).await;
                    break;
                }
                if let Some(pending) = pending_import_upload.take() {
                    let _ = send_wire_reply(
                        &mut socket,
                        &pending.request_id,
                        &state.gateway_epoch,
                        pending.lease_generation,
                        None,
                        Some(wire_error(WireErrorCode::LeaseRevoked, "request authority is no longer valid")),
                    ).await;
                    break;
                }
                if !workspace_transfers.is_empty() {
                    // A workspace reply already exposed these transfer IDs
                    // under the old lease. There is no frozen revocation DTO
                    // for them, so retire this socket instead of dropping the
                    // permits and leaving a browser transfer unresolved.
                    break;
                }
                if let Some(old_owner) = notification_owner {
                    let _ = clipboard_offers.clear_owner(old_owner);
                }
                let (current_generation, control_state) = authority.current_context();
                if current_generation != changed_generation
                    || control_state != ControlStateDto::ControlledByThisBrowser
                    || !authority.adopt_claim()
                {
                    break;
                }
                let owner = SessionOwner {
                    auth_session_id: auth_session_id.as_uuid(),
                    socket_instance: authority.socket_instance,
                    lease_generation: current_generation,
                };
                let Ok(registration) = state.bridge.register_notification_writer(owner) else {
                    break;
                };
                notifications = Some(registration.receiver);
                notification_owner = Some(owner);
                force_close_sessions = false;
                let updated = {
                    let mut transfers = state.transfers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    update_transfer_lease_context(
                        &mut transfers,
                        transfer_socket,
                        &state.gateway_epoch,
                        current_generation,
                        monotonic_ms(),
                    )
                };
                if updated.is_err() {
                    break;
                }
                lease_generation = current_generation;
                if !state.bridge.notify_control_changed(owner) {
                    break;
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                        force_close_sessions = true;
                    let _ = send_ws_message(&mut socket, Message::Close(Some(CloseFrame {
                        code: 1001,
                        reason: "server shutdown".into(),
                    }))).await;
                    break;
                }
            }
            incoming = socket.recv(), if control_message_allowed(control_messages_since_media) => {
                control_messages_since_media = control_messages_since_media.saturating_add(1);
                if !terminal_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    && !rdp_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    && !workspace_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    && !clipboard_offers.has_pending_chunks()
                {
                    chunk_fastlane_burst = 0;
                }
                let Some(Ok(message)) = incoming else {
                    retain_on_transport_loss = true;
                    transport_loss_at.get_or_insert_with(std::time::Instant::now);
                    break;
                };
                match message {
                    Message::Text(text) => {
                        if authenticated.touch().is_err() {
                            break;
                        }
                if !handle_command_text(
                    &mut socket,
                    &state,
                    &authority,
                    &authenticated_socket,
                    transfer_socket,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                    &mut workspace_transfers,
                    &mut workspace_send_order,
                    &mut secret_uploads,
                    &mut pending_keyboard_interactive,
                    &mut quick_connect_uploads,
                    &mut import_preview,
                    &mut pending_import_upload,
                    import_enabled,
                    export_enabled,
                    quick_connect_enabled,
                    &mut pending_text_paste,
                    &mut clipboard_offers,
                    text.as_bytes(),
                ).await {
                            break;
                        }
                    }
                    Message::Binary(bytes) => {
                        // Reuse the received allocation when Bytes is uniquely
                        // owned; otherwise one bounded copy gives the parser
                        // its mutable record buffer. Always wipe that owned
                        // buffer after the transfer registry has copied DATA.
                        let mut bytes = match bytes.try_into_mut() {
                            Ok(bytes) => bytes,
                            Err(shared) => Bytes::copy_from_slice(&shared)
                                .try_into_mut()
                                .expect("fresh WebSocket record allocation is unique"),
                        };
                        let parsed = parse_binary_record(&bytes, TransferDirection::BrowserToGateway)
                            .ok()
                            .map(|record| (record.header.transfer_id, record.header.record_type, record.header.kind));
                        let outcome = state.transfers.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .receive_binary(transfer_socket, TransferDirection::BrowserToGateway, &mut bytes, monotonic_ms());
                        bytes.as_mut().zeroize();
                        match outcome {
                            Ok(TransferProgress::AcceptedChunk { .. }) => {
                                let Some((transfer_id, BinaryRecordType::Data { final_chunk: false }, kind)) = parsed else { break; };
                                let accepted = match kind {
                                    TransferKindDto::SecretPassword => secret_uploads.get(&transfer_id).is_some_and(|upload| upload.kind == kind) || quick_connect_uploads.contains_key(&transfer_id) || pending_keyboard_interactive.as_ref().is_some_and(|pending| pending.current_transfer_id() == Some(&transfer_id)),
                                    TransferKindDto::SecretSshKey => secret_uploads.get(&transfer_id).is_some_and(|upload| upload.kind == kind),
                                    TransferKindDto::Import => pending_import_upload.as_ref().is_some_and(|pending| pending.transfer_id == transfer_id),
                                    TransferKindDto::ClipboardText => pending_text_paste.as_ref().is_some_and(|pending| pending.transfer_id() == &transfer_id),
                                    _ => false,
                                };
                                if !accepted {
                                    break;
                                }
                                continue;
                            }
                            Ok(TransferProgress::AckRequired) => {
                                let Some((transfer_id, BinaryRecordType::Data { final_chunk: true }, kind)) = parsed else { break; };
                                let handled = match kind {
                                    TransferKindDto::SecretPassword | TransferKindDto::SecretSshKey => {
                                        if pending_keyboard_interactive.as_ref().is_some_and(|pending| pending.current_transfer_id() == Some(&transfer_id)) {
                                            handle_keyboard_interactive_answer_data(
                                                &mut socket, &state, &authority, &authenticated_socket,
                                                transfer_socket, &mut pending_keyboard_interactive, transfer_id,
                                            ).await
                                        } else if quick_connect_uploads.contains_key(&transfer_id) {
                                            handle_quick_connect_upload_data(
                                                &mut socket, &state, &authority, &authenticated_socket,
                                                transfer_socket, &mut quick_connect_uploads, transfer_id,
                                            ).await
                                        } else {
                                            handle_secret_upload_data(
                                                &mut socket, &state, &authority, transfer_socket,
                                                &mut secret_uploads, transfer_id,
                                            ).await
                                        }
                                    }
                                    TransferKindDto::Import => handle_import_upload_data(
                                        &mut socket, &state, &authority, &authenticated_socket,
                                        ImportUploadDataContext {
                                            transfer_socket,
                                            pending_slot: &mut pending_import_upload,
                                            preview_slot: &mut import_preview,
                                            import_enabled,
                                            transfer_id,
                                        },
                                    ).await,
                                    TransferKindDto::ClipboardText => handle_text_paste_data(
                                        &mut socket, &state, &authority, &authenticated_socket,
                                        transfer_socket, &mut pending_text_paste, transfer_id,
                                    ).await,
                                    _ => false,
                                };
                                if !handled {
                                    break;
                                }
                            }
                            Ok(TransferProgress::Acknowledged) => {
                                let Some((transfer_id, BinaryRecordType::Ack, _)) = parsed else { break; };
                                if let Some(key) = clipboard_offers.key_for_transfer(&transfer_id) {
                                    if notification_owner != Some(key.owner)
                                        || clipboard_offers.acknowledge(&key, &transfer_id).is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(pending) = rdp_transfers.remove(&transfer_id) {
                                    if notification_owner.is_none_or(|owner| !owner_matches_key(owner, &pending.key)) {
                                        report_gateway_socket_failure(
                                            &mut gateway_failure_reported,
                                            GatewaySocketFailureStage::RdpAckSettlement,
                                        );
                                        break;
                                    }
                                    if pending.retiring {
                                        if !settle_retiring_rdp_control(
                                            &pending,
                                            &transfer_id,
                                            notification_owner,
                                            &mut rdp_send_order,
                                        ) {
                                            break;
                                        }
                                        continue;
                                    }
                                    let acknowledged = state.rdp_stream.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .acknowledge(
                                            &pending.key,
                                            &transfer_id,
                                            pending.metadata,
                                            std::time::Instant::now(),
                                        );
                                    if !matches!(acknowledged, Ok(crate::streaming::rdp::RdpAckResult::Accepted)) {
                                        report_gateway_socket_failure(
                                            &mut gateway_failure_reported,
                                            GatewaySocketFailureStage::RdpAckSettlement,
                                        );
                                        break;
                                    }
                                    rdp_send_order.retain(|queued| queued != &transfer_id);
                                    continue;
                                }
                                if settle_workspace_transfer(
                                    &transfer_id,
                                    &mut workspace_transfers,
                                    &mut workspace_send_order,
                                ) {
                                    continue;
                                }
                                let Some(pending) = terminal_transfers.remove(&transfer_id) else {
                                    report_gateway_socket_failure(
                                        &mut gateway_failure_reported,
                                        GatewaySocketFailureStage::TerminalAckSettlement,
                                    );
                                    break;
                                };
                                let mut terminal = state.terminal_stream.lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let recovery = terminal.acknowledged(&pending.key, &transfer_id, std::time::Instant::now());
                                let Ok(recovery) = recovery else {
                                    report_gateway_socket_failure(
                                        &mut gateway_failure_reported,
                                        GatewaySocketFailureStage::TerminalAckSettlement,
                                    );
                                    break;
                                };
                                if let Some(recovery) = recovery {
                                    match recovery {
                                        crate::streaming::terminal::TerminalRecoveryAction::ResyncSurface { session_id, generation } => {
                                            if notification_owner.is_none_or(|owner| {
                                                !request_terminal_session_refresh(&state, owner, session_id, generation)
                                            }) {
                                                report_gateway_socket_failure(
                                                    &mut gateway_failure_reported,
                                                    GatewaySocketFailureStage::TerminalRefreshCapacity,
                                                );
                                                break;
                                            }
                                        }
                                        crate::streaming::terminal::TerminalRecoveryAction::CancelSession { session_id, generation } => {
                                            if notification_owner.is_none_or(|owner| {
                                                !request_terminal_session_cancel(&state, owner, session_id, generation)
                                            }) {
                                                report_gateway_socket_failure(
                                                    &mut gateway_failure_reported,
                                                    GatewaySocketFailureStage::TerminalRefreshCapacity,
                                                );
                                                break;
                                            }
                                        }
                                        crate::streaming::terminal::TerminalRecoveryAction::CancelTransfer { .. } => {
                                            report_gateway_socket_failure(
                                                &mut gateway_failure_reported,
                                                GatewaySocketFailureStage::TerminalAckSettlement,
                                            );
                                            break;
                                        }
                                    }
                                }
                                let _ = terminal.unregister(&pending.key);
                            }
                            Ok(TransferProgress::LateCancelIgnored) => continue,
                            Ok(TransferProgress::Cancelled) => {
                                let Some((transfer_id, BinaryRecordType::Cancel, _)) = parsed else { break; };
                                if pending_keyboard_interactive.as_ref().is_some_and(|pending| pending.current_transfer_id() == Some(&transfer_id)) {
                                    if let Some(pending) = pending_keyboard_interactive.take()
                                        && !send_wire_reply(&mut socket, &pending.envelope.request_id,
                                            &state.gateway_epoch, pending.lease_generation, None,
                                            Some(wire_error(WireErrorCode::InvalidRequest, "challenge response was cancelled"))).await
                                    { break; }
                                    continue;
                                }
                                if pending_text_paste.as_ref().is_some_and(|pending| pending.transfer_id() == &transfer_id) {
                                    let pending = pending_text_paste.take().expect("matched pending paste");
                                    if !send_wire_reply(
                                        &mut socket,
                                        pending.request_id(),
                                        &state.gateway_epoch,
                                        pending.key().owner.lease_generation,
                                        None,
                                        Some(wire_error(WireErrorCode::InvalidRequest, "text paste was cancelled")),
                                    ).await {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(key) = clipboard_offers.key_for_transfer(&transfer_id) {
                                    if notification_owner != Some(key.owner)
                                        || clipboard_offers.accepted_cancel(&key, &transfer_id).is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(pending) = secret_uploads.remove(&transfer_id) {
                                    if !send_wire_reply(
                                        &mut socket,
                                        &pending.envelope.request_id,
                                        &state.gateway_epoch,
                                        pending.lease_generation,
                                        None,
                                        Some(wire_error(
                                            WireErrorCode::InvalidRequest,
                                            "secret upload was cancelled",
                                        )),
                                    ).await {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(pending) = quick_connect_uploads.remove(&transfer_id) {
                                    // This transfer only stages a password for
                                    // a reserved open. Peer CANCEL retires that
                                    // exact reservation and never dispatches a
                                    // provider command.
                                    let _ = state
                                        .bridge
                                        .cancel_reserved_quick_connect(
                                            pending.owner_key,
                                            pending.reservation_id,
                                        )
                                        .await;
                                    if !send_wire_reply(
                                        &mut socket,
                                        &pending.envelope.request_id,
                                        &state.gateway_epoch,
                                        pending.lease_generation,
                                        None,
                                        Some(wire_error(
                                            WireErrorCode::InvalidRequest,
                                            "Quick Connect password upload was cancelled",
                                        )),
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                if pending_import_upload.as_ref().is_some_and(|pending| pending.transfer_id == transfer_id) {
                                    let pending = pending_import_upload.take().expect("matched import upload");
                                    if !send_wire_reply(
                                        &mut socket,
                                        &pending.request_id,
                                        &state.gateway_epoch,
                                        pending.lease_generation,
                                        None,
                                        Some(wire_error(WireErrorCode::InvalidRequest, "import upload was cancelled")),
                                    ).await {
                                        break;
                                    }
                                    continue;
                                }
                                if let Some(pending) = rdp_transfers.remove(&transfer_id) {
                                    if notification_owner.is_none_or(|owner| !owner_matches_key(owner, &pending.key)) {
                                        break;
                                    }
                                    if pending.retiring {
                                        if !settle_retiring_rdp_control(
                                            &pending,
                                            &transfer_id,
                                            notification_owner,
                                            &mut rdp_send_order,
                                        ) {
                                            break;
                                        }
                                        continue;
                                    }
                                    let settled = state.rdp_stream.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .transfer_cancelled(&pending.key, &transfer_id);
                                    if settled.is_err() { break; }
                                    rdp_send_order.retain(|queued| queued != &transfer_id);
                                    continue;
                                }
                                if settle_workspace_transfer(
                                    &transfer_id,
                                    &mut workspace_transfers,
                                    &mut workspace_send_order,
                                ) {
                                    continue;
                                }
                                if let Some(pending) = terminal_transfers.remove(&transfer_id) {
                                    let mut terminal = state.terminal_stream.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let recovery = terminal.peer_transfer_cancelled(&pending.key, &transfer_id);
                                    let Ok(recovery) = recovery else { break; };
                                    if let Some(recovery) = recovery {
                                        match recovery {
                                            crate::streaming::terminal::TerminalRecoveryAction::ResyncSurface { session_id, generation } => {
                                                if notification_owner.is_none_or(|owner| {
                                                    !request_terminal_session_refresh(&state, owner, session_id, generation)
                                                }) {
                                                    break;
                                                }
                                            }
                                            crate::streaming::terminal::TerminalRecoveryAction::CancelSession { session_id, generation } => {
                                                if notification_owner.is_none_or(|owner| {
                                                    !request_terminal_session_cancel(&state, owner, session_id, generation)
                                                }) {
                                                    break;
                                                }
                                            }
                                            crate::streaming::terminal::TerminalRecoveryAction::CancelTransfer { .. } => break,
                                        }
                                    }
                                    if terminal.unregister(&pending.key).is_ok() {
                                        // The producer entry is gone only after its exact transfer
                                        // permit was validated as released above.
                                    }
                                }
                            }
                            _ => {
                                report_gateway_socket_failure(
                                    &mut gateway_failure_reported,
                                    GatewaySocketFailureStage::IncomingBinaryRejected,
                                );
                                break;
                            }
                        }
                    }
                    Message::Ping(bytes) => {
                        if send_ws_message(&mut socket, Message::Pong(bytes)).await.is_err() { break; }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => {
                        retain_on_transport_loss = true;
                        transport_loss_at.get_or_insert_with(std::time::Instant::now);
                        break;
                    },
                }
            }
            _ = maintenance.tick() => {
                control_messages_since_media = 0;
                if pending_keyboard_interactive.as_ref().is_some_and(|pending| pending.is_expired(Instant::now()))
                    && let Some(pending) = pending_keyboard_interactive.take()
                {
                    if let Some(transfer_id) = pending.current_transfer_id() {
                        let _ = state.transfers.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .cancel_keyboard_interactive_permit(transfer_socket, transfer_id, monotonic_ms());
                    }
                    if !send_wire_reply(&mut socket, &pending.envelope.request_id, &state.gateway_epoch,
                        pending.lease_generation, None,
                        Some(wire_error(WireErrorCode::ResourceLimit, "challenge response expired"))).await
                    { break; }
                }
                let invalid_keyboard_pending = pending_keyboard_interactive.as_ref().and_then(|pending| {
                    let context = ExternalDispatchContext {
                        auth: state.auth.clone(),
                        lease: Arc::clone(&state.lease),
                        sessions: state.bridge.session_registry(),
                        auth_session_id: authority.auth_session_id,
                        socket_instance: authority.socket_instance,
                        expected_generation: pending.lease_generation,
                        socket_live: Arc::clone(&authenticated_socket),
                        owner_required: true,
                        session_check: Some(pending.session_check.clone()),
                    };
                    validate_external_dispatch(&context).err()
                });
                if let Some(failure) = invalid_keyboard_pending
                    && let Some(pending) = pending_keyboard_interactive.take()
                {
                    if let Some(transfer_id) = pending.current_transfer_id() {
                        let _ = state.transfers.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .cancel_keyboard_interactive_permit(transfer_socket, transfer_id, monotonic_ms());
                    }
                    if !send_wire_reply(
                        &mut socket, &pending.envelope.request_id, &state.gateway_epoch,
                        pending.lease_generation, None,
                        Some(wire_error(dispatch_failure_code(failure), "challenge response authority is no longer valid")),
                    ).await { break; }
                }
                if pending_import_upload.as_ref().is_some_and(|pending| pending.is_expired(Instant::now()))
                    && let Some(pending) = pending_import_upload.take()
                {
                    let sent = send_wire_reply(
                        &mut socket,
                        &pending.request_id,
                        &state.gateway_epoch,
                        pending.lease_generation,
                        None,
                        Some(wire_error(WireErrorCode::ResourceLimit, "import upload expired")),
                    ).await;
                    close_transfer_socket(&state, transfer_socket);
                    if !sent {
                        report_gateway_socket_failure(
                            &mut gateway_failure_reported,
                            GatewaySocketFailureStage::IncomingBinaryRejected,
                        );
                    }
                    break;
                }
                if !service_terminal_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    notification_owner,
                    &mut terminal_transfers,
                    &mut terminal_send_order,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                    TerminalTickUploadState {
                        secret_uploads: &mut secret_uploads,
                        quick_connect_uploads: &mut quick_connect_uploads,
                        text_paste: &mut pending_text_paste,
                        clipboard_offers: &mut clipboard_offers,
                    },
                    &mut gateway_failure_reported,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::TerminalTick,
                    );
                    break;
                }
                if !service_rdp_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    notification_owner,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::RdpTick,
                    );
                    break;
                }
                if !service_workspace_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    &mut workspace_transfers,
                    &mut workspace_send_order,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::WorkspaceTick,
                    );
                    break;
                }
                if !service_clipboard_tick(
                    &mut socket, &state, transfer_socket, notification_owner, &mut clipboard_offers,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::ClipboardTick,
                    );
                    break;
                }
            }
            _ = tokio::task::yield_now(), if stream_chunk_fastlane_allowed(
                terminal_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    || rdp_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    || workspace_transfers.values().any(|transfer| transfer.remaining_chunks > 0)
                    || clipboard_offers.has_pending_chunks(),
                chunk_fastlane_burst,
            ) => {
                chunk_fastlane_burst += 1;
                control_messages_since_media = 0;
                if !service_terminal_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    notification_owner,
                    &mut terminal_transfers,
                    &mut terminal_send_order,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                    TerminalTickUploadState {
                        secret_uploads: &mut secret_uploads,
                        quick_connect_uploads: &mut quick_connect_uploads,
                        text_paste: &mut pending_text_paste,
                        clipboard_offers: &mut clipboard_offers,
                    },
                    &mut gateway_failure_reported,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::TerminalTick,
                    );
                    break;
                }
                if !service_rdp_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    notification_owner,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::RdpTick,
                    );
                    break;
                }
                if !service_workspace_tick(
                    &mut socket,
                    &state,
                    transfer_socket,
                    &mut workspace_transfers,
                    &mut workspace_send_order,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::WorkspaceTick,
                    );
                    break;
                }
                if !service_clipboard_tick(
                    &mut socket, &state, transfer_socket, notification_owner, &mut clipboard_offers,
                ).await {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::ClipboardTick,
                    );
                    break;
                }
            }
            notification = async {
                match notifications.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(mut notification) = notification else {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::NotificationFailure,
                    );
                    break;
                };
                let Some(notification_owner) = notification_owner else {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::NotificationFailure,
                    );
                    break;
                };
                let timeout_notification = if notification.stream_timeout.is_some() {
                    match apply_stream_timeout_notification(
                        &notification,
                        notification_owner,
                        &state.lease,
                        &mut clipboard_offers,
                        &state.transfers,
                        transfer_socket,
                    ) {
                        Some(wire_notification) => Some(wire_notification),
                        None => {
                            report_gateway_socket_failure(
                                &mut gateway_failure_reported,
                                GatewaySocketFailureStage::NotificationFailure,
                            );
                            break;
                        }
                    }
                } else {
                    None
                };
                if let Some(delivery) = notification.delivery.as_ref() {
                    match delivery.notification() {
                        cm_core::application::AppNotification::SessionChanged {
                            session_id,
                            session_generation,
                            status: cm_core::application::ApplicationSessionStatus::Disconnected
                                | cm_core::application::ApplicationSessionStatus::Exited(_)
                                | cm_core::application::ApplicationSessionStatus::Failed(_),
                        }
                        | cm_core::application::AppNotification::SessionFailed {
                            session_id,
                            session_generation,
                            ..
                        } => {
                            let _ = clipboard_offers.clear_session(*session_id, *session_generation);
                            if let crate::application_bridge::NotificationIdentity::Session {
                                session_id: wire_session_id,
                            } = &notification.identity
                            {
                                let retired = state
                                    .transfers
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .update_session_generation(
                                        transfer_socket,
                                        wire_session_id,
                                        None,
                                        monotonic_ms(),
                                    );
                                if retired.is_err() {
                                    report_gateway_socket_failure(
                                        &mut gateway_failure_reported,
                                        GatewaySocketFailureStage::NotificationFailure,
                                    );
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let is_clipboard_offer = notification.delivery.as_ref().is_some_and(|delivery|
                    matches!(delivery.notification(), cm_core::application::AppNotification::RemoteClipboardOfferedText { .. })
                );
                let wire_notification = if timeout_notification.is_some() {
                    timeout_notification
                } else if is_clipboard_offer {
                    let Some(delivery) = notification.delivery.take() else {
                        report_gateway_socket_failure(
                            &mut gateway_failure_reported,
                            GatewaySocketFailureStage::NotificationFailure,
                        );
                        break;
                    };
                    match queue_clipboard_offer(
                        &mut socket, &state, transfer_socket, notification_owner,
                        delivery, &mut clipboard_offers,
                    ).await {
                        Some(value) => Some(value),
                        None => {
                            report_gateway_socket_failure(
                                &mut gateway_failure_reported,
                                GatewaySocketFailureStage::NotificationFailure,
                            );
                            break;
                        }
                    }
                } else { match (&notification.delivery, notification.control_state) {
                    (Some(delivery), None) => crate::wire_mapping::map_notification(
                        delivery,
                        &notification.identity,
                    ),
                    (None, Some(control)) => Some(cm_web_protocol::NotificationDto::ControlChanged { control }),
                    _ => None,
                }};
                let Some(wire_notification) = wire_notification else {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::NotificationFailure,
                    );
                    break;
                };
                let envelope = cm_web_protocol::NotificationEnvelope {
                    gateway_epoch: state.gateway_epoch.clone(),
                    lease_generation: cm_web_protocol::DecimalU64(notification.lease_generation),
                    notification: wire_notification,
                };
                let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::NotificationFailure,
                    );
                    break;
                };
                if notification_owner.lease_generation != notification.lease_generation
                    || send_ws_message(&mut socket, Message::Text(text.into())).await.is_err()
                {
                    report_gateway_socket_failure(
                        &mut gateway_failure_reported,
                        GatewaySocketFailureStage::NotificationFailure,
                    );
                    break;
                }
                // Keep any native delivery alive through the actual send attempt.
                drop(notification);
                control_messages_since_media = 0;
            }

        }
    }
    if !force_close_sessions && let Some(write_failure_at) = ws_transport_write_failure_at() {
        retain_on_transport_loss = true;
        transport_loss_at.get_or_insert(write_failure_at);
    }
    if !retain_on_transport_loss {
        for pending in terminal_transfers.values() {
            let _ = state
                .terminal_stream
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close(&pending.key);
        }
    }
    import_preview.clear();
    if !retain_on_transport_loss {
        for pending in rdp_transfers.values() {
            let _ = state
                .rdp_stream
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close(&pending.key);
        }
    }
    // Hold the lease generation until the owner thread has revoked reserved
    // uploads and cancelled every Quick Connect opened by this socket. This
    // closes the dispatch/provider-handoff race before SocketAuthority drops
    // and advances the generation.
    let quick_connect_owner = SessionOwner {
        auth_session_id: authority.auth_session_id.as_uuid(),
        socket_instance: authority.socket_instance,
        lease_generation,
    };
    if retain_on_transport_loss {
        let owner = SessionOwner {
            auth_session_id: authority.auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation: authority.lease_generation,
        };
        let transport_lost_at = transport_loss_at.unwrap_or_else(std::time::Instant::now);
        let _ = state
            .bridge
            .retain_transport_loss(owner, transport_lost_at, state.auth.clone());
    }
    let _ = state
        .bridge
        .revoke_quick_connect_owner(
            quick_connect_owner,
            cm_core::application::OpenSessionCancelReason::SocketClosed,
        )
        .await;
    close_transfer_socket(&state, transfer_socket);
    if !retain_on_transport_loss {
        for (transfer_id, pending) in terminal_transfers {
            let mut terminal = state
                .terminal_stream
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = terminal.transfer_cancelled(&pending.key, &transfer_id);
            let _ = terminal.unregister(&pending.key);
        }
    }
    if !*state.shutdown.borrow() {
        let _ = send_ws_message(&mut socket, Message::Close(None)).await;
    }
}

async fn send_auth_failure(socket: &mut WebSocket) -> Result<(), ()> {
    send_ws_message(socket, Message::Text(auth_failure_text()?.into())).await?;
    send_ws_message(socket, authentication_policy_close()).await
}

/// All server WebSocket writes use one per-message deadline. Callers treat a
/// timeout like a failed transport and end the socket's owning loop.
async fn send_ws_message(socket: &mut WebSocket, message: Message) -> Result<(), ()> {
    send_ws_message_before(socket, message, Instant::now() + WS_MESSAGE_WRITE_DEADLINE).await
}

async fn send_ws_message_before(
    socket: &mut WebSocket,
    message: Message,
    deadline: Instant,
) -> Result<(), ()> {
    let deadline = deadline.min(Instant::now() + WS_MESSAGE_WRITE_DEADLINE);
    match tokio::time::timeout_at(deadline, socket.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => {
            record_ws_transport_write_failure();
            Err(())
        }
    }
}

fn auth_failure_text() -> Result<String, ()> {
    encode_json_bounded(
        &AuthFailureDto {
            code: AuthFailureCodeDto::AuthFailed,
        },
        cm_web_protocol::MAX_CONTROL_JSON_BYTES,
    )
    .ok_or(())
}

fn authentication_policy_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: 1008,
        reason: "authentication failed".into(),
    }))
}

// Keep socket authority, authentication state, transfer-socket identity, and
// each per-socket RDP queue explicit at this protocol boundary.
#[allow(clippy::too_many_arguments)]
async fn handle_command_text(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    rdp_transfers: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    rdp_send_order: &mut VecDeque<CanonicalUuid>,
    workspace_transfers: &mut HashMap<CanonicalUuid, PendingWorkspaceTransfer>,
    workspace_send_order: &mut VecDeque<CanonicalUuid>,
    secret_uploads: &mut HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload>,
    pending_keyboard_interactive: &mut Option<PendingKeyboardInteractive>,
    quick_connect_uploads: &mut HashMap<
        CanonicalUuid,
        crate::secret_upload::PendingQuickConnectUpload,
    >,
    import_preview: &mut ImportPreviewSlot,
    pending_import_upload: &mut Option<PendingImportUpload>,
    import_enabled: bool,
    export_enabled: bool,
    quick_connect_enabled: bool,
    pending_text_paste: &mut Option<PendingTextPaste>,
    clipboard_offers: &mut crate::clipboard_transfer::ClipboardOffers,
    input: &[u8],
) -> bool {
    if input.len() > cm_web_protocol::MAX_CONTROL_JSON_BYTES {
        return false;
    }
    let envelope: CommandEnvelope = match serde_json::from_slice(input) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let request_id = envelope.request_id.clone();
    if let Err(error) = envelope.validate() {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            authority.current_context().0,
            None,
            Some(mapping_error(
                crate::wire_mapping::MappingError::Protocol(error),
                request_id.clone(),
            )),
        )
        .await;
    }
    let query_target = match &envelope.command {
        cm_web_protocol::CommandDto::QueryOutcome { idempotency_id } => {
            Some(idempotency_id.clone())
        }
        _ => None,
    };
    let query_request_id = query_target.and_then(|id| {
        state
            .bridge
            .resolve_idempotency(authority.auth_session_id.as_uuid(), id.0, monotonic_ms())
    });
    let (lease_generation, control_state) = authority.current_context();
    if let Err(error) = cm_web_protocol::validate_command_authority(
        &envelope,
        &state.gateway_epoch,
        lease_generation,
        control_state == ControlStateDto::ControlledByThisBrowser,
    ) {
        let error = mapping_error(
            crate::wire_mapping::MappingError::Protocol(error),
            request_id.clone(),
        );
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(error),
        )
        .await;
    }
    if let Some(pending) = pending_keyboard_interactive.as_ref() {
        let matching_cancel = matches!(
            (&envelope.command, &pending.session_check.challenge),
            (
                cm_web_protocol::CommandDto::RespondChallenge {
                    challenge_id,
                    response: cm_web_protocol::ChallengeResponseDto::Cancel {},
                },
                Some((expected, _)),
            ) if challenge_id == expected
                && envelope.session_id.0.as_ref() == Some(&pending.session.session_id)
                && envelope.session_generation.0
                    == Some(DecimalU64(pending.session.generation))
        );
        if matching_cancel {
            if let Some(pending) = pending_keyboard_interactive.take() {
                if let Some(transfer_id) = pending.current_transfer_id() {
                    let _ = state
                        .transfers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .cancel_keyboard_interactive_permit(
                            transfer_socket,
                            transfer_id,
                            monotonic_ms(),
                        );
                }
                if !send_wire_reply(
                    socket,
                    &pending.envelope.request_id,
                    &state.gateway_epoch,
                    pending.lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::InvalidRequest,
                        "challenge answer upload was cancelled",
                    )),
                )
                .await
                {
                    return false;
                }
            }
        } else {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::RateLimited,
                    "a challenge response is already pending",
                )),
            )
            .await;
        }
    }
    if let cm_web_protocol::CommandDto::ImportPreview {
        format,
        filename,
        transfer_id,
    } = &envelope.command
    {
        if !import_enabled {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::CapabilityUnavailable,
                    "import is unavailable",
                )),
            )
            .await;
        }
        return start_import_upload(
            socket,
            state,
            transfer_socket,
            pending_import_upload,
            ImportUploadRequest {
                request_id,
                transfer_id: transfer_id.clone(),
                filename: filename.clone(),
                format: *format,
                lease_generation,
            },
        )
        .await;
    }
    if crate::secret_upload::is_quick_connect_password_upload(&envelope) {
        if !quick_connect_enabled {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::CapabilityUnavailable,
                    "quick connect passwords are unavailable",
                )),
            )
            .await;
        }
        return start_quick_connect_upload(
            socket,
            state,
            authority,
            authenticated_socket,
            transfer_socket,
            secret_uploads,
            quick_connect_uploads,
            envelope,
            lease_generation,
        )
        .await;
    }
    if crate::secret_upload::credential_secret_transfer(&envelope).is_some() {
        return start_secret_upload(
            socket,
            state,
            authority,
            authenticated_socket,
            transfer_socket,
            secret_uploads,
            envelope,
            lease_generation,
        )
        .await;
    }
    if crate::secret_upload::is_inline_password_upload(&envelope) {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::CapabilityUnavailable,
                "inline secrets are unsupported",
            )),
        )
        .await;
    }
    let mut resolved_session = None;
    let mut resolved_challenge_id = None;
    let mut keyboard_prompt_count = None;
    let mut session_dispatch_check = None;
    let mut retired_close = None;
    if command_has_session(&envelope.command) {
        let (Some(session_id), Some(session_generation)) = (
            envelope.session_id.0.as_ref(),
            envelope.session_generation.0,
        ) else {
            let error = wire_error(WireErrorCode::StaleSession, "session is unavailable");
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
        };
        let owner = SessionOwner {
            auth_session_id: authority.auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation,
        };
        let require_input = !matches!(
            envelope.command,
            cm_web_protocol::CommandDto::CloseSession {}
                | cm_web_protocol::CommandDto::DetachSession {}
        );
        let sessions = state.bridge.session_registry();
        let (resolved, retired_receipt) = {
            let sessions = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match sessions.resolve(session_id, session_generation.0, owner, require_input) {
                Ok(resolved) => (Ok(resolved), None),
                Err(crate::session_registry::RegistryError::NotFound)
                    if matches!(
                        envelope.command,
                        cm_web_protocol::CommandDto::CloseSession {}
                    ) =>
                {
                    match sessions.lookup_retired_close(session_id, session_generation.0, owner) {
                        Ok(receipt) => (
                            Ok(ResolvedSession {
                                core_id: receipt.core_id,
                                generation: receipt.generation,
                                owner: receipt.owner,
                                accepts_input: false,
                                rdp_resize_ready: false,
                                kind: receipt.kind,
                            }),
                            Some(receipt),
                        ),
                        Err(error) => (Err(error), None),
                    }
                }
                Err(error) => (Err(error), None),
            }
        };
        let resolved = match resolved {
            Ok(value) => value,
            Err(crate::session_registry::RegistryError::WrongOwner) => {
                let error = wire_error(WireErrorCode::LeaseRevoked, "session is unavailable");
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(error),
                )
                .await;
            }
            Err(_) => {
                let error = wire_error(WireErrorCode::StaleSession, "session is unavailable");
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(error),
                )
                .await;
            }
        };
        retired_close = retired_receipt;
        if let cm_web_protocol::CommandDto::RespondChallenge { challenge_id, .. } =
            &envelope.command
        {
            let resolved_challenge = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .resolve_challenge(resolved.core_id, resolved.generation, owner, challenge_id);
            let Ok(core_challenge_id) = resolved_challenge else {
                let error = wire_error(WireErrorCode::StaleSession, "challenge is unavailable");
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(error),
                )
                .await;
            };
            resolved_challenge_id = Some(core_challenge_id);
            keyboard_prompt_count = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keyboard_interactive_prompt_count(
                    resolved.core_id,
                    resolved.generation,
                    owner,
                    challenge_id,
                )
                .ok()
                .flatten();
            session_dispatch_check = Some(SessionDispatchCheck {
                wire_session_id: session_id.clone(),
                generation: session_generation.0,
                owner,
                core_session_id: resolved.core_id,
                require_input,
                challenge: Some((challenge_id.clone(), core_challenge_id)),
            });
        } else if retired_receipt.is_none() {
            session_dispatch_check = Some(SessionDispatchCheck {
                wire_session_id: session_id.clone(),
                generation: session_generation.0,
                owner,
                core_session_id: resolved.core_id,
                require_input,
                challenge: None,
            });
        }
        resolved_session = Some(resolved);
        if is_terminal_search_command(&envelope.command) && !terminal_search_allowed(&resolved) {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::InvalidRequest,
                    "terminal search requires a gateway terminal session",
                )),
            )
            .await;
        }
    }
    if let cm_web_protocol::CommandDto::RespondChallenge {
        response: cm_web_protocol::ChallengeResponseDto::KeyboardInteractive { transfer_ids },
        ..
    } = &envelope.command
    {
        if pending_keyboard_interactive.is_some() {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::RateLimited,
                    "a challenge response is already pending",
                )),
            )
            .await;
        }
        if keyboard_prompt_count != Some(transfer_ids.len()) {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::InvalidRequest,
                    "challenge answer count does not match prompt count",
                )),
            )
            .await;
        }
        if !transfer_ids.is_empty() {
            let answer_transfer_ids = transfer_ids.clone();
            let (Some(session_check), Some(challenge_id), Some(wire_session_id), Some(generation)) = (
                session_dispatch_check,
                resolved_challenge_id,
                envelope.session_id.0.clone(),
                envelope.session_generation.0,
            ) else {
                return false;
            };
            let pending = PendingKeyboardInteractive {
                envelope,
                transfer_ids: answer_transfer_ids.clone(),
                next_index: 0,
                answers: Vec::with_capacity(answer_transfer_ids.len()),
                total_bytes: 0,
                session: TransferSessionBinding {
                    session_id: wire_session_id,
                    generation: generation.0,
                },
                session_check,
                challenge_id,
                lease_generation,
                expires_at: Instant::now() + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
            };
            let context = ExternalDispatchContext {
                auth: state.auth.clone(),
                lease: Arc::clone(&state.lease),
                sessions: state.bridge.session_registry(),
                auth_session_id: authority.auth_session_id,
                socket_instance: authority.socket_instance,
                expected_generation: pending.lease_generation,
                socket_live: Arc::clone(authenticated_socket),
                owner_required: true,
                session_check: Some(pending.session_check.clone()),
            };
            if let Err(failure) = validate_external_dispatch(&context) {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    pending.lease_generation,
                    None,
                    Some(wire_error(
                        dispatch_failure_code(failure),
                        "challenge response authority is no longer valid",
                    )),
                )
                .await;
            }
            if let Some(permit) = pending.permit()
                && state
                    .transfers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .register_permit(transfer_socket, permit, monotonic_ms())
                    .is_err()
            {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "challenge answer transfer is unavailable",
                    )),
                )
                .await;
            }
            if !send_keyboard_interactive_ready(
                socket,
                state,
                &pending,
                answer_transfer_ids[0].clone(),
            )
            .await
            {
                return false;
            }
            *pending_keyboard_interactive = Some(pending);
            return true;
        }
    }
    let text_paste_opening = match &envelope.command {
        cm_web_protocol::CommandDto::ClipboardPasteText { transfer_id } => {
            Some((transfer_id, TransferConsumer::ClipboardPaste))
        }
        cm_web_protocol::CommandDto::SessionInput {
            input: cm_web_protocol::SessionInputDto::Paste { transfer_id },
        } => Some((transfer_id, TransferConsumer::TerminalPaste)),
        _ => None,
    };
    if let Some((supplied, consumer)) = text_paste_opening {
        let Some(session) = resolved_session else {
            return false;
        };
        if consumer == TransferConsumer::TerminalPaste
            && !matches!(
                session.kind,
                cm_core::ConnectionKind::Ssh
                    | cm_core::ConnectionKind::Telnet
                    | cm_core::ConnectionKind::LocalTerminal
            )
        {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::InvalidRequest,
                    "terminal paste requires a terminal session",
                )),
            )
            .await;
        }
        if pending_text_paste.is_some() {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::RateLimited,
                    "a text paste is already pending",
                )),
            )
            .await;
        }
        let Some(wire_session_id) = envelope.session_id.0.clone() else {
            return false;
        };
        let owner = SessionOwner {
            auth_session_id: authority.auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation,
        };
        let key = crate::clipboard_transfer::ClipboardSessionKey {
            owner,
            wire_session_id,
            core_session_id: session.core_id,
            generation: session.generation,
        };
        let pending = match consumer {
            TransferConsumer::ClipboardPaste => {
                crate::clipboard_transfer::PendingClipboardPaste::new(
                    &envelope,
                    key,
                    state.gateway_epoch.clone(),
                    lease_generation,
                    supplied.clone(),
                    Instant::now(),
                )
                .map(PendingTextPaste::ExistingRdpClipboardPaste)
            }
            TransferConsumer::TerminalPaste => PendingTerminalPaste::new(
                &envelope,
                key,
                session.kind,
                state.gateway_epoch.clone(),
                lease_generation,
                supplied.clone(),
                Instant::now(),
            )
            .map(PendingTextPaste::Terminal),
            _ => None,
        };
        let Some(pending) = pending else {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::InvalidRequest,
                    "invalid text paste opening",
                )),
            )
            .await;
        };
        let permit = pending.permit();
        if state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_permit(transfer_socket, permit, monotonic_ms())
            .is_err()
        {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::ResourceLimit,
                    "text paste transfer unavailable",
                )),
            )
            .await;
        }
        let ready = cm_web_protocol::NotificationEnvelope {
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation: cm_web_protocol::DecimalU64(lease_generation),
            notification: pending.ready_notification(),
        };
        let Some(text) = encode_json_bounded(&ready, cm_web_protocol::MAX_CONTROL_JSON_BYTES)
        else {
            return false;
        };
        if send_ws_message(socket, Message::Text(text.into()))
            .await
            .is_err()
        {
            return false;
        }
        *pending_text_paste = Some(pending);
        return true;
    }

    if let cm_web_protocol::CommandDto::ResyncRdpFrame {
        frame_epoch,
        frame_sequence,
        reason,
    } = &envelope.command
    {
        let frame_epoch = *frame_epoch;
        let frame_sequence = *frame_sequence;
        let reason = *reason;
        let Some(session) = resolved_session else {
            return false;
        };
        let Some(check) = session_dispatch_check else {
            return false;
        };
        let guard = external_dispatch_guard(ExternalDispatchContext {
            auth: state.auth.clone(),
            lease: Arc::clone(&state.lease),
            sessions: state.bridge.session_registry(),
            auth_session_id: authority.auth_session_id,
            socket_instance: authority.socket_instance,
            expected_generation: authority.lease_generation,
            socket_live: Arc::clone(authenticated_socket),
            owner_required: true,
            session_check: Some(check),
        });
        let key = RequestOwnerKey::wire(
            state.bridge_epoch,
            authority.socket_instance,
            authority.auth_session_id,
            lease_generation,
            request_id.0,
        );
        let stream = Arc::clone(&state.rdp_stream);
        let owner = session.owner;
        let Some(wire_session_id) = envelope.session_id.0.clone() else {
            return false;
        };
        let stream_key = TerminalSessionKey {
            auth_session_id: owner.auth_session_id,
            socket_instance: owner.socket_instance,
            lease_generation: owner.lease_generation,
            wire_session_id,
            session_generation: session.generation,
        };
        let bridge = state.bridge.clone();
        let session_id = session.core_id;
        let generation = session.generation;
        let cancel_on_failure = Arc::new(Mutex::new(None));
        let owner_cancel_on_failure = Arc::clone(&cancel_on_failure);
        let admitted = state.bridge.try_admit_rdp_resync(
            key,
            guard,
            crate::application_bridge::OwnerRdpResync::new(move || {
                let dispatch = stream
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .request_keyframe(
                        &stream_key,
                        frame_epoch.0,
                        frame_sequence.0,
                        reason,
                        std::time::Instant::now(),
                    );
                match dispatch {
                    Ok(value) => Ok((value.outcome, value.cancel_transfer_id)),
                    Err(crate::streaming::rdp::RdpStreamError::ResyncFailures) => {
                        *owner_cancel_on_failure
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = stream
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .inflight_transfer_id(&stream_key);
                        let _ = bridge.request_session_cancel(owner, session_id, generation);
                        Err(DispatchFailure::StaleSession)
                    }
                    Err(crate::streaming::rdp::RdpStreamError::StaleGeneration) => {
                        Ok((cm_web_protocol::RdpFrameResyncOutcomeDto::Stale, None))
                    }
                    Err(_) => Err(DispatchFailure::StaleSession),
                }
            }),
        );
        let mut submission = match admitted {
            Ok(value) => value,
            Err(error) => {
                let code = match error {
                    AdmissionError::WrongEpoch => WireErrorCode::StaleEpoch,
                    AdmissionError::WrongRequestKind | AdmissionError::IdempotencyConflict => {
                        WireErrorCode::InvalidRequest
                    }
                    AdmissionError::Duplicate
                    | AdmissionError::Capacity
                    | AdmissionError::ResourceLimit => WireErrorCode::RateLimited,
                    AdmissionError::Closed => WireErrorCode::ServiceStopping,
                };
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(code, "request could not be admitted")),
                )
                .await;
            }
        };
        let _delivery = submission.delivery;
        let received =
            tokio::time::timeout(Duration::from_secs(10), submission.response.recv()).await;
        let Ok(Some(response)) = received else {
            return false;
        };
        let (outcome, cancel_transfer_id, receipt) = match response.into_rdp_resync() {
            Ok(value) => value,
            Err(crate::application_bridge::BridgeFailure::Dispatch(failure)) => {
                let cancel_id = cancel_on_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(transfer_id) = cancel_id {
                    let Some(key) = rdp_transfers
                        .get(&transfer_id)
                        .map(|pending| pending.key.clone())
                    else {
                        return false;
                    };
                    if !send_rdp_cancel(
                        socket,
                        state,
                        transfer_socket,
                        rdp_transfers,
                        rdp_send_order,
                        &key,
                        &transfer_id,
                        false,
                    )
                    .await
                    {
                        return false;
                    }
                }
                let code = match failure {
                    DispatchFailure::Unauthorized => WireErrorCode::Unauthenticated,
                    DispatchFailure::Capacity => WireErrorCode::ResourceLimit,
                    DispatchFailure::NotController => WireErrorCode::LeaseRevoked,
                    DispatchFailure::StaleSession => WireErrorCode::StaleSession,
                    DispatchFailure::Disconnected => WireErrorCode::ServiceStopping,
                };
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(code, "request authority is no longer valid")),
                )
                .await;
            }
            Err(crate::application_bridge::BridgeFailure::Submit(_)) => return false,
        };
        if let Some(transfer_id) = cancel_transfer_id {
            let Some(key) = rdp_transfers
                .get(&transfer_id)
                .map(|pending| pending.key.clone())
            else {
                return false;
            };
            if !send_rdp_cancel(
                socket,
                state,
                transfer_socket,
                rdp_transfers,
                rdp_send_order,
                &key,
                &transfer_id,
                true,
            )
            .await
            {
                return false;
            }
        }
        let sent = send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            Some(ResultDto::RdpFrameResync { outcome }),
            None,
        )
        .await;
        if sent {
            receipt.written();
        }
        return sent;
    }
    let command_context = crate::wire_mapping::CommandContext {
        expected_epoch: state.gateway_epoch.clone(),
        current_lease_generation: lease_generation,
        control_state,
        socket_instance: authority.socket_instance,
        auth_session_id: authority.auth_session_id.as_uuid(),
        resolved_session,
        challenge_id: resolved_challenge_id,
        query_request_id,
    };
    let mapped = match envelope.command.clone() {
        cm_web_protocol::CommandDto::Mutate {
            operation:
                cm_web_protocol::WorkspaceMutationDto::ImportCommit {
                    preview_id,
                    preview_revision,
                },
        } if import_enabled => {
            let Some(workspace_revision) = envelope.expected_revision.0.as_ref() else {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::InvalidRequest,
                        "invalid import commit",
                    )),
                )
                .await;
            };
            let wire_preview_id = preview_id;
            let owner = ImportPreviewOwner {
                auth_session_id: authority.auth_session_id.as_uuid(),
                socket_instance: authority.socket_instance,
                gateway_epoch: state.gateway_epoch.clone(),
                lease_generation,
            };
            let Some(backend_preview_id) = import_preview.resolve(
                &wire_preview_id,
                preview_revision.0,
                workspace_revision.0,
                &owner,
                Instant::now(),
            ) else {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::PreviewExpired,
                        "import preview expired",
                    )),
                )
                .await;
            };
            crate::wire_mapping::map_import_commit_command(
                envelope,
                command_context,
                &wire_preview_id,
                backend_preview_id,
            )
        }
        cm_web_protocol::CommandDto::ExportSecretFree {} if export_enabled => {
            crate::wire_mapping::map_export_secret_free_command(envelope, command_context)
        }
        _ => crate::wire_mapping::map_command(envelope, command_context),
    };
    let mapped = match mapped {
        Ok(value) => value,
        Err(error) => {
            let error = mapping_error(error, request_id.clone());
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
        }
    };
    let original_request_id = mapped.envelope.request_id.clone();
    let unknown_outcome_lookup = mapped.query_outcome_not_retained;
    let closing_session = match &mapped.envelope.command {
        cm_web_protocol::CommandDto::CloseSession {} => {
            let wire_id = mapped.envelope.session_id.0.clone();
            let generation = mapped
                .envelope
                .session_generation
                .0
                .map(|generation| generation.0);
            wire_id
                .zip(generation)
                .zip(resolved_session.map(|session| session.core_id))
                .map(|((wire_id, generation), core_id)| (wire_id, generation, core_id))
        }
        _ => None,
    };
    if mapped.socket_instance != authority.socket_instance
        || mapped.auth_session_id != authority.auth_session_id.as_uuid()
    {
        return false;
    }
    let key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        lease_generation,
        original_request_id.0,
    );
    let envelope = &mapped.envelope;
    let command = mapped.command;
    let idempotency = match (&envelope.command, envelope.idempotency_id.0.as_ref()) {
        (cm_web_protocol::CommandDto::Mutate { .. }, Some(id)) => {
            let descriptor_bytes =
                match serde_json::to_vec(&(&envelope.command, &envelope.expected_revision)) {
                    Ok(value) => value,
                    Err(_) => return false,
                };
            let descriptor = Sha256::digest(descriptor_bytes).into();
            Some((id.0, descriptor))
        }
        _ => None,
    };
    let owner_required = cm_web_protocol::command_requires_owner(&envelope.command);
    let control_claim_requested = matches!(
        &envelope.command,
        cm_web_protocol::CommandDto::RequestControl {}
    );
    let dispatch_guard = external_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: authority.lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required,
        session_check: session_dispatch_check,
    });
    let admission = if let Some(retired) = retired_close {
        let registry = state.bridge.session_registry();
        let retired_wire_id = CanonicalUuid(retired.wire_id);
        let retired_owner = retired.owner;
        let retired_generation = retired.generation;
        let retired_core_id = retired.core_id;
        state.bridge.try_admit_local_completion(
            key,
            command,
            dispatch_guard,
            OwnerLocalCompletion::new(move || {
                let result = registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .consume_retired_close(&retired_wire_id, retired_generation, retired_owner);
                match result {
                    Ok(consumed) if consumed.core_id == retired_core_id => {
                        Ok(cm_core::application::AppResult::SessionClosed)
                    }
                    _ => Err(DispatchFailure::StaleSession),
                }
            }),
        )
    } else if control_claim_requested {
        let lease = Arc::clone(&state.lease);
        let auth_session_id = authority.auth_session_id;
        let socket_instance = authority.socket_instance;
        let claim_generation = lease_generation;
        state.bridge.try_admit_control_claim(
            key,
            dispatch_guard,
            crate::application_bridge::OwnerControlClaim::new(move |revoke| {
                lease.claim_inactive_socket(
                    auth_session_id,
                    socket_instance,
                    claim_generation,
                    revoke,
                )?;
                Ok(())
            }),
        )
    } else if let Some((id, descriptor)) = idempotency {
        let query_guard = dispatch_guard.clone();
        match state.bridge.try_admit_mutation(
            key,
            command,
            MutationAdmission {
                auth_session: authority.auth_session_id.as_uuid(),
                idempotency_id: id,
                descriptor,
                now_ms: monotonic_ms(),
                dispatch_guard,
            },
        ) {
            Ok(crate::application_bridge::IdempotentSubmission::Submitted(value)) => Ok(value),
            Ok(crate::application_bridge::IdempotentSubmission::Existing(original_request_id)) => {
                // The bridge key identifies this transport request. The C1
                // command itself queries the prior accepted mutation.
                state.bridge.try_admit_guarded(
                    key,
                    AppCommand::QueryOutcome {
                        original_request_id,
                    },
                    query_guard,
                )
            }
            Err(error) => Err(error),
        }
    } else if let Some((wire_id, _, _)) = closing_session.as_ref() {
        state
            .bridge
            .try_admit_session_close(key, command, dispatch_guard, wire_id.clone())
    } else {
        state.bridge.try_admit_guarded(key, command, dispatch_guard)
    };
    let mut submission = match admission {
        Ok(value) => value,
        Err(error) => {
            let code = match error {
                AdmissionError::WrongEpoch => cm_web_protocol::WireErrorCode::StaleEpoch,
                AdmissionError::WrongRequestKind | AdmissionError::IdempotencyConflict => {
                    cm_web_protocol::WireErrorCode::InvalidRequest
                }
                AdmissionError::Duplicate | AdmissionError::Capacity => {
                    cm_web_protocol::WireErrorCode::RateLimited
                }
                AdmissionError::ResourceLimit => cm_web_protocol::WireErrorCode::ResourceLimit,
                AdmissionError::Closed => cm_web_protocol::WireErrorCode::ServiceStopping,
            };
            let error = wire_error(code, "request could not be admitted");
            return send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
        }
    };
    let _delivery = submission.delivery;
    let received = tokio::time::timeout(Duration::from_secs(10), submission.response.recv()).await;
    let Ok(Some(response)) = received else {
        return false;
    };
    let (result, session_wire_id, receipt) = match response.into_completion() {
        Ok(value) => value,
        Err(crate::application_bridge::BridgeFailure::Dispatch(failure)) => {
            let code = match failure {
                DispatchFailure::Unauthorized => cm_web_protocol::WireErrorCode::Unauthenticated,
                DispatchFailure::Capacity => cm_web_protocol::WireErrorCode::ResourceLimit,
                DispatchFailure::NotController => cm_web_protocol::WireErrorCode::LeaseRevoked,
                DispatchFailure::StaleSession => cm_web_protocol::WireErrorCode::StaleSession,
                DispatchFailure::Disconnected => cm_web_protocol::WireErrorCode::ServiceStopping,
            };
            let error = wire_error(code, "request authority is no longer valid");
            return send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
        }
        Err(crate::application_bridge::BridgeFailure::Submit(error)) => {
            let code = match error {
                cm_core::application::SubmitError::QueueFull => {
                    cm_web_protocol::WireErrorCode::RateLimited
                }
                cm_core::application::SubmitError::Closed => {
                    cm_web_protocol::WireErrorCode::ServiceStopping
                }
                cm_core::application::SubmitError::RequestIdsExhausted
                | cm_core::application::SubmitError::ResourceLimit => {
                    cm_web_protocol::WireErrorCode::ResourceLimit
                }
            };
            let error = wire_error(code, "application is unavailable");
            return send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
        }
    };
    let result = match *result {
        Ok(result) => result,
        Err(error) => {
            if matches!(&error, cm_core::application::AppError::PreviewExpired) {
                import_preview.clear();
            }
            if let cm_core::application::AppError::RevisionConflict { current_revision } = &error {
                import_preview.clear_if_workspace_revision_changed(current_revision.0);
            }
            let error = crate::wire_mapping::map_error(error, original_request_id.clone());
            let sent = send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };
    if matches!(
        &result,
        cm_core::application::AppResult::MutationCommitted { .. }
            | cm_core::application::AppResult::MutationOutcome(
                cm_core::application::MutationOutcome::Committed { .. }
            )
    ) {
        import_preview.clear();
    } else if let cm_core::application::AppResult::MutationOutcome(
        cm_core::application::MutationOutcome::Failed {
            current_revision, ..
        },
    ) = &result
    {
        import_preview.clear_if_workspace_revision_changed(current_revision.0);
    }
    if matches!(&result, cm_core::application::AppResult::SessionClosed)
        && let Some((wire_session_id, generation, core_session_id)) = closing_session
    {
        let _ = clipboard_offers.clear_session(core_session_id, generation);
        if !close_session_rdp_transfers(
            socket,
            state,
            transfer_socket,
            &wire_session_id,
            generation,
            rdp_transfers,
            rdp_send_order,
        )
        .await
        {
            return false;
        }
    }
    if matches!(&result, cm_core::application::AppResult::Export(_))
        && !matches!(
            &envelope.command,
            cm_web_protocol::CommandDto::ExportSecretFree {}
        )
    {
        let sent = send_wire_reply(
            socket,
            &original_request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::CapabilityUnavailable,
                "export is unavailable for this request",
            )),
        )
        .await;
        if sent {
            receipt.written();
        }
        return sent;
    }
    let transfer_id = match crate::runtime::wire_uuid_from_random() {
        Ok(value) => value,
        Err(_) => return false,
    };
    let (lease_generation, control_state) = authority.current_context();
    let mapped = match crate::wire_mapping::map_result(
        result,
        crate::wire_mapping::ResultContext {
            build_id: state.package.build_id().clone(),
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation,
            control_state,
            transfer_id: Some(transfer_id),
            delivery: if unknown_outcome_lookup {
                crate::wire_mapping::ResultDelivery::UnknownOutcomeLookup
            } else {
                crate::wire_mapping::ResultDelivery::Reply
            },
            session_wire_id,
            session_aliases: Vec::new(),
            original_request_id: original_request_id.clone(),
        },
    ) {
        Ok(value) => value,
        Err(error) => {
            let error = mapping_error(error, original_request_id.clone());
            let sent = send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };

    match mapped {
        crate::wire_mapping::MappedResult::Inline(result) => {
            let sent = send_wire_reply(
                socket,
                &original_request_id,
                &state.gateway_epoch,
                lease_generation,
                Some(result),
                None,
            )
            .await;
            if sent {
                receipt.written();
            }
            sent
        }
        crate::wire_mapping::MappedResult::WorkspaceTransfer {
            result,
            transfer_id,
            payload,
        } => {
            if !workspace_transfer_capacity_available(workspace_transfers.len()) {
                let sent = send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "too many pending workspace transfers",
                    )),
                )
                .await;
                if sent {
                    receipt.written();
                }
                return sent;
            }
            let Some(queued_transfer) = queue_workspace_transfer(
                state,
                transfer_socket,
                transfer_id.clone(),
                lease_generation,
                Some(original_request_id.clone()),
                payload,
            ) else {
                let sent = send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "workspace transfer capacity is full",
                    )),
                )
                .await;
                if sent {
                    receipt.written();
                }
                return sent;
            };
            let sent = send_workspace_reply_then_schedule(
                send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    Some(result),
                    None,
                ),
                transfer_id.clone(),
                queued_transfer,
                workspace_transfers,
                workspace_send_order,
            )
            .await;
            if !sent {
                return false;
            }
            receipt.written();
            true
        }
        crate::wire_mapping::MappedResult::ExportTransfer {
            result,
            transfer_id,
            payload,
        } => {
            if !workspace_transfer_capacity_available(workspace_transfers.len()) {
                let sent = send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "too many pending export transfers",
                    )),
                )
                .await;
                if sent {
                    receipt.written();
                }
                return sent;
            }
            let Some(queued_transfer) = queue_export_transfer(
                state,
                transfer_socket,
                transfer_id.clone(),
                lease_generation,
                Some(original_request_id.clone()),
                payload,
            ) else {
                let sent = send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "export transfer capacity is full",
                    )),
                )
                .await;
                if sent {
                    receipt.written();
                }
                return sent;
            };
            let sent = send_workspace_reply_then_schedule(
                send_wire_reply(
                    socket,
                    &original_request_id,
                    &state.gateway_epoch,
                    lease_generation,
                    Some(result),
                    None,
                ),
                transfer_id.clone(),
                queued_transfer,
                workspace_transfers,
                workspace_send_order,
            )
            .await;
            if !sent {
                return false;
            }
            receipt.written();
            true
        }
        crate::wire_mapping::MappedResult::AuthenticatedBootstrap { .. } => false,
    }
}

async fn start_import_upload(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut Option<PendingImportUpload>,
    request: ImportUploadRequest,
) -> bool {
    let ImportUploadRequest {
        request_id,
        transfer_id,
        filename,
        format,
        lease_generation,
    } = request;
    if pending.is_some() {
        return send_import_error_reply(
            socket,
            state,
            &request_id,
            lease_generation,
            WireErrorCode::RateLimited,
            "an import upload is already pending",
        )
        .await;
    }
    if !matches!(format, cm_web_protocol::ImportFormatDto::ConManJson) {
        return send_import_error_reply(
            socket,
            state,
            &request_id,
            lease_generation,
            WireErrorCode::InvalidRequest,
            "invalid import format",
        )
        .await;
    }
    let transfer = PendingImportUpload {
        request_id: request_id.clone(),
        transfer_id: transfer_id.clone(),
        filename,
        format,
        lease_generation,
        expires_at: Instant::now() + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
    };
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .register_permit(transfer_socket, transfer.permit(), monotonic_ms())
        .is_err()
    {
        return send_import_error_reply(
            socket,
            state,
            &request_id,
            lease_generation,
            WireErrorCode::ResourceLimit,
            "import upload is unavailable",
        )
        .await;
    }
    let ready = match import_upload_ready_envelope(
        state.gateway_epoch.clone(),
        lease_generation,
        request_id,
        transfer_id,
    ) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let Some(text) = encode_json_bounded(&ready, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    if send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        return false;
    }
    *pending = Some(transfer);
    true
}

async fn send_import_error_reply(
    socket: &mut WebSocket,
    state: &HttpState,
    request_id: &CanonicalUuid,
    lease_generation: u64,
    code: WireErrorCode,
    message: &'static str,
) -> bool {
    send_wire_reply(
        socket,
        request_id,
        &state.gateway_epoch,
        lease_generation,
        None,
        Some(wire_error(code, message)),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_secret_upload(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload>,
    envelope: CommandEnvelope,
    lease_generation: u64,
) -> bool {
    let request_id = envelope.request_id.clone();
    if !crate::secret_upload::can_admit_pending(pending.len()) {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::ResourceLimit,
                "too many pending uploads",
            )),
        )
        .await;
    }
    let Some((transfer_id, kind, _)) = crate::secret_upload::credential_secret_transfer(&envelope)
    else {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "invalid secret upload request",
            )),
        )
        .await;
    };
    if pending.contains_key(&transfer_id) {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "transfer is already pending",
            )),
        )
        .await;
    }
    let (Some(idempotency_id), Some(_expected_revision)) = (
        envelope.idempotency_id.0.as_ref(),
        envelope.expected_revision.0.as_ref(),
    ) else {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "invalid mutation request",
            )),
        )
        .await;
    };
    let descriptor = match serde_json::to_vec(&(&envelope.command, &envelope.expected_revision)) {
        Ok(value) => Sha256::digest(value).into(),
        Err(_) => return false,
    };
    let key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        lease_generation,
        request_id.0,
    );
    let dispatch_guard = external_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: None,
    });
    let admission = match state.bridge.try_reserve_mutation(
        key,
        MutationAdmission {
            auth_session: authority.auth_session_id.as_uuid(),
            idempotency_id: idempotency_id.0,
            descriptor,
            now_ms: monotonic_ms(),
            dispatch_guard: dispatch_guard.clone(),
        },
    ) {
        Ok(value) => value,
        Err(error) => {
            let code = admission_error_code(error);
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(code, "secret mutation could not be admitted")),
            )
            .await;
        }
    };
    let reservation = match admission {
        ReservedMutation::Reserved(value) => *value,
        // An earlier request with this idempotency tuple owns the operation.
        // This request has no upload permit, so terminate it instead of
        // leaving its browser waiter open.
        ReservedMutation::InFlight => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(in_flight_secret_mutation_error()),
            )
            .await;
        }
        ReservedMutation::Existing(original_request_id) => {
            let submission = match state.bridge.try_admit_guarded(
                key,
                AppCommand::QueryOutcome {
                    original_request_id,
                },
                dispatch_guard,
            ) {
                Ok(value) => value,
                Err(error) => {
                    return send_wire_reply(
                        socket,
                        &request_id,
                        &state.gateway_epoch,
                        lease_generation,
                        None,
                        Some(wire_error(
                            admission_error_code(error),
                            "mutation outcome could not be queried",
                        )),
                    )
                    .await;
                }
            };
            return send_mutation_submission(socket, state, authority, request_id, submission)
                .await;
        }
    };
    if let Err(failure) = reservation.validate_authority() {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                dispatch_failure_code(failure),
                "request authority is no longer valid",
            )),
        )
        .await;
    }
    let pending_upload = match crate::secret_upload::PendingSecretUpload::new(
        envelope,
        lease_generation,
        Instant::now(),
        reservation,
    ) {
        Some(value) => value,
        None => return false,
    };
    let permit = pending_upload.permit();
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .register_permit(transfer_socket, permit, monotonic_ms())
        .is_err()
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::ResourceLimit,
                "secret upload is unavailable",
            )),
        )
        .await;
    }
    let ready = crate::wire_mapping::map_secret_upload_ready(
        pending_upload.envelope.request_id.clone(),
        transfer_id.clone(),
        kind,
    );
    let Some(notification) = ready else {
        return false;
    };
    let envelope = NotificationEnvelope {
        gateway_epoch: state.gateway_epoch.clone(),
        lease_generation: cm_web_protocol::DecimalU64(lease_generation),
        notification,
    };
    let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    if send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        return false;
    }
    pending.insert(transfer_id, pending_upload);
    true
}

#[allow(clippy::too_many_arguments)]
async fn start_quick_connect_upload(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    secret_uploads: &mut HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload>,
    quick_connect_uploads: &mut HashMap<
        CanonicalUuid,
        crate::secret_upload::PendingQuickConnectUpload,
    >,
    envelope: CommandEnvelope,
    lease_generation: u64,
) -> bool {
    let request_id = envelope.request_id.clone();
    if !crate::secret_upload::can_admit_pending(secret_uploads.len() + quick_connect_uploads.len())
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::ResourceLimit,
                "too many pending uploads",
            )),
        )
        .await;
    }
    let request = match crate::wire_mapping::quick_connect_upload_request(
        &envelope,
        &crate::wire_mapping::CommandContext {
            expected_epoch: state.gateway_epoch.clone(),
            current_lease_generation: lease_generation,
            control_state: authority.current_context().1,
            socket_instance: authority.socket_instance,
            auth_session_id: authority.auth_session_id.as_uuid(),
            resolved_session: None,
            challenge_id: None,
            query_request_id: None,
        },
    ) {
        Ok(value) => value,
        Err(error) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(mapping_error(error, request_id.clone())),
            )
            .await;
        }
    };
    let transfer_id = request.transfer_id.clone();
    if secret_uploads.contains_key(&transfer_id) || quick_connect_uploads.contains_key(&transfer_id)
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "transfer is already pending",
            )),
        )
        .await;
    }
    let owner_key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        lease_generation,
        request_id.0,
    );
    let dispatch_guard = external_quick_connect_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: None,
    });
    let reservation_id = match state
        .bridge
        .reserve_quick_connect(
            owner_key,
            request.target,
            transfer_id.clone(),
            dispatch_guard,
        )
        .await
    {
        Ok(value) => value,
        Err(crate::application_bridge::QuickConnectAdmissionError::Dispatch(failure)) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    dispatch_failure_code(failure),
                    "request authority is no longer valid",
                )),
            )
            .await;
        }
        Err(crate::application_bridge::QuickConnectAdmissionError::ServiceStopping)
        | Err(crate::application_bridge::QuickConnectAdmissionError::Service(
            cm_core::application::OpenSessionAdmissionError::ServiceStopping,
        )) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::ServiceStopping,
                    "application is unavailable",
                )),
            )
            .await;
        }
        Err(_) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::ResourceLimit,
                    "session capacity is exhausted",
                )),
            )
            .await;
        }
    };
    let pending_upload = crate::secret_upload::PendingQuickConnectUpload::new(
        envelope,
        transfer_id.clone(),
        request.consumer,
        lease_generation,
        Instant::now(),
        reservation_id,
        owner_key,
    );
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .register_permit(transfer_socket, pending_upload.permit(), monotonic_ms())
        .is_err()
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(owner_key, reservation_id)
            .await;
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::ResourceLimit,
                "secret upload is unavailable",
            )),
        )
        .await;
    }
    let Some(notification) = crate::wire_mapping::map_secret_upload_ready(
        request_id.clone(),
        transfer_id.clone(),
        TransferKindDto::SecretPassword,
    ) else {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(owner_key, reservation_id)
            .await;
        return false;
    };
    let envelope = NotificationEnvelope {
        gateway_epoch: state.gateway_epoch.clone(),
        lease_generation: cm_web_protocol::DecimalU64(lease_generation),
        notification,
    };
    let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(owner_key, reservation_id)
            .await;
        return false;
    };
    if send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(owner_key, reservation_id)
            .await;
        return false;
    }
    quick_connect_uploads.insert(transfer_id, pending_upload);
    true
}

fn admission_error_code(error: AdmissionError) -> WireErrorCode {
    match error {
        AdmissionError::WrongEpoch => WireErrorCode::StaleEpoch,
        AdmissionError::WrongRequestKind | AdmissionError::IdempotencyConflict => {
            WireErrorCode::InvalidRequest
        }
        AdmissionError::Duplicate | AdmissionError::Capacity => WireErrorCode::RateLimited,
        AdmissionError::ResourceLimit => WireErrorCode::ResourceLimit,
        AdmissionError::Closed => WireErrorCode::ServiceStopping,
    }
}

fn in_flight_secret_mutation_error() -> ErrorDto {
    wire_error(
        WireErrorCode::RateLimited,
        "matching mutation is already in progress",
    )
}

fn dispatch_failure_code(failure: DispatchFailure) -> WireErrorCode {
    match failure {
        DispatchFailure::Unauthorized => WireErrorCode::Unauthenticated,
        DispatchFailure::Capacity => WireErrorCode::ResourceLimit,
        DispatchFailure::NotController => WireErrorCode::LeaseRevoked,
        DispatchFailure::StaleSession => WireErrorCode::StaleSession,
        DispatchFailure::Disconnected => WireErrorCode::ServiceStopping,
    }
}

async fn send_mutation_submission(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    request_id: CanonicalUuid,
    mut submission: BridgeSubmission,
) -> bool {
    let _delivery = submission.delivery;
    let received = tokio::time::timeout(Duration::from_secs(10), submission.response.recv()).await;
    let Ok(Some(response)) = received else {
        return false;
    };
    let (result, session_wire_id, receipt) = match response.into_completion() {
        Ok(value) => value,
        Err(crate::application_bridge::BridgeFailure::Dispatch(failure)) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                authority.current_context().0,
                None,
                Some(wire_error(
                    dispatch_failure_code(failure),
                    "request authority is no longer valid",
                )),
            )
            .await;
        }
        Err(crate::application_bridge::BridgeFailure::Submit(error)) => {
            let code = match error {
                cm_core::application::SubmitError::QueueFull => WireErrorCode::RateLimited,
                cm_core::application::SubmitError::Closed => WireErrorCode::ServiceStopping,
                cm_core::application::SubmitError::RequestIdsExhausted
                | cm_core::application::SubmitError::ResourceLimit => WireErrorCode::ResourceLimit,
            };
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                authority.current_context().0,
                None,
                Some(wire_error(code, "application is unavailable")),
            )
            .await;
        }
    };
    let result = match *result {
        Ok(value) => value,
        Err(error) => {
            let error = crate::wire_mapping::map_error(error, request_id.clone());
            let sent = send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                authority.current_context().0,
                None,
                Some(error),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };
    let transfer_id = match crate::runtime::wire_uuid_from_random() {
        Ok(value) => value,
        Err(_) => return false,
    };
    let (lease_generation, control_state) = authority.current_context();
    let reply_result: cm_web_protocol::ResultDto = match crate::wire_mapping::map_result(
        result,
        crate::wire_mapping::ResultContext {
            build_id: state.package.build_id().clone(),
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation,
            control_state,
            transfer_id: Some(transfer_id),
            delivery: crate::wire_mapping::ResultDelivery::Reply,
            session_wire_id,
            session_aliases: Vec::new(),
            original_request_id: request_id.clone(),
        },
    ) {
        Ok(crate::wire_mapping::MappedResult::Inline(result)) => result,
        Ok(_) => {
            let sent = send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::InternalContractError,
                    "request failed",
                )),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
        Err(error) => {
            let error = mapping_error(error, request_id.clone());
            let sent = send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(error),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };
    let sent = send_wire_reply(
        socket,
        &request_id,
        &state.gateway_epoch,
        lease_generation,
        Some(reply_result),
        None,
    )
    .await;
    if sent {
        receipt.written();
    }
    sent
}

async fn handle_secret_upload_data(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload>,
    transfer_id: CanonicalUuid,
) -> bool {
    let Some(upload) = pending.remove(&transfer_id) else {
        return false;
    };
    let request_id = upload.envelope.request_id.clone();
    let current_lease = authority.current_context().0;
    if current_lease != upload.lease_generation {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            current_lease,
            None,
            Some(wire_error(
                WireErrorCode::LeaseRevoked,
                "request authority is no longer valid",
            )),
        )
        .await;
    }

    let (ack, ack_bytes) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ack = match transfers.prepare_ack(transfer_socket, transfer_id.clone(), monotonic_ms())
        {
            Ok(value) => value,
            Err(_) => return false,
        };
        let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&ack));
        (ack, bytes)
    };
    if send_ws_message(socket, Message::Binary(ack_bytes))
        .await
        .is_err()
    {
        return false;
    }
    let completed = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if transfers.outbound_record_sent(ack, monotonic_ms()).is_err() {
            return false;
        }
        match transfers.acknowledge_received(transfer_socket, transfer_id.clone(), monotonic_ms()) {
            Ok(value) => value,
            Err(_) => return false,
        }
    };
    let validated_result = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers.validate_completed(completed, None)
    };
    let validated = match validated_result {
        Ok(value) => value,
        Err(_) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                upload.lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::LeaseRevoked,
                    "secret upload authority expired",
                )),
            )
            .await;
        }
    };
    if validated.transfer_id() != &transfer_id
        || validated.request_id() != Some(&request_id)
        || validated.kind() != upload.kind
        || validated.consumer() != upload.consumer
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            upload.lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "secret upload does not match request",
            )),
        )
        .await;
    }
    let payload = match validated.into_secret_payload() {
        Ok(value) => value,
        Err(_) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                upload.lease_generation,
                None,
                Some(wire_error(
                    WireErrorCode::LeaseRevoked,
                    "secret upload authority expired",
                )),
            )
            .await;
        }
    };
    let (bytes, retention) = payload.into_secret_parts();
    let password = cm_core::Secret::new_with_retention(bytes, retention);

    if let Err(failure) = upload.reservation.validate_authority() {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            upload.lease_generation,
            None,
            Some(wire_error(
                dispatch_failure_code(failure),
                "request authority is no longer valid",
            )),
        )
        .await;
    }
    let (lease_generation, control_state) = authority.current_context();
    let mapped = match crate::wire_mapping::map_credential_secret_upload_command(
        upload.envelope,
        crate::wire_mapping::CommandContext {
            expected_epoch: state.gateway_epoch.clone(),
            current_lease_generation: lease_generation,
            control_state,
            socket_instance: authority.socket_instance,
            auth_session_id: authority.auth_session_id.as_uuid(),
            resolved_session: None,
            challenge_id: None,
            query_request_id: None,
        },
        password,
    ) {
        Ok(value) => value,
        Err(error) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(mapping_error(error, request_id.clone())),
            )
            .await;
        }
    };
    if mapped.envelope.request_id != request_id
        || mapped.socket_instance != authority.socket_instance
        || mapped.auth_session_id != authority.auth_session_id.as_uuid()
    {
        return false;
    }
    let submission = match upload.reservation.submit(mapped.command) {
        Ok(value) => value,
        Err(error) => {
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    admission_error_code(error),
                    "secret mutation could not be admitted",
                )),
            )
            .await;
        }
    };
    send_mutation_submission(socket, state, authority, request_id, submission).await
}

async fn send_keyboard_interactive_ready(
    socket: &mut WebSocket,
    state: &HttpState,
    pending: &PendingKeyboardInteractive,
    transfer_id: CanonicalUuid,
) -> bool {
    let Some(notification) = crate::wire_mapping::map_secret_upload_ready(
        pending.envelope.request_id.clone(),
        transfer_id,
        TransferKindDto::SecretPassword,
    ) else {
        return false;
    };
    let envelope = NotificationEnvelope {
        gateway_epoch: state.gateway_epoch.clone(),
        lease_generation: DecimalU64(pending.lease_generation),
        notification,
    };
    let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_ok()
}

#[allow(clippy::too_many_arguments)]
async fn handle_keyboard_interactive_answer_data(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending_slot: &mut Option<PendingKeyboardInteractive>,
    transfer_id: CanonicalUuid,
) -> bool {
    let Some(mut pending) = pending_slot.take() else {
        return false;
    };
    if pending.current_transfer_id() != Some(&transfer_id) {
        *pending_slot = Some(pending);
        return false;
    }
    let request_id = pending.envelope.request_id.clone();
    let fail = |code, message| wire_error(code, message);
    if pending.is_expired(Instant::now())
        || authority.current_context().0 != pending.lease_generation
    {
        if let Some(active_id) = pending.current_transfer_id() {
            let _ = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cancel_keyboard_interactive_permit(transfer_socket, active_id, monotonic_ms());
        }
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            authority.current_context().0,
            None,
            Some(fail(
                WireErrorCode::LeaseRevoked,
                "challenge response authority expired",
            )),
        )
        .await;
    }
    let dispatch_check = pending.session_check.clone();
    let context = ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: pending.lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: Some(dispatch_check),
    };
    if let Err(failure) = validate_external_dispatch(&context) {
        if let Some(active_id) = pending.current_transfer_id() {
            let _ = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cancel_keyboard_interactive_permit(transfer_socket, active_id, monotonic_ms());
        }
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            pending.lease_generation,
            None,
            Some(fail(
                dispatch_failure_code(failure),
                "challenge response authority is no longer valid",
            )),
        )
        .await;
    }
    let (ack, ack_bytes) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ack = match transfers.prepare_ack(transfer_socket, transfer_id.clone(), monotonic_ms())
        {
            Ok(v) => v,
            Err(_) => return false,
        };
        let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&ack));
        (ack, bytes)
    };
    if send_ws_message(socket, Message::Binary(ack_bytes))
        .await
        .is_err()
    {
        return false;
    }
    let completed = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if transfers.outbound_record_sent(ack, monotonic_ms()).is_err() {
            return false;
        }
        match transfers.acknowledge_received(transfer_socket, transfer_id.clone(), monotonic_ms()) {
            Ok(v) => v,
            Err(_) => return false,
        }
    };
    let validated = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers.validate_completed(completed, Some(&pending.session))
    };
    let validated = match validated {
        Ok(v) => v,
        Err(_) => return false,
    };
    if validated.transfer_id() != &transfer_id
        || validated.request_id() != Some(&request_id)
        || validated.kind() != TransferKindDto::SecretPassword
        || validated.consumer() != TransferConsumer::KeyboardInteractiveAnswer
    {
        return false;
    }
    let payload = match validated.into_secret_payload() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let (bytes, retention) = payload.into_secret_parts();
    let Some(total_bytes) = pending.total_bytes.checked_add(bytes.len()) else {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            pending.lease_generation,
            None,
            Some(fail(
                WireErrorCode::ResourceLimit,
                "challenge answer payload exceeds its limit",
            )),
        )
        .await;
    };
    if total_bytes > 2 * 1024 * 1024 || std::str::from_utf8(bytes.as_slice()).is_err() {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            pending.lease_generation,
            None,
            Some(fail(
                WireErrorCode::InvalidRequest,
                "challenge answer is invalid",
            )),
        )
        .await;
    }
    pending.total_bytes = total_bytes;
    pending
        .answers
        .push(cm_core::Secret::new_with_retention(bytes, retention));
    pending.next_index += 1;
    if let Some(next_id) = pending.current_transfer_id().cloned() {
        if let Some(permit) = pending.permit()
            && state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .register_permit(transfer_socket, permit, monotonic_ms())
                .is_err()
        {
            return false;
        }
        if !send_keyboard_interactive_ready(socket, state, &pending, next_id).await {
            return false;
        }
        *pending_slot = Some(pending);
        return true;
    }
    if let Err(failure) = validate_external_dispatch(&context) {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            pending.lease_generation,
            None,
            Some(fail(
                dispatch_failure_code(failure),
                "challenge response authority is no longer valid",
            )),
        )
        .await;
    }
    let key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        pending.lease_generation,
        request_id.0,
    );
    let command = AppCommand::RespondChallenge {
        session_id: pending.session_check.core_session_id,
        session_generation: pending.session.generation,
        challenge_id: pending.challenge_id,
        response: cm_core::application::ChallengeResponse::KeyboardInteractive(pending.answers),
    };
    let submission =
        match state
            .bridge
            .try_admit_guarded(key, command, external_dispatch_guard(context))
        {
            Ok(v) => v,
            Err(error) => {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    pending.lease_generation,
                    None,
                    Some(wire_error(
                        admission_error_code(error),
                        "challenge response could not be admitted",
                    )),
                )
                .await;
            }
        };
    send_mutation_submission(socket, state, authority, request_id, submission).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_quick_connect_upload_data(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, crate::secret_upload::PendingQuickConnectUpload>,
    transfer_id: CanonicalUuid,
) -> bool {
    let Some(upload) = pending.remove(&transfer_id) else {
        return false;
    };
    let request_id = upload.envelope.request_id.clone();
    let (current_lease, control_state) = authority.current_context();
    if current_lease != upload.lease_generation
        || control_state != ControlStateDto::ControlledByThisBrowser
        || upload.is_expired(Instant::now())
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
            .await;
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            current_lease,
            None,
            Some(wire_error(
                WireErrorCode::LeaseRevoked,
                "request authority is no longer valid",
            )),
        )
        .await;
    }
    let ack_result = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers
            .prepare_ack(transfer_socket, transfer_id.clone(), monotonic_ms())
            .map(|ack| {
                let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&ack));
                (ack, bytes)
            })
    };
    let (ack, ack_bytes) = match ack_result {
        Ok(value) => value,
        Err(_) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return false;
        }
    };
    if send_ws_message(socket, Message::Binary(ack_bytes))
        .await
        .is_err()
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
            .await;
        return false;
    }
    let completed_result = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers
            .outbound_record_sent(ack, monotonic_ms())
            .and_then(|()| {
                transfers.acknowledge_received(transfer_socket, transfer_id.clone(), monotonic_ms())
            })
    };
    let completed = match completed_result {
        Ok(value) => value,
        Err(_) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return false;
        }
    };
    let validated = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers.validate_completed(completed, None)
    };
    let validated = match validated {
        Ok(value) => value,
        Err(_) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                current_lease,
                None,
                Some(wire_error(
                    WireErrorCode::LeaseRevoked,
                    "secret upload authority expired",
                )),
            )
            .await;
        }
    };
    if validated.transfer_id() != &transfer_id
        || validated.request_id() != Some(&request_id)
        || validated.kind() != TransferKindDto::SecretPassword
        || validated.consumer() != upload.consumer
        || !matches!(
            upload.consumer,
            TransferConsumer::QuickConnectSshPassword | TransferConsumer::QuickConnectRdpPassword
        )
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
            .await;
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            current_lease,
            None,
            Some(wire_error(
                WireErrorCode::InvalidRequest,
                "secret upload does not match request",
            )),
        )
        .await;
    }
    let payload = match validated.into_secret_payload() {
        Ok(value) => value,
        Err(_) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                current_lease,
                None,
                Some(wire_error(
                    WireErrorCode::LeaseRevoked,
                    "secret upload authority expired",
                )),
            )
            .await;
        }
    };
    let (bytes, retention) = payload.into_secret_parts();
    let password = cm_core::Secret::new_with_retention(bytes, retention);
    let mapped = match crate::wire_mapping::map_quick_connect_command(
        upload.envelope,
        crate::wire_mapping::CommandContext {
            expected_epoch: state.gateway_epoch.clone(),
            current_lease_generation: current_lease,
            control_state,
            socket_instance: authority.socket_instance,
            auth_session_id: authority.auth_session_id.as_uuid(),
            resolved_session: None,
            challenge_id: None,
            query_request_id: None,
        },
        password,
    ) {
        Ok(value) => value,
        Err(error) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                current_lease,
                None,
                Some(mapping_error(error, request_id.clone())),
            )
            .await;
        }
    };
    if mapped.envelope.request_id != request_id
        || mapped.socket_instance != authority.socket_instance
        || mapped.auth_session_id != authority.auth_session_id.as_uuid()
    {
        let _ = state
            .bridge
            .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
            .await;
        return false;
    }
    let guard = external_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: upload.lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: None,
    });
    let submission = match state.bridge.try_admit_reserved_quick_connect(
        upload.owner_key,
        mapped.command,
        guard,
        upload.reservation_id,
        transfer_id,
    ) {
        Ok(value) => value,
        Err(error) => {
            let _ = state
                .bridge
                .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                .await;
            return send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                current_lease,
                None,
                Some(wire_error(
                    admission_error_code(error),
                    "session open could not be admitted",
                )),
            )
            .await;
        }
    };
    send_mutation_submission(socket, state, authority, request_id, submission).await
}

async fn handle_import_upload_data(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    context: ImportUploadDataContext<'_>,
) -> bool {
    let ImportUploadDataContext {
        transfer_socket,
        pending_slot,
        preview_slot,
        import_enabled,
        transfer_id,
    } = context;
    let Some(upload) = pending_slot.take() else {
        return false;
    };
    let request_id = upload.request_id.clone();
    let current_lease = authority.current_context().0;
    if !import_enabled
        || upload.transfer_id != transfer_id
        || upload.is_expired(Instant::now())
        || current_lease != upload.lease_generation
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            current_lease,
            None,
            Some(wire_error(
                WireErrorCode::LeaseRevoked,
                "import upload authority expired",
            )),
        )
        .await;
    }

    let (ack, ack_bytes) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ack = match transfers.prepare_ack(transfer_socket, transfer_id.clone(), monotonic_ms())
        {
            Ok(value) => value,
            Err(_) => return false,
        };
        let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&ack));
        (ack, bytes)
    };
    if send_ws_message(socket, Message::Binary(ack_bytes))
        .await
        .is_err()
    {
        return false;
    }
    let completed = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if transfers.outbound_record_sent(ack, monotonic_ms()).is_err() {
            return false;
        }
        match transfers.acknowledge_received(transfer_socket, transfer_id.clone(), monotonic_ms()) {
            Ok(value) => value,
            Err(_) => return false,
        }
    };
    let validated = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        transfers
            .validate_completed(completed, None)
            .map_err(|_| ())
    };
    let completed = match validated {
        Ok(value) => value,
        Err(()) => {
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                current_lease,
                WireErrorCode::LeaseRevoked,
                "import upload authority expired",
            )
            .await;
        }
    };
    if completed.transfer_id() != &transfer_id
        || completed.request_id() != Some(&request_id)
        || completed.kind() != TransferKindDto::Import
        || completed.consumer() != TransferConsumer::ImportPreview
    {
        return send_import_error_reply(
            socket,
            state,
            &request_id,
            current_lease,
            WireErrorCode::InvalidRequest,
            "import upload does not match request",
        )
        .await;
    }
    let payload = match completed.into_import_payload(&request_id) {
        Ok(value) => value,
        Err(_) => {
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                current_lease,
                WireErrorCode::LeaseRevoked,
                "import upload authority expired",
            )
            .await;
        }
    };
    let (bytes, retention) = payload.into_parts();
    let secret = cm_core::Secret::new_with_retention(bytes, Some(Box::new(retention)));
    let command = cm_core::application::AppCommand::ImportPreview {
        format: match upload.format {
            cm_web_protocol::ImportFormatDto::ConManJson => {
                cm_core::application::ImportFormat::ConManJson
            }
        },
        filename: upload.filename,
        bytes: secret,
    };
    let key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        upload.lease_generation,
        request_id.0,
    );
    let dispatch_guard = external_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: upload.lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: None,
    });
    let mut submission = match state.bridge.try_admit_guarded(key, command, dispatch_guard) {
        Ok(value) => value,
        Err(error) => {
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                current_lease,
                admission_error_code(error),
                "import preview could not be admitted",
            )
            .await;
        }
    };
    let _delivery = submission.delivery;
    let received = tokio::time::timeout(Duration::from_secs(10), submission.response.recv()).await;
    let Ok(Some(response)) = received else {
        return false;
    };
    let (result, session_wire_id, receipt) = match response.into_completion() {
        Ok(value) => value,
        Err(crate::application_bridge::BridgeFailure::Dispatch(failure)) => {
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                authority.current_context().0,
                dispatch_failure_code(failure),
                "request authority is no longer valid",
            )
            .await;
        }
        Err(crate::application_bridge::BridgeFailure::Submit(error)) => {
            let code = match error {
                cm_core::application::SubmitError::QueueFull => WireErrorCode::RateLimited,
                cm_core::application::SubmitError::Closed => WireErrorCode::ServiceStopping,
                cm_core::application::SubmitError::RequestIdsExhausted
                | cm_core::application::SubmitError::ResourceLimit => WireErrorCode::ResourceLimit,
            };
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                authority.current_context().0,
                code,
                "import preview could not be admitted",
            )
            .await;
        }
    };
    let preview = match *result {
        Ok(cm_core::application::AppResult::ImportPreview(preview)) => preview,
        Ok(_) => {
            return send_import_error_reply(
                socket,
                state,
                &request_id,
                authority.current_context().0,
                WireErrorCode::InternalContractError,
                "request failed",
            )
            .await;
        }
        Err(error) => {
            let sent = send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                authority.current_context().0,
                None,
                Some(crate::wire_mapping::map_error(error, request_id.clone())),
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };
    let preview_id = match crate::runtime::wire_uuid_from_random() {
        Ok(value) => value,
        Err(_) => return false,
    };
    let preview_revision = preview.revision;
    preview_slot.store(
        preview_id.clone(),
        preview.preview_id,
        preview_revision,
        preview_revision,
        ImportPreviewOwner {
            auth_session_id: authority.auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation: upload.lease_generation,
        },
        Instant::now(),
    );
    let (lease_generation, control_state) = authority.current_context();
    let mapped = crate::wire_mapping::map_result(
        cm_core::application::AppResult::ImportPreview(preview),
        crate::wire_mapping::ResultContext {
            build_id: state.package.build_id().clone(),
            gateway_epoch: state.gateway_epoch.clone(),
            lease_generation,
            control_state,
            transfer_id: Some(preview_id),
            delivery: crate::wire_mapping::ResultDelivery::Reply,
            session_wire_id,
            session_aliases: Vec::new(),
            original_request_id: request_id.clone(),
        },
    );
    let result = match mapped {
        Ok(crate::wire_mapping::MappedResult::Inline(result)) => result,
        _ => {
            let sent = send_import_error_reply(
                socket,
                state,
                &request_id,
                lease_generation,
                WireErrorCode::InternalContractError,
                "request failed",
            )
            .await;
            if sent {
                receipt.written();
            }
            return sent;
        }
    };
    let sent = send_wire_reply(
        socket,
        &request_id,
        &state.gateway_epoch,
        lease_generation,
        Some(result),
        None,
    )
    .await;
    if sent {
        receipt.written();
    }
    sent
}

async fn handle_text_paste_data(
    socket: &mut WebSocket,
    state: &HttpState,
    authority: &SocketAuthority,
    authenticated_socket: &Arc<std::sync::atomic::AtomicBool>,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending_slot: &mut Option<PendingTextPaste>,
    transfer_id: CanonicalUuid,
) -> bool {
    let Some(pending) = pending_slot.take() else {
        return false;
    };
    let request_id = pending.request_id().clone();
    let current_lease = authority.current_context().0;
    if pending.transfer_id() != &transfer_id
        || pending.is_expired(Instant::now())
        || current_lease != pending.key().owner.lease_generation
        || pending.gateway_epoch() != &state.gateway_epoch
    {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            current_lease,
            None,
            Some(wire_error(
                WireErrorCode::LeaseRevoked,
                "text paste authority expired",
            )),
        )
        .await;
    }
    let session_binding = cm_web_protocol::TransferSessionBinding {
        session_id: pending.key().wire_session_id.clone(),
        generation: pending.key().generation,
    };
    let (ack, ack_bytes) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ack = match transfers.prepare_ack(transfer_socket, transfer_id.clone(), monotonic_ms())
        {
            Ok(value) => value,
            Err(_) => return false,
        };
        let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&ack));
        (ack, bytes)
    };
    if send_ws_message(socket, Message::Binary(ack_bytes))
        .await
        .is_err()
    {
        return false;
    }
    let completed = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if transfers.outbound_record_sent(ack, monotonic_ms()).is_err() {
            return false;
        }
        match transfers.acknowledge_received(transfer_socket, transfer_id.clone(), monotonic_ms()) {
            Ok(value) => value,
            Err(_) => return false,
        }
    };
    let validated = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match transfers.validate_completed(completed, Some(&session_binding)) {
            Ok(value) => value,
            Err(_) => return false,
        }
    };
    if validated.transfer_id() != &transfer_id
        || validated.request_id() != Some(&request_id)
        || validated.kind() != TransferKindDto::ClipboardText
        || validated.consumer() != pending.consumer()
    {
        return false;
    }
    let key = pending.key().clone();
    let (command, retention) = match pending {
        PendingTextPaste::ExistingRdpClipboardPaste(_) => {
            let payload = match validated.into_clipboard_text() {
                Ok(value) => value,
                Err(_) => return false,
            };
            let (text, retention) = payload.into_parts();
            if text.len() > crate::clipboard_transfer::MAX_CLIPBOARD_TEXT_BYTES
                || text.contains('\0')
            {
                return send_wire_reply(
                    socket,
                    &request_id,
                    &state.gateway_epoch,
                    current_lease,
                    None,
                    Some(wire_error(
                        WireErrorCode::InvalidRequest,
                        "clipboard text is invalid",
                    )),
                )
                .await;
            }
            (
                AppCommand::ClipboardPasteText {
                    session_id: key.core_session_id,
                    session_generation: key.generation,
                    text,
                },
                retention,
            )
        }
        PendingTextPaste::Terminal(terminal) => {
            let payload = match validated.into_terminal_paste() {
                Ok(value) => value,
                Err(_) => return false,
            };
            let (bytes, retention) = payload.into_parts();
            let session = ResolvedSession {
                core_id: key.core_session_id,
                generation: key.generation,
                owner: key.owner,
                accepts_input: true,
                rdp_resize_ready: false,
                kind: terminal.kind,
            };
            let input = match crate::wire_mapping::map_terminal_paste_input(
                cm_web_protocol::SessionInputDto::Paste {
                    transfer_id: terminal.transfer_id,
                },
                session,
                bytes,
            ) {
                Ok(value) => value,
                Err(_) => return false,
            };
            (
                AppCommand::SessionInput {
                    session_id: key.core_session_id,
                    session_generation: key.generation,
                    input,
                },
                retention,
            )
        }
    };
    let (lease_generation, _control_state) = authority.current_context();
    if !retention.is_authority_valid() || lease_generation != key.owner.lease_generation {
        return send_wire_reply(
            socket,
            &request_id,
            &state.gateway_epoch,
            lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::LeaseRevoked,
                "text paste authority changed",
            )),
        )
        .await;
    }
    let owner = key.owner;
    let check = SessionDispatchCheck {
        wire_session_id: key.wire_session_id.clone(),
        generation: key.generation,
        owner,
        core_session_id: key.core_session_id,
        require_input: true,
        challenge: None,
    };
    let guard = external_dispatch_guard(ExternalDispatchContext {
        auth: state.auth.clone(),
        lease: Arc::clone(&state.lease),
        sessions: state.bridge.session_registry(),
        auth_session_id: authority.auth_session_id,
        socket_instance: authority.socket_instance,
        expected_generation: authority.lease_generation,
        socket_live: Arc::clone(authenticated_socket),
        owner_required: true,
        session_check: Some(check),
    });
    let key = RequestOwnerKey::wire(
        state.bridge_epoch,
        authority.socket_instance,
        authority.auth_session_id,
        lease_generation,
        request_id.0,
    );
    let admitted = state.bridge.try_admit_guarded(key, command, guard);
    drop(retention);
    match admitted {
        Ok(submission) => {
            send_mutation_submission(socket, state, authority, request_id, submission).await
        }
        Err(error) => {
            send_wire_reply(
                socket,
                &request_id,
                &state.gateway_epoch,
                lease_generation,
                None,
                Some(wire_error(
                    admission_error_code(error),
                    "clipboard paste could not be admitted",
                )),
            )
            .await
        }
    }
}

fn command_has_session(command: &cm_web_protocol::CommandDto) -> bool {
    matches!(
        command,
        cm_web_protocol::CommandDto::CloseSession {}
            | cm_web_protocol::CommandDto::DetachSession {}
            | cm_web_protocol::CommandDto::AttachSession {}
            | cm_web_protocol::CommandDto::SessionInput { .. }
            | cm_web_protocol::CommandDto::ResizeSession { .. }
            | cm_web_protocol::CommandDto::ResizeRdpSession { .. }
            | cm_web_protocol::CommandDto::SetViewport { .. }
            | cm_web_protocol::CommandDto::ResyncRdpFrame { .. }
            | cm_web_protocol::CommandDto::ClipboardPasteText { .. }
            | cm_web_protocol::CommandDto::RespondChallenge { .. }
    ) || is_terminal_search_command(command)
}

fn is_terminal_search_command(command: &cm_web_protocol::CommandDto) -> bool {
    matches!(
        command,
        cm_web_protocol::CommandDto::StartTerminalSearch { .. }
            | cm_web_protocol::CommandDto::ContinueTerminalSearch { .. }
            | cm_web_protocol::CommandDto::CancelTerminalSearch { .. }
    )
}

fn terminal_search_allowed(session: &ResolvedSession) -> bool {
    matches!(
        session.kind,
        cm_core::ConnectionKind::Ssh
            | cm_core::ConnectionKind::Telnet
            | cm_core::ConnectionKind::LocalTerminal
    )
}

fn mapping_error(error: crate::wire_mapping::MappingError, request_id: CanonicalUuid) -> ErrorDto {
    match error {
        crate::wire_mapping::MappingError::Application(error) => {
            crate::wire_mapping::map_error(error, request_id)
        }
        crate::wire_mapping::MappingError::Protocol(error) => {
            let code = match error {
                cm_web_protocol::ProtocolError::StaleEpoch => {
                    cm_web_protocol::WireErrorCode::StaleEpoch
                }
                cm_web_protocol::ProtocolError::LeaseRevoked => {
                    cm_web_protocol::WireErrorCode::LeaseRevoked
                }
                cm_web_protocol::ProtocolError::UnsupportedSchema => {
                    cm_web_protocol::WireErrorCode::UnsupportedSchema
                }
                cm_web_protocol::ProtocolError::BuildMismatch => {
                    cm_web_protocol::WireErrorCode::BuildMismatch
                }
                cm_web_protocol::ProtocolError::ResourceLimit => {
                    cm_web_protocol::WireErrorCode::ResourceLimit
                }
                _ => cm_web_protocol::WireErrorCode::InvalidRequest,
            };
            wire_error(code, "request rejected")
        }
        crate::wire_mapping::MappingError::InternalContract => wire_error(
            cm_web_protocol::WireErrorCode::InternalError,
            "request failed",
        ),
    }
}

fn wire_error(code: cm_web_protocol::WireErrorCode, message: &'static str) -> ErrorDto {
    ErrorDto {
        code,
        message: message.to_owned(),
        retry: code.retry_hint(),
        details: RequiredNullable(None),
    }
}

fn external_dispatch_guard(context: ExternalDispatchContext) -> DispatchGuard {
    DispatchGuard::new(move || validate_external_dispatch(&context))
}

fn external_quick_connect_dispatch_guard(context: ExternalDispatchContext) -> DispatchGuard {
    let auth = context.auth.clone();
    let auth_session_id = context.auth_session_id;
    DispatchGuard::with_quick_connect_registration(
        move || validate_external_dispatch(&context),
        move |handle| {
            auth.register_quick_connect_gate(auth_session_id, handle)
                .map(|registration| {
                    Box::new(registration)
                        as crate::application_bridge::QuickConnectGateRegistration
                })
                .map_err(|error| match error {
                    crate::auth::AuthError::Capacity => DispatchFailure::Capacity,
                    _ => DispatchFailure::Unauthorized,
                })
        },
    )
}

fn validate_external_dispatch(context: &ExternalDispatchContext) -> Result<(), DispatchFailure> {
    if !context.auth.is_session_active(context.auth_session_id)
        || !context.socket_live.load(Ordering::Acquire)
    {
        return Err(DispatchFailure::Unauthorized);
    }
    if context.owner_required {
        context.lease.validate_dispatch(
            context.auth_session_id,
            context.socket_instance,
            context.expected_generation,
        )?;
    }
    if let Some(session_check) = &context.session_check {
        let registry = context
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let resolved = registry
            .resolve(
                &session_check.wire_session_id,
                session_check.generation,
                session_check.owner,
                session_check.require_input,
            )
            .map_err(|_| DispatchFailure::StaleSession)?;
        if resolved.core_id != session_check.core_session_id {
            return Err(DispatchFailure::StaleSession);
        }
        if let Some((wire_challenge_id, expected_challenge_id)) = &session_check.challenge
            && registry
                .resolve_challenge(
                    resolved.core_id,
                    resolved.generation,
                    resolved.owner,
                    wire_challenge_id,
                )
                .ok()
                != Some(*expected_challenge_id)
        {
            return Err(DispatchFailure::StaleSession);
        }
    }
    Ok(())
}

async fn send_wire_reply(
    socket: &mut WebSocket,
    request_id: &CanonicalUuid,
    epoch: &CanonicalUuid,
    lease_generation: u64,
    result: Option<ResultDto>,
    error: Option<ErrorDto>,
) -> bool {
    let reply = ReplyEnvelope {
        request_id: request_id.clone(),
        gateway_epoch: epoch.clone(),
        lease_generation: cm_web_protocol::DecimalU64(lease_generation),
        result: RequiredNullable(result),
        error: RequiredNullable(error),
    };
    if reply.validate().is_err() {
        return false;
    }
    let Some(text) = encode_json_bounded(&reply, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_ok()
}

fn queue_workspace_transfer(
    state: &HttpState,
    socket: cm_web_protocol::TransferSocketId,
    transfer_id: CanonicalUuid,
    lease_generation: u64,
    request_id: Option<CanonicalUuid>,
    payload: Vec<u8>,
) -> Option<QueuedWorkspaceTransfer> {
    queue_owned_transfer(
        state,
        socket,
        outbound_transfer_permit(
            transfer_id,
            lease_generation,
            request_id,
            TransferKindDto::WorkspaceSnapshot,
            TransferConsumer::WorkspaceSnapshot,
        ),
        payload,
    )
}

fn queue_export_transfer(
    state: &HttpState,
    socket: cm_web_protocol::TransferSocketId,
    transfer_id: CanonicalUuid,
    lease_generation: u64,
    request_id: Option<CanonicalUuid>,
    payload: Vec<u8>,
) -> Option<QueuedWorkspaceTransfer> {
    queue_owned_transfer(
        state,
        socket,
        outbound_transfer_permit(
            transfer_id,
            lease_generation,
            request_id,
            TransferKindDto::Export,
            TransferConsumer::Export,
        ),
        payload,
    )
}

fn queue_owned_transfer(
    state: &HttpState,
    socket: cm_web_protocol::TransferSocketId,
    permit: TransferPermit,
    payload: Vec<u8>,
) -> Option<QueuedWorkspaceTransfer> {
    let chunk_count = payload.len().div_ceil(MAX_BINARY_PAYLOAD_BYTES).max(1);
    let expires_at = Instant::now() + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS);
    state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .queue_outbound_owned(
            socket,
            permit,
            TransferPayload::new(payload),
            monotonic_ms(),
        )
        .is_ok()
        .then_some(QueuedWorkspaceTransfer {
            chunk_count,
            expires_at,
        })
}

fn outbound_transfer_permit(
    transfer_id: CanonicalUuid,
    lease_generation: u64,
    request_id: Option<CanonicalUuid>,
    kind: TransferKindDto,
    consumer: TransferConsumer,
) -> TransferPermit {
    TransferPermit {
        transfer_id,
        kind,
        direction: TransferDirection::GatewayToBrowser,
        consumer,
        request_id,
        lease_generation,
        session: None,
    }
}

fn workspace_transfer_capacity_available(pending: usize) -> bool {
    pending < cm_web_protocol::MAX_CONNECTION_PERMITS
}

async fn send_workspace_reply_then_schedule(
    reply: impl std::future::Future<Output = bool>,
    transfer_id: CanonicalUuid,
    queued: QueuedWorkspaceTransfer,
    pending: &mut HashMap<CanonicalUuid, PendingWorkspaceTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if !reply.await {
        return false;
    }
    debug_assert!(workspace_transfer_capacity_available(pending.len()));
    pending.insert(
        transfer_id.clone(),
        PendingWorkspaceTransfer {
            remaining_chunks: queued.chunk_count,
            expires_at: queued.expires_at,
        },
    );
    send_order.push_back(transfer_id);
    true
}

async fn send_bootstrap_workspace_transfer(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    transfer_id: CanonicalUuid,
    queued: QueuedWorkspaceTransfer,
) -> bool {
    for _ in 0..queued.chunk_count {
        if Instant::now() >= queued.expires_at {
            let _ = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .expire_socket(transfer_socket, monotonic_ms());
            return false;
        }
        let (record, bytes) = {
            let mut transfers = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let record = match transfers.prepare_outbound_record(
                transfer_socket,
                transfer_id.clone(),
                monotonic_ms(),
            ) {
                Ok(value) => value,
                Err(_) => return false,
            };
            let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&record));
            (record, bytes)
        };
        if send_ws_message_before(socket, Message::Binary(bytes), queued.expires_at)
            .await
            .is_err()
        {
            let _ = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .outbound_record_failed(record, monotonic_ms());
            return false;
        }
        if state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_sent(record, monotonic_ms())
            .is_err()
        {
            return false;
        }
    }
    let acknowledged = tokio::time::timeout_at(queued.expires_at, async {
        loop {
            match socket.recv().await {
                Some(Ok(Message::Binary(bytes))) => {
                    let mut bytes = bytes.to_vec();
                    let progress = state
                        .transfers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .receive_binary(
                            transfer_socket,
                            TransferDirection::BrowserToGateway,
                            &mut bytes,
                            monotonic_ms(),
                        );
                    if progress == Ok(TransferProgress::Acknowledged) {
                        break true;
                    }
                    break false;
                }
                Some(Ok(Message::Ping(bytes))) => {
                    if send_ws_message_before(socket, Message::Pong(bytes), queued.expires_at)
                        .await
                        .is_err()
                    {
                        break false;
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break false,
                Some(Ok(Message::Text(_))) => break false,
            }
        }
    })
    .await;
    if acknowledged.is_err() {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .expire_socket(transfer_socket, monotonic_ms());
        return false;
    }
    matches!(acknowledged, Ok(true))
}

async fn service_workspace_tick(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, PendingWorkspaceTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    let prepared = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match prepare_next_queued_record(
            &mut transfers,
            transfer_socket,
            send_order,
            monotonic_ms(),
            |id| {
                pending
                    .get(id)
                    .is_some_and(|transfer| transfer.remaining_chunks > 0)
            },
        ) {
            Ok(Some(value)) => value,
            Ok(None) => return true,
            Err(_) => return false,
        }
    };
    let (transfer_id, record) = prepared;
    let Some(deadline) = pending
        .get(&transfer_id)
        .map(|transfer| transfer.expires_at)
    else {
        return false;
    };
    if Instant::now() >= deadline {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .expire_socket(transfer_socket, monotonic_ms());
        return false;
    }
    let bytes = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Bytes::copy_from_slice(transfers.outbound_record_bytes(&record))
    };
    if send_ws_message_before(socket, Message::Binary(bytes), deadline)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        return false;
    }
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, monotonic_ms())
        .is_err()
    {
        return false;
    }
    workspace_record_sent(&transfer_id, pending, send_order)
}

fn workspace_record_sent(
    transfer_id: &CanonicalUuid,
    pending: &mut HashMap<CanonicalUuid, PendingWorkspaceTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    let Some(transfer) = pending.get_mut(transfer_id) else {
        return false;
    };
    let Some(remaining_chunks) = transfer.remaining_chunks.checked_sub(1) else {
        return false;
    };
    transfer.remaining_chunks = remaining_chunks;
    if transfer.remaining_chunks > 0 {
        send_order.push_back(transfer_id.clone());
    }
    true
}

fn settle_workspace_transfer(
    transfer_id: &CanonicalUuid,
    pending: &mut HashMap<CanonicalUuid, PendingWorkspaceTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if pending.remove(transfer_id).is_none() {
        return false;
    }
    send_order.retain(|queued| queued != transfer_id);
    true
}

struct TerminalTickUploadState<'a> {
    secret_uploads: &'a mut HashMap<CanonicalUuid, crate::secret_upload::PendingSecretUpload>,
    quick_connect_uploads:
        &'a mut HashMap<CanonicalUuid, crate::secret_upload::PendingQuickConnectUpload>,
    text_paste: &'a mut Option<PendingTextPaste>,
    clipboard_offers: &'a mut crate::clipboard_transfer::ClipboardOffers,
}

// Keep the socket, exact owner, transfer bookkeeping, uploads, and per-socket
// failure latch explicit at the terminal scheduler boundary.
#[allow(clippy::too_many_arguments)]
async fn service_terminal_tick(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: Option<SessionOwner>,
    pending: &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
    rdp_pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    rdp_send_order: &mut VecDeque<CanonicalUuid>,
    upload_state: TerminalTickUploadState<'_>,
    failure_reported: &mut bool,
) -> bool {
    let TerminalTickUploadState {
        secret_uploads,
        quick_connect_uploads,
        text_paste,
        clipboard_offers,
    } = upload_state;
    if text_paste
        .as_ref()
        .is_some_and(|paste| paste.is_expired(Instant::now()))
        && let Some(paste) = text_paste.take()
        && !send_wire_reply(
            socket,
            paste.request_id(),
            &state.gateway_epoch,
            paste.key().owner.lease_generation,
            None,
            Some(wire_error(
                WireErrorCode::ResourceLimit,
                "text paste expired",
            )),
        )
        .await
    {
        return false;
    }
    let expired_secret_ids: Vec<_> = secret_uploads
        .iter()
        .filter_map(|(id, upload)| upload.is_expired(Instant::now()).then_some(id.clone()))
        .collect();
    if !expired_secret_ids.is_empty() {
        for id in expired_secret_ids {
            if let Some(upload) = secret_uploads.remove(&id)
                && !send_wire_reply(
                    socket,
                    &upload.envelope.request_id,
                    &state.gateway_epoch,
                    upload.lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "secret upload expired",
                    )),
                )
                .await
            {
                return false;
            }
        }
        close_transfer_socket(state, transfer_socket);
        return false;
    }
    let expired_quick_connect_ids: Vec<_> = quick_connect_uploads
        .iter()
        .filter_map(|(id, upload)| upload.is_expired(Instant::now()).then_some(id.clone()))
        .collect();
    if !expired_quick_connect_ids.is_empty() {
        for id in expired_quick_connect_ids {
            if let Some(upload) = quick_connect_uploads.remove(&id) {
                let _ = state
                    .bridge
                    .cancel_reserved_quick_connect(upload.owner_key, upload.reservation_id)
                    .await;
                if !send_wire_reply(
                    socket,
                    &upload.envelope.request_id,
                    &state.gateway_epoch,
                    upload.lease_generation,
                    None,
                    Some(wire_error(
                        WireErrorCode::ResourceLimit,
                        "Quick Connect password upload expired",
                    )),
                )
                .await
                {
                    return false;
                }
            }
        }
        close_transfer_socket(state, transfer_socket);
        return false;
    }
    let now_ms = monotonic_ms();
    let Ok(recoveries) = expire_socket_transfers_at(
        state,
        transfer_socket,
        owner,
        (pending, send_order),
        (rdp_pending, rdp_send_order),
        clipboard_offers,
        now_ms,
    ) else {
        return false;
    };
    // Clipboard source receipts and WIRE permits share the same monotonic
    // creation timestamp and TTL. Expire the registry first above so its
    // exact permit is settled before releasing the matching source receipt.
    if clipboard_offers.expire(now_ms).iter().any(Option::is_some) {
        // Every armed source offer has an exact matching WIRE permit and
        // expires in the same pass. A source-only expiry means that invariant
        // was broken, so tear down this socket instead of losing its ACK map.
        return false;
    }
    for (expired_owner, recovery) in recoveries {
        if owner != Some(expired_owner) {
            return false;
        }
        match recovery {
            crate::streaming::terminal::TerminalRecoveryAction::ResyncSurface {
                session_id,
                generation,
            } => {
                if !request_terminal_session_refresh(state, expired_owner, session_id, generation) {
                    report_gateway_socket_failure(
                        failure_reported,
                        GatewaySocketFailureStage::TerminalRefreshCapacity,
                    );
                    return false;
                }
            }
            crate::streaming::terminal::TerminalRecoveryAction::CancelSession {
                session_id,
                generation,
            } => {
                if !request_terminal_session_cancel(state, expired_owner, session_id, generation) {
                    report_gateway_socket_failure(
                        failure_reported,
                        GatewaySocketFailureStage::TerminalRefreshCapacity,
                    );
                    return false;
                }
            }
            crate::streaming::terminal::TerminalRecoveryAction::CancelTransfer { .. } => {
                return false;
            }
        }
    }
    if let Some(owner) = owner {
        let actions = {
            let mut terminal = state
                .terminal_stream
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut actions = terminal.timeouts_for_owner(owner, std::time::Instant::now());
            actions.extend(terminal.pending_cancellations_for_owner(owner));
            actions
        };
        for action in actions {
            match action {
                crate::streaming::terminal::TerminalRecoveryAction::CancelTransfer {
                    key,
                    transfer_id,
                } => {
                    let needs_send = pending
                        .get(&transfer_id)
                        .is_some_and(|transfer| transfer.key == key);
                    if needs_send
                        && !send_terminal_cancel(
                            socket,
                            state,
                            transfer_socket,
                            pending,
                            send_order,
                            &key,
                            &transfer_id,
                            failure_reported,
                        )
                        .await
                    {
                        return false;
                    }
                }
                crate::streaming::terminal::TerminalRecoveryAction::ResyncSurface {
                    session_id,
                    generation,
                } => {
                    if !request_terminal_session_refresh(state, owner, session_id, generation) {
                        report_gateway_socket_failure(
                            failure_reported,
                            GatewaySocketFailureStage::TerminalRefreshCapacity,
                        );
                        return false;
                    }
                }
                crate::streaming::terminal::TerminalRecoveryAction::CancelSession {
                    session_id,
                    generation,
                } => {
                    if !request_terminal_session_cancel(state, owner, session_id, generation) {
                        report_gateway_socket_failure(
                            failure_reported,
                            GatewaySocketFailureStage::TerminalRefreshCapacity,
                        );
                        return false;
                    }
                }
            }
        }
    }
    if let Some(owner) = owner
        && !send_terminal_announcement(socket, state, transfer_socket, owner, pending, send_order)
            .await
    {
        return false;
    }
    for _ in 0..STREAM_CHUNK_CREDIT_PER_TICK {
        if !pending
            .values()
            .any(|transfer| transfer.remaining_chunks > 0)
        {
            break;
        }
        if !send_one_terminal_record(
            socket,
            state,
            transfer_socket,
            pending,
            send_order,
            failure_reported,
        )
        .await
        {
            return false;
        }
    }
    true
}

async fn service_clipboard_tick(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: Option<SessionOwner>,
    offers: &mut crate::clipboard_transfer::ClipboardOffers,
) -> bool {
    let Some((key, transfer_id, expires_at_ms)) = offers.next_transfer() else {
        return true;
    };
    if owner != Some(key.owner) {
        return false;
    }
    let (record, bytes, _credit) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = match transfers.prepare_outbound_record(
            transfer_socket,
            transfer_id.clone(),
            monotonic_ms(),
        ) {
            Ok(record) => record,
            Err(TransferError::OutboundBusy) => return true,
            Err(_) => return false,
        };
        let source = transfers.outbound_record_bytes(&record);
        let mut reservation = match state.stream_staging_budget.try_reserve(source.len()) {
            Ok(value) => value,
            Err(_) => {
                let _ = transfers.outbound_record_failed(record, monotonic_ms());
                return false;
            }
        };
        let mut owned = Vec::new();
        if owned.try_reserve_exact(source.len()).is_err() {
            let _ = transfers.outbound_record_failed(record, monotonic_ms());
            return false;
        }
        owned.extend_from_slice(source);
        if reservation.reconcile(owned.capacity()).is_err() {
            let _ = transfers.outbound_record_failed(record, monotonic_ms());
            return false;
        }
        (record, Bytes::from(owned), reservation.commit())
    };
    let expires_at =
        Instant::now() + Duration::from_millis(expires_at_ms.saturating_sub(monotonic_ms()));
    if send_ws_message_before(socket, Message::Binary(bytes), expires_at)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        return false;
    }
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, monotonic_ms())
        .is_err()
    {
        return false;
    }
    offers.record_chunk_sent(&transfer_id).is_ok()
}

async fn queue_clipboard_offer(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: SessionOwner,
    delivery: cm_core::application::NotificationDelivery,
    offers: &mut crate::clipboard_transfer::ClipboardOffers,
) -> Option<cm_web_protocol::NotificationDto> {
    let (core_session_id, generation, revision) = match delivery.notification() {
        cm_core::application::AppNotification::RemoteClipboardOfferedText {
            session_id,
            session_generation,
            revision,
            ..
        } => (*session_id, *session_generation, *revision),
        _ => return None,
    };
    let binding = {
        let sessions = state.bridge.session_registry();
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .owner_for_core(core_session_id, generation)
            .zip(sessions.wire_for_core(core_session_id, generation))
    }?;
    if binding.0 != owner {
        return None;
    }
    let key = crate::clipboard_transfer::ClipboardSessionKey {
        owner,
        wire_session_id: binding.1.clone(),
        core_session_id,
        generation,
    };
    let transfer_id = crate::runtime::wire_uuid_from_random().ok()?;
    let replaced = offers
        .offer(key.clone(), transfer_id.clone(), delivery)
        .ok()?;
    if let Some(old) = replaced.filter(|old| offers.needs_cancel(old)) {
        let (record, bytes) = {
            let mut transfers = state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let record = transfers
                .prepare_cancel(
                    transfer_socket,
                    old.clone(),
                    TransferDirection::GatewayToBrowser,
                )
                .ok()?;
            let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&record));
            (record, bytes)
        };
        if send_ws_message(socket, Message::Binary(bytes))
            .await
            .is_err()
            || state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .outbound_record_sent(record, monotonic_ms())
                .is_err()
        {
            return None;
        }
    }
    let payload = offers.payload(&key, &transfer_id).ok()?;
    let chunks = payload
        .as_bytes()
        .len()
        .div_ceil(TransferKindDto::ClipboardText.max_chunk_bytes())
        .max(1);
    let permit = TransferPermit {
        transfer_id: transfer_id.clone(),
        kind: TransferKindDto::ClipboardText,
        direction: TransferDirection::GatewayToBrowser,
        consumer: TransferConsumer::RemoteClipboardOffer,
        request_id: None,
        lease_generation: owner.lease_generation,
        session: Some(TransferSessionBinding {
            session_id: key.wire_session_id.clone(),
            generation,
        }),
    };
    // Start both absolute deadlines from the exact sample used to register the
    // permit. This follows any awaited replacement CANCEL write above.
    let now_ms = monotonic_ms();
    offers
        .arm_permit_deadline(&key, &transfer_id, now_ms)
        .ok()?;
    state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .queue_outbound_owned(transfer_socket, permit, payload, now_ms)
        .ok()?;
    offers.mark_queued(&key, &transfer_id, chunks).ok()?;
    Some(
        cm_web_protocol::NotificationDto::RemoteClipboardOfferedText {
            session_id: key.wire_session_id,
            session_generation: cm_web_protocol::DecimalU64(generation),
            revision: cm_web_protocol::DecimalU64(revision),
            transfer_id,
        },
    )
}

fn apply_stream_timeout_notification(
    notification: &crate::application_bridge::QueuedNotification,
    expected_owner: SessionOwner,
    lease: &GatewayLease,
    clipboard_offers: &mut crate::clipboard_transfer::ClipboardOffers,
    transfers: &Arc<Mutex<TransferRegistry>>,
    transfer_socket: cm_web_protocol::TransferSocketId,
) -> Option<NotificationDto> {
    let timeout = notification.stream_timeout.as_ref()?;
    if timeout.owner != expected_owner
        || notification.lease_generation != expected_owner.lease_generation
        || lease
            .validate_dispatch(
                AuthSessionId::from_uuid(expected_owner.auth_session_id),
                expected_owner.socket_instance,
                expected_owner.lease_generation,
            )
            .is_err()
        || !matches!(
            &notification.identity,
            crate::application_bridge::NotificationIdentity::Session { session_id }
                if session_id == &timeout.wire_session_id
        )
    {
        return None;
    }
    let _ = clipboard_offers.clear_session(timeout.core_session_id, timeout.generation);
    transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .update_session_generation(
            transfer_socket,
            &timeout.wire_session_id,
            None,
            monotonic_ms(),
        )
        .ok()?;
    Some(NotificationDto::SessionFailed {
        session_id: timeout.wire_session_id.clone(),
        session_generation: DecimalU64(timeout.generation),
        reason: cm_web_protocol::SessionFailureKindDto::Timeout,
    })
}

async fn service_rdp_tick(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: Option<SessionOwner>,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if let Some(owner) = owner {
        let diagnostic = state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .diagnostic_summary_if_due(std::time::Instant::now());
        if let Some(summary) = diagnostic {
            summary.emit(false);
        }
        let actions = state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .timeout_for_owner(owner, std::time::Instant::now());
        let Ok(actions) = actions else {
            return false;
        };
        for action in actions {
            match action {
                crate::application_bridge::RdpRecoveryAction::CancelTransfer {
                    key,
                    transfer_id,
                } => {
                    if !send_rdp_cancel(
                        socket,
                        state,
                        transfer_socket,
                        pending,
                        send_order,
                        &key,
                        &transfer_id,
                        false,
                    )
                    .await
                    {
                        return false;
                    }
                }
                crate::application_bridge::RdpRecoveryAction::CancelSession {
                    key,
                    session_id,
                    generation,
                } => {
                    if let Some(transfer_id) = pending
                        .iter()
                        .find_map(|(id, transfer)| (transfer.key == key).then(|| id.clone()))
                        && !send_rdp_cancel(
                            socket,
                            state,
                            transfer_socket,
                            pending,
                            send_order,
                            &key,
                            &transfer_id,
                            false,
                        )
                        .await
                    {
                        return false;
                    }
                    if !state.bridge.notify_stream_timeout(
                        owner,
                        session_id,
                        generation,
                        key.wire_session_id.clone(),
                    ) {
                        // A full or stale writer cannot silently lose the
                        // browser-visible timeout outcome.
                        return false;
                    }
                    if !request_terminal_session_cancel(state, owner, session_id, generation) {
                        return false;
                    }
                }
            }
        }
        if !send_rdp_announcement(socket, state, transfer_socket, owner, pending, send_order).await
        {
            return false;
        }
    }
    for _ in 0..STREAM_CHUNK_CREDIT_PER_TICK {
        if !pending
            .values()
            .any(|transfer| transfer.remaining_chunks > 0)
        {
            break;
        }
        if !send_one_rdp_record(socket, state, transfer_socket, pending, send_order).await {
            return false;
        }
    }
    true
}

// Keep the socket identity, transfer state/order, exact session key, and
// settlement decision explicit so a cancel cannot be detached from its owner.
#[allow(clippy::too_many_arguments)]
async fn send_rdp_cancel(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
    key: &TerminalSessionKey,
    transfer_id: &CanonicalUuid,
    settle_candidate: bool,
) -> bool {
    if !pending
        .get(transfer_id)
        .is_some_and(|transfer| transfer.key == *key)
    {
        return false;
    }
    let (record, bytes, _copy_credit) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = match transfers.prepare_cancel(
            transfer_socket,
            transfer_id.clone(),
            TransferDirection::GatewayToBrowser,
        ) {
            Ok(record) => record,
            Err(_) => return false,
        };
        let rdp_stream = state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (bytes, copy_credit) =
            match copy_rdp_record_for_send(&rdp_stream, transfers.outbound_record_bytes(&record)) {
                Ok(value) => value,
                Err(()) => {
                    let _ = transfers.outbound_record_failed(record, monotonic_ms());
                    return false;
                }
            };
        (record, bytes, copy_credit)
    };
    let deadline = Instant::now() + WS_MESSAGE_WRITE_DEADLINE;
    if send_ws_message_before(socket, Message::Binary(bytes), deadline)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        return false;
    }
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, monotonic_ms())
        .is_err()
    {
        return false;
    }
    if settle_candidate
        && state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transfer_cancelled(key, transfer_id)
            .is_err()
    {
        return false;
    }
    pending.remove(transfer_id);
    send_order.retain(|queued| queued != transfer_id);
    true
}

async fn close_session_rdp_transfers(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    wire_session_id: &CanonicalUuid,
    generation: u64,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    let matches_closing_session = |transfer: &PendingRdpTransfer| {
        transfer.key.wire_session_id == *wire_session_id
            && transfer.key.session_generation == generation
    };
    let partial: Vec<_> = pending
        .iter()
        .filter(|(_, transfer)| matches_closing_session(transfer) && transfer.remaining_chunks > 0)
        .map(|(id, transfer)| (id.clone(), transfer.key.clone()))
        .collect();
    for (transfer_id, key) in partial {
        if !send_rdp_cancel(
            socket,
            state,
            transfer_socket,
            pending,
            send_order,
            &key,
            &transfer_id,
            false,
        )
        .await
        {
            return false;
        }
    }
    let expected_retiring: Vec<_> = pending
        .iter()
        .filter(|(_, transfer)| matches_closing_session(transfer) && transfer.remaining_chunks == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let retired = state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .close_session_generation(transfer_socket, wire_session_id, generation, monotonic_ms());
    let Ok(retired) = retired else {
        return false;
    };
    if retired.len() != expected_retiring.len()
        || expected_retiring
            .iter()
            .any(|expected| !retired.contains(expected))
    {
        return false;
    }
    for transfer_id in retired {
        let Some(transfer) = pending.get_mut(&transfer_id) else {
            return false;
        };
        if !matches_closing_session(transfer) || transfer.remaining_chunks != 0 {
            return false;
        }
        transfer.retiring = true;
    }
    true
}

async fn send_rdp_announcement(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: SessionOwner,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if !pending.is_empty() {
        return true;
    }
    let transfer_id = match crate::runtime::wire_uuid_from_random() {
        Ok(id) => id,
        Err(_) => return false,
    };
    let announcement = state
        .rdp_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .prepare_next(owner, transfer_id, std::time::Instant::now());
    let announcement = match announcement {
        Ok(Some(value)) => value,
        Ok(None) => return true,
        Err(_) => return false,
    };
    if !owner_matches_key(owner, &announcement.key) {
        return false;
    }
    let metadata = announcement.metadata;
    let envelope = NotificationEnvelope {
        gateway_epoch: state.gateway_epoch.clone(),
        lease_generation: DecimalU64(announcement.key.lease_generation),
        notification: NotificationDto::RdpFrame {
            session_id: announcement.key.wire_session_id.clone(),
            session_generation: DecimalU64(announcement.key.session_generation),
            frame_epoch: DecimalU64(metadata.epoch),
            frame_sequence: DecimalU64(metadata.sequence),
            base_sequence: RequiredNullable(metadata.base_sequence.map(DecimalU64)),
            transfer_id: announcement.transfer_id.clone(),
        },
    };
    let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    let chunk_count = announcement
        .payload
        .as_bytes()
        .len()
        .div_ceil(TransferKindDto::RdpFrame.max_chunk_bytes())
        .max(1);
    let permit = TransferPermit {
        transfer_id: announcement.transfer_id.clone(),
        kind: TransferKindDto::RdpFrame,
        direction: TransferDirection::GatewayToBrowser,
        consumer: TransferConsumer::RdpSurface,
        request_id: None,
        lease_generation: announcement.key.lease_generation,
        session: Some(TransferSessionBinding {
            session_id: announcement.key.wire_session_id.clone(),
            generation: announcement.key.session_generation,
        }),
    };
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .queue_outbound_owned(
            transfer_socket,
            permit,
            announcement.payload,
            monotonic_ms(),
        )
        .is_err()
    {
        return false;
    }
    if send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        return false;
    }
    let announced_at = Instant::now();
    pending.insert(
        announcement.transfer_id.clone(),
        PendingRdpTransfer {
            key: announcement.key,
            metadata,
            remaining_chunks: chunk_count,
            retiring: false,
            expires_at: announced_at + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS),
            assembly_deadline: announced_at + Duration::from_secs(5),
        },
    );
    send_order.push_back(announcement.transfer_id);
    true
}

async fn send_one_rdp_record(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    let prepared = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match prepare_next_queued_record(
            &mut transfers,
            transfer_socket,
            send_order,
            monotonic_ms(),
            |id| {
                pending
                    .get(id)
                    .is_some_and(|transfer| transfer.remaining_chunks > 0)
            },
        ) {
            Ok(Some(value)) => value,
            Ok(None) => return true,
            Err(_) => return false,
        }
    };
    let (transfer_id, record) = prepared;
    let Some(deadline) = pending
        .get(&transfer_id)
        .map(|transfer| transfer.expires_at.min(transfer.assembly_deadline))
    else {
        return false;
    };
    let (record, bytes, _copy_credit) = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rdp_stream = state
            .rdp_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes =
            match copy_rdp_record_for_send(&rdp_stream, transfers.outbound_record_bytes(&record)) {
                Ok(value) => value,
                Err(()) => {
                    let _ = transfers.outbound_record_failed(record, monotonic_ms());
                    return false;
                }
            };
        (record, bytes.0, bytes.1)
    };
    if send_ws_message_before(socket, Message::Binary(bytes), deadline)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        return false;
    }
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, monotonic_ms())
        .is_err()
    {
        return false;
    }
    let Some(transfer) = pending.get_mut(&transfer_id) else {
        return false;
    };
    transfer.remaining_chunks = transfer.remaining_chunks.saturating_sub(1);
    if transfer.remaining_chunks > 0 {
        send_order.push_back(transfer_id);
        return true;
    }
    let key = transfer.key.clone();
    let metadata = transfer.metadata;
    if state
        .rdp_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .mark_transfer_sent(&key, &transfer_id, metadata, std::time::Instant::now())
        .is_err()
    {
        return false;
    }
    true
}

fn copy_rdp_record_for_send(
    rdp_stream: &RdpFrameStreamRegistry,
    source: &[u8],
) -> Result<(Bytes, cm_core::StagingCredit), ()> {
    let mut reservation = rdp_stream
        .reserve_record_copy(source.len())
        .map_err(|_| ())?;
    let mut owned = Vec::new();
    owned.try_reserve_exact(source.len()).map_err(|_| ())?;
    owned.extend_from_slice(source);
    reservation.reconcile(owned.capacity()).map_err(|_| ())?;
    Ok((Bytes::from(owned), reservation.commit()))
}

fn expire_socket_transfers_at(
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    socket_owner: Option<SessionOwner>,
    (pending, send_order): (
        &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
        &mut VecDeque<CanonicalUuid>,
    ),
    (rdp_pending, rdp_send_order): (
        &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
        &mut VecDeque<CanonicalUuid>,
    ),
    clipboard_offers: &mut crate::clipboard_transfer::ClipboardOffers,
    now_ms: u64,
) -> Result<
    Vec<(
        SessionOwner,
        crate::streaming::terminal::TerminalRecoveryAction,
    )>,
    (),
> {
    let expired = state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .expire_socket(transfer_socket, now_ms)
        .map_err(|_| ())?;
    let mut recoveries = Vec::new();
    if expired.iter().any(|event| {
        !((event.kind == TransferKindDto::TerminalSnapshot
            && event.consumer == TransferConsumer::TerminalSurface
            && event.request_id.is_none())
            || (event.kind == TransferKindDto::ClipboardText
                && event.consumer == TransferConsumer::ClipboardPaste
                && event.request_id.is_some())
            || (event.kind == TransferKindDto::ClipboardText
                && event.consumer == TransferConsumer::RemoteClipboardOffer
                && event.request_id.is_none())
            || (event.kind == TransferKindDto::RdpFrame
                && event.consumer == TransferConsumer::RdpSurface
                && event.request_id.is_none()
                && rdp_pending
                    .get(&event.transfer_id)
                    .is_some_and(|transfer| transfer.retiring)))
    }) {
        // WIRE1 has already returned a workspace transfer handle before its
        // binary payload is sent. It has no frozen follow-up failure DTO, so
        // close this exact socket and let its teardown release remaining
        // socket-owned permits; never consume another socket's expiry.
        return Err(());
    }
    if expired
        .iter()
        .filter(|event| event.kind == TransferKindDto::TerminalSnapshot)
        .any(|event| {
            pending.get(&event.transfer_id).is_none_or(|transfer| {
                let key = &transfer.key;
                let exact_owner = SessionOwner {
                    auth_session_id: key.auth_session_id,
                    socket_instance: key.socket_instance,
                    lease_generation: key.lease_generation,
                };
                socket_owner != Some(exact_owner)
            })
        })
    {
        return Err(());
    }
    for event in expired
        .iter()
        .filter(|event| event.kind == TransferKindDto::TerminalSnapshot)
    {
        let Some(transfer) = pending.get(&event.transfer_id) else {
            return Err(());
        };
        let key = transfer.key.clone();
        let owner = SessionOwner {
            auth_session_id: key.auth_session_id,
            socket_instance: key.socket_instance,
            lease_generation: key.lease_generation,
        };
        let recovery = state
            .terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transfer_expired(&key, &event.transfer_id)
            .map_err(|_| ())?;
        pending.remove(&event.transfer_id);
        send_order.retain(|queued| queued != &event.transfer_id);
        let _ = state
            .terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unregister(&key);
        if let Some(recovery) = recovery {
            recoveries.push((owner, recovery));
        }
    }
    for event in expired.iter().filter(|event| {
        event.kind == TransferKindDto::ClipboardText
            && event.consumer == TransferConsumer::RemoteClipboardOffer
            && event.request_id.is_none()
    }) {
        let key = clipboard_offers
            .key_for_transfer(&event.transfer_id)
            .ok_or(())?;
        if socket_owner != Some(key.owner) {
            return Err(());
        }
        clipboard_offers
            .expire_exact(&key, &event.transfer_id, now_ms)
            .map_err(|_| ())?;
    }
    for event in expired
        .iter()
        .filter(|event| event.kind == TransferKindDto::RdpFrame)
    {
        if settle_retiring_rdp_expiry(event, socket_owner, rdp_pending, rdp_send_order).is_err() {
            return Err(());
        }
    }
    Ok(recoveries)
}

fn settle_retiring_rdp_expiry(
    event: &cm_web_protocol::ExpiredTransfer,
    socket_owner: Option<SessionOwner>,
    pending: &mut HashMap<CanonicalUuid, PendingRdpTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> Result<(), ()> {
    if event.kind != TransferKindDto::RdpFrame
        || event.consumer != TransferConsumer::RdpSurface
        || event.request_id.is_some()
    {
        return Err(());
    }
    let Some(transfer) = pending.get(&event.transfer_id) else {
        return Err(());
    };
    if !transfer.retiring
        || transfer.remaining_chunks != 0
        || !socket_owner.is_some_and(|owner| owner_matches_key(owner, &transfer.key))
    {
        return Err(());
    }
    pending.remove(&event.transfer_id);
    send_order.retain(|queued| queued != &event.transfer_id);
    Ok(())
}

fn settle_retiring_rdp_control(
    transfer: &PendingRdpTransfer,
    transfer_id: &CanonicalUuid,
    socket_owner: Option<SessionOwner>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if !transfer.retiring
        || transfer.remaining_chunks != 0
        || !socket_owner.is_some_and(|owner| owner_matches_key(owner, &transfer.key))
    {
        return false;
    }
    send_order.retain(|queued| queued != transfer_id);
    true
}

async fn send_terminal_announcement(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    owner: SessionOwner,
    pending: &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
) -> bool {
    if pending.len() >= 8 {
        return true;
    }
    let announcement = state
        .terminal_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .next_announcement_for_owner(owner);
    let Some(announcement) = announcement else {
        return true;
    };
    if pending.contains_key(&announcement.transfer_id) {
        return false;
    }
    let envelope = NotificationEnvelope {
        gateway_epoch: state.gateway_epoch.clone(),
        lease_generation: DecimalU64(announcement.key.lease_generation),
        notification: NotificationDto::TerminalSurface {
            session_id: announcement.key.wire_session_id.clone(),
            session_generation: DecimalU64(announcement.key.session_generation),
            surface_sequence: DecimalU64(announcement.surface_sequence),
            transfer_id: announcement.transfer_id.clone(),
        },
    };
    let Some(text) = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES) else {
        return false;
    };
    if send_ws_message(socket, Message::Text(text.into()))
        .await
        .is_err()
    {
        return false;
    }
    {
        let mut stream = state
            .terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stream
            .announcement_sent(&announcement, std::time::Instant::now())
            .is_err()
        {
            return false;
        }
    }
    let payload = state
        .terminal_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take_transfer_payload(&announcement.key, &announcement.transfer_id);
    let Ok(payload) = payload else {
        return false;
    };
    let (bytes, credit) = payload.into_parts();
    let chunk_size = TransferKindDto::TerminalSnapshot.max_chunk_bytes();
    let chunk_count = bytes.len().div_ceil(chunk_size).max(1);
    let transfer_payload = TransferPayload::new_with_retention(bytes, Box::new(credit));
    let permit = TransferPermit {
        transfer_id: announcement.transfer_id.clone(),
        kind: TransferKindDto::TerminalSnapshot,
        direction: TransferDirection::GatewayToBrowser,
        consumer: TransferConsumer::TerminalSurface,
        request_id: None,
        lease_generation: announcement.key.lease_generation,
        session: Some(TransferSessionBinding {
            session_id: announcement.key.wire_session_id.clone(),
            generation: announcement.key.session_generation,
        }),
    };
    let expires_at = Instant::now() + Duration::from_millis(cm_web_protocol::PERMIT_TTL_MS);
    let queued = state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .queue_outbound_owned(transfer_socket, permit, transfer_payload, monotonic_ms());
    if queued.is_err() {
        let _ = state
            .terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transfer_rejected(&announcement.key, &announcement.transfer_id);
        return false;
    }
    pending.insert(
        announcement.transfer_id.clone(),
        PendingTerminalTransfer {
            key: announcement.key,
            remaining_chunks: chunk_count,
            expires_at,
        },
    );
    send_order.push_back(announcement.transfer_id);
    true
}

fn request_terminal_session_cancel(
    state: &HttpState,
    owner: SessionOwner,
    session_id: cm_core::application::SessionId,
    generation: u64,
) -> bool {
    let auth_session = AuthSessionId::from_uuid(owner.auth_session_id);
    if !state.auth.is_session_active(auth_session)
        || state
            .lease
            .validate_dispatch(auth_session, owner.socket_instance, owner.lease_generation)
            .is_err()
    {
        return true;
    }
    match state
        .bridge
        .request_session_cancel(owner, session_id, generation)
    {
        Ok(()) => true,
        Err(crate::application_bridge::SessionCancelRequestError::StaleBinding) => true,
        Err(crate::application_bridge::SessionCancelRequestError::Capacity) => false,
    }
}

fn request_terminal_session_refresh(
    state: &HttpState,
    owner: SessionOwner,
    session_id: cm_core::application::SessionId,
    generation: u64,
) -> bool {
    let auth_session = AuthSessionId::from_uuid(owner.auth_session_id);
    if !state.auth.is_session_active(auth_session)
        || state
            .lease
            .validate_dispatch(auth_session, owner.socket_instance, owner.lease_generation)
            .is_err()
    {
        return true;
    }
    match state
        .bridge
        .request_session_refresh(owner, session_id, generation)
    {
        Ok(()) => true,
        Err(crate::application_bridge::SessionCancelRequestError::StaleBinding) => true,
        Err(crate::application_bridge::SessionCancelRequestError::Capacity) => false,
    }
}

// Keep the socket owner, exact terminal permit, queue, and failure latch paired
// through the locally-sent CANCEL settlement.
#[allow(clippy::too_many_arguments)]
async fn send_terminal_cancel(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
    key: &TerminalSessionKey,
    transfer_id: &CanonicalUuid,
    failure_reported: &mut bool,
) -> bool {
    if !pending
        .get(transfer_id)
        .is_some_and(|transfer| transfer.key == *key)
    {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelPrepare,
        );
        return false;
    }
    let Some(expires_at) = pending.get(transfer_id).map(|transfer| transfer.expires_at) else {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelPrepare,
        );
        return false;
    };
    let record = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match transfers.prepare_cancel(
            transfer_socket,
            transfer_id.clone(),
            TransferDirection::GatewayToBrowser,
        ) {
            Ok(record) => {
                let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&record));
                (record, bytes)
            }
            Err(_) => {
                report_gateway_socket_failure(
                    failure_reported,
                    GatewaySocketFailureStage::TerminalCancelPrepare,
                );
                return false;
            }
        }
    };
    let (record, bytes) = record;
    if send_ws_message_before(socket, Message::Binary(bytes), expires_at)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelWrite,
        );
        return false;
    }
    settle_sent_terminal_cancel(
        &state.transfers,
        &state.terminal_stream,
        record,
        monotonic_ms(),
        pending,
        send_order,
        key,
        transfer_id,
        failure_reported,
    )
}

/// Commit a locally sent CANCEL across the transfer registry and its terminal
/// producer. The WebSocket path calls this only after `send().await` succeeds.
/// Keeping the post-send transition shared lets tests exercise the exact
/// settlement path without synthesizing a peer confirmation.
// These are the exact bounded owners and transfer identity required to settle
// the record and remove only its corresponding queue entry.
#[allow(clippy::too_many_arguments)]
fn settle_sent_terminal_cancel(
    transfers: &Arc<Mutex<TransferRegistry>>,
    terminal_stream: &Arc<Mutex<TerminalStreamRegistry>>,
    record: cm_web_protocol::PreparedTransferRecord,
    now_ms: u64,
    pending: &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
    key: &TerminalSessionKey,
    transfer_id: &CanonicalUuid,
    failure_reported: &mut bool,
) -> bool {
    if !pending
        .get(transfer_id)
        .is_some_and(|transfer| transfer.key == *key)
    {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelCommit,
        );
        return false;
    }
    if transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, now_ms)
        .is_err()
    {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelCommit,
        );
        return false;
    }
    // The registry has now released this exact permit; settle the producer side
    // immediately instead of waiting for a peer record for the locally sent CANCEL.
    let settled = terminal_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .transfer_cancelled(key, transfer_id);
    if settled.is_err() {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalCancelProducerSettle,
        );
        return false;
    }
    let _ = terminal_stream
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unregister(key);
    pending.remove(transfer_id);
    send_order.retain(|queued| queued != transfer_id);
    true
}

/// Pick the next queued DATA transfer the registry will allow to send. WIRE2
/// permits one active DATA transfer per socket direction, so a different
/// transfer can legitimately return `OutboundBusy` until the active transfer's
/// final chunk is written. Rotate past such entries, bounded by the queue
/// length, and let another transfer class advance its active permit.
fn prepare_next_queued_record(
    transfers: &mut TransferRegistry,
    socket: cm_web_protocol::TransferSocketId,
    send_order: &mut VecDeque<CanonicalUuid>,
    now_ms: u64,
    mut has_remaining_chunks: impl FnMut(&CanonicalUuid) -> bool,
) -> Result<Option<(CanonicalUuid, cm_web_protocol::PreparedTransferRecord)>, TransferError> {
    let candidates = send_order.len();
    for _ in 0..candidates {
        let Some(transfer_id) = send_order.pop_front() else {
            break;
        };
        if !has_remaining_chunks(&transfer_id) {
            continue;
        }
        match transfers.prepare_outbound_record(socket, transfer_id.clone(), now_ms) {
            Ok(record) => return Ok(Some((transfer_id, record))),
            Err(TransferError::OutboundBusy) => send_order.push_back(transfer_id),
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

async fn send_one_terminal_record(
    socket: &mut WebSocket,
    state: &HttpState,
    transfer_socket: cm_web_protocol::TransferSocketId,
    pending: &mut HashMap<CanonicalUuid, PendingTerminalTransfer>,
    send_order: &mut VecDeque<CanonicalUuid>,
    failure_reported: &mut bool,
) -> bool {
    let prepared = {
        let mut transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match prepare_next_queued_record(
            &mut transfers,
            transfer_socket,
            send_order,
            monotonic_ms(),
            |id| {
                pending
                    .get(id)
                    .is_some_and(|transfer| transfer.remaining_chunks > 0)
            },
        ) {
            Ok(Some(value)) => value,
            Ok(None) => return true,
            Err(_) => return false,
        }
    };
    let (transfer_id, record) = prepared;
    let Some(expires_at) = pending
        .get(&transfer_id)
        .map(|transfer| transfer.expires_at)
    else {
        return false;
    };
    let bytes = {
        let transfers = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Bytes::copy_from_slice(transfers.outbound_record_bytes(&record))
    };
    if send_ws_message_before(socket, Message::Binary(bytes), expires_at)
        .await
        .is_err()
    {
        let _ = state
            .transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbound_record_failed(record, monotonic_ms());
        return false;
    }
    if state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .outbound_record_sent(record, monotonic_ms())
        .is_err()
    {
        report_gateway_socket_failure(
            failure_reported,
            GatewaySocketFailureStage::TerminalDataCommit,
        );
        return false;
    }
    let Some(transfer) = pending.get_mut(&transfer_id) else {
        return false;
    };
    transfer.remaining_chunks = transfer.remaining_chunks.saturating_sub(1);
    if transfer.remaining_chunks > 0 {
        send_order.push_back(transfer_id);
    }
    true
}

fn close_transfer_socket(state: &HttpState, socket: cm_web_protocol::TransferSocketId) {
    let _ = state
        .transfers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .close_connection(socket, monotonic_ms());
}

fn update_transfer_lease_context(
    transfers: &mut TransferRegistry,
    socket: cm_web_protocol::TransferSocketId,
    gateway_epoch: &CanonicalUuid,
    lease_generation: u64,
    now_ms: u64,
) -> Result<usize, cm_web_protocol::TransferError> {
    transfers.update_context(
        socket,
        TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: gateway_epoch.clone(),
            lease_generation,
        },
        now_ms,
    )
}

fn monotonic_ms() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

fn owner_matches_key(owner: SessionOwner, key: &TerminalSessionKey) -> bool {
    owner.auth_session_id == key.auth_session_id
        && owner.socket_instance == key.socket_instance
        && owner.lease_generation == key.lease_generation
}

fn stream_chunk_fastlane_allowed(has_pending_chunks: bool, burst: usize) -> bool {
    has_pending_chunks && burst < STREAM_CHUNK_FASTLANE_BURST
}

fn control_message_allowed(messages_since_media: usize) -> bool {
    messages_since_media < MAX_CONTROL_MESSAGES_BEFORE_MEDIA
}

struct BoundedJson(Vec<u8>, usize);

impl std::io::Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let next = self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other("bounded JSON overflow"))?;
        if next > self.1 {
            return Err(std::io::Error::other("bounded JSON limit reached"));
        }
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| std::io::Error::other("bounded JSON allocation failed"))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_json_bounded(value: &impl Serialize, limit: usize) -> Option<String> {
    let mut output = BoundedJson(Vec::new(), limit);
    serde_json::to_writer(&mut output, value).ok()?;
    String::from_utf8(output.0).ok()
}

/// Build the exact import upload grant notification after a transfer permit
/// has been registered. Import remains capability-gated until its consumer
/// path is enabled.
fn import_upload_ready_envelope(
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
) -> Result<NotificationEnvelope, cm_web_protocol::ProtocolError> {
    let notification = NotificationDto::ImportUploadReady {
        request_id,
        transfer_id,
    };
    cm_web_protocol::validate_notification(&notification)?;
    Ok(NotificationEnvelope {
        gateway_epoch,
        lease_generation: DecimalU64(lease_generation),
        notification,
    })
}

async fn asset(
    State(state): State<HttpState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if request.uri().query().is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let route = request.uri().path();
    let Some(asset) = state.package.get(route) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if request
        .headers()
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .count()
        == 1
        && request
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            == Some(asset.etag.as_str())
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, asset.etag.clone())],
        )
            .into_response();
    }
    let content_type = asset.content_type;
    let body = if request.method() == Method::HEAD {
        Body::empty()
    } else {
        Body::from(Bytes::from_owner(crate::assets::AssetBody::new(
            Arc::clone(&asset),
        )))
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::ETAG, asset.etag.as_str()),
        ],
        body,
    )
        .into_response()
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for header_value in headers.get_all(header::COOKIE) {
        let raw = header_value.to_str().ok()?;
        for pair in raw.split(';') {
            let (name, value) = pair.trim().split_once('=')?;
            if name == SESSION_COOKIE_NAME {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

fn auth_error(error: AuthError) -> Response {
    let status =
        StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let code = match error {
        AuthError::RateLimited | AuthError::Capacity | AuthError::Busy => {
            WireErrorCode::RateLimited
        }
        AuthError::InvalidCsrf => WireErrorCode::CsrfDenied,
        AuthError::InvalidTicket => WireErrorCode::TicketInvalid,
        AuthError::Unauthorized => WireErrorCode::AuthFailed,
        AuthError::RandomUnavailable | AuthError::VerifierUnavailable => {
            WireErrorCode::InternalError
        }
    };
    wire_error_response(status, code)
}

fn protocol_error(error: cm_web_protocol::ProtocolError) -> Response {
    let status = match error {
        cm_web_protocol::ProtocolError::MessageTooLarge
        | cm_web_protocol::ProtocolError::ResourceLimit => StatusCode::PAYLOAD_TOO_LARGE,
        cm_web_protocol::ProtocolError::BuildMismatch
        | cm_web_protocol::ProtocolError::UnsupportedSchema => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    };
    error_response(status, "invalid_request")
}

fn error_response(status: StatusCode, code: &'static str) -> Response {
    let code = match code {
        "origin_denied" => WireErrorCode::OriginDenied,
        "csrf_denied" => WireErrorCode::CsrfDenied,
        "rate_limited" => WireErrorCode::RateLimited,
        "auth_failed" => WireErrorCode::AuthFailed,
        _ => WireErrorCode::InvalidRequest,
    };
    wire_error_response(status, code)
}

fn wire_error_response(status: StatusCode, code: WireErrorCode) -> Response {
    let body = ErrorDto {
        code,
        message: "request rejected".to_owned(),
        retry: code.retry_hint(),
        details: RequiredNullable(None),
    };
    (status, Json(body)).into_response()
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use cm_core::application::{
        Application, ApplicationDeliveryEvent, ApplicationDeliverySource, ApplicationMailbox,
        NotificationBudget, SessionCancelError, SessionId, SessionRetirement, SubmitError,
    };
    use cm_core::{
        AppNotification, Cell, CursorShape, CursorState, GridSnapshot, StreamStagingBudget,
        TerminalSize,
    };
    use cm_web_protocol::{
        BinaryRecordHeader, TransferConsumer, TransferDirection, TransferEndpoint, TransferKindDto,
        TransferPayload, TransferPermit, TransferSessionBinding, TransferSocketContext,
    };
    use std::{
        cell::{Cell as StdCell, RefCell},
        collections::HashSet,
        io::{Read, Write},
        net::TcpStream,
        num::NonZeroU64,
        rc::Rc,
        sync::atomic::AtomicBool,
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn websocket_write_failure_marker_is_scoped_and_explicit() {
        assert_eq!(ws_transport_write_failure_at(), None);
        WS_TRANSPORT_WRITE_FAILURE_AT
            .scope(std::cell::Cell::new(None), async {
                assert_eq!(ws_transport_write_failure_at(), None);
                record_ws_transport_write_failure();
                assert!(ws_transport_write_failure_at().is_some());
            })
            .await;
        assert_eq!(ws_transport_write_failure_at(), None);
    }

    #[test]
    fn terminal_search_is_gated_to_terminal_session_kinds() {
        let resolved = |kind| ResolvedSession {
            core_id: SessionId(4),
            generation: 9,
            owner: SessionOwner {
                auth_session_id: Uuid::from_u128(1),
                socket_instance: 2,
                lease_generation: 3,
            },
            accepts_input: true,
            rdp_resize_ready: false,
            kind,
        };
        assert!(terminal_search_allowed(&resolved(
            cm_core::ConnectionKind::LocalTerminal
        )));
        assert!(terminal_search_allowed(&resolved(
            cm_core::ConnectionKind::Ssh
        )));
        assert!(terminal_search_allowed(&resolved(
            cm_core::ConnectionKind::Telnet
        )));
        assert!(!terminal_search_allowed(&resolved(
            cm_core::ConnectionKind::Rdp
        )));
    }

    #[test]
    fn import_preview_alias_is_single_owner_revision_and_five_minute_bound() {
        let now = Instant::now();
        let owner = ImportPreviewOwner {
            auth_session_id: Uuid::from_u128(11),
            socket_instance: 12,
            gateway_epoch: CanonicalUuid(Uuid::from_u128(13)),
            lease_generation: 14,
        };
        let alias = CanonicalUuid(Uuid::from_u128(15));
        let mut slot = ImportPreviewSlot::default();
        slot.store(
            alias.clone(),
            cm_core::application::PreviewId(16),
            17,
            18,
            owner.clone(),
            now,
        );
        assert_eq!(
            slot.resolve(&alias, 17, 18, &owner, now),
            Some(cm_core::application::PreviewId(16))
        );
        assert_eq!(slot.resolve(&alias, 18, 18, &owner, now), None);
        let other_socket = ImportPreviewOwner {
            socket_instance: 20,
            ..owner.clone()
        };
        assert_eq!(slot.resolve(&alias, 17, 18, &other_socket, now), None);
        assert_eq!(slot.resolve(&alias, 17, 19, &owner, now), None);
        assert!(slot.0.is_none());

        slot.store(
            alias.clone(),
            cm_core::application::PreviewId(16),
            17,
            18,
            owner.clone(),
            now,
        );
        assert_eq!(
            slot.resolve(&alias, 17, 18, &owner, now + IMPORT_PREVIEW_TTL),
            None
        );
        assert!(slot.0.is_none());

        slot.store(
            alias.clone(),
            cm_core::application::PreviewId(21),
            22,
            23,
            owner.clone(),
            now,
        );
        slot.clear();
        assert_eq!(slot.resolve(&alias, 22, 23, &owner, now), None);
    }

    #[test]
    fn import_upload_ready_http_envelope_has_only_correlated_authority_fields() {
        let envelope = import_upload_ready_envelope(
            CanonicalUuid(Uuid::from_u128(31)),
            32,
            CanonicalUuid(Uuid::from_u128(33)),
            CanonicalUuid(Uuid::from_u128(34)),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&envelope).unwrap(),
            serde_json::json!({
                "gateway_epoch": "00000000-0000-0000-0000-00000000001f",
                "lease_generation": "32",
                "notification": {
                    "type": "import_upload_ready",
                    "request_id": "00000000-0000-0000-0000-000000000021",
                    "transfer_id": "00000000-0000-0000-0000-000000000022"
                }
            })
        );
    }

    #[test]
    fn import_upload_permit_is_exact_request_bound_browser_upload() {
        let pending = PendingImportUpload {
            request_id: CanonicalUuid(Uuid::from_u128(41)),
            transfer_id: CanonicalUuid(Uuid::from_u128(42)),
            filename: "backup.json".to_owned(),
            format: cm_web_protocol::ImportFormatDto::ConManJson,
            lease_generation: 43,
            expires_at: Instant::now() + Duration::from_secs(1),
        };
        let permit = pending.permit();
        assert_eq!(permit.request_id, Some(pending.request_id.clone()));
        assert_eq!(permit.transfer_id, pending.transfer_id);
        assert_eq!(permit.kind, TransferKindDto::Import);
        assert_eq!(permit.direction, TransferDirection::BrowserToGateway);
        assert_eq!(permit.consumer, TransferConsumer::ImportPreview);
        assert_eq!(permit.lease_generation, 43);
        assert!(permit.session.is_none());
        assert!(!pending.is_expired(Instant::now()));
    }

    #[test]
    fn export_transfer_permit_is_typed_correlated_and_lease_scoped() {
        let transfer_id = CanonicalUuid(Uuid::from_u128(31));
        let request_id = CanonicalUuid(Uuid::from_u128(32));
        let permit = outbound_transfer_permit(
            transfer_id.clone(),
            33,
            Some(request_id.clone()),
            TransferKindDto::Export,
            TransferConsumer::Export,
        );
        assert_eq!(permit.transfer_id, transfer_id);
        assert_eq!(permit.request_id, Some(request_id));
        assert_eq!(permit.kind, TransferKindDto::Export);
        assert_eq!(permit.consumer, TransferConsumer::Export);
        assert_eq!(permit.direction, TransferDirection::GatewayToBrowser);
        assert_eq!(permit.lease_generation, 33);
        assert!(permit.session.is_none());
    }

    #[test]
    fn rdp_resize_requires_exact_session_binding_at_the_gateway_boundary() {
        assert!(command_has_session(
            &cm_web_protocol::CommandDto::ResizeRdpSession {
                width: 1280,
                height: 720,
            }
        ));
        assert!(!command_has_session(
            &cm_web_protocol::CommandDto::Bootstrap {}
        ));
    }

    #[test]
    fn retiring_rdp_expiry_removes_only_the_exact_closed_transfer() {
        let uuid = |value| CanonicalUuid(Uuid::from_u128(value));
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(1),
            socket_instance: 2,
            lease_generation: 3,
        };
        let id = uuid(4);
        let key = TerminalSessionKey {
            auth_session_id: owner.auth_session_id,
            socket_instance: owner.socket_instance,
            lease_generation: owner.lease_generation,
            wire_session_id: uuid(5),
            session_generation: 6,
        };
        let mut pending = HashMap::from([(
            id.clone(),
            PendingRdpTransfer {
                key,
                metadata: crate::streaming::rdp::RdpFrameMetadata {
                    session_id: SessionId(7),
                    generation: 6,
                    epoch: 1,
                    sequence: 2,
                    base_sequence: None,
                    width: 1,
                    height: 1,
                    tile_count: 1,
                },
                remaining_chunks: 0,
                retiring: true,
                expires_at: Instant::now(),
                assembly_deadline: Instant::now(),
            },
        )]);
        let mut send_order = VecDeque::from([id.clone()]);
        let event = cm_web_protocol::ExpiredTransfer {
            transfer_id: id.clone(),
            kind: TransferKindDto::RdpFrame,
            consumer: TransferConsumer::RdpSurface,
            request_id: None,
        };

        assert!(
            settle_retiring_rdp_expiry(&event, Some(owner), &mut pending, &mut send_order,).is_ok()
        );
        assert!(pending.is_empty());
        assert!(send_order.is_empty());
    }

    #[test]
    fn retiring_rdp_cancel_and_ack_skip_closed_stream_settlement() {
        // ACK and peer CANCEL use the same exact retirement decision after
        // the transfer registry has validated and consumed the wire record.
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(1),
            socket_instance: 2,
            lease_generation: 3,
        };
        let id = CanonicalUuid(Uuid::from_u128(8));
        let transfer = PendingRdpTransfer {
            key: TerminalSessionKey {
                auth_session_id: owner.auth_session_id,
                socket_instance: owner.socket_instance,
                lease_generation: owner.lease_generation,
                wire_session_id: CanonicalUuid(Uuid::from_u128(9)),
                session_generation: 4,
            },
            metadata: crate::streaming::rdp::RdpFrameMetadata {
                session_id: SessionId(10),
                generation: 4,
                epoch: 1,
                sequence: 2,
                base_sequence: None,
                width: 1,
                height: 1,
                tile_count: 1,
            },
            remaining_chunks: 0,
            retiring: true,
            expires_at: Instant::now(),
            assembly_deadline: Instant::now(),
        };
        // The exact ACK and exact peer CANCEL branches both call this helper;
        // success means they skip the now-missing producer-slot settlement.
        for _control in [BinaryRecordType::Ack, BinaryRecordType::Cancel] {
            let mut send_order = VecDeque::from([id.clone()]);
            assert!(settle_retiring_rdp_control(
                &transfer,
                &id,
                Some(owner),
                &mut send_order,
            ));
            assert!(send_order.is_empty());
        }
    }

    #[test]
    fn in_flight_secret_mutation_gets_a_terminal_retry_later_error() {
        let error = in_flight_secret_mutation_error();
        assert_eq!(error.code, WireErrorCode::RateLimited);
        assert_eq!(error.retry, cm_web_protocol::RetryHint::Never);
        assert_eq!(error.details, RequiredNullable(None));
    }

    #[test]
    fn rdp_record_copy_refuses_budget_exhaustion_before_returning_send_bytes() {
        let budget = StreamStagingBudget::with_limit(4);
        let registry = RdpFrameStreamRegistry::new(budget.clone());
        let source = [1_u8, 2, 3, 4, 5];
        let mut send_calls = 0;
        let result = copy_rdp_record_for_send(&registry, &source).map(|(bytes, credit)| {
            send_calls += 1;
            drop((bytes, credit));
        });
        assert!(result.is_err());
        assert_eq!(send_calls, 0);
        assert_eq!(budget.used_bytes(), 0);

        let (bytes, credit) = copy_rdp_record_for_send(&registry, &source[..4]).unwrap();
        assert_eq!(bytes.as_ref(), &source[..4]);
        assert_eq!(credit.bytes(), 4);
        assert_eq!(budget.used_bytes(), 4);
        drop((bytes, credit));
        assert_eq!(budget.used_bytes(), 0);
    }

    #[derive(Clone)]
    struct TestApplication(Rc<RefCell<ApplicationMailbox>>);

    impl Application for TestApplication {
        fn submit(
            &self,
            command: AppCommand,
        ) -> Result<cm_core::application::RequestId, SubmitError> {
            self.0.borrow_mut().accept(command)
        }

        fn try_recv(&self) -> Option<cm_core::application::AppEvent> {
            self.0.borrow_mut().try_recv()
        }
    }

    impl ApplicationDeliverySource for TestApplication {
        fn submit(
            &self,
            command: AppCommand,
        ) -> Result<cm_core::application::RequestId, SubmitError> {
            self.0.borrow_mut().accept(command)
        }

        fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent> {
            self.0.borrow_mut().try_recv_delivery()
        }

        fn reserve_open_session(
            &self,
            _target: cm_core::application::QuickConnectSettings,
            _lifetime: Duration,
        ) -> Result<
            cm_core::application::OpenSessionReservation,
            cm_core::application::OpenSessionAdmissionError,
        > {
            Err(cm_core::application::OpenSessionAdmissionError::ResourceLimit)
        }

        fn submit_reserved_open_session(
            &self,
            _reservation: cm_core::application::OpenSessionReservation,
            _command: AppCommand,
            _authority: cm_core::application::OpenSessionDispatchAuthority,
        ) -> Result<
            (
                cm_core::application::RequestId,
                cm_core::application::OpenSessionDispatchTicket,
            ),
            cm_core::application::OpenSessionAdmissionError,
        > {
            Err(cm_core::application::OpenSessionAdmissionError::ResourceLimit)
        }

        fn cancel_reserved_open_session(
            &self,
            _reservation: cm_core::application::OpenSessionReservation,
        ) -> Result<(), cm_core::application::OpenSessionAdmissionError> {
            Err(cm_core::application::OpenSessionAdmissionError::StaleReservation)
        }

        fn cancel_queued_open_session(
            &self,
            _ticket: &cm_core::application::OpenSessionDispatchTicket,
            _reason: cm_core::application::OpenSessionCancelReason,
        ) -> Result<
            cm_core::application::OpenSessionCancelStatus,
            cm_core::application::OpenSessionAdmissionError,
        > {
            Err(cm_core::application::OpenSessionAdmissionError::StaleReservation)
        }

        fn try_recv_retired_session(&self) -> Option<SessionRetirement> {
            None
        }

        fn cancel_session(
            &self,
            _session_id: SessionId,
            _session_generation: u64,
        ) -> Result<(), SessionCancelError> {
            Err(SessionCancelError::NotFound)
        }

        fn request_surface_resync(
            &self,
            _session_id: SessionId,
            _session_generation: u64,
        ) -> Result<(), cm_core::application::SessionResyncError> {
            Err(cm_core::application::SessionResyncError::NotFound)
        }
    }

    #[derive(Default)]
    struct QuickConnectTestService {
        reservations: HashSet<cm_core::application::OpenSessionReservationToken>,
        cancellations: usize,
        provider_dispatches: usize,
    }

    #[derive(Clone)]
    struct QuickConnectHttpApplication {
        mailbox: Rc<RefCell<ApplicationMailbox>>,
        service: Rc<RefCell<QuickConnectTestService>>,
        next_reservation: Rc<StdCell<u64>>,
    }

    impl QuickConnectHttpApplication {
        fn new() -> Self {
            Self {
                mailbox: Rc::new(RefCell::new(ApplicationMailbox::default())),
                service: Rc::new(RefCell::new(QuickConnectTestService::default())),
                next_reservation: Rc::new(StdCell::new(1)),
            }
        }

        fn complete_bootstrap(&self, id: cm_core::application::RequestId) {
            let mut mailbox = self.mailbox.borrow_mut();
            mailbox
                .reserve_result(id, cm_core::application::ResultClass::Workspace)
                .expect("reserve bootstrap result");
            mailbox
                .enqueue_completion(
                    id,
                    Ok(cm_core::application::AppResult::Bootstrap(
                        cm_core::application::BootstrapDto {
                            workspace_revision: cm_core::application::WorkspaceRevision(1),
                            control: cm_core::application::ApplicationControl::ControlledByThisApplication,
                            capabilities: vec![
                                cm_core::application::Capability::Ssh,
                                cm_core::application::Capability::Rdp,
                                cm_core::application::Capability::QuickConnectPassword,
                            ],
                            workspace: cm_core::application::WorkspaceDto {
                                revision: cm_core::application::WorkspaceRevision(1),
                                recovery_required: Vec::new().into_boxed_slice(),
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
                                scrollback_limit: 1_000,
                                always_show_scrollbar: false,
                                plain_copy_paste_shortcuts: false,
                                copy_on_select: false,
                                confirm_close_active_tab: true,
                            },
                            sessions: vec![cm_core::application::SessionDto {
                                id: SessionId(0x773),
                                generation: 7,
                                kind: cm_core::ConnectionKind::Ssh,
                                status: cm_core::application::ApplicationSessionStatus::Connected,
                                saved_connection_id: None,
                                rdp_resize_ready: false,
                            }],
                            limits: cm_core::application::EffectiveLimits {
                                max_sessions: 8,
                                max_rdp_sessions: 8,
                                max_rdp_width: 1920,
                                max_rdp_height: 1080,
                                max_rdp_aggregate_pixels: 16_000_000,
                                max_terminal_cols: 500,
                                max_terminal_rows: 300,
                                max_terminal_history_bytes: 8_000_000,
                                max_import_bytes: 8_000_000,
                                max_clipboard_bytes: 1_048_576,
                                max_secret_bytes: 1_048_576,
                            },
                        },
                    )),
                )
                .expect("complete bootstrap result");
        }

        fn accept(
            &self,
            command: AppCommand,
        ) -> Result<cm_core::application::RequestId, SubmitError> {
            let is_bootstrap = matches!(&command, AppCommand::Bootstrap);
            let id = self.mailbox.borrow_mut().accept(command)?;
            if is_bootstrap {
                self.complete_bootstrap(id);
            }
            Ok(id)
        }
    }

    impl Application for QuickConnectHttpApplication {
        fn submit(
            &self,
            command: AppCommand,
        ) -> Result<cm_core::application::RequestId, SubmitError> {
            self.accept(command)
        }

        fn try_recv(&self) -> Option<cm_core::application::AppEvent> {
            self.mailbox.borrow_mut().try_recv()
        }
    }

    impl ApplicationDeliverySource for QuickConnectHttpApplication {
        fn submit(
            &self,
            command: AppCommand,
        ) -> Result<cm_core::application::RequestId, SubmitError> {
            self.accept(command)
        }

        fn try_recv_delivery(&self) -> Option<ApplicationDeliveryEvent> {
            self.mailbox.borrow_mut().try_recv_delivery()
        }

        fn reserve_open_session(
            &self,
            target: cm_core::application::QuickConnectSettings,
            _lifetime: Duration,
        ) -> Result<
            cm_core::application::OpenSessionReservation,
            cm_core::application::OpenSessionAdmissionError,
        > {
            let mut service = self.service.borrow_mut();
            if !service.reservations.is_empty() {
                return Err(cm_core::application::OpenSessionAdmissionError::ResourceLimit);
            }
            let raw = self.next_reservation.get();
            let Some(next) = raw.checked_add(1) else {
                return Err(cm_core::application::OpenSessionAdmissionError::ResourceLimit);
            };
            self.next_reservation.set(next);
            let token = cm_core::application::OpenSessionReservationToken::new(
                NonZeroU64::new(raw)
                    .ok_or(cm_core::application::OpenSessionAdmissionError::ResourceLimit)?,
            );
            service.reservations.insert(token);
            Ok(cm_core::application::OpenSessionReservation::from_service_token(token, target))
        }

        fn submit_reserved_open_session(
            &self,
            reservation: cm_core::application::OpenSessionReservation,
            command: AppCommand,
            authority: cm_core::application::OpenSessionDispatchAuthority,
        ) -> Result<
            (
                cm_core::application::RequestId,
                cm_core::application::OpenSessionDispatchTicket,
            ),
            cm_core::application::OpenSessionAdmissionError,
        > {
            let (token, _target) = reservation.into_service_parts();
            let mut service = self.service.borrow_mut();
            if !service.reservations.remove(&token) {
                return Err(cm_core::application::OpenSessionAdmissionError::StaleReservation);
            }
            service.provider_dispatches += 1;
            drop(service);
            let request_id = self
                .accept(command)
                .map_err(|_| cm_core::application::OpenSessionAdmissionError::ServiceStopping)?;
            let ticket = authority.take_ticket()?;
            Ok((request_id, ticket))
        }

        fn cancel_reserved_open_session(
            &self,
            reservation: cm_core::application::OpenSessionReservation,
        ) -> Result<(), cm_core::application::OpenSessionAdmissionError> {
            let (token, _) = reservation.into_service_parts();
            let mut service = self.service.borrow_mut();
            if !service.reservations.remove(&token) {
                return Err(cm_core::application::OpenSessionAdmissionError::StaleReservation);
            }
            service.cancellations += 1;
            Ok(())
        }

        fn cancel_queued_open_session(
            &self,
            ticket: &cm_core::application::OpenSessionDispatchTicket,
            reason: cm_core::application::OpenSessionCancelReason,
        ) -> Result<
            cm_core::application::OpenSessionCancelStatus,
            cm_core::application::OpenSessionAdmissionError,
        > {
            Ok(ticket.request_cancel(reason))
        }

        fn try_recv_retired_session(&self) -> Option<SessionRetirement> {
            None
        }

        fn cancel_session(
            &self,
            _session_id: SessionId,
            _session_generation: u64,
        ) -> Result<(), SessionCancelError> {
            Err(SessionCancelError::NotFound)
        }

        fn request_surface_resync(
            &self,
            _session_id: SessionId,
            _session_generation: u64,
        ) -> Result<(), cm_core::application::SessionResyncError> {
            Err(cm_core::application::SessionResyncError::NotFound)
        }
    }

    fn test_auth() -> AuthManager {
        use argon2::{
            Algorithm, Argon2, Params, Version,
            password_hash::{PasswordHasher, SaltString},
        };
        let params = Params::new(65_536, 3, 4, Some(32)).unwrap();
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
        let phc = argon2
            .hash_password(b"test only", &salt)
            .unwrap()
            .to_string();
        AuthManager::new(crate::auth::PasswordVerifier::parse(&phc).unwrap())
    }

    fn send_test_client_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mask = [0x21, 0x43, 0x65, 0x87];
        let mut frame = vec![0x80 | opcode];
        match payload.len() {
            length @ 0..=125 => frame.push(0x80 | length as u8),
            length @ 126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => panic!("test WebSocket message too large: {length}"),
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| *byte ^ mask[index % mask.len()]),
        );
        stream.write_all(&frame).expect("write masked test frame");
    }

    fn open_authenticated_test_websocket(address: std::net::SocketAddr, cookie: &str) -> TcpStream {
        let mut stream = TcpStream::connect(address).expect("connect test WebSocket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket write timeout");
        write!(
            stream,
            "GET /api/v1/websocket HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {SESSION_COOKIE_NAME}={cookie}\r\n\r\n"
        )
        .expect("write authenticated WebSocket handshake");
        let mut response = Vec::new();
        let mut byte = [0_u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            assert!(response.len() < 16 * 1024, "oversized WebSocket handshake");
            assert_eq!(stream.read(&mut byte).expect("read handshake"), 1);
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 101"), "{response:?}");
        stream
    }

    fn quick_connect_open_envelope(
        request_id: u128,
        transfer_id: u128,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> cm_web_protocol::CommandEnvelope {
        cm_web_protocol::CommandEnvelope {
            request_id: CanonicalUuid(Uuid::from_u128(request_id)),
            gateway_epoch,
            lease_generation: cm_web_protocol::DecimalU64(lease_generation),
            session_id: cm_web_protocol::RequiredNullable(None),
            session_generation: cm_web_protocol::RequiredNullable(None),
            expected_revision: cm_web_protocol::RequiredNullable(None),
            idempotency_id: cm_web_protocol::RequiredNullable(None),
            command: cm_web_protocol::CommandDto::OpenSession {
                target: cm_web_protocol::SessionTargetDto::QuickConnect {
                    target: cm_web_protocol::QuickConnectTargetDto::Ssh {
                        host: "fixture.invalid".to_owned(),
                        port: 22,
                        username: "fixture".to_owned(),
                    },
                    auth: cm_web_protocol::QuickConnectAuthDto::SshPassword {
                        transfer_id: CanonicalUuid(Uuid::from_u128(transfer_id)),
                    },
                },
                size: cm_web_protocol::TerminalSizeDto { cols: 80, rows: 24 },
            },
        }
    }

    const MAX_INTERLEAVED_CONTROL_NOTIFICATIONS: usize = 8;

    fn read_secret_upload_ready(
        stream: &mut TcpStream,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        request_id: u128,
        transfer_id: u128,
    ) {
        read_secret_upload_ready_after_first(
            stream,
            gateway_epoch,
            lease_generation,
            request_id,
            transfer_id,
            None,
        );
    }

    fn read_secret_upload_ready_after_first(
        stream: &mut TcpStream,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        request_id: u128,
        transfer_id: u128,
        first: Option<cm_web_protocol::NotificationEnvelope>,
    ) {
        let mut first = first;
        for _ in 0..=MAX_INTERLEAVED_CONTROL_NOTIFICATIONS {
            let notification = if let Some(notification) = first.take() {
                notification
            } else {
                let (opcode, bytes) = read_test_server_frame(stream);
                assert_eq!(opcode, 1, "expected a WIRE control frame");
                serde_json::from_slice(&bytes).expect("parse WIRE notification")
            };
            assert_eq!(&notification.gateway_epoch, gateway_epoch);
            match notification.notification {
                cm_web_protocol::NotificationDto::SecretUploadReady {
                    request_id: actual_request,
                    transfer_id: actual_transfer,
                    kind: TransferKindDto::SecretPassword,
                } => {
                    assert_eq!(notification.lease_generation.0, lease_generation);
                    assert_eq!(actual_request, CanonicalUuid(Uuid::from_u128(request_id)));
                    assert_eq!(actual_transfer, CanonicalUuid(Uuid::from_u128(transfer_id)));
                    return;
                }
                cm_web_protocol::NotificationDto::ControlChanged {
                    control: cm_web_protocol::ControlStateDto::ControlledByThisBrowser,
                } => {
                    assert!(
                        (lease_generation..=lease_generation.saturating_add(1))
                            .contains(&notification.lease_generation.0),
                        "interleaved control state has exact adjacent lease context"
                    );
                }
                other => {
                    panic!("unexpected notification while waiting for SecretUploadReady: {other:?}")
                }
            }
        }
        panic!("SecretUploadReady missing after bounded control notifications");
    }

    fn read_expected_quick_connect_reply(
        stream: &mut TcpStream,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        request_id: u128,
        expected_error: cm_web_protocol::WireErrorCode,
    ) {
        for _ in 0..=MAX_INTERLEAVED_CONTROL_NOTIFICATIONS {
            let (opcode, bytes) = read_test_server_frame(stream);
            assert_eq!(opcode, 1, "expected a WIRE control frame");
            if let Ok(reply) = serde_json::from_slice::<cm_web_protocol::ReplyEnvelope>(&bytes) {
                assert_eq!(reply.request_id, CanonicalUuid(Uuid::from_u128(request_id)));
                assert_eq!(&reply.gateway_epoch, gateway_epoch);
                assert_eq!(reply.lease_generation.0, lease_generation);
                assert_eq!(reply.error.0.unwrap().code, expected_error);
                return;
            }
            let notification: cm_web_protocol::NotificationEnvelope =
                serde_json::from_slice(&bytes).expect("parse interleaved WIRE notification");
            assert_eq!(&notification.gateway_epoch, gateway_epoch);
            assert!(
                (lease_generation..=lease_generation.saturating_add(1))
                    .contains(&notification.lease_generation.0),
                "interleaved notification has exact adjacent lease context"
            );
            assert!(
                matches!(
                    notification.notification,
                    cm_web_protocol::NotificationDto::ControlChanged {
                        control: cm_web_protocol::ControlStateDto::ControlledByThisBrowser,
                    }
                ),
                "unexpected notification while waiting for correlated reply"
            );
        }
        panic!("correlated reply missing after bounded control notifications");
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test case coordinates both socket peers and their generation barriers"
    )]
    fn websocket_quick_connect_synthetic_watch_fault_case(
        address: std::net::SocketAddr,
        cookie: String,
        ticket: String,
        build_id: cm_web_protocol::BuildId,
        phase_ready: tokio::sync::oneshot::Sender<()>,
        gen3: tokio::sync::oneshot::Receiver<()>,
        pending_gen4: tokio::sync::oneshot::Sender<()>,
        gen4: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut stream = open_authenticated_test_websocket(address, &cookie);
        let authentication = serde_json::json!({
            "ticket": ticket,
            "build_id": build_id,
            "schema": cm_web_protocol::SCHEMA_VERSION,
        });
        send_test_client_frame(
            &mut stream,
            1,
            serde_json::to_string(&authentication).unwrap().as_bytes(),
        );
        let (opcode, bootstrap_bytes) = read_test_server_frame(&mut stream);
        assert_eq!(opcode, 1, "server sends authenticated bootstrap JSON");
        let authenticated: cm_web_protocol::AuthenticatedDto =
            serde_json::from_slice(&bootstrap_bytes).expect("parse authenticated bootstrap");
        let bootstrap = authenticated.bootstrap;
        assert!(
            bootstrap
                .capabilities
                .contains(&cm_web_protocol::CapabilityDto::QuickConnectPassword)
        );
        let (opcode, workspace_bytes) = read_test_server_frame(&mut stream);
        assert_eq!(opcode, 2, "bootstrap workspace arrives as binary DATA");
        let workspace = cm_web_protocol::parse_binary_record(
            &workspace_bytes,
            TransferDirection::GatewayToBrowser,
        )
        .expect("parse workspace transfer");
        assert_eq!(workspace.header.kind, TransferKindDto::WorkspaceSnapshot);
        let ack = BinaryRecordHeader {
            kind: workspace.header.kind,
            record_type: BinaryRecordType::Ack,
            record_seq: 0,
            gateway_epoch: bootstrap.gateway_epoch.clone(),
            transfer_id: workspace.header.transfer_id,
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let ack = cm_web_protocol::encode_binary_record_header(
            &ack,
            &[],
            TransferDirection::BrowserToGateway,
        )
        .expect("encode workspace ACK");
        send_test_client_frame(&mut stream, 2, &ack);
        phase_ready
            .send(())
            .expect("notify test after bootstrap ACK");
        gen3.blocking_recv()
            .expect("wait for lease generation three");

        let first_request = 0xabc1;
        let first_transfer = 0xdef1;
        let first = quick_connect_open_envelope(
            first_request,
            first_transfer,
            bootstrap.gateway_epoch.clone(),
            3,
        );
        send_test_client_frame(
            &mut stream,
            1,
            serde_json::to_string(&first).unwrap().as_bytes(),
        );
        read_secret_upload_ready(
            &mut stream,
            &bootstrap.gateway_epoch,
            3,
            first_request,
            first_transfer,
        );
        let cancel_one = BinaryRecordHeader {
            kind: TransferKindDto::SecretPassword,
            record_type: BinaryRecordType::Cancel,
            record_seq: 1,
            gateway_epoch: bootstrap.gateway_epoch.clone(),
            transfer_id: CanonicalUuid(Uuid::from_u128(first_transfer)),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let cancel_one = cm_web_protocol::encode_binary_record_header(
            &cancel_one,
            &[],
            TransferDirection::BrowserToGateway,
        )
        .expect("encode first peer CANCEL");
        send_test_client_frame(&mut stream, 2, &cancel_one);
        read_expected_quick_connect_reply(
            &mut stream,
            &bootstrap.gateway_epoch,
            3,
            first_request,
            cm_web_protocol::WireErrorCode::InvalidRequest,
        );

        let second_request = 0xabc2;
        let second_transfer = 0xdef2;
        let second = quick_connect_open_envelope(
            second_request,
            second_transfer,
            bootstrap.gateway_epoch.clone(),
            3,
        );
        send_test_client_frame(
            &mut stream,
            1,
            serde_json::to_string(&second).unwrap().as_bytes(),
        );
        read_secret_upload_ready(
            &mut stream,
            &bootstrap.gateway_epoch,
            3,
            second_request,
            second_transfer,
        );
        pending_gen4
            .send(())
            .expect("notify pending upload at lease three");
        gen4.blocking_recv()
            .expect("wait for lease generation four");
        read_expected_quick_connect_reply(
            &mut stream,
            &bootstrap.gateway_epoch,
            3,
            second_request,
            cm_web_protocol::WireErrorCode::LeaseRevoked,
        );

        let third_request = 0xabc3;
        let third_transfer = 0xdef3;
        let third = quick_connect_open_envelope(
            third_request,
            third_transfer,
            bootstrap.gateway_epoch.clone(),
            4,
        );
        send_test_client_frame(
            &mut stream,
            1,
            serde_json::to_string(&third).unwrap().as_bytes(),
        );
        read_secret_upload_ready(
            &mut stream,
            &bootstrap.gateway_epoch,
            4,
            third_request,
            third_transfer,
        );
        let cancel_three = BinaryRecordHeader {
            kind: TransferKindDto::SecretPassword,
            record_type: BinaryRecordType::Cancel,
            record_seq: 2,
            gateway_epoch: bootstrap.gateway_epoch.clone(),
            transfer_id: CanonicalUuid(Uuid::from_u128(third_transfer)),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let cancel_three = cm_web_protocol::encode_binary_record_header(
            &cancel_three,
            &[],
            TransferDirection::BrowserToGateway,
        )
        .expect("encode generation-four peer CANCEL");
        send_test_client_frame(&mut stream, 2, &cancel_three);
        read_expected_quick_connect_reply(
            &mut stream,
            &bootstrap.gateway_epoch,
            4,
            third_request,
            cm_web_protocol::WireErrorCode::InvalidRequest,
        );
        send_test_client_frame(&mut stream, 8, &[]);
    }

    #[tokio::test]
    async fn authenticated_websocket_synthetic_watch_fault_releases_quick_connect_reservations() {
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let auth_session_id = auth
            .authenticate_http_session(&login.cookie, None, false)
            .unwrap();
        let ticket = auth.issue_ticket(&login.cookie, &login.csrf_token).unwrap();
        let lease = Arc::new(GatewayLease::new());
        let app = QuickConnectHttpApplication::new();
        let service_state = Rc::clone(&app.service);
        let (bridge, mut bridge_owner) = crate::application_bridge::bridge_channel(0x771, app)
            .expect("create real application bridge over delivery-source fixture");

        // A saved-session binding belongs to this browser and the generation
        // the pending Quick Connect upload will use. Lease revocation must
        // preserve this ordinary session while retiring only Quick Connect.
        let saved_wire_id = CanonicalUuid(Uuid::from_u128(0x772));
        let saved_owner = SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance: 1,
            lease_generation: 3,
        };
        bridge
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &saved_wire_id,
                SessionId(0x773),
                7,
                saved_owner,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .expect("register existing saved session");

        let gateway_epoch = CanonicalUuid(Uuid::from_u128(0x774));
        let (shutdown_tx, shutdown) = watch::channel(false);
        let state = HttpState {
            auth: auth.clone(),
            package: Arc::new(VerifiedPackage::test_package()),
            external_origin: Arc::from("https://localhost:19443"),
            external_authority: Arc::from("localhost:19443"),
            bridge: bridge.clone(),
            gateway_epoch,
            lease: Arc::clone(&lease),
            transfers: Arc::new(Mutex::new(TransferRegistry::new())),
            terminal_stream: Arc::new(Mutex::new(TerminalStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            rdp_stream: Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            stream_staging_budget: cm_core::StreamStagingBudget::native_gateway(),
            bridge_epoch: 0x771,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            ready: Arc::new(AtomicBool::new(true)),
            shutdown: shutdown.clone(),
        };
        let connection_permit = ConnectionPermit {
            _permit: Arc::new(
                Arc::new(Semaphore::new(1))
                    .acquire_owned()
                    .await
                    .expect("own test WebSocket permit"),
            ),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind authenticated WebSocket fixture");
        let address = listener.local_addr().unwrap();
        let router = axum::Router::new()
            .route("/api/v1/websocket", axum::routing::get(websocket))
            .layer(axum::Extension(connection_permit))
            .with_state(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (booted_tx, booted_rx) = tokio::sync::oneshot::channel();
        let (gen3_tx, gen3_rx) = tokio::sync::oneshot::channel();
        let (pending_gen4_tx, pending_gen4_rx) = tokio::sync::oneshot::channel();
        let (gen4_tx, gen4_rx) = tokio::sync::oneshot::channel();
        let (owner_stop_tx, owner_stop_rx) = tokio::sync::oneshot::channel();
        let cookie = login.cookie.clone();
        let build_id = state.package.build_id().clone();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let owner_task = tokio::task::spawn_local(async move {
                    let mut stop = owner_stop_rx;
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut stop => {
                                // Drain accepted completions before BridgeOwner
                                // drops, including when the protocol client has
                                // already failed and closed its socket.
                                loop {
                                    bridge_owner.pump_after(Default::default());
                                    if bridge_owner.is_drained() {
                                        return;
                                    }
                                    tokio::time::sleep(Duration::from_millis(1)).await;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(1)) => {
                                // Wake turns do not poll completed C1 deliveries.
                                bridge_owner.pump_after(Default::default());
                            }
                        }
                    }
                });
                let test_case = tokio::task::spawn_local(async move {
                    let client = tokio::task::spawn_blocking(move || {
                        websocket_quick_connect_synthetic_watch_fault_case(
                            address,
                            cookie,
                            ticket,
                            build_id,
                            booted_tx,
                            gen3_rx,
                            pending_gen4_tx,
                            gen4_rx,
                        )
                    });

                    booted_rx.await.expect("WebSocket completed bootstrap ACK");
                    {
                        let mut lease_state = lease
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        assert_eq!(lease_state.generation, 1);
                        lease_state.generation = 3;
                    }
                    lease.changed.send_replace(3);
                    gen3_tx
                        .send(())
                        .expect("release client at generation three");

                    pending_gen4_rx
                        .await
                        .expect("second Quick Connect is pending at generation three");
                    assert_eq!(service_state.borrow().reservations.len(), 1);
                    assert_eq!(service_state.borrow().provider_dispatches, 0);
                    {
                        let mut lease_state = lease
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        assert_eq!(lease_state.generation, 3);
                        lease_state.generation = 4;
                    }
                    lease.changed.send_replace(4);
                    gen4_tx.send(()).expect("release client at generation four");
                    client
                        .await
                        .expect("WebSocket client completes protocol exercise");

                    let service = service_state.borrow();
                    assert!(
                        service.reservations.is_empty(),
                        "all exact service slots were released"
                    );
                    assert_eq!(
                        service.cancellations, 3,
                        "peer CANCEL, lease revoke, and final cleanup each release one reservation"
                    );
                    assert_eq!(
                        service.provider_dispatches, 0,
                        "neither peer CANCEL path reaches provider dispatch"
                    );
                    drop(service);

                    let sessions = bridge.session_registry();
                    let sessions = sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    assert!(
                        sessions.owner_for_core(SessionId(0x773), 7) == Some(saved_owner)
                            && sessions.wire_for_core(SessionId(0x773), 7)
                                == Some(saved_wire_id.clone()),
                        "lease advancement preserves the pre-existing saved session binding"
                    );
                });
                let result = test_case.await;
                let _ = shutdown_tx.send(true);
                server.abort();
                let _ = owner_stop_tx.send(());
                owner_task
                    .await
                    .expect("bridge owner drains before test teardown");
                assert!(
                    result.is_ok(),
                    "synthetic WebSocket scenario failed: {result:?}"
                );
            })
            .await;
    }

    fn request_control_envelope(
        request_id: u128,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> cm_web_protocol::CommandEnvelope {
        cm_web_protocol::CommandEnvelope {
            request_id: CanonicalUuid(Uuid::from_u128(request_id)),
            gateway_epoch,
            lease_generation: cm_web_protocol::DecimalU64(lease_generation),
            session_id: cm_web_protocol::RequiredNullable(None),
            session_generation: cm_web_protocol::RequiredNullable(None),
            expected_revision: cm_web_protocol::RequiredNullable(None),
            idempotency_id: cm_web_protocol::RequiredNullable(None),
            command: cm_web_protocol::CommandDto::RequestControl {},
        }
    }

    fn authenticate_test_websocket(
        stream: &mut TcpStream,
        ticket: &str,
        build_id: &cm_web_protocol::BuildId,
    ) -> cm_web_protocol::AuthenticatedDto {
        let authentication = serde_json::json!({
            "ticket": ticket,
            "build_id": build_id,
            "schema": cm_web_protocol::SCHEMA_VERSION,
        });
        send_test_client_frame(
            stream,
            1,
            serde_json::to_string(&authentication).unwrap().as_bytes(),
        );
        let (opcode, authenticated_bytes) = read_test_server_frame(stream);
        assert_eq!(opcode, 1, "server sends authenticated bootstrap JSON");
        serde_json::from_slice(&authenticated_bytes).expect("parse authenticated bootstrap")
    }

    fn acknowledge_test_workspace(
        stream: &mut TcpStream,
        bootstrap: &cm_web_protocol::BootstrapResultDto,
    ) {
        let (opcode, workspace_bytes) = read_test_server_frame(stream);
        assert_eq!(opcode, 2, "bootstrap workspace arrives as binary DATA");
        let workspace = cm_web_protocol::parse_binary_record(
            &workspace_bytes,
            TransferDirection::GatewayToBrowser,
        )
        .expect("parse workspace transfer");
        assert_eq!(workspace.header.kind, TransferKindDto::WorkspaceSnapshot);
        let ack = BinaryRecordHeader {
            kind: workspace.header.kind,
            record_type: BinaryRecordType::Ack,
            record_seq: 0,
            gateway_epoch: bootstrap.gateway_epoch.clone(),
            transfer_id: workspace.header.transfer_id,
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let ack = cm_web_protocol::encode_binary_record_header(
            &ack,
            &[],
            TransferDirection::BrowserToGateway,
        )
        .expect("encode workspace ACK");
        send_test_client_frame(stream, 2, &ack);
    }

    fn assert_secret_upload_ready(
        stream: &mut TcpStream,
        gateway_epoch: &CanonicalUuid,
        request_id: u128,
        transfer_id: u128,
        lease_generation: u64,
    ) {
        let (opcode, bytes) = read_test_server_frame(stream);
        assert_eq!(opcode, 1, "Quick Connect is admitted with Ready");
        // Parse first to obtain the exact epoch; the shared demultiplexer checks
        // all fields and any bounded control notification interleaving.
        let first: cm_web_protocol::NotificationEnvelope =
            serde_json::from_slice(&bytes).expect("parse first Ready notification");
        read_secret_upload_ready_after_first(
            stream,
            gateway_epoch,
            lease_generation,
            request_id,
            transfer_id,
            Some(first),
        );
    }

    fn send_quick_connect_cancel(
        stream: &mut TcpStream,
        bootstrap: &cm_web_protocol::BootstrapResultDto,
        request_id: u128,
        transfer_id: u128,
        record_seq: u32,
        lease_generation: u64,
    ) {
        let cancel = BinaryRecordHeader {
            kind: TransferKindDto::SecretPassword,
            record_type: BinaryRecordType::Cancel,
            record_seq,
            gateway_epoch: bootstrap.gateway_epoch.clone(),
            transfer_id: CanonicalUuid(Uuid::from_u128(transfer_id)),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let cancel = cm_web_protocol::encode_binary_record_header(
            &cancel,
            &[],
            TransferDirection::BrowserToGateway,
        )
        .expect("encode peer CANCEL");
        send_test_client_frame(stream, 2, &cancel);
        read_expected_quick_connect_reply(
            stream,
            &bootstrap.gateway_epoch,
            lease_generation,
            request_id,
            cm_web_protocol::WireErrorCode::InvalidRequest,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn websocket_quick_connect_reconnect_case(
        address: std::net::SocketAddr,
        cookie: String,
        second_cookie: String,
        first_ticket: String,
        second_ticket_rx: tokio::sync::oneshot::Receiver<String>,
        build_id: cm_web_protocol::BuildId,
        first_ready_tx: tokio::sync::oneshot::Sender<()>,
        close_first_rx: tokio::sync::oneshot::Receiver<()>,
        open_second_rx: tokio::sync::oneshot::Receiver<()>,
        second_bootstrap_tx: tokio::sync::oneshot::Sender<()>,
        claim_control_rx: tokio::sync::oneshot::Receiver<()>,
        claimed_control_tx: tokio::sync::oneshot::Sender<()>,
        open_next_upload_rx: tokio::sync::oneshot::Receiver<()>,
        second_ready_tx: tokio::sync::oneshot::Sender<()>,
        cancel_second_rx: tokio::sync::oneshot::Receiver<()>,
        second_cancelled_tx: tokio::sync::oneshot::Sender<()>,
        open_third_rx: tokio::sync::oneshot::Receiver<()>,
        third_ready_tx: tokio::sync::oneshot::Sender<()>,
        cancel_third_rx: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut first_stream = open_authenticated_test_websocket(address, &cookie);
        let first_bootstrap =
            authenticate_test_websocket(&mut first_stream, &first_ticket, &build_id);
        assert_eq!(
            first_bootstrap.bootstrap.control_state,
            cm_web_protocol::ControlStateDto::ControlledByThisBrowser
        );
        assert!(
            first_bootstrap
                .bootstrap
                .capabilities
                .contains(&cm_web_protocol::CapabilityDto::QuickConnectPassword)
        );
        acknowledge_test_workspace(&mut first_stream, &first_bootstrap.bootstrap);
        let first_open = quick_connect_open_envelope(
            0xabc1,
            0xdef1,
            first_bootstrap.bootstrap.gateway_epoch.clone(),
            first_bootstrap.bootstrap.lease_generation.0,
        );
        send_test_client_frame(
            &mut first_stream,
            1,
            serde_json::to_string(&first_open).unwrap().as_bytes(),
        );
        assert_secret_upload_ready(
            &mut first_stream,
            &first_bootstrap.bootstrap.gateway_epoch,
            0xabc1,
            0xdef1,
            first_bootstrap.bootstrap.lease_generation.0,
        );
        first_ready_tx
            .send(())
            .expect("notify pending owner upload");
        close_first_rx
            .blocking_recv()
            .expect("close original controlling WebSocket");
        send_test_client_frame(&mut first_stream, 8, &[]);
        drop(first_stream);

        open_second_rx
            .blocking_recv()
            .expect("open replacement read-only WebSocket");
        let second_ticket = second_ticket_rx
            .blocking_recv()
            .expect("replacement WebSocket receives a fresh one-use ticket");
        let mut second_stream = open_authenticated_test_websocket(address, &second_cookie);
        let second_bootstrap =
            authenticate_test_websocket(&mut second_stream, &second_ticket, &build_id);
        assert_eq!(
            second_bootstrap.bootstrap.control_state,
            cm_web_protocol::ControlStateDto::ReadOnlyOtherBrowser
        );
        acknowledge_test_workspace(&mut second_stream, &second_bootstrap.bootstrap);
        second_bootstrap_tx
            .send(())
            .expect("replacement socket is bootstrapped read-only");
        claim_control_rx
            .blocking_recv()
            .expect("request control after old owner closed");

        let claim = request_control_envelope(
            0xabc2,
            second_bootstrap.bootstrap.gateway_epoch.clone(),
            second_bootstrap.bootstrap.lease_generation.0,
        );
        send_test_client_frame(
            &mut second_stream,
            1,
            serde_json::to_string(&claim).unwrap().as_bytes(),
        );
        let mut control_notifications = 0;
        loop {
            let (opcode, bytes) = read_test_server_frame(&mut second_stream);
            assert_eq!(opcode, 1, "control claim responds in JSON");
            if let Ok(reply) = serde_json::from_slice::<cm_web_protocol::ReplyEnvelope>(&bytes) {
                assert_eq!(reply.request_id, CanonicalUuid(Uuid::from_u128(0xabc2)));
                assert_eq!(
                    reply.gateway_epoch,
                    second_bootstrap.bootstrap.gateway_epoch
                );
                // RequestControl is stamped with the pre-claim lease. The
                // completed claim reply carries the newly adopted lease.
                assert_eq!(
                    reply.lease_generation.0,
                    second_bootstrap.bootstrap.lease_generation.0 + 1,
                    "control claim reply has stale lease context: result={:?}, error={:?}",
                    reply.result.0,
                    reply.error.0
                );
                assert!(matches!(
                    reply.result.0,
                    Some(cm_web_protocol::ResultDto::ControlTransferRequested {})
                ));
                assert!(reply.error.0.is_none());
                break;
            }
            let notification: cm_web_protocol::NotificationEnvelope =
                serde_json::from_slice(&bytes).expect("parse control-state notification");
            control_notifications += 1;
            assert!(control_notifications <= MAX_INTERLEAVED_CONTROL_NOTIFICATIONS);
            assert_eq!(
                notification.gateway_epoch,
                second_bootstrap.bootstrap.gateway_epoch
            );
            assert_eq!(
                notification.lease_generation.0,
                second_bootstrap.bootstrap.lease_generation.0 + 1
            );
            assert!(matches!(
                notification.notification,
                cm_web_protocol::NotificationDto::ControlChanged {
                    control: cm_web_protocol::ControlStateDto::ControlledByThisBrowser,
                }
            ));
        }
        claimed_control_tx
            .send(())
            .expect("control claim completed");
        open_next_upload_rx
            .blocking_recv()
            .expect("start upload under claimed lease");

        let second_open = quick_connect_open_envelope(
            0xabc3,
            0xdef3,
            second_bootstrap.bootstrap.gateway_epoch.clone(),
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        send_test_client_frame(
            &mut second_stream,
            1,
            serde_json::to_string(&second_open).unwrap().as_bytes(),
        );
        assert_secret_upload_ready(
            &mut second_stream,
            &second_bootstrap.bootstrap.gateway_epoch,
            0xabc3,
            0xdef3,
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        second_ready_tx
            .send(())
            .expect("notify next upload admitted");
        cancel_second_rx
            .blocking_recv()
            .expect("cancel second upload");
        send_quick_connect_cancel(
            &mut second_stream,
            &second_bootstrap.bootstrap,
            0xabc3,
            0xdef3,
            1,
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        second_cancelled_tx
            .send(())
            .expect("notify exact peer CANCEL completed");
        open_third_rx
            .blocking_recv()
            .expect("continue after observing the released reservation");

        let third_open = quick_connect_open_envelope(
            0xabc4,
            0xdef4,
            second_bootstrap.bootstrap.gateway_epoch.clone(),
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        send_test_client_frame(
            &mut second_stream,
            1,
            serde_json::to_string(&third_open).unwrap().as_bytes(),
        );
        assert_secret_upload_ready(
            &mut second_stream,
            &second_bootstrap.bootstrap.gateway_epoch,
            0xabc4,
            0xdef4,
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        third_ready_tx
            .send(())
            .expect("notify capacity freed by peer CANCEL");
        cancel_third_rx
            .blocking_recv()
            .expect("cancel final reservation");
        send_quick_connect_cancel(
            &mut second_stream,
            &second_bootstrap.bootstrap,
            0xabc4,
            0xdef4,
            2,
            second_bootstrap.bootstrap.lease_generation.0 + 1,
        );
        send_test_client_frame(&mut second_stream, 8, &[]);
    }

    #[tokio::test]
    async fn authenticated_websocket_reconnect_claims_control_and_releases_quick_connect_reservations()
     {
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let second_login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let auth_session_id = auth
            .authenticate_http_session(&login.cookie, None, false)
            .unwrap();
        let first_ticket = auth.issue_ticket(&login.cookie, &login.csrf_token).unwrap();
        let lease = Arc::new(GatewayLease::new());
        let app = QuickConnectHttpApplication::new();
        let service_state = Rc::clone(&app.service);
        let (bridge, mut bridge_owner) = crate::application_bridge::bridge_channel(0x771, app)
            .expect("create real application bridge over delivery-source fixture");
        let saved_wire_id = CanonicalUuid(Uuid::from_u128(0x772));
        let saved_owner = SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance: 1,
            lease_generation: 1,
        };
        bridge
            .session_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_with_rdp_resize_ready(
                &saved_wire_id,
                SessionId(0x773),
                7,
                saved_owner,
                cm_core::ConnectionKind::Ssh,
                false,
            )
            .expect("register existing saved session");

        let terminal_stream = Arc::new(Mutex::new(TerminalStreamRegistry::new(
            cm_core::StreamStagingBudget::native_gateway(),
        )));
        terminal_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(
                crate::streaming::terminal::TerminalSessionKey {
                    auth_session_id: saved_owner.auth_session_id,
                    socket_instance: saved_owner.socket_instance,
                    lease_generation: saved_owner.lease_generation,
                    wire_session_id: saved_wire_id.clone(),
                    session_generation: 7,
                },
                SessionId(0x773),
            )
            .expect("register native terminal stream for saved SSH session");

        let gateway_epoch = CanonicalUuid(Uuid::from_u128(0x774));
        let (shutdown_tx, shutdown) = watch::channel(false);
        let state = HttpState {
            auth: auth.clone(),
            package: Arc::new(VerifiedPackage::test_package()),
            external_origin: Arc::from("https://localhost:19443"),
            external_authority: Arc::from("localhost:19443"),
            bridge: bridge.clone(),
            gateway_epoch,
            lease: Arc::clone(&lease),
            transfers: Arc::new(Mutex::new(TransferRegistry::new())),
            terminal_stream,
            rdp_stream: Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            stream_staging_budget: cm_core::StreamStagingBudget::native_gateway(),
            bridge_epoch: 0x771,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            ready: Arc::new(AtomicBool::new(true)),
            shutdown: shutdown.clone(),
        };
        let connection_permit = ConnectionPermit {
            _permit: Arc::new(
                Arc::new(Semaphore::new(2))
                    .acquire_many_owned(2)
                    .await
                    .unwrap(),
            ),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = axum::Router::new()
            .route("/api/v1/websocket", axum::routing::get(websocket))
            .layer(axum::Extension(connection_permit))
            .with_state(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (first_ready_tx, first_ready_rx) = tokio::sync::oneshot::channel();
        let (close_first_tx, close_first_rx) = tokio::sync::oneshot::channel();
        let (open_second_tx, open_second_rx) = tokio::sync::oneshot::channel();
        let (second_ticket_tx, second_ticket_rx) = tokio::sync::oneshot::channel();
        let (second_bootstrap_tx, second_bootstrap_rx) = tokio::sync::oneshot::channel();
        let (claim_control_tx, claim_control_rx) = tokio::sync::oneshot::channel();
        let (claimed_control_tx, claimed_control_rx) = tokio::sync::oneshot::channel();
        let (open_next_upload_tx, open_next_upload_rx) = tokio::sync::oneshot::channel();
        let (second_ready_tx, second_ready_rx) = tokio::sync::oneshot::channel();
        let (cancel_second_tx, cancel_second_rx) = tokio::sync::oneshot::channel();
        let (second_cancelled_tx, second_cancelled_rx) = tokio::sync::oneshot::channel();
        let (open_third_tx, open_third_rx) = tokio::sync::oneshot::channel();
        let (third_ready_tx, third_ready_rx) = tokio::sync::oneshot::channel();
        let (cancel_third_tx, cancel_third_rx) = tokio::sync::oneshot::channel();
        let cookie = login.cookie.clone();
        let second_cookie = second_login.cookie.clone();
        let build_id = state.package.build_id().clone();
        let (owner_stop_tx, owner_stop_rx) = tokio::sync::oneshot::channel();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let owner_task = tokio::task::spawn_local(async move {
                    let mut stop = owner_stop_rx;
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut stop => {
                                loop {
                                    bridge_owner.pump_after(Default::default());
                                    if bridge_owner.is_drained() {
                                        return;
                                    }
                                    tokio::time::sleep(Duration::from_millis(1)).await;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(1)) => {
                                // The wake turn does not poll completed C1
                                // deliveries, so use the production bridge pump.
                                bridge_owner.pump_after(Default::default());
                            }
                        }
                    }
                });
                let test_case = tokio::task::spawn_local(async move {
                    let client = tokio::task::spawn_blocking(move || {
                        websocket_quick_connect_reconnect_case(
                            address,
                            cookie,
                            second_cookie,
                            first_ticket,
                            second_ticket_rx,
                            build_id,
                            first_ready_tx,
                            close_first_rx,
                            open_second_rx,
                            second_bootstrap_tx,
                            claim_control_rx,
                            claimed_control_tx,
                            open_next_upload_rx,
                            second_ready_tx,
                            cancel_second_rx,
                            second_cancelled_tx,
                            open_third_rx,
                            third_ready_tx,
                            cancel_third_rx,
                        )
                    });

                    first_ready_rx
                        .await
                        .expect("first socket has pending Quick Connect upload");
                    assert_eq!(service_state.borrow().reservations.len(), 1);
                    assert_eq!(service_state.borrow().provider_dispatches, 0);
                    close_first_tx.send(()).expect("close controlling socket");

                    tokio::time::timeout(Duration::from_secs(5), async {
                        loop {
                            let closed = {
                                let lease_state = lease
                                    .state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                lease_state.generation == 2 && lease_state.active_socket.is_none()
                            };
                            if closed {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .expect("old owner teardown advanced the real lease");
                    assert!(
                        service_state.borrow().reservations.is_empty(),
                        "close releases old exact reservation before authority advances"
                    );
                    assert_eq!(service_state.borrow().cancellations, 1);
                    second_ticket_tx
                        .send(
                            auth.issue_ticket(&second_login.cookie, &second_login.csrf_token)
                                .unwrap(),
                        )
                        .expect("issue fresh ticket after the first is consumed");
                    open_second_tx.send(()).expect("open replacement WebSocket");
                    second_bootstrap_rx
                        .await
                        .expect("replacement socket bootstrapped read-only");
                    // Workspace bootstrap reserves the full result budget
                    // until its writer receipt is processed by the owner.
                    tokio::time::timeout(Duration::from_secs(5), async {
                        while bridge.result_pool_used() != 0 {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .expect(
                        "replacement bootstrap result reservation was settled before control claim",
                    );
                    assert_eq!(
                        lease
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .generation,
                        2
                    );
                    claim_control_tx
                        .send(())
                        .expect("request control from replacement socket");
                    claimed_control_rx
                        .await
                        .expect("replacement socket claims control through RequestControl");
                    tokio::time::timeout(Duration::from_secs(5), async {
                        loop {
                            let claimed = {
                                let state = lease
                                    .state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                state.generation == 3 && state.active_socket == Some(2)
                            };
                            if claimed {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .expect("real control claim advanced replacement socket lease");
                    open_next_upload_tx
                        .send(())
                        .expect("open Quick Connect under claimed lease");
                    second_ready_rx
                        .await
                        .expect("next upload admitted after old close");
                    assert_eq!(service_state.borrow().reservations.len(), 1);
                    assert_eq!(service_state.borrow().provider_dispatches, 0);
                    cancel_second_tx.send(()).expect("exercise peer CANCEL");
                    second_cancelled_rx
                        .await
                        .expect("peer CANCEL reply was observed by the client");
                    assert!(
                        service_state.borrow().reservations.is_empty(),
                        "peer CANCEL releases the exact service reservation immediately"
                    );
                    assert_eq!(service_state.borrow().cancellations, 2);
                    open_third_tx
                        .send(())
                        .expect("admit next upload after peer CANCEL");
                    third_ready_rx
                        .await
                        .expect("peer CANCEL freed the exact service slot");
                    assert_eq!(service_state.borrow().reservations.len(), 1);
                    assert_eq!(service_state.borrow().provider_dispatches, 0);
                    cancel_third_tx
                        .send(())
                        .expect("release final test reservation");
                    client
                        .await
                        .expect("two-WebSocket protocol exercise completes");
                    let service = service_state.borrow();
                    assert!(service.reservations.is_empty());
                    assert_eq!(
                        service.cancellations, 3,
                        "owner close, peer CANCEL, and final cleanup release each exact reservation"
                    );
                    assert_eq!(
                        service.provider_dispatches, 0,
                        "no pending password reaches provider dispatch"
                    );
                    drop(service);
                    let sessions = bridge.session_registry();
                    let sessions = sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    assert!(
                        sessions.owner_for_core(SessionId(0x773), 7) == Some(saved_owner)
                            && sessions.wire_for_core(SessionId(0x773), 7)
                                == Some(saved_wire_id.clone()),
                        "saved-session binding survives real control transfer"
                    );
                });
                let result = test_case.await;
                let _ = shutdown_tx.send(true);
                server.abort();
                let _ = owner_stop_tx.send(());
                owner_task
                    .await
                    .expect("bridge owner drains before test teardown");
                assert!(
                    result.is_ok(),
                    "reconnect WebSocket scenario failed: {result:?}"
                );
            })
            .await;
    }

    #[test]
    fn stream_fastlane_yields_after_a_bounded_burst() {
        for burst in 0..STREAM_CHUNK_FASTLANE_BURST {
            assert!(stream_chunk_fastlane_allowed(true, burst));
        }
        assert!(!stream_chunk_fastlane_allowed(
            true,
            STREAM_CHUNK_FASTLANE_BURST
        ));
        assert!(!stream_chunk_fastlane_allowed(false, 0));
    }

    #[test]
    fn ready_control_streak_is_bounded_before_stream_service() {
        let mut messages_since_media = 0;
        for _ in 0..MAX_CONTROL_MESSAGES_BEFORE_MEDIA {
            assert!(control_message_allowed(messages_since_media));
            messages_since_media += 1;
        }
        assert!(!control_message_allowed(messages_since_media));
    }

    #[test]
    fn outbound_selection_defers_other_lanes_until_active_transfer_finishes() {
        use cm_web_protocol::{TransferPermit, TransferSessionBinding};

        let uuid = |value| CanonicalUuid(Uuid::from_u128(value));
        let epoch = uuid(90_000);
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch,
                lease_generation: 1,
            })
            .unwrap();
        let session = uuid(90_001);
        let mut queue = |id: CanonicalUuid, kind, consumer| {
            let permit = TransferPermit {
                transfer_id: id.clone(),
                kind,
                direction: TransferDirection::GatewayToBrowser,
                consumer,
                request_id: None,
                lease_generation: 1,
                session: (kind != TransferKindDto::WorkspaceSnapshot).then(|| {
                    TransferSessionBinding {
                        session_id: session.clone(),
                        generation: 1,
                    }
                }),
            };
            transfers
                .queue_outbound_owned(
                    socket,
                    permit,
                    TransferPayload::new(vec![0; kind.max_chunk_bytes() + 1]),
                    1,
                )
                .unwrap();
            id
        };
        let rdp = queue(
            uuid(90_010),
            TransferKindDto::RdpFrame,
            TransferConsumer::RdpSurface,
        );
        let terminal_a = queue(
            uuid(90_011),
            TransferKindDto::TerminalSnapshot,
            TransferConsumer::TerminalSurface,
        );
        let terminal_b = queue(
            uuid(90_012),
            TransferKindDto::TerminalSnapshot,
            TransferConsumer::TerminalSurface,
        );
        let clipboard = queue(
            uuid(90_013),
            TransferKindDto::ClipboardText,
            TransferConsumer::RemoteClipboardOffer,
        );
        let workspace = queue(
            uuid(90_016),
            TransferKindDto::WorkspaceSnapshot,
            TransferConsumer::WorkspaceSnapshot,
        );
        let mut workspace_pending = HashMap::from([(
            workspace.clone(),
            PendingWorkspaceTransfer {
                remaining_chunks: 2,
                expires_at: Instant::now() + Duration::from_secs(5),
            },
        )]);
        // Start a multi-chunk RDP transfer. Its active-send reservation must
        // not turn the next class's valid transfer into a socket failure.
        let record = transfers
            .prepare_outbound_record(socket, rdp.clone(), 2)
            .unwrap();
        transfers.outbound_record_sent(record, 2).unwrap();

        let mut terminal_order = VecDeque::from([terminal_b.clone(), terminal_a.clone()]);
        let no_terminal_record =
            prepare_next_queued_record(&mut transfers, socket, &mut terminal_order, 3, |id| {
                id == &terminal_a || id == &terminal_b
            })
            .unwrap();
        assert!(no_terminal_record.is_none());
        assert_eq!(
            terminal_order,
            VecDeque::from([terminal_b.clone(), terminal_a.clone()])
        );
        assert!(matches!(
            transfers.prepare_outbound_record(socket, clipboard.clone(), 3),
            Err(TransferError::OutboundBusy)
        ));
        let mut workspace_order = VecDeque::from([workspace.clone()]);
        assert!(
            prepare_next_queued_record(&mut transfers, socket, &mut workspace_order, 3, |id| id
                == &workspace,)
            .unwrap()
            .is_none()
        );
        assert_eq!(workspace_order, VecDeque::from([workspace.clone()]));

        // The RDP lane can finish its own active permit, after which terminal
        // selection resumes. A second terminal remains behind its own active
        // multi-chunk permit until that permit completes.
        let mut rdp_order = VecDeque::from([rdp.clone()]);
        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut rdp_order, 4, |id| id == &rdp)
                .unwrap()
                .unwrap();
        assert_eq!(selected, rdp);
        transfers.outbound_record_sent(record, 4).unwrap();

        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut terminal_order, 5, |id| {
                id == &terminal_a || id == &terminal_b
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, terminal_b);
        transfers.outbound_record_sent(record, 5).unwrap();
        terminal_order.push_back(selected.clone());

        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut terminal_order, 6, |id| {
                id == &terminal_a || id == &terminal_b
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, terminal_b);
        transfers.outbound_record_sent(record, 6).unwrap();

        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut terminal_order, 7, |id| {
                id == &terminal_a || id == &terminal_b
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, terminal_a);
        transfers.outbound_record_sent(record, 7).unwrap();
        terminal_order.push_back(selected.clone());
        assert!(
            prepare_next_queued_record(&mut transfers, socket, &mut workspace_order, 7, |id| id
                == &workspace,)
            .unwrap()
            .is_none()
        );
        let waiting_rdp = uuid(90_015);
        transfers
            .queue_outbound_owned(
                socket,
                TransferPermit {
                    transfer_id: waiting_rdp.clone(),
                    kind: TransferKindDto::RdpFrame,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::RdpSurface,
                    request_id: None,
                    lease_generation: 1,
                    session: Some(TransferSessionBinding {
                        session_id: session.clone(),
                        generation: 1,
                    }),
                },
                TransferPayload::new(vec![0; TransferKindDto::RdpFrame.max_chunk_bytes() + 1]),
                7,
            )
            .unwrap();
        let mut waiting_rdp_order = VecDeque::from([waiting_rdp.clone()]);
        assert!(
            prepare_next_queued_record(&mut transfers, socket, &mut waiting_rdp_order, 7, |id| id
                == &waiting_rdp,)
            .unwrap()
            .is_none()
        );
        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut terminal_order, 8, |id| {
                id == &terminal_a || id == &terminal_b
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, terminal_a);
        transfers.outbound_record_sent(record, 8).unwrap();
        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut waiting_rdp_order, 9, |id| {
                id == &waiting_rdp
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, waiting_rdp);
        transfers.outbound_record_sent(record, 9).unwrap();
        waiting_rdp_order.push_back(selected.clone());
        let (selected, record) =
            prepare_next_queued_record(&mut transfers, socket, &mut waiting_rdp_order, 10, |id| {
                id == &waiting_rdp
            })
            .unwrap()
            .unwrap();
        assert_eq!(selected, waiting_rdp);
        transfers.outbound_record_sent(record, 10).unwrap();

        for now_ms in 11..=12 {
            let (selected, record) = prepare_next_queued_record(
                &mut transfers,
                socket,
                &mut workspace_order,
                now_ms,
                |id| id == &workspace,
            )
            .unwrap()
            .unwrap();
            assert_eq!(selected, workspace);
            transfers.outbound_record_sent(record, now_ms).unwrap();
            assert!(workspace_record_sent(
                &selected,
                &mut workspace_pending,
                &mut workspace_order,
            ));
        }
        assert_eq!(
            workspace_pending.get(&workspace).unwrap().remaining_chunks,
            0
        );
        assert!(!settle_workspace_transfer(
            &terminal_a,
            &mut workspace_pending,
            &mut workspace_order,
        ));
        assert!(workspace_pending.contains_key(&workspace));
        assert!(settle_workspace_transfer(
            &workspace,
            &mut workspace_pending,
            &mut workspace_order,
        ));
        assert!(workspace_pending.is_empty());
        assert!(workspace_order.is_empty());

        // Clipboard preparation was deferred without consuming its queued
        // permit; it is eligible once the other DATA lane is idle.
        for now_ms in 13..=14 {
            let record = transfers
                .prepare_outbound_record(socket, clipboard.clone(), now_ms)
                .unwrap();
            transfers.outbound_record_sent(record, now_ms).unwrap();
        }
        let mut exhausted_order = VecDeque::from([clipboard.clone()]);
        assert!(matches!(
            prepare_next_queued_record(&mut transfers, socket, &mut exhausted_order, 15, |id| id
                == &clipboard,),
            Err(TransferError::NotReady)
        ));

        let unqueued = uuid(90_014);
        transfers
            .register_permit(
                socket,
                TransferPermit {
                    transfer_id: unqueued.clone(),
                    kind: TransferKindDto::TerminalSnapshot,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::TerminalSurface,
                    request_id: None,
                    lease_generation: 1,
                    session: Some(TransferSessionBinding {
                        session_id: session,
                        generation: 1,
                    }),
                },
                15,
            )
            .unwrap();
        let mut unqueued_order = VecDeque::from([unqueued.clone()]);
        assert!(matches!(
            prepare_next_queued_record(&mut transfers, socket, &mut unqueued_order, 16, |id| id
                == &unqueued,),
            Err(TransferError::NotReady)
        ));
    }

    #[tokio::test]
    async fn workspace_transfer_is_scheduled_only_after_reply_write_succeeds() {
        let id = CanonicalUuid(Uuid::from_u128(91_000));
        let mut pending = HashMap::new();
        let mut send_order = VecDeque::new();
        assert!(workspace_transfer_capacity_available(0));
        assert!(!workspace_transfer_capacity_available(
            cm_web_protocol::MAX_CONNECTION_PERMITS
        ));

        let failed = send_workspace_reply_then_schedule(
            std::future::ready(false),
            id.clone(),
            QueuedWorkspaceTransfer {
                chunk_count: 1,
                expires_at: Instant::now() + Duration::from_secs(5),
            },
            &mut pending,
            &mut send_order,
        )
        .await;
        assert!(!failed);
        assert!(pending.is_empty());
        assert!(send_order.is_empty());

        let sent = send_workspace_reply_then_schedule(
            std::future::ready(true),
            id.clone(),
            QueuedWorkspaceTransfer {
                chunk_count: 2,
                expires_at: Instant::now() + Duration::from_secs(5),
            },
            &mut pending,
            &mut send_order,
        )
        .await;
        assert!(sent);
        assert_eq!(send_order, VecDeque::from([id.clone()]));
        assert_eq!(pending.get(&id).unwrap().remaining_chunks, 2);
    }

    #[test]
    fn lease_adoption_preserves_transfer_sequences_for_live_socket() {
        let uuid = |value| CanonicalUuid(Uuid::from_u128(value));
        let epoch = uuid(700);
        let old_context = TransferSocketContext {
            endpoint: TransferEndpoint::Gateway,
            gateway_epoch: epoch.clone(),
            lease_generation: 2,
        };
        let peer_old_context = TransferSocketContext {
            endpoint: TransferEndpoint::Browser,
            gateway_epoch: epoch.clone(),
            lease_generation: 2,
        };
        let mut gateway = TransferRegistry::new();
        let mut browser = TransferRegistry::new();
        let gateway_socket = gateway.open_connection(old_context).unwrap();
        let browser_socket = browser.open_connection(peer_old_context).unwrap();

        let workspace_id = uuid(701);
        let workspace_permit = TransferPermit {
            transfer_id: workspace_id.clone(),
            kind: TransferKindDto::WorkspaceSnapshot,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::WorkspaceSnapshot,
            request_id: Some(uuid(702)),
            lease_generation: 2,
            session: None,
        };
        let workspace_payload = serde_json::json!({
            "workspace": {
                "revision": "1",
                "connections": [],
                "groups": [],
                "credentials": [],
                "credential_folders": [],
                "recovery_required": []
            }
        });
        let workspace_bytes = serde_json::to_vec(&workspace_payload).unwrap();
        gateway
            .queue_outbound_owned(
                gateway_socket,
                workspace_permit.clone(),
                TransferPayload::new(workspace_bytes.clone()),
                0,
            )
            .unwrap();
        browser
            .register_permit(browser_socket, workspace_permit, 0)
            .unwrap();
        let record = gateway
            .prepare_outbound_record(gateway_socket, workspace_id.clone(), 1)
            .unwrap();
        let workspace_record = gateway.outbound_record_bytes(&record).to_vec();
        let record_header =
            parse_binary_record(&workspace_record, TransferDirection::GatewayToBrowser)
                .unwrap()
                .header
                .clone();
        assert_eq!(record_header.record_seq, 0);
        gateway.outbound_record_sent(record, 1).unwrap();
        let mut workspace_record = workspace_record;
        assert_eq!(
            browser
                .receive_binary(
                    browser_socket,
                    TransferDirection::GatewayToBrowser,
                    &mut workspace_record,
                    2,
                )
                .unwrap(),
            TransferProgress::AckRequired
        );
        let ack = browser
            .prepare_ack(browser_socket, workspace_id.clone(), 2)
            .unwrap();
        let workspace_ack = browser.outbound_record_bytes(&ack).to_vec();
        assert_eq!(
            parse_binary_record(&workspace_ack, TransferDirection::BrowserToGateway)
                .unwrap()
                .header
                .record_seq,
            0
        );
        browser.outbound_record_sent(ack, 2).unwrap();
        let completed_workspace = browser
            .acknowledge_received(browser_socket, workspace_id.clone(), 2)
            .unwrap();
        let _validated_workspace = browser
            .validate_completed(completed_workspace, None)
            .unwrap();
        drop(_validated_workspace);
        let mut workspace_ack = workspace_ack;
        assert_eq!(
            gateway
                .receive_binary(
                    gateway_socket,
                    TransferDirection::BrowserToGateway,
                    &mut workspace_ack,
                    3,
                )
                .unwrap(),
            TransferProgress::Acknowledged
        );

        // A stale old-generation permit is invalidated during the context
        // update, while both peer registries keep their live socket counters.
        let stale_id = uuid(703);
        let stale_permit = TransferPermit {
            transfer_id: stale_id,
            kind: TransferKindDto::TerminalSnapshot,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::TerminalSurface,
            request_id: None,
            lease_generation: 2,
            session: Some(TransferSessionBinding {
                session_id: uuid(704),
                generation: 1,
            }),
        };
        gateway
            .register_permit(gateway_socket, stale_permit.clone(), 4)
            .unwrap();
        browser
            .register_permit(browser_socket, stale_permit, 4)
            .unwrap();
        let browser_context = TransferSocketContext {
            endpoint: TransferEndpoint::Browser,
            gateway_epoch: epoch,
            lease_generation: 3,
        };
        assert_eq!(
            update_transfer_lease_context(&mut gateway, gateway_socket, &uuid(700), 3, 5).unwrap(),
            1
        );
        assert_eq!(
            browser
                .update_context(browser_socket, browser_context, 5)
                .unwrap(),
            1
        );

        let terminal_id = uuid(705);
        let terminal_permit = TransferPermit {
            transfer_id: terminal_id.clone(),
            kind: TransferKindDto::TerminalSnapshot,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::TerminalSurface,
            request_id: None,
            lease_generation: 3,
            session: Some(TransferSessionBinding {
                session_id: uuid(706),
                generation: 1,
            }),
        };
        gateway
            .queue_outbound_owned(
                gateway_socket,
                terminal_permit.clone(),
                TransferPayload::new(b"frame".to_vec()),
                6,
            )
            .unwrap();
        browser
            .register_permit(browser_socket, terminal_permit, 6)
            .unwrap();
        let record = gateway
            .prepare_outbound_record(gateway_socket, terminal_id.clone(), 7)
            .unwrap();
        let terminal_record = gateway.outbound_record_bytes(&record).to_vec();
        assert_eq!(
            parse_binary_record(&terminal_record, TransferDirection::GatewayToBrowser)
                .unwrap()
                .header
                .record_seq,
            1,
            "adoption must not replay the already consumed workspace sequence"
        );
        gateway.outbound_record_sent(record, 7).unwrap();
        let mut terminal_record = terminal_record;
        assert_eq!(
            browser
                .receive_binary(
                    browser_socket,
                    TransferDirection::GatewayToBrowser,
                    &mut terminal_record,
                    8,
                )
                .unwrap(),
            TransferProgress::AckRequired
        );
        let ack = browser
            .prepare_ack(browser_socket, terminal_id.clone(), 8)
            .unwrap();
        let terminal_ack = browser.outbound_record_bytes(&ack).to_vec();
        assert_eq!(
            parse_binary_record(&terminal_ack, TransferDirection::BrowserToGateway)
                .unwrap()
                .header
                .record_seq,
            1,
            "adoption must preserve the peer's acknowledgement counter too"
        );
        browser.outbound_record_sent(ack, 8).unwrap();
        let mut terminal_ack = terminal_ack;
        assert_eq!(
            gateway
                .receive_binary(
                    gateway_socket,
                    TransferDirection::BrowserToGateway,
                    &mut terminal_ack,
                    9,
                )
                .unwrap(),
            TransferProgress::Acknowledged
        );
    }

    #[test]
    fn cancelling_one_terminal_transfer_preserves_sibling_permit_on_same_socket() {
        let uuid = |value| CanonicalUuid(Uuid::from_u128(value));
        let epoch = uuid(100);
        let first_id = uuid(101);
        let second_id = uuid(102);
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch.clone(),
                lease_generation: 7,
            })
            .unwrap();
        for (transfer_id, session) in [
            (first_id.clone(), uuid(201)),
            (second_id.clone(), uuid(202)),
        ] {
            transfers
                .queue_outbound_owned(
                    socket,
                    TransferPermit {
                        transfer_id,
                        kind: TransferKindDto::TerminalSnapshot,
                        direction: TransferDirection::GatewayToBrowser,
                        consumer: TransferConsumer::TerminalSurface,
                        request_id: None,
                        lease_generation: 7,
                        session: Some(TransferSessionBinding {
                            session_id: session,
                            generation: 1,
                        }),
                    },
                    TransferPayload::new(vec![b'x']),
                    0,
                )
                .unwrap();
        }

        let cancel = transfers
            .prepare_cancel(
                socket,
                first_id.clone(),
                TransferDirection::GatewayToBrowser,
            )
            .unwrap();
        transfers.outbound_record_sent(cancel, 1).unwrap();
        // A successfully sent local CANCEL settles only its own permit; it does not
        // wait for a peer confirmation before another transfer can make progress.
        assert_eq!(transfers.usage().live_permits, 1);

        let data = transfers
            .prepare_outbound_record(socket, second_id.clone(), 1)
            .unwrap();
        let header = cm_web_protocol::parse_binary_record(
            transfers.outbound_record_bytes(&data),
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .header
        .clone();
        transfers.outbound_record_sent(data, 3).unwrap();
        let ack = cm_web_protocol::encode_binary_record_header(
            &BinaryRecordHeader {
                kind: header.kind,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: epoch,
                transfer_id: second_id,
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            &[],
            TransferDirection::BrowserToGateway,
        )
        .unwrap();
        let mut ack = ack.to_vec();
        assert_eq!(
            transfers
                .receive_binary(socket, TransferDirection::BrowserToGateway, &mut ack, 4,)
                .unwrap(),
            TransferProgress::Acknowledged
        );
        assert_eq!(transfers.usage().live_permits, 0);
    }

    #[test]
    fn late_ack_for_locally_cancelled_transfer_is_a_protocol_error() {
        let uuid = |value| CanonicalUuid(Uuid::from_u128(value));
        let epoch = uuid(300);
        let transfer_id = uuid(301);
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch.clone(),
                lease_generation: 7,
            })
            .unwrap();
        transfers
            .queue_outbound_owned(
                socket,
                TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::TerminalSnapshot,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::TerminalSurface,
                    request_id: None,
                    lease_generation: 7,
                    session: Some(TransferSessionBinding {
                        session_id: uuid(302),
                        generation: 1,
                    }),
                },
                TransferPayload::new(vec![b'x']),
                0,
            )
            .unwrap();
        let cancel = transfers
            .prepare_cancel(
                socket,
                transfer_id.clone(),
                TransferDirection::GatewayToBrowser,
            )
            .unwrap();
        transfers.outbound_record_sent(cancel, 1).unwrap();
        assert_eq!(transfers.usage().live_permits, 0);

        let late_ack = cm_web_protocol::encode_binary_record_header(
            &BinaryRecordHeader {
                kind: TransferKindDto::TerminalSnapshot,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: epoch,
                transfer_id,
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            &[],
            TransferDirection::BrowserToGateway,
        )
        .unwrap();
        let mut late_ack = late_ack.to_vec();
        assert!(
            transfers
                .receive_binary(
                    socket,
                    TransferDirection::BrowserToGateway,
                    &mut late_ack,
                    2,
                )
                .is_err()
        );
    }

    #[test]
    fn closed_terminal_cancellation_settles_only_its_transfer_and_preserves_sibling() {
        let uuid = |value| Uuid::from_u128(value);
        let owner = SessionOwner {
            auth_session_id: uuid(401),
            socket_instance: 8,
            lease_generation: 7,
        };
        let key = |wire_id, generation| TerminalSessionKey {
            auth_session_id: owner.auth_session_id,
            socket_instance: owner.socket_instance,
            lease_generation: owner.lease_generation,
            wire_session_id: CanonicalUuid(uuid(wire_id)),
            session_generation: generation,
        };
        let first_key = key(402, 1);
        let second_key = key(403, 1);
        let first_session = SessionId(41);
        let second_session = SessionId(42);
        let first_id = CanonicalUuid(uuid(404));
        let second_id = CanonicalUuid(uuid(405));
        let staging = StreamStagingBudget::native_gateway();
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let terminal_stream = Arc::new(Mutex::new(TerminalStreamRegistry::new(staging)));
        let transfers = Arc::new(Mutex::new(TransferRegistry::new()));
        let transfer_socket = transfers
            .lock()
            .unwrap()
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: CanonicalUuid(uuid(406)),
                lease_generation: owner.lease_generation,
            })
            .unwrap();

        let grid = || GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                NonZeroU64::new(1).unwrap(),
            ),
            size: TerminalSize { rows: 1, cols: 1 },
            cells: vec![Cell::default()],
            cursor: CursorState {
                row: 0,
                col: 0,
                visible: true,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        };
        let mut pending = HashMap::new();
        let mut send_order = VecDeque::new();
        for (terminal_key, session, transfer_id) in [
            (&first_key, first_session, &first_id),
            (&second_key, second_session, &second_id),
        ] {
            terminal_stream
                .lock()
                .unwrap()
                .register(terminal_key.clone(), session)
                .unwrap();
            let delivery = notifications
                .prepare(AppNotification::TerminalSurface {
                    session_id: session,
                    session_generation: terminal_key.session_generation,
                    surface: Arc::new(grid()),
                })
                .unwrap();
            let announcement = {
                let mut terminal = terminal_stream.lock().unwrap();
                terminal
                    .enqueue(terminal_key, transfer_id.clone(), delivery)
                    .unwrap();
                let announcement = terminal.next_announcement_for_owner(owner).unwrap();
                terminal
                    .announcement_sent(&announcement, std::time::Instant::now())
                    .unwrap();
                announcement
            };
            assert_eq!(announcement.key, *terminal_key);
            let (payload_bytes, payload_credit) = terminal_stream
                .lock()
                .unwrap()
                .take_transfer_payload(terminal_key, transfer_id)
                .unwrap()
                .into_parts();
            transfers
                .lock()
                .unwrap()
                .queue_outbound_owned(
                    transfer_socket,
                    TransferPermit {
                        transfer_id: transfer_id.clone(),
                        kind: TransferKindDto::TerminalSnapshot,
                        direction: TransferDirection::GatewayToBrowser,
                        consumer: TransferConsumer::TerminalSurface,
                        request_id: None,
                        lease_generation: owner.lease_generation,
                        session: Some(TransferSessionBinding {
                            session_id: terminal_key.wire_session_id.clone(),
                            generation: terminal_key.session_generation,
                        }),
                    },
                    TransferPayload::new_with_retention(payload_bytes, Box::new(payload_credit)),
                    0,
                )
                .unwrap();
            pending.insert(
                transfer_id.clone(),
                PendingTerminalTransfer {
                    key: terminal_key.clone(),
                    remaining_chunks: 1,
                    expires_at: Instant::now() + Duration::from_secs(30),
                },
            );
            send_order.push_back(transfer_id.clone());
        }

        // Closing a queued producer slot marks exactly its transfer for the
        // real owner-scoped cancellation poll.
        terminal_stream.lock().unwrap().close(&first_key).unwrap();
        let cancellations = terminal_stream
            .lock()
            .unwrap()
            .pending_cancellations_for_owner(owner);
        assert_eq!(
            cancellations,
            vec![
                crate::streaming::terminal::TerminalRecoveryAction::CancelTransfer {
                    key: first_key.clone(),
                    transfer_id: first_id.clone(),
                }
            ]
        );
        let cancel_record = transfers
            .lock()
            .unwrap()
            .prepare_cancel(
                transfer_socket,
                first_id.clone(),
                TransferDirection::GatewayToBrowser,
            )
            .unwrap();
        // This is the production post-send settlement routine; the test does
        // not fabricate a Browser CANCEL/ACK to confirm our local CANCEL.
        let mut failure_reported = false;
        assert!(settle_sent_terminal_cancel(
            &transfers,
            &terminal_stream,
            cancel_record,
            1,
            &mut pending,
            &mut send_order,
            &first_key,
            &first_id,
            &mut failure_reported,
        ));
        assert!(!pending.contains_key(&first_id));
        assert!(pending.contains_key(&second_id));
        assert_eq!(send_order, VecDeque::from([second_id.clone()]));
        assert_eq!(transfers.lock().unwrap().usage().live_permits, 1);

        let (sibling_header, sibling_record) = {
            let mut transfers = transfers.lock().unwrap();
            let record = transfers
                .prepare_outbound_record(transfer_socket, second_id.clone(), 1)
                .unwrap();
            let header = cm_web_protocol::parse_binary_record(
                transfers.outbound_record_bytes(&record),
                TransferDirection::GatewayToBrowser,
            )
            .unwrap()
            .header
            .clone();
            (header, record)
        };
        transfers
            .lock()
            .unwrap()
            .outbound_record_sent(sibling_record, 2)
            .unwrap();
        let ack = cm_web_protocol::encode_binary_record_header(
            &BinaryRecordHeader {
                kind: sibling_header.kind,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: CanonicalUuid(uuid(406)),
                transfer_id: second_id.clone(),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            &[],
            TransferDirection::BrowserToGateway,
        )
        .unwrap();
        let mut ack = ack.to_vec();
        assert_eq!(
            transfers
                .lock()
                .unwrap()
                .receive_binary(
                    transfer_socket,
                    TransferDirection::BrowserToGateway,
                    &mut ack,
                    3,
                )
                .unwrap(),
            TransferProgress::Acknowledged
        );
        terminal_stream
            .lock()
            .unwrap()
            .acknowledged(&second_key, &second_id, std::time::Instant::now())
            .unwrap();
        assert_eq!(transfers.lock().unwrap().usage().live_permits, 0);
    }

    #[test]
    fn per_socket_maintenance_expiry_settles_exact_terminal_and_preserves_other_socket() {
        let uuid = |value| Uuid::from_u128(value);
        let first_owner = SessionOwner {
            auth_session_id: uuid(501),
            socket_instance: 11,
            lease_generation: 7,
        };
        let second_owner = SessionOwner {
            auth_session_id: uuid(502),
            socket_instance: 12,
            lease_generation: 7,
        };
        let first_key = TerminalSessionKey {
            auth_session_id: first_owner.auth_session_id,
            socket_instance: first_owner.socket_instance,
            lease_generation: first_owner.lease_generation,
            wire_session_id: CanonicalUuid(uuid(503)),
            session_generation: 1,
        };
        let second_key = TerminalSessionKey {
            auth_session_id: second_owner.auth_session_id,
            socket_instance: second_owner.socket_instance,
            lease_generation: second_owner.lease_generation,
            wire_session_id: CanonicalUuid(uuid(504)),
            session_generation: 1,
        };
        let first_id = CanonicalUuid(uuid(505));
        let second_id = CanonicalUuid(uuid(506));
        let epoch = CanonicalUuid(uuid(507));
        let mut transfer_registry = TransferRegistry::new();
        let first_socket = transfer_registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch.clone(),
                lease_generation: first_owner.lease_generation,
            })
            .unwrap();
        let second_socket = transfer_registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch,
                lease_generation: second_owner.lease_generation,
            })
            .unwrap();
        let staging = StreamStagingBudget::native_gateway();
        let notifications = NotificationBudget::with_stream_staging_budget(staging.clone());
        let terminal_stream = Arc::new(Mutex::new(TerminalStreamRegistry::new(staging)));
        let grid = || GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                NonZeroU64::new(1).unwrap(),
            ),
            size: TerminalSize { rows: 1, cols: 1 },
            cells: vec![Cell::default()],
            cursor: CursorState {
                row: 0,
                col: 0,
                visible: true,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        };
        let mut pending = HashMap::new();
        for (owner, key, session_id, transfer_id, socket, created_ms) in [
            (
                first_owner,
                &first_key,
                SessionId(51),
                &first_id,
                first_socket,
                0,
            ),
            (
                second_owner,
                &second_key,
                SessionId(52),
                &second_id,
                second_socket,
                29_000,
            ),
        ] {
            terminal_stream
                .lock()
                .unwrap()
                .register(key.clone(), session_id)
                .unwrap();
            let delivery = notifications
                .prepare(AppNotification::TerminalSurface {
                    session_id,
                    session_generation: key.session_generation,
                    surface: Arc::new(grid()),
                })
                .unwrap();
            let announcement = {
                let mut terminal = terminal_stream.lock().unwrap();
                terminal
                    .enqueue(key, transfer_id.clone(), delivery)
                    .unwrap();
                let announcement = terminal.next_announcement_for_owner(owner).unwrap();
                terminal
                    .announcement_sent(&announcement, std::time::Instant::now())
                    .unwrap();
                announcement
            };
            let (bytes, credit) = terminal_stream
                .lock()
                .unwrap()
                .take_transfer_payload(key, transfer_id)
                .unwrap()
                .into_parts();
            transfer_registry
                .queue_outbound_owned(
                    socket,
                    TransferPermit {
                        transfer_id: transfer_id.clone(),
                        kind: TransferKindDto::TerminalSnapshot,
                        direction: TransferDirection::GatewayToBrowser,
                        consumer: TransferConsumer::TerminalSurface,
                        request_id: None,
                        lease_generation: owner.lease_generation,
                        session: Some(TransferSessionBinding {
                            session_id: key.wire_session_id.clone(),
                            generation: key.session_generation,
                        }),
                    },
                    TransferPayload::new_with_retention(bytes, Box::new(credit)),
                    created_ms,
                )
                .unwrap();
            if owner == first_owner {
                assert_eq!(announcement.key, first_key);
                pending.insert(
                    transfer_id.clone(),
                    PendingTerminalTransfer {
                        key: key.clone(),
                        remaining_chunks: 1,
                        expires_at: Instant::now() + Duration::from_secs(30),
                    },
                );
            } else {
                assert_eq!(announcement.key, second_key);
            }
        }

        let app = TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default())));
        let (bridge, _owner) = crate::application_bridge::bridge_channel(508, app).unwrap();
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let state = HttpState {
            auth: test_auth(),
            package: Arc::new(VerifiedPackage::test_package()),
            external_origin: Arc::from("https://localhost:19443"),
            external_authority: Arc::from("localhost:19443"),
            bridge,
            gateway_epoch: CanonicalUuid(uuid(507)),
            lease: Arc::new(GatewayLease::new()),
            transfers: Arc::new(Mutex::new(transfer_registry)),
            terminal_stream: Arc::clone(&terminal_stream),
            rdp_stream: Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            stream_staging_budget: cm_core::StreamStagingBudget::native_gateway(),
            bridge_epoch: 508,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            ready: Arc::new(AtomicBool::new(true)),
            shutdown,
        };
        let mut send_order = VecDeque::from([first_id.clone()]);
        let mut clipboard_offers =
            crate::clipboard_transfer::ClipboardOffers::new(state.stream_staging_budget.clone());
        let mut rdp_pending = HashMap::new();
        let mut rdp_order = VecDeque::new();
        let recoveries = expire_socket_transfers_at(
            &state,
            first_socket,
            Some(first_owner),
            (&mut pending, &mut send_order),
            (&mut rdp_pending, &mut rdp_order),
            &mut clipboard_offers,
            30_000,
        )
        .unwrap();
        assert!(pending.is_empty());
        assert!(send_order.is_empty());
        assert_eq!(
            recoveries,
            vec![(
                first_owner,
                crate::streaming::terminal::TerminalRecoveryAction::ResyncSurface {
                    session_id: SessionId(51),
                    generation: 1,
                }
            )]
        );
        assert_eq!(state.transfers.lock().unwrap().usage().live_permits, 1);
        let record = state
            .transfers
            .lock()
            .unwrap()
            .prepare_outbound_record(second_socket, second_id.clone(), 30_001)
            .unwrap();
        state
            .transfers
            .lock()
            .unwrap()
            .outbound_record_sent(record, 30_001)
            .unwrap();
        assert_eq!(state.transfers.lock().unwrap().usage().live_permits, 1);
    }

    #[tokio::test]
    async fn served_static_route_keeps_no_cache_and_exact_etag_through_http_middleware() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let app = TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default())));
        let (bridge, _owner) = crate::application_bridge::bridge_channel(11, app).unwrap();
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let state = HttpState {
            auth,
            package: Arc::new(VerifiedPackage::test_package()),
            external_origin: Arc::from("https://localhost:19443"),
            external_authority: Arc::from("localhost:19443"),
            bridge,
            gateway_epoch: CanonicalUuid(uuid::Uuid::from_u128(11)),
            lease: Arc::new(GatewayLease::new()),
            transfers: Arc::new(Mutex::new(TransferRegistry::new())),
            terminal_stream: Arc::new(Mutex::new(TerminalStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            rdp_stream: Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            stream_staging_budget: cm_core::StreamStagingBudget::native_gateway(),
            bridge_epoch: 11,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            ready: Arc::new(AtomicBool::new(true)),
            shutdown: shutdown_rx.clone(),
        };
        let connections = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
        let server = tokio::spawn(serve_listener(listener, state, shutdown_rx, connections));

        let address_copy = address;
        let cookie = login.cookie.clone();
        let handshake = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address_copy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(stream, "GET /api/v1/ws HTTP/1.1\r\nHost: localhost:19443\r\nOrigin: https://localhost:19443\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {SESSION_COOKIE_NAME}={cookie}\r\n\r\n").unwrap();
            let mut response = Vec::new();
            let mut byte = [0u8; 1];
            while !response.ends_with(b"\r\n\r\n") {
                assert!(response.len() < 16 * 1024);
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                response.push(byte[0]);
            }
            String::from_utf8(response).unwrap()
        })
        .await
        .unwrap();
        assert!(handshake.starts_with("HTTP/1.1 101"), "{handshake}");
        let connection = handshake
            .lines()
            .find_map(|line| {
                line.strip_prefix("connection: ")
                    .or_else(|| line.strip_prefix("Connection: "))
            })
            .expect("101 Connection header");
        assert!(
            connection
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        );
        assert!(
            !connection
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        );

        let address_copy = address;
        let denied = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address_copy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(stream, "GET /api/v1/manifest HTTP/1.1\r\nHost: localhost:19443\r\nOrigin: https://attacker.example\r\n\r\n").unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            String::from_utf8(response).unwrap()
        })
        .await
        .unwrap();
        assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
        assert!(
            denied
                .to_ascii_lowercase()
                .contains("connection: close\r\n"),
            "{denied}"
        );

        let address_copy = address;
        let first = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address_copy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(stream, "GET /assets/bootstrap.js HTTP/1.1\r\nHost: localhost:19443\r\nOrigin: https://localhost:19443\r\n\r\n").unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            response
        }).await.unwrap();
        let first = String::from_utf8(first).unwrap();
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(
            first.to_ascii_lowercase().contains("connection: close\r\n"),
            "{first}"
        );
        assert!(
            first
                .to_ascii_lowercase()
                .contains("cache-control: no-cache\r\n"),
            "{first}"
        );
        let etag = first
            .lines()
            .find_map(|line| {
                line.strip_prefix("etag: ")
                    .or_else(|| line.strip_prefix("ETag: "))
            })
            .unwrap()
            .to_owned();

        let address_copy = address;
        let second = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address_copy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(stream, "GET /assets/bootstrap.js HTTP/1.1\r\nHost: localhost:19443\r\nOrigin: https://localhost:19443\r\nIf-None-Match: {etag}\r\n\r\n").unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            response
        }).await.unwrap();
        let second = String::from_utf8(second).unwrap();
        assert!(second.starts_with("HTTP/1.1 304"), "{second}");
        assert!(
            second
                .to_ascii_lowercase()
                .contains("connection: close\r\n"),
            "{second}"
        );
        assert!(
            second
                .to_ascii_lowercase()
                .contains("cache-control: no-cache\r\n"),
            "{second}"
        );

        let address_copy = address;
        let query = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address_copy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(stream, "GET /assets/bootstrap.js?v=1 HTTP/1.1\r\nHost: localhost:19443\r\nOrigin: https://localhost:19443\r\n\r\n").unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            response
        }).await.unwrap();
        let query = String::from_utf8(query).unwrap();
        assert!(query.starts_with("HTTP/1.1 404"), "{query}");
        assert!(
            query.to_ascii_lowercase().contains("connection: close\r\n"),
            "{query}"
        );
        let _ = shutdown_tx.send(true);
        server.await.unwrap().unwrap();
    }

    async fn slow_writer_route(
        upgrade: WebSocketUpgrade,
        State(timeout_observed): State<tokio::sync::mpsc::UnboundedSender<Option<Duration>>>,
    ) -> Response {
        upgrade
            .max_frame_size(1_048_576)
            .max_message_size(1_048_576)
            .on_upgrade(move |mut socket| async move {
                let bytes = Bytes::from(vec![b'x'; 1_048_576]);
                let mut timed_out_after = None;
                for _ in 0..256 {
                    let started = Instant::now();
                    if send_ws_message_before(
                        &mut socket,
                        Message::Binary(bytes.clone()),
                        Instant::now() + Duration::from_millis(100),
                    )
                    .await
                    .is_err()
                    {
                        timed_out_after = Some(started.elapsed());
                        break;
                    }
                }
                let _ = timeout_observed.send(timed_out_after);
            })
    }

    #[derive(Clone)]
    struct RetiredCloseFixture {
        state: HttpState,
        authority: Arc<Mutex<Option<SocketAuthority>>>,
        audit: tokio::sync::mpsc::UnboundedSender<(usize, usize, bool)>,
        include_partial_rdp: bool,
        wire_session_id: CanonicalUuid,
        core_session_id: SessionId,
        session_generation: u64,
    }

    async fn retired_close_route(
        State(fixture): State<RetiredCloseFixture>,
        upgrade: WebSocketUpgrade,
    ) -> Response {
        upgrade.on_upgrade(move |mut socket| async move {
            let Some(authority) = fixture
                .authority
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            else {
                return;
            };
            let owner = SessionOwner {
                auth_session_id: authority.auth_session_id.as_uuid(),
                socket_instance: authority.socket_instance,
                lease_generation: authority.lease_generation,
            };
            let transfer_socket = fixture
                .state
                .transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open_connection(TransferSocketContext {
                    endpoint: TransferEndpoint::Gateway,
                    gateway_epoch: fixture.state.gateway_epoch.clone(),
                    lease_generation: owner.lease_generation,
                })
                .expect("test transfer socket");
            let sibling_wire_session_id = CanonicalUuid(Uuid::from_u128(0x994));
            let transfer_id = CanonicalUuid(Uuid::from_u128(0x991));
            {
                let mut transfers = fixture
                    .state
                    .transfers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                transfers
                    .register_permit(
                        transfer_socket,
                        TransferPermit {
                            transfer_id,
                            kind: TransferKindDto::TerminalSnapshot,
                            direction: TransferDirection::GatewayToBrowser,
                            consumer: TransferConsumer::TerminalSurface,
                            request_id: None,
                            lease_generation: owner.lease_generation,
                            session: Some(TransferSessionBinding {
                                session_id: fixture.wire_session_id.clone(),
                                generation: fixture.session_generation,
                            }),
                        },
                        monotonic_ms(),
                    )
                    .expect("session-bound test transfer permit");
                transfers
                    .register_permit(
                        transfer_socket,
                        TransferPermit {
                            transfer_id: CanonicalUuid(Uuid::from_u128(0x995)),
                            kind: TransferKindDto::TerminalSnapshot,
                            direction: TransferDirection::GatewayToBrowser,
                            consumer: TransferConsumer::TerminalSurface,
                            request_id: None,
                            lease_generation: owner.lease_generation,
                            session: Some(TransferSessionBinding {
                                session_id: sibling_wire_session_id.clone(),
                                generation: fixture.session_generation + 1,
                            }),
                        },
                        monotonic_ms(),
                    )
                    .expect("sibling session transfer permit");
            }
            let mut rdp_transfers = HashMap::new();
            let mut rdp_send_order = VecDeque::new();
            if fixture.include_partial_rdp {
                let rdp_id = CanonicalUuid(Uuid::from_u128(0x992));
                let payload = vec![0_u8; TransferKindDto::RdpFrame.max_chunk_bytes() + 1];
                fixture
                    .state
                    .transfers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .queue_outbound_owned(
                        transfer_socket,
                        TransferPermit {
                            transfer_id: rdp_id.clone(),
                            kind: TransferKindDto::RdpFrame,
                            direction: TransferDirection::GatewayToBrowser,
                            consumer: TransferConsumer::RdpSurface,
                            request_id: None,
                            lease_generation: owner.lease_generation,
                            session: Some(TransferSessionBinding {
                                session_id: fixture.wire_session_id.clone(),
                                generation: fixture.session_generation,
                            }),
                        },
                        TransferPayload::new(payload),
                        monotonic_ms(),
                    )
                    .expect("partial RDP transfer permit");
                let (record, bytes) = {
                    let mut transfers = fixture
                        .state
                        .transfers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let record = transfers
                        .prepare_outbound_record(transfer_socket, rdp_id.clone(), monotonic_ms())
                        .expect("first RDP data chunk");
                    let bytes = Bytes::copy_from_slice(transfers.outbound_record_bytes(&record));
                    (record, bytes)
                };
                send_ws_message(&mut socket, Message::Binary(bytes))
                    .await
                    .expect("send first RDP chunk");
                fixture
                    .state
                    .transfers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .outbound_record_sent(record, monotonic_ms())
                    .expect("commit first RDP chunk");
                rdp_transfers.insert(
                    rdp_id.clone(),
                    PendingRdpTransfer {
                        key: TerminalSessionKey {
                            auth_session_id: owner.auth_session_id,
                            socket_instance: owner.socket_instance,
                            lease_generation: owner.lease_generation,
                            wire_session_id: fixture.wire_session_id.clone(),
                            session_generation: fixture.session_generation,
                        },
                        metadata: crate::streaming::rdp::RdpFrameMetadata {
                            session_id: fixture.core_session_id,
                            generation: fixture.session_generation,
                            epoch: 1,
                            sequence: 1,
                            base_sequence: None,
                            width: 1,
                            height: 1,
                            tile_count: 1,
                        },
                        remaining_chunks: 1,
                        retiring: false,
                        expires_at: Instant::now() + Duration::from_secs(30),
                        assembly_deadline: Instant::now() + Duration::from_secs(5),
                    },
                );
                rdp_send_order.push_back(rdp_id);
            }

            let notification_budget = NotificationBudget::new();
            let notification = notification_budget
                .prepare(AppNotification::RemoteClipboardOfferedText {
                    session_id: fixture.core_session_id,
                    session_generation: fixture.session_generation,
                    revision: 1,
                    text: Arc::new(String::from("test clipboard")),
                })
                .expect("test clipboard offer");
            let mut clipboard_offers = crate::clipboard_transfer::ClipboardOffers::new(
                fixture.state.stream_staging_budget.clone(),
            );
            clipboard_offers
                .offer(
                    crate::clipboard_transfer::ClipboardSessionKey {
                        owner,
                        wire_session_id: fixture.wire_session_id.clone(),
                        core_session_id: fixture.core_session_id,
                        generation: fixture.session_generation,
                    },
                    CanonicalUuid(Uuid::from_u128(0x992)),
                    notification,
                )
                .expect("retain test clipboard offer");
            let sibling_notification = notification_budget
                .prepare(AppNotification::RemoteClipboardOfferedText {
                    session_id: SessionId(fixture.core_session_id.0 + 1),
                    session_generation: fixture.session_generation + 1,
                    revision: 1,
                    text: Arc::new(String::from("sibling clipboard")),
                })
                .expect("sibling clipboard offer");
            clipboard_offers
                .offer(
                    crate::clipboard_transfer::ClipboardSessionKey {
                        owner,
                        wire_session_id: sibling_wire_session_id,
                        core_session_id: SessionId(fixture.core_session_id.0 + 1),
                        generation: fixture.session_generation + 1,
                    },
                    CanonicalUuid(Uuid::from_u128(0x996)),
                    sibling_notification,
                )
                .expect("retain sibling clipboard offer");

            let authenticated_socket = Arc::new(AtomicBool::new(true));
            let mut workspace_transfers = HashMap::new();
            let mut workspace_send_order = VecDeque::new();
            let mut secret_uploads = HashMap::new();
            let mut pending_keyboard_interactive = None;
            let mut quick_connect_uploads = HashMap::new();
            let mut import_preview = ImportPreviewSlot::default();
            let mut pending_import_upload = None;
            let mut pending_text_paste = None;
            if let Some(Ok(Message::Text(text))) = socket.recv().await {
                let _ = handle_command_text(
                    &mut socket,
                    &fixture.state,
                    &authority,
                    &authenticated_socket,
                    transfer_socket,
                    &mut rdp_transfers,
                    &mut rdp_send_order,
                    &mut workspace_transfers,
                    &mut workspace_send_order,
                    &mut secret_uploads,
                    &mut pending_keyboard_interactive,
                    &mut quick_connect_uploads,
                    &mut import_preview,
                    &mut pending_import_upload,
                    false,
                    false,
                    false,
                    &mut pending_text_paste,
                    &mut clipboard_offers,
                    text.as_bytes(),
                )
                .await;
            }
            let (live_permits, receipt_present) = {
                let transfers = fixture
                    .state
                    .transfers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let sessions = fixture.state.bridge.session_registry();
                let receipt_present = sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .lookup_retired_close(
                        &fixture.wire_session_id,
                        fixture.session_generation,
                        owner,
                    )
                    .is_ok();
                (transfers.usage().live_permits, receipt_present)
            };
            let _ = fixture.audit.send((
                live_permits,
                notification_budget.retained_records(),
                receipt_present,
            ));
            close_transfer_socket(&fixture.state, transfer_socket);
        })
    }

    fn websocket_text_roundtrip(address: std::net::SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).expect("connect test WebSocket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket write timeout");
        stream
            .write_all(
                format!(
                    "GET /retired-close HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write test WebSocket handshake");
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            assert!(response.len() < 16 * 1024, "oversized handshake response");
            assert_eq!(stream.read(&mut byte).expect("read handshake"), 1);
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 101"), "{response:?}");

        let mask = [0x19, 0x37, 0x55, 0x73];
        let mut frame = vec![0x81];
        match payload.len() {
            length @ 0..=125 => frame.push(0x80 | length as u8),
            length @ 126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => panic!("test WebSocket payload too large: {length}"),
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| *byte ^ mask[index % 4]),
        );
        stream
            .write_all(&frame)
            .expect("write masked command frame");

        let mut header = [0u8; 2];
        stream
            .read_exact(&mut header)
            .expect("read reply frame header");
        assert_eq!(header[0] & 0x0f, 1, "reply must be a text frame");
        assert_eq!(header[1] & 0x80, 0, "server frames must be unmasked");
        let length = match header[1] & 0x7f {
            length @ 0..=125 => length as usize,
            126 => {
                let mut extended = [0u8; 2];
                stream.read_exact(&mut extended).expect("read frame length");
                u16::from_be_bytes(extended) as usize
            }
            127 => {
                let mut extended = [0u8; 8];
                stream.read_exact(&mut extended).expect("read frame length");
                usize::try_from(u64::from_be_bytes(extended))
                    .expect("frame fits test address space")
            }
            _ => unreachable!("frame length is masked to seven bits"),
        };
        assert!(
            length <= cm_web_protocol::MAX_CONTROL_JSON_BYTES,
            "oversized test WebSocket reply"
        );
        let mut response = vec![0u8; length];
        stream.read_exact(&mut response).expect("read reply frame");
        response
    }

    fn websocket_partial_close_roundtrip(address: std::net::SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).expect("connect test WebSocket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set bounded WebSocket write timeout");
        stream
            .write_all(
                format!(
                    "GET /retired-close HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write test WebSocket handshake");
        let mut handshake = Vec::new();
        let mut byte = [0_u8; 1];
        while !handshake.ends_with(b"\r\n\r\n") {
            assert!(handshake.len() < 16 * 1024);
            assert_eq!(stream.read(&mut byte).expect("read handshake"), 1);
            handshake.push(byte[0]);
        }
        assert!(handshake.starts_with(b"HTTP/1.1 101"));
        let (first_opcode, first_payload) = read_test_server_frame(&mut stream);
        assert_eq!(first_opcode, 2, "first frame is the partial RDP DATA");
        let first = cm_web_protocol::parse_binary_record(
            &first_payload,
            TransferDirection::GatewayToBrowser,
        )
        .expect("parse initial RDP DATA");
        assert_eq!(
            first.header.record_type,
            BinaryRecordType::Data { final_chunk: false }
        );
        assert_eq!(first.header.chunk_index, 0);
        assert_eq!(first.header.chunk_count, 2);

        let mask = [0x19, 0x37, 0x55, 0x73];
        let mut frame = vec![0x81];
        match payload.len() {
            length @ 0..=125 => frame.push(0x80 | length as u8),
            length @ 126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => panic!("test WebSocket payload too large: {length}"),
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| *byte ^ mask[index % 4]),
        );
        stream.write_all(&frame).expect("write close command");

        let (cancel_opcode, cancel_payload) = read_test_server_frame(&mut stream);
        assert_eq!(cancel_opcode, 2, "exact CANCEL precedes close reply");
        let cancel = cm_web_protocol::parse_binary_record(
            &cancel_payload,
            TransferDirection::GatewayToBrowser,
        )
        .expect("parse exact RDP CANCEL");
        assert_eq!(cancel.header.record_type, BinaryRecordType::Cancel);
        assert_eq!(cancel.header.transfer_id, first.header.transfer_id);
        assert_eq!(cancel.header.kind, TransferKindDto::RdpFrame);

        let (reply_opcode, reply) = read_test_server_frame(&mut stream);
        assert_eq!(reply_opcode, 1, "close reply follows CANCEL");
        reply
    }

    fn read_test_server_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut header = [0_u8; 2];
        stream.read_exact(&mut header).expect("read frame header");
        assert_eq!(header[1] & 0x80, 0, "server frames must be unmasked");
        let length = match header[1] & 0x7f {
            length @ 0..=125 => length as usize,
            126 => {
                let mut extended = [0_u8; 2];
                stream.read_exact(&mut extended).expect("read frame length");
                u16::from_be_bytes(extended) as usize
            }
            127 => {
                let mut extended = [0_u8; 8];
                stream.read_exact(&mut extended).expect("read frame length");
                usize::try_from(u64::from_be_bytes(extended))
                    .expect("frame fits test address space")
            }
            _ => unreachable!("frame length is masked to seven bits"),
        };
        assert!(length <= cm_web_protocol::MAX_BINARY_PAYLOAD_BYTES + 64);
        let mut payload = vec![0_u8; length];
        stream.read_exact(&mut payload).expect("read frame payload");
        (header[0] & 0x0f, payload)
    }

    async fn run_retired_close_http_case(
        revoke_auth_before_command: bool,
        include_partial_rdp: bool,
    ) -> (
        cm_web_protocol::ReplyEnvelope,
        usize,
        (usize, usize, bool),
        CanonicalUuid,
    ) {
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let auth_session_id = auth
            .authenticate_http_session(&login.cookie, None, false)
            .unwrap();
        let lease = Arc::new(GatewayLease::new());
        let authority = lease.open_socket(auth_session_id).unwrap();
        let owner = SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation: authority.lease_generation,
        };
        let wire_session_id = CanonicalUuid(Uuid::from_u128(0x993));
        let core_session_id = SessionId(994);
        let session_generation = 17;
        let app = TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default())));
        let observed_app = Rc::clone(&app.0);
        let (bridge, mut bridge_owner) =
            crate::application_bridge::bridge_channel(995, app).unwrap();
        {
            let sessions = bridge.session_registry();
            let mut sessions = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .register_with_rdp_resize_ready(
                    &wire_session_id,
                    core_session_id,
                    session_generation,
                    owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            assert!(sessions.mark_close_acknowledgeable(core_session_id, session_generation));
            assert!(sessions.invalidate(core_session_id, session_generation));
            assert!(sessions.retire(core_session_id, session_generation));
        }
        if revoke_auth_before_command {
            auth.revoke_all(crate::auth::RevocationReason::Logout);
        }
        let gateway_epoch = CanonicalUuid(Uuid::from_u128(996));
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let state = HttpState {
            auth,
            package: Arc::new(VerifiedPackage::test_package()),
            external_origin: Arc::from("https://localhost:19443"),
            external_authority: Arc::from("localhost:19443"),
            bridge,
            gateway_epoch: gateway_epoch.clone(),
            lease,
            transfers: Arc::new(Mutex::new(TransferRegistry::new())),
            terminal_stream: Arc::new(Mutex::new(TerminalStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            rdp_stream: Arc::new(Mutex::new(RdpFrameStreamRegistry::new(
                cm_core::StreamStagingBudget::native_gateway(),
            ))),
            stream_staging_budget: cm_core::StreamStagingBudget::native_gateway(),
            bridge_epoch: 995,
            requests: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP_REQUESTS)),
            connection_permit: None,
            ready: Arc::new(AtomicBool::new(true)),
            shutdown,
        };
        let (audit_tx, mut audit_rx) = tokio::sync::mpsc::unbounded_channel();
        let fixture = RetiredCloseFixture {
            state,
            authority: Arc::new(Mutex::new(Some(authority))),
            audit: audit_tx,
            include_partial_rdp,
            wire_session_id: wire_session_id.clone(),
            core_session_id,
            session_generation,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/retired-close", get(retired_close_route))
            .with_state(fixture);
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let request_id = CanonicalUuid(Uuid::from_u128(997));
        let command = cm_web_protocol::CommandEnvelope {
            request_id: request_id.clone(),
            gateway_epoch,
            lease_generation: cm_web_protocol::DecimalU64(owner.lease_generation),
            session_id: cm_web_protocol::RequiredNullable(Some(wire_session_id)),
            session_generation: cm_web_protocol::RequiredNullable(Some(
                cm_web_protocol::DecimalU64(session_generation),
            )),
            expected_revision: cm_web_protocol::RequiredNullable(None),
            idempotency_id: cm_web_protocol::RequiredNullable(None),
            command: cm_web_protocol::CommandDto::CloseSession {},
        };
        let payload = serde_json::to_vec(&command).unwrap();

        let local = tokio::task::LocalSet::new();
        let (reply, audit) = local
            .run_until(async move {
                tokio::task::spawn_local(async move {
                    loop {
                        bridge_owner.process_wake_turn();
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                let reply_bytes = tokio::task::spawn_blocking(move || {
                    if include_partial_rdp {
                        websocket_partial_close_roundtrip(address, &payload)
                    } else {
                        websocket_text_roundtrip(address, &payload)
                    }
                })
                .await
                .unwrap();
                let reply = serde_json::from_slice(&reply_bytes).unwrap();
                let audit = tokio::time::timeout(Duration::from_secs(2), audit_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                (reply, audit)
            })
            .await;
        server.abort();
        let accepted_count = observed_app.borrow().accepted_count();
        (reply, accepted_count, audit, request_id)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retired_close_http_path_is_correlated_local_and_cleans_exact_session_state() {
        let (reply, accepted_count, audit, request_id) =
            run_retired_close_http_case(false, false).await;
        assert_eq!(reply.request_id, request_id);
        assert_eq!(
            reply.result.0,
            Some(cm_web_protocol::ResultDto::SessionClosed {})
        );
        assert!(reply.error.0.is_none());
        assert_eq!(accepted_count, 0, "retired close must not dispatch into C1");
        assert_eq!(
            audit,
            (1, 1, false),
            "target cleanup and one-shot receipt consumption preserve sibling state"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retired_close_http_path_rechecks_auth_before_consuming_or_cleaning() {
        let (reply, accepted_count, audit, request_id) =
            run_retired_close_http_case(true, false).await;
        assert_eq!(reply.request_id, request_id);
        assert!(reply.result.0.is_none());
        assert_eq!(reply.error.0.unwrap().code, WireErrorCode::Unauthenticated);
        assert_eq!(accepted_count, 0, "retired close must not dispatch into C1");
        assert_eq!(
            audit,
            (2, 2, true),
            "failed guard preserves receipt and both sessions' state"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_closed_cancels_partial_rdp_before_reply_and_keeps_socket_usable() {
        let (reply, accepted_count, audit, request_id) =
            run_retired_close_http_case(false, true).await;
        assert_eq!(reply.request_id, request_id);
        assert_eq!(
            reply.result.0,
            Some(cm_web_protocol::ResultDto::SessionClosed {})
        );
        assert!(reply.error.0.is_none());
        assert_eq!(accepted_count, 0);
        assert_eq!(
            audit,
            (1, 1, false),
            "close settles its partial transfer while the sibling permit remains"
        );
    }

    #[tokio::test]
    async fn loopback_slow_websocket_reader_hits_bounded_writer_deadline() {
        assert_eq!(WS_MESSAGE_WRITE_DEADLINE, Duration::from_secs(30));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (timeout_tx, mut timeout_rx) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new()
            .route("/slow", get(slow_writer_route))
            .with_state(timeout_tx);
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let (handshake_tx, handshake_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let client = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .write_all(
                    format!(
                        "GET /slow HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut response = Vec::new();
            let mut byte = [0u8; 1];
            while !response.ends_with(b"\r\n\r\n") {
                assert!(response.len() < 16 * 1024, "oversized handshake response");
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                response.push(byte[0]);
            }
            assert!(response.starts_with(b"HTTP/1.1 101"), "{response:?}");
            handshake_tx.send(()).unwrap();
            // Keep the peer open without draining the server's frames.
            release_rx.recv().unwrap();
        });
        tokio::task::spawn_blocking(move || handshake_rx.recv().unwrap())
            .await
            .unwrap();
        let elapsed = tokio::time::timeout(Duration::from_secs(5), timeout_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .expect("writer should time out while the peer is not reading");
        assert!(
            elapsed >= Duration::from_millis(80) && elapsed < Duration::from_secs(5),
            "injected 100 ms write deadline elapsed after {elapsed:?}"
        );
        release_tx.send(()).unwrap();
        client.await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn lease_loss_before_owner_dispatch_blocks_external_c1_submission() {
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let session_id = auth
            .authenticate_http_session(&login.cookie, None, false)
            .unwrap();
        let lease = Arc::new(GatewayLease::new());
        let authority = lease.open_socket(session_id).unwrap();
        let generation = authority.lease_generation;
        let socket_instance = authority.socket_instance;
        let guard = external_dispatch_guard(ExternalDispatchContext {
            auth: auth.clone(),
            lease: Arc::clone(&lease),
            sessions: Arc::new(Mutex::new(crate::session_registry::SessionRegistry::new())),
            auth_session_id: session_id,
            socket_instance,
            expected_generation: generation,
            socket_live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            owner_required: true,
            session_check: None,
        });

        let application = TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default())));
        let observed = Rc::clone(&application.0);
        let (bridge, mut owner) =
            crate::application_bridge::bridge_channel(93, application).unwrap();
        let mut submission = bridge
            .try_admit_guarded(
                crate::application_bridge::RequestOwnerKey::wire(
                    93,
                    socket_instance,
                    session_id,
                    generation,
                    Uuid::from_u128(1),
                ),
                AppCommand::RequestControl,
                guard,
            )
            .unwrap();
        drop(authority);
        owner.process_wake_turn();

        assert_eq!(observed.borrow().accepted_count(), 0);
        assert!(matches!(
            submission.response.try_recv(),
            Ok(crate::application_bridge::BridgeResponse::Rejected(
                crate::application_bridge::Rejection::Dispatch(DispatchFailure::StaleSession)
            ))
        ));

        let mut revoked = bridge
            .try_admit_guarded(
                crate::application_bridge::RequestOwnerKey::wire(
                    93,
                    socket_instance,
                    session_id,
                    generation,
                    Uuid::from_u128(2),
                ),
                AppCommand::RequestControl,
                external_dispatch_guard(ExternalDispatchContext {
                    auth: auth.clone(),
                    lease: Arc::clone(&lease),
                    sessions: Arc::new(Mutex::new(crate::session_registry::SessionRegistry::new())),
                    auth_session_id: session_id,
                    socket_instance,
                    expected_generation: generation,
                    socket_live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                    owner_required: true,
                    session_check: None,
                }),
            )
            .unwrap();
        auth.revoke_all(crate::auth::RevocationReason::Logout);
        owner.process_wake_turn();
        assert_eq!(observed.borrow().accepted_count(), 0);
        assert!(matches!(
            revoked.response.try_recv(),
            Ok(crate::application_bridge::BridgeResponse::Rejected(
                crate::application_bridge::Rejection::Dispatch(DispatchFailure::Unauthorized)
            ))
        ));
    }

    #[tokio::test]
    async fn session_and_challenge_alias_invalidation_block_queued_dispatch() {
        let auth = test_auth();
        let login = auth
            .login("owner", "test only".to_owned(), None)
            .await
            .unwrap();
        let auth_session_id = auth
            .authenticate_http_session(&login.cookie, None, false)
            .unwrap();
        let lease = Arc::new(GatewayLease::new());
        let authority = lease.open_socket(auth_session_id).unwrap();
        let owner = SessionOwner {
            auth_session_id: auth_session_id.as_uuid(),
            socket_instance: authority.socket_instance,
            lease_generation: authority.lease_generation,
        };
        let sessions = Arc::new(Mutex::new(crate::session_registry::SessionRegistry::new()));
        let stale_wire_id = CanonicalUuid(Uuid::from_u128(801));
        let challenge_wire_session = CanonicalUuid(Uuid::from_u128(802));
        let challenge_wire_id = CanonicalUuid(Uuid::from_u128(803));
        {
            let mut registry = sessions.lock().unwrap();
            registry
                .register_with_rdp_resize_ready(
                    &stale_wire_id,
                    cm_core::application::SessionId(41),
                    3,
                    owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            registry
                .register_with_rdp_resize_ready(
                    &challenge_wire_session,
                    cm_core::application::SessionId(42),
                    4,
                    owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            registry
                .register_challenge(
                    cm_core::application::SessionId(42),
                    4,
                    owner,
                    &challenge_wire_id,
                    cm_core::application::ChallengeId(55),
                    None,
                )
                .unwrap();
        }

        let application = TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default())));
        let observed = Rc::clone(&application.0);
        let (bridge, mut bridge_owner) =
            crate::application_bridge::bridge_channel(94, application).unwrap();
        let socket_live = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let generation = authority.lease_generation;
        let socket_instance = authority.socket_instance;
        let stale_session_check = SessionDispatchCheck {
            wire_session_id: stale_wire_id.clone(),
            generation: 3,
            owner,
            core_session_id: cm_core::application::SessionId(41),
            require_input: true,
            challenge: None,
        };
        let mut stale_session = bridge
            .try_admit_guarded(
                crate::application_bridge::RequestOwnerKey::wire(
                    94,
                    socket_instance,
                    auth_session_id,
                    generation,
                    Uuid::from_u128(804),
                ),
                AppCommand::SessionInput {
                    session_id: cm_core::application::SessionId(41),
                    session_generation: 3,
                    input: cm_core::SessionInput::Scroll(0),
                },
                external_dispatch_guard(ExternalDispatchContext {
                    auth: auth.clone(),
                    lease: Arc::clone(&lease),
                    sessions: Arc::clone(&sessions),
                    auth_session_id,
                    socket_instance,
                    expected_generation: generation,
                    socket_live: Arc::clone(&socket_live),
                    owner_required: true,
                    session_check: Some(stale_session_check),
                }),
            )
            .unwrap();

        let challenge_check = SessionDispatchCheck {
            wire_session_id: challenge_wire_session.clone(),
            generation: 4,
            owner,
            core_session_id: cm_core::application::SessionId(42),
            require_input: true,
            challenge: Some((
                challenge_wire_id.clone(),
                cm_core::application::ChallengeId(55),
            )),
        };
        let mut stale_challenge = bridge
            .try_admit_guarded(
                crate::application_bridge::RequestOwnerKey::wire(
                    94,
                    socket_instance,
                    auth_session_id,
                    generation,
                    Uuid::from_u128(805),
                ),
                AppCommand::RespondChallenge {
                    session_id: cm_core::application::SessionId(42),
                    session_generation: 4,
                    challenge_id: cm_core::application::ChallengeId(55),
                    response: cm_core::application::ChallengeResponse::AcceptSshHostKey,
                },
                external_dispatch_guard(ExternalDispatchContext {
                    auth: auth.clone(),
                    lease: Arc::clone(&lease),
                    sessions: Arc::clone(&sessions),
                    auth_session_id,
                    socket_instance,
                    expected_generation: generation,
                    socket_live,
                    owner_required: true,
                    session_check: Some(challenge_check),
                }),
            )
            .unwrap();

        {
            let mut registry = sessions.lock().unwrap();
            assert!(registry.invalidate(cm_core::application::SessionId(41), 3));
            assert_eq!(
                registry.cancel_challenge_and_get_wire(
                    cm_core::application::SessionId(42),
                    4,
                    cm_core::application::ChallengeId(55),
                ),
                Some(challenge_wire_id)
            );
        }
        bridge_owner.process_wake_turn();
        assert_eq!(observed.borrow().accepted_count(), 0);
        for response in [
            stale_session.response.try_recv(),
            stale_challenge.response.try_recv(),
        ] {
            assert!(matches!(
                response,
                Ok(crate::application_bridge::BridgeResponse::Rejected(
                    crate::application_bridge::Rejection::Dispatch(DispatchFailure::StaleSession)
                ))
            ));
        }
    }

    fn identity(value: u128) -> AuthSessionId {
        AuthSessionId::from_uuid(Uuid::from_u128(value))
    }

    #[test]
    fn websocket_authentication_rejection_is_generic_and_uses_policy_close() {
        let text = auth_failure_text().expect("bounded auth failure");
        let dto: AuthFailureDto = serde_json::from_str(&text).expect("auth failure DTO");
        assert_eq!(dto.code, AuthFailureCodeDto::AuthFailed);
        match authentication_policy_close() {
            Message::Close(Some(frame)) => {
                assert_eq!(frame.code, 1008);
                assert_eq!(frame.reason, "authentication failed");
            }
            other => panic!("unexpected authentication close frame: {other:?}"),
        }
    }

    #[test]
    fn initial_owner_is_stable_and_never_implicitly_reacquired() {
        let lease = Arc::new(GatewayLease::new());
        let owner_id = identity(1);
        let first = lease.open_socket(owner_id).expect("initial socket");
        assert_eq!(
            first.current_context(),
            (1, ControlStateDto::ControlledByThisBrowser)
        );

        let second = lease.open_socket(identity(2)).expect("second browser");
        assert_eq!(
            second.current_context(),
            (1, ControlStateDto::ReadOnlyOtherBrowser)
        );
        drop(first);

        assert_eq!(
            second.current_context(),
            (2, ControlStateDto::ReadOnlyOtherBrowser)
        );
        let reconnect = lease.open_socket(owner_id).expect("owner reconnect");
        assert_eq!(
            reconnect.current_context(),
            (2, ControlStateDto::ReadOnlyOtherBrowser)
        );
        drop(second);
        drop(reconnect);

        let new_login = lease.open_socket(identity(3)).expect("new login");
        assert_eq!(
            new_login.current_context(),
            (2, ControlStateDto::ReadOnlyOtherBrowser)
        );
    }

    #[test]
    fn same_authentication_session_reclaims_only_after_socket_drop() {
        let lease = Arc::new(GatewayLease::new());
        let owner_id = identity(21);
        let first = lease.open_socket(owner_id).unwrap();
        let mut active_sibling = lease.open_socket(owner_id).unwrap();
        let mut sibling_claim_ran = false;
        assert_eq!(
            active_sibling.reclaim_inactive_socket(&mut |_| {
                sibling_claim_ran = true;
                Ok(())
            }),
            Ok(false)
        );
        assert!(!sibling_claim_ran);
        drop(active_sibling);
        drop(first);

        let mut reconnect = lease.open_socket(owner_id).unwrap();
        let mut callback_generation = None;
        assert_eq!(
            reconnect.reclaim_inactive_socket(&mut |generation| {
                callback_generation = Some(generation);
                Err(DispatchFailure::StaleSession)
            }),
            Err(DispatchFailure::StaleSession)
        );
        assert_eq!(callback_generation, Some(3));
        assert_eq!(lease.state.lock().unwrap().active_socket, None);
        assert_eq!(lease.state.lock().unwrap().generation, 2);

        assert_eq!(reconnect.reclaim_inactive_socket(&mut |_| Ok(())), Ok(true));
        assert_eq!(
            reconnect.current_context(),
            (3, ControlStateDto::ControlledByThisBrowser)
        );
    }

    #[test]
    fn explicit_claim_requires_inactive_lease_and_drop_releases_before_adoption() {
        let lease = Arc::new(GatewayLease::new());
        let initial = lease.open_socket(identity(1)).unwrap();
        let claimant = lease.open_socket(identity(2)).unwrap();
        let claimant_socket = claimant.socket_instance;
        drop(initial);
        assert_eq!(claimant.current_context().0, 2);

        assert_eq!(
            lease.claim_inactive_socket(identity(2), claimant_socket, 2, &mut || {}),
            Ok(3)
        );
        // Exercise the race window: the socket can close before its event loop
        // adopts the new generation. Drop must still release this exact claim.
        drop(claimant);
        let next = lease.open_socket(identity(3)).unwrap();
        assert_eq!(
            next.current_context(),
            (4, ControlStateDto::ReadOnlyOtherBrowser)
        );
        assert_eq!(
            lease.state.lock().unwrap().active_socket,
            None,
            "a pre-adoption disconnect must not leave a ghost controller"
        );
    }

    #[test]
    fn explicit_claim_rejects_another_active_socket_and_generation_overflow() {
        let lease = Arc::new(GatewayLease::new());
        let active = lease.open_socket(identity(1)).unwrap();
        let sibling = lease.open_socket(identity(2)).unwrap();
        assert_eq!(
            lease.claim_inactive_socket(identity(2), sibling.socket_instance, 1, &mut || {}),
            Err(DispatchFailure::NotController)
        );
        assert_eq!(
            active.current_context(),
            (1, ControlStateDto::ControlledByThisBrowser)
        );
        drop(active);
        assert_eq!(
            lease.claim_inactive_socket(identity(2), sibling.socket_instance, 2, &mut || {}),
            Ok(3)
        );

        let exhausted = Arc::new(GatewayLease::new());
        let socket = exhausted.open_socket(identity(4)).unwrap();
        drop(socket);
        {
            let mut state = exhausted.state.lock().unwrap();
            state.generation = u64::MAX;
            state.active_socket = None;
        }
        let contender = exhausted.open_socket(identity(5)).unwrap();
        assert_eq!(
            exhausted.claim_inactive_socket(
                identity(5),
                contender.socket_instance,
                u64::MAX,
                &mut || {}
            ),
            Err(DispatchFailure::StaleSession)
        );
        assert!(exhausted.state.lock().unwrap().exhausted);
    }

    #[test]
    fn queued_rdp_timeout_serializes_existing_failure_and_cleans_only_exact_session() {
        let owner = SessionOwner {
            auth_session_id: Uuid::from_u128(0x711),
            socket_instance: 0x712,
            lease_generation: 0x713,
        };
        let target_core = SessionId(0x714);
        let other_core = SessionId(0x715);
        let target_wire = CanonicalUuid(Uuid::from_u128(0x716));
        let other_wire = CanonicalUuid(Uuid::from_u128(0x717));
        let (bridge, _owner_thread) = crate::application_bridge::bridge_channel(
            0x718,
            TestApplication(Rc::new(RefCell::new(ApplicationMailbox::default()))),
        )
        .unwrap();
        let mut registration = bridge.register_notification_writer(owner).unwrap();
        let lease = Arc::new(GatewayLease::new());
        {
            let mut state = lease.state.lock().unwrap();
            state.generation = owner.lease_generation;
            state.owner = Some(AuthSessionId::from_uuid(owner.auth_session_id));
            state.active_socket = Some(owner.socket_instance);
        }
        {
            let sessions = bridge.session_registry();
            let mut sessions = sessions.lock().unwrap();
            sessions
                .register_with_rdp_resize_ready(
                    &target_wire,
                    target_core,
                    3,
                    owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
            sessions
                .register_with_rdp_resize_ready(
                    &other_wire,
                    other_core,
                    4,
                    owner,
                    cm_core::ConnectionKind::Ssh,
                    false,
                )
                .unwrap();
        }
        assert!(bridge.notify_stream_timeout(owner, target_core, 3, target_wire.clone()));
        let queued = registration.receiver.try_recv().unwrap();

        let epoch = CanonicalUuid(Uuid::from_u128(0x719));
        let mut transfer_registry = TransferRegistry::new();
        let transfer_socket = transfer_registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Gateway,
                gateway_epoch: epoch.clone(),
                lease_generation: owner.lease_generation,
            })
            .unwrap();
        for (wire_id, generation, transfer_id) in [
            (&target_wire, 3, CanonicalUuid(Uuid::from_u128(0x71a))),
            (&other_wire, 4, CanonicalUuid(Uuid::from_u128(0x71b))),
        ] {
            transfer_registry
                .queue_outbound_owned(
                    transfer_socket,
                    TransferPermit {
                        transfer_id,
                        kind: TransferKindDto::ClipboardText,
                        direction: TransferDirection::GatewayToBrowser,
                        consumer: TransferConsumer::RemoteClipboardOffer,
                        request_id: None,
                        lease_generation: owner.lease_generation,
                        session: Some(TransferSessionBinding {
                            session_id: wire_id.clone(),
                            generation,
                        }),
                    },
                    TransferPayload::new(vec![b'x']),
                    0,
                )
                .unwrap();
        }

        let staging = StreamStagingBudget::native_gateway();
        let notification_budget = NotificationBudget::with_stream_staging_budget(staging.clone());
        let mut clipboard_offers = crate::clipboard_transfer::ClipboardOffers::new(staging);
        for (core_id, wire_id, generation, transfer_id) in [
            (
                target_core,
                &target_wire,
                3,
                CanonicalUuid(Uuid::from_u128(0x71c)),
            ),
            (
                other_core,
                &other_wire,
                4,
                CanonicalUuid(Uuid::from_u128(0x71d)),
            ),
        ] {
            let delivery = notification_budget
                .prepare(AppNotification::RemoteClipboardOfferedText {
                    session_id: core_id,
                    session_generation: generation,
                    revision: 1,
                    text: Arc::new(String::from("clipboard")),
                })
                .unwrap();
            clipboard_offers
                .offer(
                    crate::clipboard_transfer::ClipboardSessionKey {
                        owner,
                        wire_session_id: wire_id.clone(),
                        core_session_id: core_id,
                        generation,
                    },
                    transfer_id,
                    delivery,
                )
                .unwrap();
        }
        assert_eq!(notification_budget.retained_records(), 2);

        let transfers = Arc::new(Mutex::new(transfer_registry));
        let wire_notification = apply_stream_timeout_notification(
            &queued,
            owner,
            &lease,
            &mut clipboard_offers,
            &transfers,
            transfer_socket,
        )
        .unwrap();
        let envelope = NotificationEnvelope {
            gateway_epoch: epoch,
            lease_generation: DecimalU64(owner.lease_generation),
            notification: wire_notification,
        };
        let json = encode_json_bounded(&envelope, cm_web_protocol::MAX_CONTROL_JSON_BYTES).unwrap();
        let decoded: NotificationEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, envelope);
        assert_eq!(transfers.lock().unwrap().usage().live_permits, 1);
        assert_eq!(
            decoded.notification,
            NotificationDto::SessionFailed {
                session_id: target_wire,
                session_generation: DecimalU64(3),
                reason: cm_web_protocol::SessionFailureKindDto::Timeout,
            }
        );
        assert_eq!(notification_budget.retained_records(), 1);
        assert_eq!(
            clipboard_offers
                .clear_session(target_core, 3)
                .into_iter()
                .flatten()
                .count(),
            0,
            "the target offer was already cleared by timeout handling",
        );
        assert_eq!(
            clipboard_offers
                .clear_session(other_core, 4)
                .into_iter()
                .flatten()
                .count(),
            1,
            "the unrelated session's offer remains live",
        );
    }
}
