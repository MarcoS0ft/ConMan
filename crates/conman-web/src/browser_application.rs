//! Browser-owned C1 `Application` adapter.
//!
//! This adapter stays on the browser event-loop thread. Its `ApplicationMailbox`
//! is the only C1 queue; WebSocket callbacks only parse, validate, and enqueue
//! bounded mailbox events. The shared UI root owns the sole 16 ms poll.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    io::Cursor,
    rc::Rc,
    sync::Arc,
};

use cm_core::application::{
    AppCommand, AppError, AppEvent, AppField, AppNotification, AppResult, Application,
    ApplicationControl, ApplicationFailureKind, ApplicationMailbox, Capability, ChallengeId,
    MutationOutcome, MutationResult, RequestId, SessionId, SubmitError, WorkspaceMutation,
    WorkspaceRevision,
};
use cm_core::{FrameUpdate, GridSnapshot, RdpInputEvent, RdpMouseButton};
use cm_core::{StagingCredit, StagingReservation, StreamStagingBudget};
use cm_web_protocol::{
    AppFieldDto, ApplicationFailureKindDto, CanonicalUuid, CommandDto, CommandEnvelope,
    CredentialDto, CredentialFolderDto, CredentialRefDto, CredentialSecretIntentDto, DecimalI64,
    DecimalU64, ErrorDetailsDto, GroupDto, InlineSecretIntentDto, MutationOutcomeDto,
    MutationResultDto, NotificationDto, NotificationEnvelope, RdpInputEventDto, RdpMouseButtonDto,
    RdpResyncReasonDto, ReplyEnvelope, RequiredNullable, ResultDto, SecretChangeDto,
    TransferConsumer, TransferDirection, TransferKindDto, TransferPermit, TransferRegistry,
    TransferSessionBinding, TransferSocketContext, TransferSocketId, WorkspaceMutationDto,
    parse_notification, parse_reply, parse_strict, serialize_control,
};

mod import_export;

use crate::application_mapping;

const MAX_PENDING: usize = 64;
const MAX_CANCELLED_SECRET_UPLOADS: usize = 16;
const CANCELLED_SECRET_UPLOAD_TTL_MS: u64 = 30_000;
// Mirrors cm-session's eight active challenge routers. Each router permits one
// active challenge per exact session generation; its separate 17-entry
// generation history is not retained by this browser active-state map.
const MAX_ACTIVE_CHALLENGES: usize = 8;
const MAX_KEYBOARD_INTERACTIVE_ANSWER_BYTES: usize = 2 * 1024 * 1024;
const PENDING_TERMINAL_OWNER_BYTES: usize = std::mem::size_of::<PendingTerminalSurface>();
pub(crate) const PRESENTED_TERMINAL_OWNER_BYTES: usize =
    std::mem::size_of::<PresentedTerminalSurface>();
const PENDING_RDP_OWNER_BYTES: usize = std::mem::size_of::<PendingRdpSurface>();
const PRESENTED_RDP_OWNER_BYTES: usize = std::mem::size_of::<PresentedRdpBaseline>();
const RDP_TILE_SCRATCH_BYTES: usize = 64 * 64 * 4;
const MAX_RDP_DECODER_WORKING_BYTES: usize = 64 * 1024;
const RDP_PRESENTATION_TIMEOUT_MS: u64 = 5_000;
const MAX_RDP_RESIZE_WIDTH: f64 = 1920.0;
const MAX_RDP_RESIZE_HEIGHT: f64 = 1080.0;
const MAX_RDP_GEOMETRY_DPR: f64 = 16.0;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
const CLIPBOARD_PASTE_READ_RESERVATION_BYTES: usize = 4 * 1024 * 1024;
const CLIPBOARD_PASTE_TTL_MS: u64 = 30_000;
const CLIPBOARD_JS_STRING_METADATA_BYTES: usize = 64;

fn prune_cancelled_secret_uploads(shared: &mut Shared, now_ms: u64) {
    shared.cancelled_secret_uploads.retain(|_, cancelled| {
        now_ms.saturating_sub(cancelled.cancelled_ms) < CANCELLED_SECRET_UPLOAD_TTL_MS
    });
    if !shared.quick_connect_uploads_overflowed {
        shared.quick_connect_uploads_blocked =
            shared.cancelled_secret_uploads.len() >= MAX_CANCELLED_SECRET_UPLOADS;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClipboardAuthorityKey {
    socket: TransferSocketId,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    session_id: SessionId,
    session_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserTextPasteTarget {
    RdpClipboard,
    Terminal,
}

#[derive(Debug)]
struct PendingBrowserClipboardPaste {
    token: u64,
    target: BrowserTextPasteTarget,
    authority: ClipboardAuthorityKey,
    started_ms: u64,
    ready: bool,
    reservation: StagingReservation,
}

impl PendingBrowserClipboardPaste {
    fn begin(
        target: BrowserTextPasteTarget,
        authority: ClipboardAuthorityKey,
        started_ms: u64,
        budget: &StreamStagingBudget,
    ) -> Result<Self, cm_core::StreamStagingBudgetError> {
        let reservation_bytes = CLIPBOARD_PASTE_READ_RESERVATION_BYTES
            .saturating_add(std::mem::size_of::<ClipboardAuthorityKey>())
            .saturating_add(std::mem::size_of::<Self>());
        let read_reservation = budget.try_reserve(reservation_bytes)?;
        Ok(Self {
            token: 0,
            target,
            authority,
            started_ms,
            ready: false,
            reservation: read_reservation,
        })
    }

    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.started_ms) >= CLIPBOARD_PASTE_TTL_MS
    }

    fn matches_authority(&self, authority: &ClipboardAuthorityKey, now_ms: u64) -> bool {
        !self.is_expired(now_ms) && &self.authority == authority
    }
}

struct PendingBrowserClipboardUpload {
    target: BrowserTextPasteTarget,
    authority: ClipboardAuthorityKey,
    started_ms: u64,
    transfer_id: CanonicalUuid,
    text: String,
    reservation: StagingReservation,
}

struct BrowserClipboardOffer {
    authority: ClipboardAuthorityKey,
    revision: u64,
    text: String,
    _credit: StagingCredit,
}

struct PendingBrowserClipboardOffer {
    authority: ClipboardAuthorityKey,
    wire_session_id: CanonicalUuid,
    revision: u64,
    raw_reservation: Option<StagingReservation>,
}

struct ClipboardPayloadRetention {
    _credit: StagingCredit,
}

struct PendingBrowserClipboardWrite {
    authority: ClipboardAuthorityKey,
    revision: u64,
    started_ms: u64,
    _reservation: StagingReservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipboardTextError {
    ContainsNul,
    Utf16Limit,
    Utf8Limit,
}

fn validate_browser_clipboard_text(
    text: &str,
    advertised_max_bytes: usize,
) -> Result<(), ClipboardTextError> {
    if text.contains('\0') {
        return Err(ClipboardTextError::ContainsNul);
    }
    if text.encode_utf16().count() > MAX_CLIPBOARD_TEXT_BYTES {
        return Err(ClipboardTextError::Utf16Limit);
    }
    if text.len() > advertised_max_bytes.min(MAX_CLIPBOARD_TEXT_BYTES) {
        return Err(ClipboardTextError::Utf8Limit);
    }
    Ok(())
}

/// Validate the post-ACK handoff for a remote clipboard offer against the
/// exact session binding captured before ACK. Remote offers are session-bound;
/// validating them with `None` would incorrectly reject every valid offer.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn validate_remote_clipboard_offer_handoff(
    transfers: &TransferRegistry,
    completed: cm_web_protocol::CompletedTransfer,
    transfer_id: &CanonicalUuid,
    session: &TransferSessionBinding,
) -> Result<cm_web_protocol::ValidatedCompletedTransfer, cm_web_protocol::TransferError> {
    let validated = transfers.validate_completed(completed, Some(session))?;
    if validated.transfer_id() != transfer_id
        || validated.kind() != TransferKindDto::ClipboardText
        || validated.consumer() != TransferConsumer::RemoteClipboardOffer
        || validated.request_id().is_some()
    {
        return Err(cm_web_protocol::TransferError::ProtocolViolation);
    }
    Ok(validated)
}

fn clipboard_copy_reservation_bytes(rust_capacity: usize, utf16_units: usize) -> Option<usize> {
    rust_capacity
        .checked_add(utf16_units.checked_mul(std::mem::size_of::<u16>())?)
        .and_then(|bytes| {
            bytes.checked_add(
                std::mem::size_of::<PendingBrowserClipboardWrite>()
                    .checked_add(CLIPBOARD_JS_STRING_METADATA_BYTES)?,
            )
        })
}

fn clipboard_copy_preallocation_bytes(text: &str, rust_capacity: usize) -> Option<usize> {
    clipboard_copy_reservation_bytes(rust_capacity, text.encode_utf16().count())
}

fn clipboard_status_from_js(status: u32) -> cm_ui::BrowserClipboardStatus {
    match status {
        1 => cm_ui::BrowserClipboardStatus::PermissionDenied,
        2 => cm_ui::BrowserClipboardStatus::Unavailable,
        _ => cm_ui::BrowserClipboardStatus::OperationFailed,
    }
}

pub(crate) fn calculate_rdp_resize_target(
    css_width: f64,
    css_height: f64,
    device_pixel_ratio: f64,
) -> Option<(u32, u32)> {
    if !css_width.is_finite()
        || !css_height.is_finite()
        || !device_pixel_ratio.is_finite()
        || css_width <= 0.0
        || css_height <= 0.0
        || device_pixel_ratio <= 0.0
    {
        return None;
    }
    let raw_width = css_width * device_pixel_ratio;
    let raw_height = css_height * device_pixel_ratio;
    if !raw_width.is_finite() || !raw_height.is_finite() || raw_width <= 0.0 || raw_height <= 0.0 {
        return None;
    }
    // DisplayControl accepts monitor widths in even pixels. Normalize the
    // physical width before deriving the common scale so an odd source width
    // does not unnecessarily shrink the height at the 1920px cap.
    let physical_width = raw_width.round().max(2.0);
    let physical_width = if physical_width.rem_euclid(2.0) != 0.0 {
        physical_width - 1.0
    } else {
        physical_width
    };
    let scale = 1.0_f64
        .min(MAX_RDP_RESIZE_WIDTH / physical_width)
        .min(MAX_RDP_RESIZE_HEIGHT / raw_height);
    let mut width = (physical_width * scale)
        .round()
        .clamp(2.0, MAX_RDP_RESIZE_WIDTH) as u32;
    // MS-RDPEDISP requires an even monitor width. Normalize here so the
    // browser's admitted target matches the dimensions the native encoder
    // places on the wire instead of letting that layer silently adjust it.
    if !width.is_multiple_of(2) {
        width -= 1;
    }
    Some((
        width,
        (raw_height * scale)
            .round()
            .clamp(1.0, MAX_RDP_RESIZE_HEIGHT) as u32,
    ))
}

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
    ClipboardPaste {
        session_id: SessionId,
        generation: u64,
    },
    TerminalPaste {
        session_id: SessionId,
        generation: u64,
    },
    RdpResize {
        session_id: SessionId,
        generation: u64,
        target: RdpResizeTarget,
    },
    TerminalSearch {
        search_id: [u8; 16],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RdpResizeTarget {
    width: u32,
    height: u32,
}

#[derive(Debug, Clone, Copy)]
struct RdpResizeState {
    generation: u64,
    connected: bool,
    ready: bool,
    desired: Option<RdpResizeTarget>,
    accepted: Option<RdpResizeTarget>,
    blocked: Option<RdpResizeTarget>,
    in_flight: Option<(RequestId, RdpResizeTarget)>,
}

impl RdpResizeState {
    fn new(generation: u64, connected: bool, ready: bool) -> Self {
        Self {
            generation,
            connected,
            ready,
            desired: None,
            accepted: None,
            blocked: None,
            in_flight: None,
        }
    }

    fn set_desired(&mut self, target: RdpResizeTarget) -> bool {
        if self.desired == Some(target) {
            return false;
        }
        self.desired = Some(target);
        self.blocked = None;
        true
    }

    fn ready_edge(&mut self) -> bool {
        if self.ready {
            return false;
        }
        self.ready = true;
        self.blocked = None;
        true
    }

    fn next_target(&self) -> Option<RdpResizeTarget> {
        let target = self.desired?;
        (self.ready
            && self.in_flight.is_none()
            && self.accepted != Some(target)
            && self.blocked != Some(target))
        .then_some(target)
    }

    fn clear_authority(&mut self) {
        self.desired = None;
        self.accepted = None;
        self.blocked = None;
        self.in_flight = None;
    }
}

#[derive(Debug, Clone)]
struct PendingRequest {
    local_id: RequestId,
    kind: PendingKind,
    clipboard_paste_authority: Option<ClipboardAuthorityKey>,
    outcome_for: Option<RequestId>,
    session_id: Option<CanonicalUuid>,
    session_generation: Option<u64>,
    challenge_id: Option<CanonicalUuid>,
    keyboard_interactive_answer: bool,
    challenge_retired: bool,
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

#[derive(Debug)]
struct PendingRdpSurface {
    local_session_id: SessionId,
    wire_session_id: CanonicalUuid,
    generation: u64,
    frame_epoch: u64,
    frame_sequence: u64,
    base_sequence: Option<u64>,
    created_ms: u64,
    frame: Option<Arc<FrameUpdate>>,
    raw_reservation: Option<StagingReservation>,
    raw_credit: Option<StagingCredit>,
    frame_credit: Option<StagingCredit>,
}

struct PresentedRdpBaseline {
    local_session_id: SessionId,
    generation: u64,
    frame_epoch: u64,
    frame_sequence: u64,
    frame: Arc<FrameUpdate>,
    _frame_credit: StagingCredit,
}

#[derive(Clone)]
struct BrowserRdpGeometrySample {
    session_id: SessionId,
    generation: u64,
    css_x: f64,
    css_y: f64,
    css_width: f64,
    css_height: f64,
    dpr: f64,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
}

pub(crate) struct RdpGeometryDiagnostic {
    pub(crate) session_id: String,
    pub(crate) generation: String,
    pub(crate) css_x: f64,
    pub(crate) css_y: f64,
    pub(crate) css_width: f64,
    pub(crate) css_height: f64,
    pub(crate) dpr: f64,
    pub(crate) epoch: String,
    pub(crate) sequence: String,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct RdpSurfaceGeometry {
    pub(crate) css_x: f64,
    pub(crate) css_y: f64,
    pub(crate) css_width: f64,
    pub(crate) css_height: f64,
    pub(crate) dpr: f64,
}

struct RetiredRdpFrame {
    local_session_id: SessionId,
    generation: u64,
    frame: Arc<FrameUpdate>,
    _frame_credit: StagingCredit,
}

#[derive(Clone)]
struct PendingRdpResync {
    session_id: CanonicalUuid,
    session_generation: u64,
}

#[derive(Clone)]
pub(crate) struct RdpFrameAnnouncement {
    wire_session_id: CanonicalUuid,
    generation: u64,
    frame_epoch: u64,
    frame_sequence: u64,
    base_sequence: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpHeaderError {
    AnnouncementMismatch,
    BaselineMismatch,
}

pub(crate) fn validate_rdp_frame_header(
    header: cm_web_protocol::RdpFrameHeader,
    announcement: &RdpFrameAnnouncement,
    baseline: Option<(u64, u64, Arc<FrameUpdate>)>,
    expected_dimensions: Option<(u16, u16)>,
) -> Result<(), RdpHeaderError> {
    if header.stream_epoch != announcement.frame_epoch
        || header.frame_sequence != announcement.frame_sequence
        || header.base_sequence != announcement.base_sequence
        || header.width == 0
        || header.height == 0
        || header.width > cm_web_protocol::MAX_RDP_WIDTH
        || header.height > cm_web_protocol::MAX_RDP_HEIGHT
    {
        return Err(RdpHeaderError::AnnouncementMismatch);
    }
    if let Some(base_sequence) = header.base_sequence {
        let Some((baseline_epoch, acknowledged_sequence, frame)) = baseline.as_ref() else {
            return Err(RdpHeaderError::BaselineMismatch);
        };
        if header.stream_epoch != *baseline_epoch
            || header.frame_sequence <= *acknowledged_sequence
            || base_sequence != *acknowledged_sequence
            || header.width != frame.width
            || header.height != frame.height
        {
            return Err(RdpHeaderError::BaselineMismatch);
        }
    } else if baseline.as_ref().is_some_and(|(epoch, sequence, _)| {
        header.stream_epoch < *epoch || header.frame_sequence <= *sequence
    }) {
        return Err(RdpHeaderError::BaselineMismatch);
    }
    if let Some((baseline_epoch, _, frame)) = baseline.as_ref()
        && header.base_sequence.is_none()
        && header.stream_epoch == *baseline_epoch
        && (header.width != frame.width || header.height != frame.height)
    {
        return Err(RdpHeaderError::BaselineMismatch);
    }
    if expected_dimensions.is_some_and(|(width, height)| {
        (header.width != width || header.height != height)
            && baseline.as_ref().is_none_or(|(epoch, _, _)| {
                header.base_sequence.is_some() || header.stream_epoch <= *epoch
            })
    }) {
        return Err(RdpHeaderError::BaselineMismatch);
    }
    Ok(())
}

pub(crate) fn decode_rdp_frame(
    bytes: &[u8],
    announcement: &RdpFrameAnnouncement,
    baseline: Option<(u64, u64, Arc<FrameUpdate>)>,
    expected_dimensions: Option<(u16, u16)>,
) -> Result<FrameUpdate, RdpDecodeError> {
    let parsed = cm_web_protocol::parse_rdp_frame(bytes).map_err(|_| RdpDecodeError::Malformed)?;
    let header = parsed.header();
    validate_rdp_frame_header(header, announcement, baseline.clone(), expected_dimensions)
        .map_err(RdpDecodeError::Header)?;

    let frame_bytes = usize::from(header.width)
        .checked_mul(usize::from(header.height))
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(RdpDecodeError::Malformed)?;
    let mut rgba = Vec::new();
    rgba.try_reserve_exact(frame_bytes)
        .map_err(|_| RdpDecodeError::Allocation)?;
    if let Some(base_sequence) = header.base_sequence {
        let (_, acknowledged_sequence, frame) =
            baseline.ok_or(RdpDecodeError::Header(RdpHeaderError::BaselineMismatch))?;
        if base_sequence != acknowledged_sequence || frame.rgba.len() != frame_bytes {
            return Err(RdpDecodeError::Header(RdpHeaderError::BaselineMismatch));
        }
        rgba.extend_from_slice(&frame.rgba);
    } else {
        rgba.resize(frame_bytes, 0);
    }

    for rectangle in parsed.rectangles() {
        let decoded = decode_rdp_png_tile(rectangle.png, rectangle.width, rectangle.height)?;
        let row_bytes = usize::from(rectangle.width)
            .checked_mul(4)
            .ok_or(RdpDecodeError::Malformed)?;
        for row in 0..usize::from(rectangle.height) {
            let y = usize::from(rectangle.y)
                .checked_add(row)
                .ok_or(RdpDecodeError::Malformed)?;
            let x = usize::from(rectangle.x);
            let destination = y
                .checked_mul(usize::from(header.width))
                .and_then(|pixel| pixel.checked_add(x))
                .and_then(|pixel| pixel.checked_mul(4))
                .ok_or(RdpDecodeError::Malformed)?;
            let source = row
                .checked_mul(row_bytes)
                .ok_or(RdpDecodeError::Malformed)?;
            let destination_end = destination
                .checked_add(row_bytes)
                .ok_or(RdpDecodeError::Malformed)?;
            let source_end = source
                .checked_add(row_bytes)
                .ok_or(RdpDecodeError::Malformed)?;
            let target = rgba
                .get_mut(destination..destination_end)
                .ok_or(RdpDecodeError::Malformed)?;
            let pixels = decoded
                .get(source..source_end)
                .ok_or(RdpDecodeError::Malformed)?;
            target.copy_from_slice(pixels);
        }
    }
    Ok(FrameUpdate {
        width: header.width,
        height: header.height,
        rgba,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdpDecodeError {
    Malformed,
    Header(RdpHeaderError),
    Allocation,
}

fn decode_rdp_png_tile(bytes: &[u8], width: u16, height: u16) -> Result<Vec<u8>, RdpDecodeError> {
    if !png_has_exact_end(bytes) {
        return Err(RdpDecodeError::Malformed);
    }
    let decoder = png::Decoder::new(Cursor::new(bytes));
    let mut decoder = decoder;
    decoder.set_transformations(png::Transformations::IDENTITY);
    decoder.set_limits(png::Limits {
        bytes: MAX_RDP_DECODER_WORKING_BYTES,
    });
    let mut reader = decoder.read_info().map_err(|_| RdpDecodeError::Malformed)?;
    let info = reader.info();
    if info.width != u32::from(width)
        || info.height != u32::from(height)
        || info.color_type != png::ColorType::Rgba
        || info.bit_depth != png::BitDepth::Eight
        || info.frame_control.is_some()
    {
        return Err(RdpDecodeError::Malformed);
    }
    let output_bytes = usize::from(width)
        .checked_mul(usize::from(height))
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(RdpDecodeError::Malformed)?;
    if reader.output_buffer_size() != Some(output_bytes) || output_bytes > RDP_TILE_SCRATCH_BYTES {
        return Err(RdpDecodeError::Malformed);
    }
    let mut rgba = Vec::new();
    rgba.try_reserve_exact(output_bytes)
        .map_err(|_| RdpDecodeError::Allocation)?;
    rgba.resize(output_bytes, 0);
    let output = reader
        .next_frame(&mut rgba)
        .map_err(|_| RdpDecodeError::Malformed)?;
    if output.width != u32::from(width)
        || output.height != u32::from(height)
        || output.color_type != png::ColorType::Rgba
        || output.bit_depth != png::BitDepth::Eight
        || output.buffer_size() != output_bytes
    {
        return Err(RdpDecodeError::Malformed);
    }
    reader.finish().map_err(|_| RdpDecodeError::Malformed)?;
    Ok(rgba)
}

fn png_has_exact_end(bytes: &[u8]) -> bool {
    const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(SIGNATURE) {
        return false;
    }
    let mut offset = SIGNATURE.len();
    let mut saw_idat = false;
    let mut idat_ended = false;
    loop {
        let Some(header_end) = offset.checked_add(8) else {
            return false;
        };
        let Some(header) = bytes.get(offset..header_end) else {
            return false;
        };
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let Some(chunk_end) = header_end
            .checked_add(length)
            .and_then(|end| end.checked_add(4))
        else {
            return false;
        };
        if chunk_end > bytes.len() {
            return false;
        }
        let kind = &header[4..8];
        if matches!(kind, b"acTL" | b"fcTL" | b"fdAT") {
            return false;
        }
        if kind == b"IDAT" {
            if idat_ended {
                return false;
            }
            saw_idat = true;
        } else if saw_idat {
            idat_ended = true;
        }
        if kind == b"IEND" {
            return length == 0 && saw_idat && chunk_end == bytes.len();
        }
        offset = chunk_end;
    }
}

struct MappedCommand {
    command: CommandDto,
    expected_revision: Option<DecimalU64>,
    session_id: Option<CanonicalUuid>,
    session_generation: Option<u64>,
    outcome_for: Option<RequestId>,
    challenge_id: Option<CanonicalUuid>,
    secret_upload: Option<cm_core::Secret>,
    clipboard_upload: Option<String>,
}

struct PendingSecretUpload {
    transfer_id: CanonicalUuid,
    secret: cm_core::Secret,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    created_ms: u64,
    purpose: SecretUploadPurpose,
    kind: TransferKindDto,
}

#[derive(Clone)]
struct ChallengeBinding {
    local_id: ChallengeId,
    session_id: CanonicalUuid,
    generation: u64,
    keyboard_prompt_count: Option<usize>,
    expires_ms: u64,
}

struct BufferedChallengeIssue {
    challenge: cm_web_protocol::ChallengeDto,
    prior_request_id: CanonicalUuid,
    socket: TransferSocketId,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    expires_ms: u64,
}

struct PendingKeyboardInteractiveUpload {
    challenge_id: CanonicalUuid,
    local_challenge_id: ChallengeId,
    session_id: CanonicalUuid,
    local_session_id: SessionId,
    session_generation: u64,
    socket: TransferSocketId,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    created_ms: u64,
    expires_ms: u64,
    transfer_ids: VecDeque<CanonicalUuid>,
    answers: VecDeque<cm_core::Secret>,
}

struct KeyboardInteractiveSubmission {
    session_id: SessionId,
    session_generation: u64,
    challenge_id: ChallengeId,
    answers: Vec<cm_core::Secret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretUploadPurpose {
    CredentialMutation,
    CredentialSshKeyMutation,
    QuickConnect,
}

#[derive(Clone)]
struct CancelledSecretUpload {
    request_id: CanonicalUuid,
    transfer_id: CanonicalUuid,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    socket: TransferSocketId,
    kind: TransferKindDto,
    purpose: SecretUploadPurpose,
    cancelled_ms: u64,
}

struct Shared {
    mailbox: ApplicationMailbox,
    by_wire_id: HashMap<CanonicalUuid, PendingRequest>,
    by_idempotency: HashMap<RequestId, CanonicalUuid>,
    workspace_transfers: HashMap<CanonicalUuid, PendingWorkspace>,
    secret_uploads: HashMap<CanonicalUuid, PendingSecretUpload>,
    cancelled_secret_uploads: HashMap<CanonicalUuid, CancelledSecretUpload>,
    secret_store_available: bool,
    quick_connect_password_available: bool,
    quick_connect_uploads_blocked: bool,
    quick_connect_uploads_overflowed: bool,
    text_clipboard_available: bool,
    clipboard_max_bytes: usize,
    rdp_resize_available: bool,
    search_available: bool,
    session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
    surface_ready_sessions: HashSet<CanonicalUuid>,
    close_only_session_ids: HashSet<CanonicalUuid>,
    rdp_session_ids: HashSet<CanonicalUuid>,
    challenge_ids: HashMap<CanonicalUuid, ChallengeBinding>,
    buffered_challenge_issues: HashMap<CanonicalUuid, BufferedChallengeIssue>,
    keyboard_interactive_uploads: HashMap<CanonicalUuid, PendingKeyboardInteractiveUpload>,
    terminal_surfaces: HashMap<CanonicalUuid, PendingTerminalSurface>,
    presented_terminal_surfaces: HashMap<CanonicalUuid, PresentedTerminalSurface>,
    last_surface_sequence: HashMap<CanonicalUuid, (u64, u64)>,
    rdp_surfaces: HashMap<CanonicalUuid, PendingRdpSurface>,
    rdp_baselines: HashMap<CanonicalUuid, PresentedRdpBaseline>,
    rdp_geometry_diagnostic_enabled: bool,
    rdp_geometry_sample: Option<BrowserRdpGeometrySample>,
    retired_rdp_baselines: HashMap<usize, PresentedRdpBaseline>,
    retired_rdp_candidates: HashMap<usize, RetiredRdpFrame>,
    rdp_dimensions: HashMap<CanonicalUuid, (u64, u16, u16)>,
    rdp_resize_states: HashMap<SessionId, RdpResizeState>,
    rdp_resync_requests: HashMap<CanonicalUuid, PendingRdpResync>,
    clipboard_paste: Option<PendingBrowserClipboardPaste>,
    clipboard_ready_requests: HashMap<RequestId, PendingBrowserClipboardPaste>,
    clipboard_uploads: HashMap<CanonicalUuid, PendingBrowserClipboardUpload>,
    clipboard_offers: HashMap<SessionId, BrowserClipboardOffer>,
    clipboard_offer_transfers: HashMap<CanonicalUuid, PendingBrowserClipboardOffer>,
    clipboard_writes: HashMap<u64, PendingBrowserClipboardWrite>,
    clipboard_observer: Option<Rc<dyn cm_ui::BrowserClipboardUiObserver>>,
    clipboard_status: Option<(SessionId, u64, cm_ui::BrowserClipboardStatus)>,
    import_available: bool,
    export_available: bool,
    import_export: import_export::ImportExportState,
    next_clipboard_token: u64,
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
    socket: Cell<TransferSocketId>,
}

impl std::fmt::Debug for BrowserApplication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrowserApplication")
            .field("socket", &self.socket.get())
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
        rdp_session_ids: HashSet<CanonicalUuid>,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        transport: Rc<dyn BrowserTransport>,
        transfers: Rc<RefCell<TransferRegistry>>,
        socket: TransferSocketId,
        stream_budget: StreamStagingBudget,
    ) -> Rc<Self> {
        let surface_ready_sessions = bootstrap
            .sessions
            .iter()
            .filter(|session| session.status == cm_core::ApplicationSessionStatus::Connected)
            .filter_map(|session| {
                session_ids
                    .iter()
                    .find_map(|(wire_id, (local_id, generation))| {
                        (*local_id == session.id && *generation == session.generation)
                            .then_some(wire_id.clone())
                    })
            })
            .collect();
        let next_session_id = session_ids
            .values()
            .map(|(id, _)| id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let close_only_session_ids = session_ids
            .iter()
            .filter_map(|(wire_id, (local_id, generation))| {
                bootstrap
                    .sessions
                    .iter()
                    .any(|session| {
                        session.id == *local_id
                            && session.generation == *generation
                            && matches!(
                                session.status,
                                cm_core::ApplicationSessionStatus::Failed(_)
                            )
                    })
                    .then_some(wire_id.clone())
            })
            .collect();
        let rdp_resize_states = bootstrap
            .sessions
            .iter()
            .filter(|session| session.kind == cm_core::ConnectionKind::Rdp)
            .map(|session| {
                (
                    session.id,
                    RdpResizeState::new(
                        session.generation,
                        session.status == cm_core::ApplicationSessionStatus::Connected,
                        session.rdp_resize_ready,
                    ),
                )
            })
            .collect();
        Rc::new(Self {
            shared: RefCell::new(Shared {
                mailbox: ApplicationMailbox::default(),
                by_wire_id: HashMap::with_capacity(MAX_PENDING),
                by_idempotency: HashMap::with_capacity(MAX_PENDING),
                workspace_transfers: HashMap::with_capacity(MAX_PENDING),
                secret_uploads: HashMap::with_capacity(MAX_PENDING),
                cancelled_secret_uploads: HashMap::with_capacity(MAX_CANCELLED_SECRET_UPLOADS),
                secret_store_available: bootstrap.capabilities.contains(&Capability::SecretStore),
                quick_connect_password_available: bootstrap
                    .capabilities
                    .contains(&Capability::QuickConnectPassword),
                quick_connect_uploads_blocked: false,
                quick_connect_uploads_overflowed: false,
                text_clipboard_available: bootstrap
                    .capabilities
                    .contains(&Capability::TextClipboard),
                clipboard_max_bytes: bootstrap.limits.max_clipboard_bytes as usize,
                rdp_resize_available: bootstrap.capabilities.contains(&Capability::RdpResize),
                search_available: bootstrap.capabilities.contains(&Capability::Search),
                session_ids,
                surface_ready_sessions,
                close_only_session_ids,
                rdp_session_ids,
                challenge_ids: HashMap::new(),
                buffered_challenge_issues: HashMap::new(),
                keyboard_interactive_uploads: HashMap::new(),
                terminal_surfaces: HashMap::new(),
                presented_terminal_surfaces: HashMap::new(),
                last_surface_sequence: HashMap::new(),
                rdp_surfaces: HashMap::new(),
                rdp_baselines: HashMap::new(),
                rdp_geometry_diagnostic_enabled: false,
                rdp_geometry_sample: None,
                retired_rdp_baselines: HashMap::new(),
                retired_rdp_candidates: HashMap::new(),
                rdp_dimensions: HashMap::new(),
                rdp_resize_states,
                rdp_resync_requests: HashMap::new(),
                clipboard_paste: None,
                clipboard_ready_requests: HashMap::with_capacity(1),
                clipboard_uploads: HashMap::with_capacity(1),
                clipboard_offers: HashMap::new(),
                clipboard_offer_transfers: HashMap::new(),
                clipboard_writes: HashMap::new(),
                clipboard_observer: None,
                clipboard_status: None,
                import_available: bootstrap.capabilities.contains(&Capability::Import),
                export_available: bootstrap.capabilities.contains(&Capability::Export),
                import_export: import_export::ImportExportState::default(),
                next_clipboard_token: 1,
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
            socket: Cell::new(socket),
        })
    }

    /// Fence the old authority and rebuild all browser-owned adapter state
    /// around the authenticated reconnect roster without replacing the C1
    /// application object retained by the UI controller.
    pub(crate) fn reset_for_reconnect(
        &self,
        bootstrap: cm_core::application::BootstrapDto,
        session_ids: HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
        rdp_session_ids: HashSet<CanonicalUuid>,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
        socket: TransferSocketId,
    ) -> Result<(), SubmitError> {
        let pending = {
            let shared = self.shared.borrow();
            shared
                .by_wire_id
                .values()
                .map(|request| request.local_id)
                .chain(
                    shared
                        .workspace_transfers
                        .values()
                        .map(|request| request.local_id),
                )
                .collect::<HashSet<_>>()
        };
        for request_id in pending {
            self.finish_request(request_id, Err(AppError::TransportUncertain { request_id }));
        }

        let stream_budget = self.shared.borrow().stream_budget.clone();
        let replacement = Self::new(
            bootstrap,
            session_ids,
            rdp_session_ids,
            gateway_epoch,
            lease_generation,
            self.transport.clone(),
            self.transfers.clone(),
            socket,
            stream_budget,
        );
        let replacement = Rc::try_unwrap(replacement).map_err(|_| SubmitError::ResourceLimit)?;
        let (mailbox, clipboard_observer, import_export, next_clipboard_token) = {
            let mut previous = self.shared.borrow_mut();
            (
                std::mem::take(&mut previous.mailbox),
                previous.clipboard_observer.take(),
                std::mem::take(&mut previous.import_export),
                previous.next_clipboard_token,
            )
        };
        let mut replacement_shared = replacement.shared.into_inner();
        replacement_shared.mailbox = mailbox;
        replacement_shared.clipboard_observer = clipboard_observer;
        replacement_shared.import_export = import_export;
        // Async browser clipboard callbacks may arrive after suspend. Keep
        // their token namespace monotonic so an old read cannot match a new
        // post-reconnect paste request.
        replacement_shared.next_clipboard_token = next_clipboard_token;
        *self.shared.borrow_mut() = replacement_shared;
        self.socket.set(socket);
        Ok(())
    }

    pub(crate) fn suspend_for_reconnect(&self) {
        let (pending, retired_challenges) = {
            let mut shared = self.shared.borrow_mut();
            shared.closed = true;
            shared.control = ApplicationControl::ReadOnlyOtherApplication;
            let retired_challenges = shared
                .by_wire_id
                .iter()
                .filter(|(wire_id, request)| {
                    request.challenge_retired
                        || shared.keyboard_interactive_uploads.contains_key(*wire_id)
                })
                .map(|(_, request)| request.local_id)
                .collect::<HashSet<_>>();
            let pending = shared
                .by_wire_id
                .values()
                .filter(|request| !retired_challenges.contains(&request.local_id))
                .map(|request| request.local_id)
                .chain(
                    shared
                        .workspace_transfers
                        .values()
                        .map(|request| request.local_id),
                )
                .collect::<HashSet<_>>();
            (pending, retired_challenges)
        };
        for request_id in retired_challenges {
            self.finish_request(request_id, Ok(AppResult::ChallengeResponded));
        }
        for request_id in pending {
            self.finish_request(request_id, Err(AppError::TransportUncertain { request_id }));
        }
        let mut shared = self.shared.borrow_mut();
        shared.secret_uploads.clear();
        shared.cancelled_secret_uploads.clear();
        shared.clipboard_paste = None;
        shared.clipboard_ready_requests.clear();
        shared.clipboard_uploads.clear();
        shared.clipboard_offers.clear();
        shared.clipboard_offer_transfers.clear();
        shared.clipboard_writes.clear();
        shared.challenge_ids.clear();
        shared.buffered_challenge_issues.clear();
        shared.keyboard_interactive_uploads.clear();
        shared.import_export.prepare_for_reconnect();
    }

    pub(crate) fn current_session_ids(&self) -> HashMap<CanonicalUuid, (SessionId, u64)> {
        self.shared.borrow().session_ids.clone()
    }

    pub(crate) fn surfaces_presented(&self) -> bool {
        let shared = self.shared.borrow();
        shared.surface_ready_sessions.iter().all(|wire_id| {
            if shared.rdp_session_ids.contains(wire_id) {
                shared.rdp_baselines.get(wire_id).is_some_and(|surface| {
                    shared
                        .session_ids
                        .get(wire_id)
                        .is_some_and(|(id, generation)| {
                            *id == surface.local_session_id && *generation == surface.generation
                        })
                })
            } else {
                shared
                    .presented_terminal_surfaces
                    .get(wire_id)
                    .is_some_and(|surface| {
                        shared
                            .session_ids
                            .get(wire_id)
                            .is_some_and(|(id, generation)| {
                                *id == surface.local_session_id && *generation == surface.generation
                            })
                    })
            }
        })
    }

    fn current_clipboard_authority(
        &self,
        session_id: SessionId,
        session_generation: u64,
    ) -> Option<ClipboardAuthorityKey> {
        if !self.transport.ready() {
            return None;
        }
        let shared = self.shared.borrow();
        if shared.closed
            || !shared.text_clipboard_available
            || shared.control != ApplicationControl::ControlledByThisApplication
        {
            return None;
        }
        let wire_session_id =
            shared
                .session_ids
                .iter()
                .find_map(|(wire_id, (local_id, generation))| {
                    (*local_id == session_id && *generation == session_generation)
                        .then_some(wire_id)
                })?;
        if !shared.rdp_session_ids.contains(wire_session_id)
            || shared
                .rdp_resize_states
                .get(&session_id)
                .is_none_or(|state| state.generation != session_generation || !state.connected)
        {
            return None;
        }
        Some(ClipboardAuthorityKey {
            socket: self.socket.get(),
            gateway_epoch: shared.gateway_epoch.clone(),
            lease_generation: shared.lease_generation,
            session_id,
            session_generation,
        })
    }

    fn text_paste_authority_from(
        shared: &Shared,
        socket: TransferSocketId,
        target: BrowserTextPasteTarget,
        session_id: SessionId,
        session_generation: u64,
    ) -> Option<ClipboardAuthorityKey> {
        if shared.closed
            || !shared.text_clipboard_available
            || shared.control != ApplicationControl::ControlledByThisApplication
        {
            return None;
        }
        let wire_session_id =
            shared
                .session_ids
                .iter()
                .find_map(|(wire_id, (local_id, generation))| {
                    (*local_id == session_id && *generation == session_generation)
                        .then_some(wire_id)
                })?;
        match target {
            BrowserTextPasteTarget::RdpClipboard => {
                if !shared.rdp_session_ids.contains(wire_session_id)
                    || shared
                        .rdp_resize_states
                        .get(&session_id)
                        .is_none_or(|state| {
                            state.generation != session_generation || !state.connected
                        })
                {
                    return None;
                }
            }
            BrowserTextPasteTarget::Terminal => {
                let presented = shared.presented_terminal_surfaces.get(wire_session_id)?;
                if shared.rdp_session_ids.contains(wire_session_id)
                    || shared.close_only_session_ids.contains(wire_session_id)
                    || presented.local_session_id != session_id
                    || presented.generation != session_generation
                {
                    return None;
                }
            }
        }
        Some(ClipboardAuthorityKey {
            socket,
            gateway_epoch: shared.gateway_epoch.clone(),
            lease_generation: shared.lease_generation,
            session_id,
            session_generation,
        })
    }

    fn current_text_paste_authority(
        &self,
        target: BrowserTextPasteTarget,
        session_id: SessionId,
        session_generation: u64,
    ) -> Option<ClipboardAuthorityKey> {
        if !self.transport.ready() {
            return None;
        }
        let shared = self.shared.borrow();
        Self::text_paste_authority_from(
            &shared,
            self.socket.get(),
            target,
            session_id,
            session_generation,
        )
    }

    fn report_text_paste_status(
        &self,
        target: BrowserTextPasteTarget,
        authority: &ClipboardAuthorityKey,
        started_ms: u64,
        status: cm_ui::BrowserClipboardStatus,
    ) {
        let now_ms = self.transport.now_ms();
        if self
            .current_text_paste_authority(
                target,
                authority.session_id,
                authority.session_generation,
            )
            .is_some_and(|current| {
                current == *authority && now_ms.saturating_sub(started_ms) < CLIPBOARD_PASTE_TTL_MS
            })
        {
            self.set_clipboard_status(authority.session_id, authority.session_generation, status);
        }
    }

    fn report_completed_terminal_paste_status(
        &self,
        authority: &ClipboardAuthorityKey,
        status: cm_ui::BrowserClipboardStatus,
    ) {
        if self
            .current_text_paste_authority(
                BrowserTextPasteTarget::Terminal,
                authority.session_id,
                authority.session_generation,
            )
            .is_some_and(|current| current == *authority)
        {
            self.set_clipboard_status(authority.session_id, authority.session_generation, status);
        }
    }

    fn set_clipboard_status(
        &self,
        session_id: SessionId,
        generation: u64,
        status: cm_ui::BrowserClipboardStatus,
    ) {
        let (observer, copy_available) = {
            let mut shared = self.shared.borrow_mut();
            if shared.session_ids.values().all(|(id, active_generation)| {
                *id != session_id || *active_generation != generation
            }) {
                return;
            }
            shared.clipboard_status = Some((session_id, generation, status));
            let copy_available = shared
                .clipboard_offers
                .get(&session_id)
                .is_some_and(|offer| offer.authority.session_generation == generation);
            (shared.clipboard_observer.clone(), copy_available)
        };
        if let Some(observer) = observer {
            observer.changed(cm_ui::BrowserClipboardUiState {
                key: cm_ui::BrowserClipboardSessionKey {
                    session_id,
                    generation,
                },
                copy_available,
                status: Some(status),
            });
        }
    }

    pub(crate) fn set_clipboard_observer(
        &self,
        observer: Rc<dyn cm_ui::BrowserClipboardUiObserver>,
    ) {
        let (offers, status) = {
            let mut shared = self.shared.borrow_mut();
            shared.clipboard_observer = Some(observer.clone());
            (
                shared
                    .clipboard_offers
                    .values()
                    .map(|offer| {
                        (
                            cm_ui::BrowserClipboardSessionKey {
                                session_id: offer.authority.session_id,
                                generation: offer.authority.session_generation,
                            },
                            true,
                        )
                    })
                    .collect::<Vec<_>>(),
                shared.clipboard_status,
            )
        };
        for (key, copy_available) in offers {
            observer.changed(cm_ui::BrowserClipboardUiState {
                key,
                copy_available,
                status: status
                    .filter(|(session_id, generation, _)| {
                        *session_id == key.session_id && *generation == key.generation
                    })
                    .map(|(_, _, status)| status),
            });
        }
    }

    fn report_clipboard_state(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
        copy_available: bool,
        status: Option<cm_ui::BrowserClipboardStatus>,
    ) {
        let observer = self.shared.borrow().clipboard_observer.clone();
        if let Some(observer) = observer {
            observer.changed(cm_ui::BrowserClipboardUiState {
                key,
                copy_available,
                status,
            });
        }
    }

    pub(crate) fn register_clipboard_offer(
        &self,
        transfer_id: CanonicalUuid,
        wire_session_id: CanonicalUuid,
        session_generation: u64,
        revision: u64,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let (local_session_id, authority, older_transfers) = {
            let shared = self.shared.borrow();
            if shared.gateway_epoch != gateway_epoch
                || shared.lease_generation != lease_generation
                || !shared.text_clipboard_available
                || shared.control != ApplicationControl::ControlledByThisApplication
            {
                return Err(WireAdapterError::StaleConnection);
            }
            let (local_session_id, generation) =
                session_binding(&shared.session_ids, &wire_session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
            if generation != session_generation
                || !shared.rdp_session_ids.contains(&wire_session_id)
                || shared
                    .rdp_resize_states
                    .get(&local_session_id)
                    .is_none_or(|state| state.generation != generation || !state.connected)
            {
                return Err(WireAdapterError::StaleConnection);
            }
            let authority = ClipboardAuthorityKey {
                socket: self.socket.get(),
                gateway_epoch: gateway_epoch.clone(),
                lease_generation,
                session_id: local_session_id,
                session_generation,
            };
            if shared
                .clipboard_offers
                .get(&local_session_id)
                .is_some_and(|offer| offer.revision >= revision)
            {
                (local_session_id, authority, Vec::new())
            } else {
                let older = shared
                    .clipboard_offer_transfers
                    .iter()
                    .filter_map(|(id, offer)| {
                        (offer.authority.session_id == local_session_id
                            && offer.revision < revision)
                            .then_some(id.clone())
                    })
                    .collect::<Vec<_>>();
                (local_session_id, authority, older)
            }
        };

        let permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::RemoteClipboardOffer,
            request_id: None,
            lease_generation,
            session: Some(TransferSessionBinding {
                session_id: wire_session_id.clone(),
                generation: session_generation,
            }),
        };
        let now_ms = self.transport.now_ms();
        self.transfers
            .borrow_mut()
            .register_permit(self.socket.get(), permit, now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;

        let discard = {
            let mut shared = self.shared.borrow_mut();
            let stale_revision = shared
                .clipboard_offers
                .get(&local_session_id)
                .is_some_and(|offer| offer.revision >= revision);
            if stale_revision {
                true
            } else {
                shared.clipboard_offers.remove(&local_session_id);
                for older_id in &older_transfers {
                    shared.clipboard_offer_transfers.remove(older_id);
                }
                shared.clipboard_offer_transfers.insert(
                    transfer_id.clone(),
                    PendingBrowserClipboardOffer {
                        authority: authority.clone(),
                        wire_session_id: wire_session_id.clone(),
                        revision,
                        raw_reservation: None,
                    },
                );
                shared.clipboard_status = None;
                false
            }
        };
        if discard {
            let mut transfers = self.transfers.borrow_mut();
            let cancel = transfers
                .prepare_cancel(
                    self.socket.get(),
                    transfer_id,
                    TransferDirection::GatewayToBrowser,
                )
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&cancel))
            {
                let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
            transfers
                .outbound_record_sent(cancel, self.transport.now_ms())
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
        } else {
            for older_id in older_transfers {
                let mut transfers = self.transfers.borrow_mut();
                if let Ok(cancel) = transfers.prepare_cancel(
                    self.socket.get(),
                    older_id,
                    TransferDirection::GatewayToBrowser,
                ) {
                    if self
                        .transport
                        .send_binary(transfers.outbound_record_bytes(&cancel))
                    {
                        let _ = transfers.outbound_record_sent(cancel, self.transport.now_ms());
                    } else {
                        let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
                        self.transport.close();
                        return Err(WireAdapterError::InvalidTransfer);
                    }
                }
            }
            self.report_clipboard_state(
                cm_ui::BrowserClipboardSessionKey {
                    session_id: local_session_id,
                    generation: authority.session_generation,
                },
                false,
                None,
            );
        }
        Ok(())
    }

    pub(crate) fn reserve_clipboard_payload(
        &self,
        transfer_id: &CanonicalUuid,
        declared_bytes: usize,
    ) -> Result<(), WireAdapterError> {
        if declared_bytes > MAX_CLIPBOARD_TEXT_BYTES {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let mut shared = self.shared.borrow_mut();
        let budget = shared.stream_budget.clone();
        let pending = shared
            .clipboard_offer_transfers
            .get_mut(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.raw_reservation.is_none() {
            let charge = declared_bytes
                .checked_add(
                    std::mem::size_of::<PendingBrowserClipboardOffer>()
                        .max(std::mem::size_of::<BrowserClipboardOffer>()),
                )
                .ok_or(WireAdapterError::InvalidTransfer)?;
            pending.raw_reservation = Some(
                budget
                    .try_reserve(charge)
                    .map_err(|_| WireAdapterError::InvalidTransfer)?,
            );
        }
        Ok(())
    }

    pub(crate) fn complete_clipboard_offer(
        &self,
        transfer_id: &CanonicalUuid,
        bytes: &[u8],
    ) -> Result<(), WireAdapterError> {
        let pending = self
            .shared
            .borrow_mut()
            .clipboard_offer_transfers
            .remove(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        let Some(current) = self
            .current_clipboard_authority(
                pending.authority.session_id,
                pending.authority.session_generation,
            )
            .filter(|current| *current == pending.authority)
        else {
            return Err(WireAdapterError::StaleConnection);
        };
        let source = std::str::from_utf8(bytes).map_err(|_| WireAdapterError::InvalidTransfer)?;
        let max_bytes = self.shared.borrow().clipboard_max_bytes;
        validate_browser_clipboard_text(source, max_bytes)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let mut text = String::new();
        text.try_reserve_exact(source.len())
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        text.push_str(source);
        let mut reservation = pending
            .raw_reservation
            .ok_or(WireAdapterError::InvalidTransfer)?;
        reservation
            .reconcile(
                text.capacity()
                    .checked_add(std::mem::size_of::<BrowserClipboardOffer>())
                    .ok_or(WireAdapterError::InvalidTransfer)?,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let credit = reservation.commit();
        {
            let mut shared = self.shared.borrow_mut();
            if shared
                .clipboard_offers
                .get(&current.session_id)
                .is_some_and(|offer| offer.revision >= pending.revision)
            {
                return Err(WireAdapterError::StaleConnection);
            }
            shared.clipboard_offers.insert(
                current.session_id,
                BrowserClipboardOffer {
                    authority: current.clone(),
                    revision: pending.revision,
                    text,
                    _credit: credit,
                },
            );
        }
        let status = self
            .shared
            .borrow()
            .clipboard_status
            .filter(|(session_id, generation, _)| {
                *session_id == current.session_id && *generation == current.session_generation
            })
            .map(|(_, _, status)| status);
        self.report_clipboard_state(
            cm_ui::BrowserClipboardSessionKey {
                session_id: current.session_id,
                generation: current.session_generation,
            },
            true,
            status,
        );
        Ok(())
    }

    pub(crate) fn clipboard_offer_binding(
        &self,
        transfer_id: &CanonicalUuid,
    ) -> Result<TransferSessionBinding, WireAdapterError> {
        let shared = self.shared.borrow();
        let pending = shared
            .clipboard_offer_transfers
            .get(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.raw_reservation.is_none()
            || shared
                .session_ids
                .get(&pending.wire_session_id)
                .is_none_or(|(_, generation)| *generation != pending.authority.session_generation)
        {
            return Err(WireAdapterError::StaleConnection);
        }
        Ok(TransferSessionBinding {
            session_id: pending.wire_session_id.clone(),
            generation: pending.authority.session_generation,
        })
    }

    pub(crate) fn cancel_clipboard_offer(&self, transfer_id: &CanonicalUuid) {
        self.shared
            .borrow_mut()
            .clipboard_offer_transfers
            .remove(transfer_id);
    }

    pub(crate) fn begin_clipboard_paste(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
    ) -> Option<u64> {
        self.begin_text_paste(key, BrowserTextPasteTarget::RdpClipboard)
    }

    pub(crate) fn begin_terminal_paste(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
    ) -> Option<u64> {
        self.begin_text_paste(key, BrowserTextPasteTarget::Terminal)
    }

    fn begin_text_paste(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
        target: BrowserTextPasteTarget,
    ) -> Option<u64> {
        let authority =
            self.current_text_paste_authority(target, key.session_id, key.generation)?;
        let mut shared = self.shared.borrow_mut();
        if shared.clipboard_paste.is_some()
            || !shared.clipboard_ready_requests.is_empty()
            || !shared.clipboard_uploads.is_empty()
        {
            return None;
        }
        let token = shared.next_clipboard_token;
        shared.next_clipboard_token = shared.next_clipboard_token.checked_add(1)?;
        let mut pending = PendingBrowserClipboardPaste::begin(
            target,
            authority.clone(),
            self.transport.now_ms(),
            &shared.stream_budget,
        )
        .ok()?;
        pending.token = token;
        if target == BrowserTextPasteTarget::RdpClipboard {
            shared.clipboard_status = None;
        }
        shared.clipboard_paste = Some(pending);
        Some(token)
    }

    pub(crate) fn complete_clipboard_read(&self, token: u64, status: u32, bytes: Vec<u8>) {
        let pending = {
            let mut shared = self.shared.borrow_mut();
            if shared
                .clipboard_paste
                .as_ref()
                .is_none_or(|pending| pending.token != token)
            {
                return;
            }
            if status != 0 {
                let pending = shared.clipboard_paste.take().expect("token checked");
                let result = clipboard_status_from_js(status);
                drop(shared);
                self.report_text_paste_status(
                    pending.target,
                    &pending.authority,
                    pending.started_ms,
                    result,
                );
                return;
            }
            shared.clipboard_paste.take().expect("token checked")
        };
        let now_ms = self.transport.now_ms();
        let Some(current) = self
            .current_text_paste_authority(
                pending.target,
                pending.authority.session_id,
                pending.authority.session_generation,
            )
            .filter(|current| pending.matches_authority(current, now_ms))
        else {
            return;
        };
        let max_bytes = self.shared.borrow().clipboard_max_bytes;
        let text = match String::from_utf8(bytes) {
            Ok(text) if validate_browser_clipboard_text(&text, max_bytes).is_ok() => text,
            _ => {
                self.report_text_paste_status(
                    pending.target,
                    &pending.authority,
                    pending.started_ms,
                    cm_ui::BrowserClipboardStatus::OperationFailed,
                );
                return;
            }
        };
        let target = pending.target;
        {
            let mut shared = self.shared.borrow_mut();
            let mut pending = pending;
            pending.ready = true;
            shared.clipboard_paste = Some(pending);
        }
        let command = match target {
            BrowserTextPasteTarget::RdpClipboard => AppCommand::ClipboardPasteText {
                session_id: current.session_id,
                session_generation: current.session_generation,
                text,
            },
            BrowserTextPasteTarget::Terminal => AppCommand::SessionInput {
                session_id: current.session_id,
                session_generation: current.session_generation,
                input: cm_core::SessionInput::Paste(text.into_bytes()),
            },
        };
        if self.submit(command).is_err() {
            let pending = self.shared.borrow_mut().clipboard_paste.take();
            if let Some(pending) = pending {
                self.report_text_paste_status(
                    pending.target,
                    &pending.authority,
                    pending.started_ms,
                    cm_ui::BrowserClipboardStatus::OperationFailed,
                );
            }
        }
    }

    pub(crate) fn begin_clipboard_copy(
        &self,
        key: cm_ui::BrowserClipboardSessionKey,
    ) -> Option<(u64, String)> {
        let authority = self.current_clipboard_authority(key.session_id, key.generation)?;
        let mut shared = self.shared.borrow_mut();
        let (revision, offered_len, reservation_bytes) = {
            let offer = shared.clipboard_offers.get(&key.session_id)?;
            if offer.authority != authority {
                return None;
            }
            (
                offer.revision,
                offer.text.len(),
                clipboard_copy_preallocation_bytes(&offer.text, offer.text.capacity())?,
            )
        };
        let token = shared.next_clipboard_token;
        shared.next_clipboard_token = shared.next_clipboard_token.checked_add(1)?;
        let reservation = shared.stream_budget.try_reserve(reservation_bytes).ok()?;
        let mut text = String::new();
        text.try_reserve_exact(offered_len).ok()?;
        text.push_str(&shared.clipboard_offers.get(&key.session_id)?.text);
        let actual_charge =
            clipboard_copy_reservation_bytes(text.capacity(), text.encode_utf16().count())?;
        let mut reservation = reservation;
        reservation.reconcile(actual_charge).ok()?;
        shared.clipboard_writes.insert(
            token,
            PendingBrowserClipboardWrite {
                authority,
                revision,
                started_ms: self.transport.now_ms(),
                _reservation: reservation,
            },
        );
        Some((token, text))
    }

    pub(crate) fn complete_clipboard_write(&self, token: u64, status: u32) {
        let pending = self.shared.borrow_mut().clipboard_writes.remove(&token);
        let Some(pending) = pending else { return };
        if self.transport.now_ms().saturating_sub(pending.started_ms) >= CLIPBOARD_PASTE_TTL_MS
            || self
                .current_clipboard_authority(
                    pending.authority.session_id,
                    pending.authority.session_generation,
                )
                .is_none_or(|current| current != pending.authority)
            || self
                .shared
                .borrow()
                .clipboard_offers
                .get(&pending.authority.session_id)
                .is_none_or(|offer| {
                    offer.authority != pending.authority || offer.revision != pending.revision
                })
        {
            return;
        }
        let status = if status == 0 {
            cm_ui::BrowserClipboardStatus::CopySucceeded
        } else {
            clipboard_status_from_js(status)
        };
        self.set_clipboard_status(
            pending.authority.session_id,
            pending.authority.session_generation,
            status,
        );
    }

    pub(crate) fn revoke_clipboard(&self, key: cm_ui::BrowserClipboardSessionKey) {
        let pending_requests = {
            let shared = self.shared.borrow();
            shared
                .clipboard_uploads
                .iter()
                .filter_map(|(wire_id, pending)| {
                    (pending.authority.session_id == key.session_id
                        && pending.authority.session_generation == key.generation)
                        .then(|| {
                            shared
                                .by_wire_id
                                .get(wire_id)
                                .map(|request| request.local_id)
                        })
                        .flatten()
                })
                .chain(shared.clipboard_ready_requests.iter().filter_map(
                    |(request_id, pending)| {
                        (pending.authority.session_id == key.session_id
                            && pending.authority.session_generation == key.generation)
                            .then_some(*request_id)
                    },
                ))
                .collect::<Vec<_>>()
        };
        for request_id in pending_requests {
            self.finish_request(request_id, Err(AppError::TransportUncertain { request_id }));
        }
        let mut shared = self.shared.borrow_mut();
        if shared.clipboard_paste.as_ref().is_some_and(|pending| {
            pending.authority.session_id == key.session_id
                && pending.authority.session_generation == key.generation
        }) {
            shared.clipboard_paste = None;
        }
        shared.clipboard_ready_requests.retain(|_, pending| {
            pending.authority.session_id != key.session_id
                || pending.authority.session_generation != key.generation
        });
        shared.clipboard_uploads.retain(|_, pending| {
            pending.authority.session_id != key.session_id
                || pending.authority.session_generation != key.generation
        });
        shared.clipboard_writes.retain(|_, pending| {
            pending.authority.session_id != key.session_id
                || pending.authority.session_generation != key.generation
        });
        if shared
            .clipboard_offers
            .get(&key.session_id)
            .is_some_and(|offer| offer.authority.session_generation == key.generation)
        {
            shared.clipboard_offers.remove(&key.session_id);
        }
        if shared
            .clipboard_status
            .is_some_and(|(session_id, generation, _)| {
                session_id == key.session_id && generation == key.generation
            })
        {
            shared.clipboard_status = None;
        }
        drop(shared);
        self.report_clipboard_state(key, false, None);
    }

    fn revoke_clipboard_wire_session(&self, wire_session_id: &CanonicalUuid) {
        let key = {
            let shared = self.shared.borrow();
            shared
                .session_ids
                .get(wire_session_id)
                .map(
                    |(session_id, generation)| cm_ui::BrowserClipboardSessionKey {
                        session_id: *session_id,
                        generation: *generation,
                    },
                )
        };
        if let Some(key) = key {
            self.revoke_clipboard(key);
        }
    }

    fn revoke_all_clipboard(&self) {
        let pending_requests = {
            let shared = self.shared.borrow();
            shared
                .clipboard_uploads
                .keys()
                .filter_map(|wire_id| {
                    shared
                        .by_wire_id
                        .get(wire_id)
                        .map(|request| request.local_id)
                })
                .chain(shared.clipboard_ready_requests.keys().copied())
                .collect::<Vec<_>>()
        };
        for request_id in pending_requests {
            self.finish_request(request_id, Err(AppError::TransportUncertain { request_id }));
        }
        let (observer, keys) = {
            let mut shared = self.shared.borrow_mut();
            let keys = shared
                .clipboard_offers
                .values()
                .map(|offer| cm_ui::BrowserClipboardSessionKey {
                    session_id: offer.authority.session_id,
                    generation: offer.authority.session_generation,
                })
                .collect::<Vec<_>>();
            shared.clipboard_paste = None;
            shared.clipboard_ready_requests.clear();
            shared.clipboard_uploads.clear();
            shared.clipboard_offer_transfers.clear();
            shared.clipboard_offers.clear();
            shared.clipboard_writes.clear();
            shared.clipboard_status = None;
            (shared.clipboard_observer.clone(), keys)
        };
        if let Some(observer) = observer {
            for key in keys {
                observer.changed(cm_ui::BrowserClipboardUiState {
                    key,
                    copy_available: false,
                    status: None,
                });
            }
        }
    }

    pub(crate) fn expire_clipboard(&self, now_ms: u64) {
        let (expired_requests, expire_pending_read) = {
            let shared = self.shared.borrow();
            let requests = shared
                .clipboard_uploads
                .iter()
                .filter_map(|(wire_id, pending)| {
                    (now_ms.saturating_sub(pending.started_ms) >= CLIPBOARD_PASTE_TTL_MS)
                        .then(|| {
                            shared
                                .by_wire_id
                                .get(wire_id)
                                .map(|request| request.local_id)
                        })
                        .flatten()
                })
                .chain(shared.clipboard_ready_requests.iter().filter_map(
                    |(request_id, pending)| pending.is_expired(now_ms).then_some(*request_id),
                ))
                .collect::<Vec<_>>();
            (
                requests,
                shared
                    .clipboard_paste
                    .as_ref()
                    .is_some_and(|pending| pending.is_expired(now_ms)),
            )
        };
        if expire_pending_read {
            self.shared.borrow_mut().clipboard_paste = None;
        }
        for request in expired_requests {
            self.finish_request(
                request,
                Err(AppError::TransportUncertain {
                    request_id: request,
                }),
            );
        }
        self.shared
            .borrow_mut()
            .clipboard_writes
            .retain(|_, pending| {
                now_ms.saturating_sub(pending.started_ms) < CLIPBOARD_PASTE_TTL_MS
            });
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
        {
            let mut shared = self.shared.borrow_mut();
            if shared.workspace_revision != workspace.revision {
                shared.import_export.invalidate_workspace_data();
            }
            shared.workspace_revision = workspace.revision;
        }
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

    pub(crate) fn reserve_rdp_payload(
        &self,
        transfer_id: &CanonicalUuid,
        declared_bytes: usize,
    ) -> Result<(), WireAdapterError> {
        if declared_bytes > cm_web_protocol::MAX_RDP_FRAME_BYTES {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let mut shared = self.shared.borrow_mut();
        let budget = shared.stream_budget.clone();
        let pending = shared
            .rdp_surfaces
            .get_mut(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.raw_reservation.is_none() {
            let charge = declared_bytes
                .checked_add(PENDING_RDP_OWNER_BYTES)
                .ok_or(WireAdapterError::InvalidTransfer)?;
            pending.raw_reservation = Some(
                budget
                    .try_reserve(charge)
                    .map_err(|_| WireAdapterError::InvalidTransfer)?,
            );
        }
        Ok(())
    }

    pub(crate) fn reserve_rdp_decode(
        &self,
        width: u16,
        height: u16,
    ) -> Result<StagingReservation, WireAdapterError> {
        if width == 0
            || height == 0
            || width > cm_web_protocol::MAX_RDP_WIDTH
            || height > cm_web_protocol::MAX_RDP_HEIGHT
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let frame_bytes = usize::from(width)
            .checked_mul(usize::from(height))
            .and_then(|pixels| pixels.checked_mul(4))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        let frame_owner = std::mem::size_of::<FrameUpdate>()
            .checked_add(2 * std::mem::size_of::<usize>())
            .and_then(|bytes| bytes.checked_add(frame_bytes))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        let maximum = frame_owner
            .checked_add(RDP_TILE_SCRATCH_BYTES)
            .and_then(|bytes| bytes.checked_add(MAX_RDP_DECODER_WORKING_BYTES))
            .and_then(|bytes| bytes.checked_add(PRESENTED_RDP_OWNER_BYTES))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        self.shared
            .borrow()
            .stream_budget
            .try_reserve(maximum)
            .map_err(|_| WireAdapterError::InvalidTransfer)
    }

    pub(crate) fn rdp_surface_binding(
        &self,
        transfer_id: &CanonicalUuid,
    ) -> Result<(TransferSessionBinding, RdpFrameAnnouncement), WireAdapterError> {
        let shared = self.shared.borrow();
        let pending = shared
            .rdp_surfaces
            .get(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.frame.is_some()
            || shared
                .session_ids
                .get(&pending.wire_session_id)
                .is_none_or(|(_, generation)| *generation != pending.generation)
            || !shared.rdp_session_ids.contains(&pending.wire_session_id)
        {
            return Err(WireAdapterError::StaleConnection);
        }
        Ok((
            TransferSessionBinding {
                session_id: pending.wire_session_id.clone(),
                generation: pending.generation,
            },
            RdpFrameAnnouncement {
                wire_session_id: pending.wire_session_id.clone(),
                generation: pending.generation,
                frame_epoch: pending.frame_epoch,
                frame_sequence: pending.frame_sequence,
                base_sequence: pending.base_sequence,
            },
        ))
    }

    pub(crate) fn rdp_baseline(
        &self,
        wire_session_id: &CanonicalUuid,
    ) -> Option<(u64, u64, Arc<FrameUpdate>)> {
        let shared = self.shared.borrow();
        shared
            .rdp_baselines
            .get(wire_session_id)
            .filter(|baseline| {
                shared
                    .session_ids
                    .get(wire_session_id)
                    .is_some_and(|(_, generation)| *generation == baseline.generation)
                    && shared.rdp_session_ids.contains(wire_session_id)
            })
            .map(|baseline| {
                (
                    baseline.frame_epoch,
                    baseline.frame_sequence,
                    baseline.frame.clone(),
                )
            })
    }

    pub(crate) fn rdp_dimensions(
        &self,
        wire_session_id: &CanonicalUuid,
        generation: u64,
    ) -> Option<(u16, u16)> {
        self.shared
            .borrow()
            .rdp_dimensions
            .get(wire_session_id)
            .filter(|(active_generation, _, _)| *active_generation == generation)
            .map(|(_, width, height)| (*width, *height))
    }

    pub(crate) fn observe_rdp_resize_geometry(
        &self,
        session_id: SessionId,
        generation: u64,
        css_width: f64,
        css_height: f64,
        device_pixel_ratio: f64,
    ) {
        let Some((width, height)) =
            calculate_rdp_resize_target(css_width, css_height, device_pixel_ratio)
        else {
            return;
        };
        self.observe_rdp_resize_target(session_id, generation, RdpResizeTarget { width, height });
    }

    pub(crate) fn set_rdp_geometry_diagnostic_enabled(&self, enabled: bool) {
        let mut shared = self.shared.borrow_mut();
        shared.rdp_geometry_diagnostic_enabled = enabled;
        if !enabled {
            shared.rdp_geometry_sample = None;
        }
    }

    pub(crate) fn invalidate_rdp_geometry_diagnostic(&self) {
        self.shared.borrow_mut().rdp_geometry_sample = None;
    }

    pub(crate) fn observe_rdp_surface_geometry(
        &self,
        session_id: SessionId,
        generation: u64,
        geometry: RdpSurfaceGeometry,
    ) {
        let (is_exact_rdp_session, has_authority) = {
            let shared = self.shared.borrow();
            let is_exact_rdp_session =
                shared
                    .session_ids
                    .iter()
                    .any(|(wire_id, (local_id, active_generation))| {
                        *local_id == session_id
                            && *active_generation == generation
                            && shared.rdp_session_ids.contains(wire_id)
                    });
            (
                is_exact_rdp_session,
                !shared.closed && shared.control == ApplicationControl::ControlledByThisApplication,
            )
        };
        if !is_exact_rdp_session {
            return;
        }
        if !has_authority {
            self.invalidate_rdp_geometry_diagnostic();
            return;
        }
        let diagnostic_geometry_is_valid = geometry.css_x.is_finite()
            && geometry.css_y.is_finite()
            && geometry.css_x.abs() <= 16_384.0
            && geometry.css_y.abs() <= 16_384.0
            && geometry.css_width.is_finite()
            && geometry.css_height.is_finite()
            && geometry.css_width > 0.0
            && geometry.css_height > 0.0
            && geometry.css_width <= 16_384.0
            && geometry.css_height <= 16_384.0
            && geometry.dpr.is_finite()
            && geometry.dpr > 0.0
            && geometry.dpr <= MAX_RDP_GEOMETRY_DPR;
        {
            let mut shared = self.shared.borrow_mut();
            if shared.rdp_geometry_diagnostic_enabled {
                let sample = diagnostic_geometry_is_valid.then(|| BrowserRdpGeometrySample {
                    session_id,
                    generation,
                    css_x: geometry.css_x,
                    css_y: geometry.css_y,
                    css_width: geometry.css_width,
                    css_height: geometry.css_height,
                    dpr: geometry.dpr,
                    gateway_epoch: shared.gateway_epoch.clone(),
                    lease_generation: shared.lease_generation,
                });
                shared.rdp_geometry_sample = sample;
            }
        }
        self.observe_rdp_resize_geometry(
            session_id,
            generation,
            geometry.css_width,
            geometry.css_height,
            geometry.dpr,
        );
    }

    pub(crate) fn rdp_geometry_diagnostic(&self) -> Option<RdpGeometryDiagnostic> {
        if !self.transport.ready() {
            self.invalidate_rdp_geometry_diagnostic();
            return None;
        }
        let diagnostic =
            {
                let shared = self.shared.borrow();
                if !shared.rdp_geometry_diagnostic_enabled
                    || shared.closed
                    || shared.control != ApplicationControl::ControlledByThisApplication
                {
                    None
                } else {
                    shared.rdp_geometry_sample.as_ref().and_then(|sample| {
                        if sample.gateway_epoch != shared.gateway_epoch
                            || sample.lease_generation != shared.lease_generation
                        {
                            return None;
                        }
                        let (wire_id, _) = shared.session_ids.iter().find(
                            |(wire_id, (local_id, generation))| {
                                *local_id == sample.session_id
                                    && *generation == sample.generation
                                    && shared.rdp_session_ids.contains(*wire_id)
                            },
                        )?;
                        let baseline = shared.rdp_baselines.get(wire_id)?;
                        if baseline.local_session_id != sample.session_id
                            || baseline.generation != sample.generation
                        {
                            return None;
                        }
                        Some(RdpGeometryDiagnostic {
                            session_id: wire_id.0.to_string(),
                            generation: sample.generation.to_string(),
                            css_x: sample.css_x,
                            css_y: sample.css_y,
                            css_width: sample.css_width,
                            css_height: sample.css_height,
                            dpr: sample.dpr,
                            epoch: baseline.frame_epoch.to_string(),
                            sequence: baseline.frame_sequence.to_string(),
                            width: u32::from(baseline.frame.width),
                            height: u32::from(baseline.frame.height),
                        })
                    })
                }
            };
        if diagnostic.is_none() {
            self.invalidate_rdp_geometry_diagnostic();
        }
        diagnostic
    }

    fn observe_rdp_resize_target(
        &self,
        session_id: SessionId,
        generation: u64,
        target: RdpResizeTarget,
    ) {
        if target.width == 0
            || target.height == 0
            || target.width > MAX_RDP_RESIZE_WIDTH as u32
            || target.height > MAX_RDP_RESIZE_HEIGHT as u32
        {
            return;
        }
        let changed = {
            let mut shared = self.shared.borrow_mut();
            let live_rdp_session =
                shared
                    .session_ids
                    .iter()
                    .any(|(wire_id, (local_id, active_generation))| {
                        *local_id == session_id
                            && *active_generation == generation
                            && shared.rdp_session_ids.contains(wire_id)
                    });
            if !live_rdp_session {
                return;
            }
            let Some(state) = shared.rdp_resize_states.get_mut(&session_id) else {
                return;
            };
            if state.generation != generation {
                return;
            }
            state.set_desired(target)
        };
        if changed {
            self.try_schedule_rdp_resize(session_id, generation);
        }
    }

    fn try_schedule_rdp_resize(&self, session_id: SessionId, generation: u64) {
        let target = {
            let shared = self.shared.borrow();
            if shared.closed
                || !shared.rdp_resize_available
                || shared.control != ApplicationControl::ControlledByThisApplication
                || !self.transport.ready()
                || !shared
                    .session_ids
                    .iter()
                    .any(|(wire_id, (local_id, active_generation))| {
                        *local_id == session_id
                            && *active_generation == generation
                            && shared.rdp_session_ids.contains(wire_id)
                    })
            {
                return;
            }
            let Some(state) = shared.rdp_resize_states.get(&session_id) else {
                return;
            };
            if state.generation != generation || !state.connected {
                return;
            }
            state.next_target()
        };
        let Some(target) = target else {
            return;
        };
        let result = self.submit(AppCommand::ResizeRdpSession {
            session_id,
            session_generation: generation,
            width: target.width,
            height: target.height,
        });
        if result.is_err()
            && let Some(state) = self
                .shared
                .borrow_mut()
                .rdp_resize_states
                .get_mut(&session_id)
            && state.generation == generation
            && state.desired == Some(target)
            && state.in_flight.is_none()
        {
            state.blocked = Some(target);
        }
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

    pub(crate) fn complete_rdp_surface(
        &self,
        transfer_id: &CanonicalUuid,
        frame: Arc<FrameUpdate>,
        raw_capacity: usize,
        mut decoded_reservation: StagingReservation,
    ) -> Result<(), WireAdapterError> {
        let mut shared = self.shared.borrow_mut();
        let (local_session_id, generation) = {
            let pending = shared
                .rdp_surfaces
                .get(transfer_id)
                .ok_or(WireAdapterError::UnknownTransfer)?;
            if pending.frame.is_some()
                || shared
                    .session_ids
                    .get(&pending.wire_session_id)
                    .is_none_or(|(_, current)| *current != pending.generation)
                || !shared.rdp_session_ids.contains(&pending.wire_session_id)
            {
                return Err(WireAdapterError::StaleConnection);
            }
            (pending.local_session_id, pending.generation)
        };
        let frame_allocation = std::mem::size_of::<FrameUpdate>()
            .checked_add(2 * std::mem::size_of::<usize>())
            .and_then(|bytes| bytes.checked_add(frame.rgba.capacity()))
            .and_then(|bytes| bytes.checked_add(PRESENTED_RDP_OWNER_BYTES))
            .ok_or(WireAdapterError::InvalidTransfer)?;
        decoded_reservation
            .reconcile(frame_allocation)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let frame_credit = decoded_reservation.commit();

        let pending = shared
            .rdp_surfaces
            .get_mut(transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        pending
            .raw_reservation
            .as_mut()
            .ok_or(WireAdapterError::InvalidTransfer)?
            .reconcile(
                raw_capacity
                    .checked_add(PENDING_RDP_OWNER_BYTES)
                    .ok_or(WireAdapterError::InvalidTransfer)?,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let notification = AppNotification::RdpFrame {
            session_id: local_session_id,
            session_generation: generation,
            frame: frame.clone(),
        };
        shared
            .mailbox
            .enqueue_notification(notification)
            .map_err(|_| WireAdapterError::MailboxFailure)?;
        let pending = shared
            .rdp_surfaces
            .get_mut(transfer_id)
            .expect("checked pending RDP surface");
        pending.frame = Some(frame);
        pending.created_ms = self.transport.now_ms();
        pending.raw_credit = Some(
            pending
                .raw_reservation
                .take()
                .expect("raw reservation checked")
                .commit(),
        );
        pending.frame_credit = Some(frame_credit);
        Ok(())
    }

    fn acknowledge_presented_rdp_surface(
        &self,
        local_session_id: SessionId,
        generation: u64,
        presented: &Arc<FrameUpdate>,
    ) -> Result<(), WireAdapterError> {
        let (transfer_id, wire_session_id, frame_epoch, frame_sequence, frame_credit) = {
            let shared = self.shared.borrow();
            let Some((transfer_id, pending)) = shared.rdp_surfaces.iter().find(|(_, pending)| {
                pending.local_session_id == local_session_id
                    && pending.generation == generation
                    && pending
                        .frame
                        .as_ref()
                        .is_some_and(|frame| Arc::ptr_eq(frame, presented))
            }) else {
                return Ok(());
            };
            if shared
                .session_ids
                .get(&pending.wire_session_id)
                .is_none_or(|(_, current)| *current != generation)
                || !shared.rdp_session_ids.contains(&pending.wire_session_id)
            {
                return Err(WireAdapterError::StaleConnection);
            }
            (
                transfer_id.clone(),
                pending.wire_session_id.clone(),
                pending.frame_epoch,
                pending.frame_sequence,
                pending
                    .frame_credit
                    .as_ref()
                    .ok_or(WireAdapterError::InvalidTransfer)?
                    .clone(),
            )
        };
        let binding = TransferSessionBinding {
            session_id: wire_session_id.clone(),
            generation,
        };
        let (epoch, lease) = {
            let shared = self.shared.borrow();
            (shared.gateway_epoch.clone(), shared.lease_generation)
        };
        let now_ms = self.transport.now_ms();
        self.transfers
            .borrow()
            .inspect_rdp_surface(
                self.socket.get(),
                &transfer_id,
                &epoch,
                lease,
                &binding,
                now_ms,
                |_, _| (),
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;

        let mut transfers = self.transfers.borrow_mut();
        let ack = transfers
            .prepare_ack(
                self.socket.get(),
                transfer_id.clone(),
                self.transport.now_ms(),
            )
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
            .acknowledge_received(self.socket.get(), transfer_id.clone(), sent_now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let validated = transfers
            .validate_completed(completed, Some(&binding))
            .map_err(|_| WireAdapterError::StaleConnection)?;
        if validated.transfer_id() != &transfer_id
            || validated.kind() != TransferKindDto::RdpFrame
            || validated.consumer() != TransferConsumer::RdpSurface
            || validated.request_id().is_some()
        {
            return Err(WireAdapterError::InvalidTransfer);
        }
        drop(validated);
        drop(transfers);

        let mut shared = self.shared.borrow_mut();
        let pending = shared
            .rdp_surfaces
            .remove(&transfer_id)
            .ok_or(WireAdapterError::UnknownTransfer)?;
        if pending.frame_epoch != frame_epoch || pending.frame_sequence != frame_sequence {
            return Err(WireAdapterError::InvalidTransfer);
        }
        let frame = pending.frame.ok_or(WireAdapterError::InvalidTransfer)?;
        if let Some(previous) = shared.rdp_baselines.remove(&wire_session_id) {
            let previous_ptr = Arc::as_ptr(&previous.frame) as usize;
            shared.retired_rdp_baselines.insert(previous_ptr, previous);
        }
        shared.rdp_baselines.insert(
            wire_session_id.clone(),
            PresentedRdpBaseline {
                local_session_id,
                generation,
                frame_epoch,
                frame_sequence,
                frame,
                _frame_credit: frame_credit,
            },
        );
        let (width, height) = {
            let baseline = shared
                .rdp_baselines
                .get(&wire_session_id)
                .expect("inserted RDP baseline");
            (baseline.frame.width, baseline.frame.height)
        };
        shared
            .rdp_dimensions
            .insert(wire_session_id, (generation, width, height));
        Ok(())
    }

    fn retire_presented_rdp_surface(
        &self,
        local_session_id: SessionId,
        generation: u64,
        retired: Arc<FrameUpdate>,
    ) {
        let pointer = Arc::as_ptr(&retired) as usize;
        let mut shared = self.shared.borrow_mut();
        let wire_session = shared
            .rdp_baselines
            .iter()
            .find(|(_, baseline)| {
                baseline.local_session_id == local_session_id
                    && baseline.generation == generation
                    && Arc::ptr_eq(&baseline.frame, &retired)
            })
            .map(|(session, _)| session.clone());
        if let Some(wire_session) = wire_session {
            shared.rdp_baselines.remove(&wire_session);
            return;
        }
        if shared
            .retired_rdp_baselines
            .get(&pointer)
            .is_some_and(|baseline| {
                baseline.local_session_id == local_session_id
                    && baseline.generation == generation
                    && Arc::ptr_eq(&baseline.frame, &retired)
            })
        {
            shared.retired_rdp_baselines.remove(&pointer);
            return;
        }
        if shared
            .retired_rdp_candidates
            .get(&pointer)
            .is_some_and(|candidate| {
                candidate.local_session_id == local_session_id
                    && candidate.generation == generation
                    && Arc::ptr_eq(&candidate.frame, &retired)
            })
        {
            shared.retired_rdp_candidates.remove(&pointer);
        }
    }

    pub(crate) fn close_rdp_transfers(&self) {
        let _ = self
            .transfers
            .borrow_mut()
            .close_connection(self.socket.get(), self.transport.now_ms());
        let mut shared = self.shared.borrow_mut();
        let transfers = shared.rdp_surfaces.keys().cloned().collect::<Vec<_>>();
        for transfer_id in transfers {
            retain_pending_rdp_for_retirement(&mut shared, &transfer_id);
        }
        shared.rdp_resync_requests.clear();
    }

    fn retire_rdp_surfaces_for_session(
        &self,
        shared: &mut Shared,
        wire_session_id: &CanonicalUuid,
    ) {
        let transfers = shared
            .rdp_surfaces
            .iter()
            .filter_map(|(transfer_id, pending)| {
                (&pending.wire_session_id == wire_session_id).then_some(transfer_id.clone())
            })
            .collect::<Vec<_>>();
        let mut connection_closed = false;
        for transfer_id in transfers {
            let mut registry = self.transfers.borrow_mut();
            if let Ok(cancel) = registry.prepare_cancel(
                self.socket.get(),
                transfer_id.clone(),
                TransferDirection::BrowserToGateway,
            ) {
                if self
                    .transport
                    .send_binary(registry.outbound_record_bytes(&cancel))
                {
                    if registry
                        .outbound_record_sent(cancel, self.transport.now_ms())
                        .is_err()
                    {
                        self.transport.close();
                        let _ =
                            registry.close_connection(self.socket.get(), self.transport.now_ms());
                        connection_closed = true;
                    }
                } else {
                    let _ = registry.outbound_record_failed(cancel, self.transport.now_ms());
                    self.transport.close();
                    let _ = registry.close_connection(self.socket.get(), self.transport.now_ms());
                    connection_closed = true;
                }
            }
            retain_pending_rdp_for_retirement(shared, &transfer_id);
        }
        if connection_closed {
            let remaining = shared.rdp_surfaces.keys().cloned().collect::<Vec<_>>();
            for transfer_id in remaining {
                retain_pending_rdp_for_retirement(shared, &transfer_id);
            }
            shared.rdp_resync_requests.clear();
            return;
        }
        shared
            .rdp_resync_requests
            .retain(|_, pending| &pending.session_id != wire_session_id);
    }

    pub(crate) fn reject_rdp_surface(
        &self,
        transfer_id: &CanonicalUuid,
        reason: RdpResyncReasonDto,
    ) -> Result<(), WireAdapterError> {
        let announcement = {
            let shared = self.shared.borrow();
            let pending = shared
                .rdp_surfaces
                .get(transfer_id)
                .ok_or(WireAdapterError::UnknownTransfer)?;
            RdpFrameAnnouncement {
                wire_session_id: pending.wire_session_id.clone(),
                generation: pending.generation,
                frame_epoch: pending.frame_epoch,
                frame_sequence: pending.frame_sequence,
                base_sequence: pending.base_sequence,
            }
        };
        let mut transfers = self.transfers.borrow_mut();
        let cancel = transfers
            .prepare_cancel(
                self.socket.get(),
                transfer_id.clone(),
                TransferDirection::BrowserToGateway,
            )
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&cancel))
        {
            let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
            return Err(WireAdapterError::InvalidTransfer);
        }
        transfers
            .outbound_record_sent(cancel, self.transport.now_ms())
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        drop(transfers);
        retain_pending_rdp_for_retirement(&mut self.shared.borrow_mut(), transfer_id);
        self.send_rdp_resync(announcement, reason)
    }

    pub(crate) fn cancel_rdp_surface(&self, transfer_id: &CanonicalUuid) {
        retain_pending_rdp_for_retirement(&mut self.shared.borrow_mut(), transfer_id);
    }

    fn send_rdp_resync(
        &self,
        announcement: RdpFrameAnnouncement,
        reason: RdpResyncReasonDto,
    ) -> Result<(), WireAdapterError> {
        let request_id = (0..4)
            .find_map(|_| {
                let id = self.transport.random_uuid()?;
                let shared = self.shared.borrow();
                (!shared.by_wire_id.contains_key(&id)
                    && !shared.rdp_resync_requests.contains_key(&id))
                .then_some(id)
            })
            .ok_or(WireAdapterError::MailboxFailure)?;
        let envelope = {
            let shared = self.shared.borrow();
            CommandEnvelope {
                request_id: request_id.clone(),
                gateway_epoch: shared.gateway_epoch.clone(),
                lease_generation: DecimalU64(shared.lease_generation),
                session_id: RequiredNullable(Some(announcement.wire_session_id.clone())),
                session_generation: RequiredNullable(Some(DecimalU64(announcement.generation))),
                expected_revision: RequiredNullable(None),
                idempotency_id: RequiredNullable(None),
                command: CommandDto::ResyncRdpFrame {
                    frame_epoch: DecimalU64(announcement.frame_epoch),
                    frame_sequence: DecimalU64(announcement.frame_sequence),
                    reason,
                },
            }
        };
        let bytes = serialize_control(&envelope).map_err(|_| WireAdapterError::InvalidTransfer)?;
        self.shared.borrow_mut().rdp_resync_requests.insert(
            request_id.clone(),
            PendingRdpResync {
                session_id: announcement.wire_session_id,
                session_generation: announcement.generation,
            },
        );
        if !self.transport.ready() || !self.transport.send_text(&bytes) {
            self.shared
                .borrow_mut()
                .rdp_resync_requests
                .remove(&request_id);
            return Err(WireAdapterError::InvalidTransfer);
        }
        Ok(())
    }

    pub(crate) fn expire_rdp_presentations(&self, now_ms: u64) -> Result<bool, WireAdapterError> {
        let expired =
            self.shared
                .borrow()
                .rdp_surfaces
                .iter()
                .find_map(|(transfer_id, pending)| {
                    (pending.frame.is_some()
                        && now_ms.saturating_sub(pending.created_ms) >= RDP_PRESENTATION_TIMEOUT_MS)
                        .then_some(transfer_id.clone())
                });
        let Some(transfer_id) = expired else {
            return Ok(false);
        };
        self.reject_rdp_surface(&transfer_id, RdpResyncReasonDto::PresentationTimeout)?;
        Ok(true)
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
            .close_connection(self.socket.get(), self.transport.now_ms());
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
    ) -> Result<(), TerminalPresentationAckFailure> {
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
                return Err(TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::AuthorityCheck,
                    WireAdapterError::StaleConnection,
                ));
            }
            let decoded_credit = pending.decoded_credit.as_ref().ok_or_else(|| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::DecodedCredit,
                    WireAdapterError::InvalidTransfer,
                )
            })?;
            (
                transfer_id.clone(),
                pending.wire_session_id.clone(),
                decoded_credit.clone(),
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
                    self.socket.get(),
                    &transfer_id,
                    &epoch,
                    lease,
                    &binding,
                    now_ms,
                    |_, _| (),
                )
                .map_err(|_| {
                    TerminalPresentationAckFailure::new(
                        TerminalPresentationAckStage::InspectPermit,
                        WireAdapterError::InvalidTransfer,
                    )
                })?;
        }
        let mut transfers = self.transfers.borrow_mut();
        let prepare_now_ms = self.transport.now_ms();
        let ack = transfers
            .prepare_ack(self.socket.get(), transfer_id.clone(), prepare_now_ms)
            .map_err(|_| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::PrepareAck,
                    WireAdapterError::InvalidTransfer,
                )
            })?;
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&ack))
        {
            return Err(TerminalPresentationAckFailure::new(
                TerminalPresentationAckStage::SendAck,
                WireAdapterError::InvalidTransfer,
            ));
        }
        let sent_now_ms = self.transport.now_ms();
        transfers
            .outbound_record_sent(ack, sent_now_ms)
            .map_err(|_| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::CommitAck,
                    WireAdapterError::InvalidTransfer,
                )
            })?;
        let completed = transfers
            .acknowledge_received(self.socket.get(), transfer_id.clone(), sent_now_ms)
            .map_err(|_| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::ConsumerComplete,
                    WireAdapterError::InvalidTransfer,
                )
            })?;
        let validated = transfers
            .validate_completed(completed, Some(&binding))
            .map_err(|_| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::ValidateCompleted,
                    WireAdapterError::StaleConnection,
                )
            })?;
        if validated.transfer_id() != &transfer_id
            || validated.kind() != TransferKindDto::TerminalSnapshot
            || validated.consumer() != TransferConsumer::TerminalSurface
            || validated.request_id().is_some()
        {
            return Err(TerminalPresentationAckFailure::new(
                TerminalPresentationAckStage::BindingCheck,
                WireAdapterError::InvalidTransfer,
            ));
        }
        drop(validated);
        let mut shared = self.shared.borrow_mut();
        let _pending = shared
            .terminal_surfaces
            .remove(&transfer_id)
            .ok_or_else(|| {
                TerminalPresentationAckFailure::new(
                    TerminalPresentationAckStage::RemovePending,
                    WireAdapterError::UnknownTransfer,
                )
            })?;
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
        if self.handle_import_export_reply(&reply)? {
            return Ok(());
        }
        reply
            .validate()
            .map_err(|_| WireAdapterError::InvalidControlMessage)?;
        let rdp_resync = self
            .shared
            .borrow_mut()
            .rdp_resync_requests
            .remove(&reply.request_id);
        if let Some(resync) = rdp_resync {
            let shared = self.shared.borrow();
            if reply.gateway_epoch != shared.gateway_epoch
                || reply.lease_generation.0 != shared.lease_generation
            {
                return Err(WireAdapterError::StaleConnection);
            }
            if shared
                .session_ids
                .get(&resync.session_id)
                .is_none_or(|(_, generation)| *generation != resync.session_generation)
                || !shared.rdp_session_ids.contains(&resync.session_id)
            {
                return Ok(());
            }
            if reply.error.0.is_some()
                || matches!(reply.result.0, Some(ResultDto::RdpFrameResync { .. }))
            {
                return Ok(());
            }
            return Err(WireAdapterError::InvalidControlMessage);
        }
        let pending = {
            let shared = self.shared.borrow();
            if reply.gateway_epoch != shared.gateway_epoch {
                return Err(WireAdapterError::StaleConnection);
            }
            shared.by_wire_id.get(&reply.request_id).cloned()
        }
        .ok_or(WireAdapterError::UnknownRequest)?;

        if pending.challenge_retired {
            if let Some(challenge_id) = &pending.challenge_id {
                discard_buffered_challenge_issue(
                    &mut self.shared.borrow_mut(),
                    challenge_id,
                    &reply.request_id,
                );
            }
            self.finish_request(pending.local_id, Ok(AppResult::ChallengeResponded));
            return Ok(());
        }

        let current_generation = self.shared.borrow().lease_generation;
        let generation_matches = match pending.kind {
            PendingKind::RequestControl => reply.lease_generation.0 >= pending.lease_generation,
            PendingKind::Workspace
            | PendingKind::Simple
            | PendingKind::ClipboardPaste { .. }
            | PendingKind::TerminalPaste { .. }
            | PendingKind::RdpResize { .. }
            | PendingKind::TerminalSearch { .. } => reply.lease_generation.0 == current_generation,
        };
        if !generation_matches {
            if let Some(challenge_id) = &pending.challenge_id {
                discard_buffered_challenge_issue(
                    &mut self.shared.borrow_mut(),
                    challenge_id,
                    &reply.request_id,
                );
            }
            self.finish_request(pending.local_id, Err(AppError::NotController));
            return Ok(());
        }

        if let Some(error) = reply.error.0 {
            if let Some(challenge_id) = &pending.challenge_id {
                discard_buffered_challenge_issue(
                    &mut self.shared.borrow_mut(),
                    challenge_id,
                    &reply.request_id,
                );
            }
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
                .register_permit(self.socket.get(), permit, self.transport.now_ms())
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
        let mapped = self.map_result(reply.request_id.clone(), pending.clone(), result);
        if !matches!(&mapped, Ok(Ok(AppResult::ChallengeResponded)))
            && let Some(challenge_id) = &pending.challenge_id
        {
            discard_buffered_challenge_issue(
                &mut self.shared.borrow_mut(),
                challenge_id,
                &reply.request_id,
            );
        }
        let outcome = mapped?;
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
                let mut shared = self.shared.borrow_mut();
                if revision > shared.workspace_revision {
                    shared.import_export.invalidate_workspace_data();
                    shared.workspace_revision = revision;
                }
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
                    .insert(value.id.clone(), (local_id, value.generation.0));
                shared.close_only_session_ids.remove(&value.id);
                if value.kind == cm_web_protocol::SessionKindDto::Rdp {
                    shared.rdp_session_ids.insert(value.id.clone());
                    shared.rdp_resize_states.insert(
                        local_id,
                        RdpResizeState::new(
                            value.generation.0,
                            value.status == cm_web_protocol::SessionStatusDto::Connected {},
                            value.rdp_resize_ready,
                        ),
                    );
                }
                Ok(Ok(AppResult::SessionOpened(session)))
            }
            ResultDto::SessionAttached { value } => {
                let previous = { self.shared.borrow().session_ids.get(&value.id).copied() };
                if let Some((local_id, previous_generation)) = previous
                    && previous_generation != value.generation.0
                {
                    self.revoke_clipboard(cm_ui::BrowserClipboardSessionKey {
                        session_id: local_id,
                        generation: previous_generation,
                    });
                }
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
                    shared.challenge_ids.retain(|_, binding| {
                        binding.session_id != value.id || binding.generation == value.generation.0
                    });
                    shared.buffered_challenge_issues.retain(|_, buffered| {
                        buffered.challenge.session_id != value.id
                            || buffered.challenge.session_generation.0 == value.generation.0
                    });
                    retire_terminal_surfaces(&mut shared, &value.id);
                    self.retire_rdp_surfaces_for_session(&mut shared, &value.id);
                    retain_rdp_baseline_for_retirement(&mut shared, &value.id);
                    shared.rdp_dimensions.remove(&value.id);
                    shared.rdp_resize_states.remove(&local_id);
                }
                shared
                    .session_ids
                    .insert(value.id.clone(), (local_id, value.generation.0));
                shared.close_only_session_ids.remove(&value.id);
                if value.kind == cm_web_protocol::SessionKindDto::Rdp {
                    shared.rdp_session_ids.insert(value.id);
                    shared.rdp_resize_states.insert(
                        local_id,
                        RdpResizeState::new(
                            value.generation.0,
                            value.status == cm_web_protocol::SessionStatusDto::Connected {},
                            value.rdp_resize_ready,
                        ),
                    );
                } else {
                    shared.rdp_session_ids.remove(&value.id);
                    shared.rdp_resize_states.remove(&local_id);
                    self.retire_rdp_surfaces_for_session(&mut shared, &value.id);
                    retain_rdp_baseline_for_retirement(&mut shared, &value.id);
                    shared.rdp_dimensions.remove(&value.id);
                }
                Ok(Ok(AppResult::SessionAttached(session)))
            }
            ResultDto::SessionClosed {} => {
                let clipboard_key = {
                    let shared = self.shared.borrow();
                    pending
                        .session_id
                        .as_ref()
                        .zip(pending.session_generation)
                        .and_then(|(wire_id, generation)| {
                            shared
                                .session_ids
                                .get(wire_id)
                                .copied()
                                .filter(|(_, current)| *current == generation)
                                .map(|(local_id, _)| (local_id, generation))
                        })
                };
                if let Some((local_id, generation)) = clipboard_key {
                    self.revoke_clipboard(cm_ui::BrowserClipboardSessionKey {
                        session_id: local_id,
                        generation,
                    });
                }
                if let (Some(wire_id), Some(generation)) =
                    (pending.session_id, pending.session_generation)
                {
                    let mut shared = self.shared.borrow_mut();
                    if shared
                        .session_ids
                        .get(&wire_id)
                        .is_some_and(|(_, current)| *current == generation)
                    {
                        if let Some((local_id, _)) = shared.session_ids.get(&wire_id).copied() {
                            shared.rdp_resize_states.remove(&local_id);
                        }
                        shared.session_ids.remove(&wire_id);
                        shared.close_only_session_ids.remove(&wire_id);
                        shared.rdp_session_ids.remove(&wire_id);
                        retain_rdp_baseline_for_retirement(&mut shared, &wire_id);
                        shared.rdp_dimensions.remove(&wire_id);
                        shared.challenge_ids.retain(|_, binding| {
                            binding.session_id != wire_id || binding.generation != generation
                        });
                        shared.buffered_challenge_issues.retain(|_, buffered| {
                            buffered.challenge.session_id != wire_id
                                || buffered.challenge.session_generation.0 != generation
                        });
                        retire_terminal_surfaces(&mut shared, &wire_id);
                        self.retire_rdp_surfaces_for_session(&mut shared, &wire_id);
                    }
                }
                Ok(Ok(AppResult::SessionClosed))
            }
            ResultDto::SessionDetached {} => {
                if let (Some(wire_id), Some(generation)) =
                    (pending.session_id.as_ref(), pending.session_generation)
                {
                    let local_id = {
                        self.shared
                            .borrow()
                            .session_ids
                            .get(wire_id)
                            .copied()
                            .filter(|(_, current)| *current == generation)
                            .map(|(local_id, _)| local_id)
                    };
                    if let Some(local_id) = local_id {
                        self.revoke_clipboard(cm_ui::BrowserClipboardSessionKey {
                            session_id: local_id,
                            generation,
                        });
                    }
                }
                Ok(Ok(AppResult::SessionDetached))
            }
            ResultDto::SessionInputAccepted { sequence } => {
                if let PendingKind::TerminalPaste {
                    session_id,
                    generation,
                } = pending.kind
                {
                    let Some(wire_session_id) = pending.session_id.as_ref() else {
                        return Err(WireAdapterError::InvalidControlMessage);
                    };
                    let shared = self.shared.borrow();
                    if pending.session_generation != Some(generation)
                        || shared.session_ids.get(wire_session_id).is_none_or(
                            |(local, active_generation)| {
                                *local != session_id || *active_generation != generation
                            },
                        )
                        || shared.rdp_session_ids.contains(wire_session_id)
                        || shared.close_only_session_ids.contains(wire_session_id)
                    {
                        return Err(WireAdapterError::InvalidControlMessage);
                    }
                }
                Ok(Ok(AppResult::SessionInputAccepted {
                    sequence: sequence.0,
                }))
            }
            ResultDto::SessionResized { cols, rows } => {
                Ok(Ok(AppResult::SessionResized { cols, rows }))
            }
            ResultDto::RdpResizeAccepted { width, height } => {
                let (Some(session_id), Some(generation)) =
                    (pending.session_id.as_ref(), pending.session_generation)
                else {
                    return Err(WireAdapterError::InvalidControlMessage);
                };
                let shared = self.shared.borrow();
                let Some((local_id, active_generation)) = shared.session_ids.get(session_id) else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if *active_generation != generation
                    || !shared.rdp_session_ids.contains(session_id)
                    || !matches!(pending.kind, PendingKind::RdpResize { session_id: local, generation: expected, target } if local == *local_id && expected == generation && target == (RdpResizeTarget { width, height }))
                {
                    return Err(WireAdapterError::InvalidControlMessage);
                }
                Ok(Ok(AppResult::RdpResizeAccepted { width, height }))
            }
            ResultDto::RdpFrameResync { .. } => Err(WireAdapterError::InvalidControlMessage),
            ResultDto::ViewportSet {} => Ok(Ok(AppResult::ViewportSet)),
            ResultDto::TerminalSearch {
                search_id,
                owner_content_revision,
                outcome,
            } => {
                let (Some(session_id), Some(generation)) =
                    (pending.session_id.as_ref(), pending.session_generation)
                else {
                    return Err(WireAdapterError::InvalidControlMessage);
                };
                let shared = self.shared.borrow();
                if shared
                    .session_ids
                    .get(session_id)
                    .is_none_or(|(_, current)| *current != generation)
                    || !matches!(pending.kind, PendingKind::TerminalSearch { search_id: expected } if expected == *search_id.as_bytes())
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let search_id = cm_core::TerminalSearchId(*search_id.as_bytes());
                let revision = terminal_content_revision(owner_content_revision.0)?;
                let outcome = match outcome {
                    cm_web_protocol::SearchOutcomeDto::Page {
                        matches,
                        next_cursor,
                        truncated,
                    } => cm_core::TerminalSearchOutcome::Page {
                        matches: matches
                            .into_iter()
                            .map(|value| cm_core::TerminalSearchMatch {
                                absolute_line: value.absolute_line.0,
                                start_column: value.start_col,
                                end_column: value.end_col,
                            })
                            .collect(),
                        next_cursor: next_cursor.0.map(terminal_search_cursor).transpose()?,
                        truncated,
                    },
                    cm_web_protocol::SearchOutcomeDto::StaleSurface {
                        current_owner_content_revision,
                    } => cm_core::TerminalSearchOutcome::StaleSurface {
                        current_owner_content_revision: terminal_content_revision(
                            current_owner_content_revision.0,
                        )?,
                    },
                    cm_web_protocol::SearchOutcomeDto::SearchExpired {} => {
                        cm_core::TerminalSearchOutcome::SearchExpired
                    }
                    cm_web_protocol::SearchOutcomeDto::InvalidStream {} => {
                        cm_core::TerminalSearchOutcome::InvalidStream
                    }
                    cm_web_protocol::SearchOutcomeDto::ResourceLimit {} => {
                        cm_core::TerminalSearchOutcome::ResourceLimit
                    }
                };
                Ok(Ok(AppResult::TerminalSearch(
                    cm_core::TerminalSearchReply::Result {
                        search_id,
                        owner_content_revision: revision,
                        outcome,
                    },
                )))
            }
            ResultDto::TerminalSearchCancelled { search_id } => {
                let (Some(session_id), Some(generation)) =
                    (pending.session_id.as_ref(), pending.session_generation)
                else {
                    return Err(WireAdapterError::InvalidControlMessage);
                };
                if self
                    .shared
                    .borrow()
                    .session_ids
                    .get(session_id)
                    .is_none_or(|(_, current)| *current != generation)
                    || !matches!(pending.kind, PendingKind::TerminalSearch { search_id: expected } if expected == *search_id.as_bytes())
                {
                    return Err(WireAdapterError::InvalidControlMessage);
                }
                Ok(Ok(AppResult::TerminalSearch(
                    cm_core::TerminalSearchReply::Cancelled {
                        search_id: cm_core::TerminalSearchId(*search_id.as_bytes()),
                    },
                )))
            }
            ResultDto::ClipboardAccepted { sequence } => {
                let (Some(session_id), Some(generation)) =
                    (pending.session_id.as_ref(), pending.session_generation)
                else {
                    return Err(WireAdapterError::InvalidControlMessage);
                };
                let shared = self.shared.borrow();
                let Some((local_id, active_generation)) = shared.session_ids.get(session_id) else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if *active_generation != generation
                    || !shared.rdp_session_ids.contains(session_id)
                    || !matches!(
                        pending.kind,
                        PendingKind::ClipboardPaste { session_id: local, generation: expected }
                            if local == *local_id && expected == generation
                    )
                {
                    return Err(WireAdapterError::InvalidControlMessage);
                }
                Ok(Ok(AppResult::ClipboardAccepted {
                    sequence: sequence.0,
                }))
            }
            ResultDto::ChallengeResponded {} => {
                let wire_id = pending
                    .challenge_id
                    .ok_or(WireAdapterError::InvalidControlMessage)?;
                let mut shared = self.shared.borrow_mut();
                let Some(binding) = shared.challenge_ids.get(&wire_id).cloned() else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if pending.session_id.as_ref() != Some(&binding.session_id)
                    || pending.session_generation != Some(binding.generation)
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let upload = shared.keyboard_interactive_uploads.remove(&_wire_id);
                if pending.keyboard_interactive_answer != upload.is_some() {
                    return Err(WireAdapterError::StaleConnection);
                }
                if let Some(upload) = upload
                    && (upload.challenge_id != wire_id
                        || upload.local_challenge_id != binding.local_id
                        || upload.session_id != binding.session_id
                        || upload.session_generation != binding.generation
                        || upload.socket != self.socket.get()
                        || upload.gateway_epoch != shared.gateway_epoch
                        || upload.lease_generation != shared.lease_generation
                        || !upload.answers.is_empty()
                        || !upload.transfer_ids.is_empty())
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                shared.challenge_ids.remove(&wire_id);
                if let Some(mut buffered) = shared.buffered_challenge_issues.remove(&wire_id) {
                    let now_ms = self.transport.now_ms();
                    if buffered.prior_request_id != _wire_id
                        || buffered.socket != self.socket.get()
                        || buffered.gateway_epoch != shared.gateway_epoch
                        || buffered.lease_generation != shared.lease_generation
                        || buffered.expires_ms <= now_ms
                    {
                        return Err(WireAdapterError::StaleConnection);
                    }
                    let remaining_ms = buffered.expires_ms.saturating_sub(now_ms);
                    buffered.challenge.remaining_ms = u32::try_from(remaining_ms)
                        .unwrap_or(u32::MAX)
                        .min(cm_core::application::MAX_CHALLENGE_TTL_MS);
                    register_challenge_issue(&mut shared, buffered.challenge, buffered.expires_ms)?;
                }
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
        if let NotificationDto::SecretUploadReady {
            request_id,
            transfer_id,
            kind,
        } = &envelope.notification
        {
            let keyboard_interactive_ready = {
                let shared = self.shared.borrow();
                shared.keyboard_interactive_uploads.contains_key(request_id)
                    || shared
                        .keyboard_interactive_uploads
                        .values()
                        .any(|upload| upload.transfer_ids.contains(transfer_id))
            };
            if keyboard_interactive_ready {
                return self.send_keyboard_interactive_answer(
                    request_id.clone(),
                    transfer_id.clone(),
                    *kind,
                    envelope.gateway_epoch.clone(),
                    envelope.lease_generation.0,
                );
            }
            let candidate = {
                let mut shared = self.shared.borrow_mut();
                prune_cancelled_secret_uploads(&mut shared, self.transport.now_ms());
                shared
                    .cancelled_secret_uploads
                    .get(request_id)
                    .cloned()
                    .or_else(|| {
                        shared
                            .cancelled_secret_uploads
                            .values()
                            .find(|cancelled| cancelled.transfer_id == *transfer_id)
                            .cloned()
                    })
            };
            if let Some(cancelled) = candidate {
                if cancelled.request_id != *request_id
                    || cancelled.transfer_id != *transfer_id
                    || cancelled.gateway_epoch != envelope.gateway_epoch
                    || cancelled.lease_generation != envelope.lease_generation.0
                    || cancelled.socket != self.socket.get()
                    || cancelled.kind != *kind
                    || cancelled.kind != TransferKindDto::SecretPassword
                    || cancelled.purpose != SecretUploadPurpose::QuickConnect
                {
                    let _ = self
                        .transfers
                        .borrow_mut()
                        .close_connection(self.socket.get(), self.transport.now_ms());
                    self.transport.close();
                    return Err(WireAdapterError::StaleConnection);
                }
                return self.send_cancelled_secret_upload(cancelled);
            }
        }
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
        if let NotificationDto::SecretUploadReady {
            request_id,
            transfer_id,
            kind,
        } = &envelope.notification
        {
            return self.send_secret_upload(
                request_id.clone(),
                transfer_id.clone(),
                *kind,
                envelope.gateway_epoch.clone(),
                envelope.lease_generation.0,
            );
        }
        if matches!(
            &envelope.notification,
            NotificationDto::ApplicationFailure { .. }
        ) {
            // Terminal socket authority: zeroize every password that has not
            // crossed the final DATA handoff and resolve its UI request before
            // publishing the connection failure.
            self.settle_pending_secret_uploads();
            // This failure retires the socket authority. No late Ready from
            // this epoch may be acted on by a replacement connection.
            {
                let mut shared = self.shared.borrow_mut();
                shared.cancelled_secret_uploads.clear();
                shared.quick_connect_uploads_blocked = false;
                shared.quick_connect_uploads_overflowed = false;
            }
        }
        if let NotificationDto::ImportUploadReady {
            request_id,
            transfer_id,
        } = &envelope.notification
        {
            return self.handle_import_upload_ready(
                request_id.clone(),
                transfer_id.clone(),
                envelope.gateway_epoch.clone(),
                envelope.lease_generation.0,
            );
        }
        if let NotificationDto::ClipboardUploadReady {
            request_id,
            transfer_id,
            session_id,
            session_generation,
        } = &envelope.notification
        {
            return self.send_clipboard_upload(
                request_id.clone(),
                transfer_id.clone(),
                session_id.clone(),
                session_generation.0,
                envelope.gateway_epoch.clone(),
                envelope.lease_generation.0,
            );
        }
        if let NotificationDto::RemoteClipboardOfferedText {
            session_id,
            session_generation,
            revision,
            transfer_id,
        } = &envelope.notification
        {
            return self.register_clipboard_offer(
                transfer_id.clone(),
                session_id.clone(),
                session_generation.0,
                revision.0,
                envelope.gateway_epoch.clone(),
                envelope.lease_generation.0,
            );
        }
        if let NotificationDto::ControlChanged { control } = &envelope.notification {
            let loses_authority = application_mapping::control(*control)
                != ApplicationControl::ControlledByThisApplication;
            let advances_lease =
                envelope.lease_generation.0 > self.shared.borrow().lease_generation;
            if loses_authority || advances_lease {
                self.settle_pending_secret_uploads();
                self.revoke_all_clipboard();
            }
            if advances_lease {
                self.settle_pending_workspace_transfers();
                let gateway_epoch = self.shared.borrow().gateway_epoch.clone();
                let context = TransferSocketContext {
                    endpoint: cm_web_protocol::TransferEndpoint::Browser,
                    gateway_epoch,
                    lease_generation: envelope.lease_generation.0,
                };
                if self
                    .transfers
                    .borrow_mut()
                    .update_context(self.socket.get(), context, self.transport.now_ms())
                    .is_err()
                {
                    let _ = self
                        .transfers
                        .borrow_mut()
                        .close_connection(self.socket.get(), self.transport.now_ms());
                    self.transport.close();
                    return Err(WireAdapterError::StaleConnection);
                }
            }
        }
        match &envelope.notification {
            NotificationDto::SessionChanged {
                session_id, status, ..
            } if !matches!(status, cm_web_protocol::SessionStatusDto::Connected {}) => {
                self.revoke_clipboard_wire_session(session_id);
            }
            NotificationDto::SessionFailed { session_id, .. } => {
                self.revoke_clipboard_wire_session(session_id);
            }
            _ => {}
        }
        let mut shared = self.shared.borrow_mut();
        let mut resize_wakeup = None;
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
                if let Some(state) = shared.rdp_resize_states.get_mut(&id)
                    && state.generation == generation
                {
                    state.connected = status == cm_core::ApplicationSessionStatus::Connected;
                    if state.connected {
                        resize_wakeup = Some((id, generation));
                    }
                }
                if matches!(status, cm_core::ApplicationSessionStatus::Failed(_)) {
                    shared.close_only_session_ids.insert(session_id.clone());
                } else {
                    shared.close_only_session_ids.remove(&session_id);
                }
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
                    if let Some(state) = shared.rdp_resize_states.get_mut(&id) {
                        state.clear_authority();
                        state.connected = false;
                    }
                    // Failed sessions remain addressable until the UI sends
                    // CloseSession. The gateway still owns the failed resource
                    // and needs that exact wire ID/generation to release it.
                    if !matches!(status, cm_core::ApplicationSessionStatus::Failed(_)) {
                        shared.session_ids.remove(&session_id);
                    }
                    shared.rdp_session_ids.remove(&session_id);
                    retain_rdp_baseline_for_retirement(&mut shared, &session_id);
                    shared.rdp_dimensions.remove(&session_id);
                    shared
                        .challenge_ids
                        .retain(|_, binding| binding.session_id != session_id);
                    shared
                        .buffered_challenge_issues
                        .retain(|_, buffered| buffered.challenge.session_id != session_id);
                    retire_terminal_surfaces(&mut shared, &session_id);
                    self.retire_rdp_surfaces_for_session(&mut shared, &session_id);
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
                // The failed tab may still be explicitly closed by the user,
                // so retain its wire session mapping until CloseSession replies.
                shared.close_only_session_ids.insert(session_id.clone());
                if let Some(state) = shared.rdp_resize_states.get_mut(&id) {
                    state.clear_authority();
                    state.connected = false;
                }
                shared.rdp_session_ids.remove(&session_id);
                retain_rdp_baseline_for_retirement(&mut shared, &session_id);
                shared.rdp_dimensions.remove(&session_id);
                shared
                    .challenge_ids
                    .retain(|_, binding| binding.session_id != session_id);
                retire_terminal_surfaces(&mut shared, &session_id);
                self.retire_rdp_surfaces_for_session(&mut shared, &session_id);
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
                    .register_permit(self.socket.get(), permit, self.transport.now_ms())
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
            NotificationDto::RdpFrame {
                session_id,
                session_generation,
                frame_epoch,
                frame_sequence,
                base_sequence,
                transfer_id,
            } => {
                let (local_session_id, generation) =
                    session_binding(&shared.session_ids, &session_id)
                        .ok_or(WireAdapterError::StaleConnection)?;
                if generation != session_generation.0
                    || frame_epoch.0 == 0
                    || frame_sequence.0 == 0
                    || base_sequence
                        .0
                        .is_some_and(|base| base.0 == 0 || base.0 >= frame_sequence.0)
                    || !shared.rdp_session_ids.contains(&session_id)
                    || shared.rdp_surfaces.contains_key(&transfer_id)
                    || shared.rdp_surfaces.values().any(|pending| {
                        pending.wire_session_id == session_id && pending.generation == generation
                    })
                    || shared.rdp_resync_requests.values().any(|pending| {
                        pending.session_id == session_id && pending.session_generation == generation
                    })
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let permit = TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::RdpFrame,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::RdpSurface,
                    request_id: None,
                    lease_generation: shared.lease_generation,
                    session: Some(TransferSessionBinding {
                        session_id: session_id.clone(),
                        generation,
                    }),
                };
                self.transfers
                    .borrow_mut()
                    .register_permit(self.socket.get(), permit, self.transport.now_ms())
                    .map_err(|_| WireAdapterError::InvalidTransfer)?;
                shared.rdp_surfaces.insert(
                    transfer_id,
                    PendingRdpSurface {
                        local_session_id,
                        wire_session_id: session_id,
                        generation,
                        frame_epoch: frame_epoch.0,
                        frame_sequence: frame_sequence.0,
                        base_sequence: base_sequence.0.map(|base| base.0),
                        created_ms: self.transport.now_ms(),
                        frame: None,
                        raw_reservation: None,
                        raw_credit: None,
                        frame_credit: None,
                    },
                );
            }
            NotificationDto::ChallengeIssued { challenge } => {
                let (_, generation) = session_binding(&shared.session_ids, &challenge.session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                if generation != challenge.session_generation.0 {
                    return Err(WireAdapterError::StaleConnection);
                }
                if shared.challenge_ids.contains_key(&challenge.challenge_id)
                    || shared
                        .buffered_challenge_issues
                        .values()
                        .any(|buffered| buffered.challenge.challenge_id == challenge.challenge_id)
                    || challenge.remaining_ms == 0
                    || challenge.remaining_ms > cm_core::application::MAX_CHALLENGE_TTL_MS
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let active_same_session =
                    shared.challenge_ids.iter().find_map(|(wire_id, binding)| {
                        (binding.session_id == challenge.session_id
                            && binding.generation == challenge.session_generation.0)
                            .then_some(wire_id.clone())
                    });
                if let Some(active_wire_challenge) = active_same_session {
                    let prior_requests = shared
                        .by_wire_id
                        .iter()
                        .filter(|(_, request)| {
                            request.challenge_id.as_ref() == Some(&active_wire_challenge)
                                && request.session_id.as_ref() == Some(&challenge.session_id)
                                && request.session_generation
                                    == Some(challenge.session_generation.0)
                                && !request.challenge_retired
                        })
                        .map(|(request_id, _)| request_id.clone())
                        .take(2)
                        .collect::<Vec<_>>();
                    let [prior_request_id] = prior_requests.as_slice() else {
                        return Err(WireAdapterError::StaleConnection);
                    };
                    if shared
                        .buffered_challenge_issues
                        .contains_key(&active_wire_challenge)
                        || shared.buffered_challenge_issues.len() >= MAX_ACTIVE_CHALLENGES
                    {
                        return Err(WireAdapterError::StaleConnection);
                    }
                    let now_ms = self.transport.now_ms();
                    let expires_ms = now_ms.saturating_add(u64::from(challenge.remaining_ms));
                    shared.buffered_challenge_issues.insert(
                        active_wire_challenge,
                        BufferedChallengeIssue {
                            challenge,
                            prior_request_id: prior_request_id.clone(),
                            socket: self.socket.get(),
                            gateway_epoch: envelope.gateway_epoch,
                            lease_generation: envelope.lease_generation.0,
                            expires_ms,
                        },
                    );
                    return Ok(());
                }
                if shared.challenge_ids.len() >= MAX_ACTIVE_CHALLENGES {
                    return Err(WireAdapterError::StaleConnection);
                }
                let expires_ms = self
                    .transport
                    .now_ms()
                    .saturating_add(u64::from(challenge.remaining_ms));
                register_challenge_issue(&mut shared, challenge, expires_ms)?;
            }
            NotificationDto::ChallengeCancelled {
                session_id,
                session_generation,
                challenge_id,
            } => {
                let (local_session, generation) = session_binding(&shared.session_ids, &session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                let Some(binding) = shared.challenge_ids.get(&challenge_id).cloned() else {
                    return Err(WireAdapterError::StaleConnection);
                };
                if generation != session_generation.0
                    || binding.session_id != session_id
                    || binding.generation != generation
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                shared.challenge_ids.remove(&challenge_id);
                if let Some(buffered) = shared.buffered_challenge_issues.remove(&challenge_id)
                    && let Some(request) = shared.by_wire_id.get_mut(&buffered.prior_request_id)
                {
                    request.challenge_retired = true;
                }
                let retired_requests = shared
                    .keyboard_interactive_uploads
                    .iter()
                    .filter(|(_, upload)| upload.challenge_id == challenge_id)
                    .map(|(request_id, _)| request_id.clone())
                    .collect::<Vec<_>>();
                for request_id in retired_requests {
                    if let Some(request) = shared.by_wire_id.get_mut(&request_id) {
                        request.challenge_retired = true;
                    }
                }
                shared
                    .keyboard_interactive_uploads
                    .retain(|_, upload| upload.challenge_id != challenge_id);
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ChallengeCancelled {
                        session_id: local_session,
                        session_generation: generation,
                        challenge_id: binding.local_id,
                    });
            }
            NotificationDto::ControlChanged { control } => {
                let control = application_mapping::control(control);
                let advances_lease = envelope.lease_generation.0 > shared.lease_generation;
                shared.control = control;
                if advances_lease || control != ApplicationControl::ControlledByThisApplication {
                    for state in shared.rdp_resize_states.values_mut() {
                        state.clear_authority();
                    }
                    let retired_requests = shared
                        .keyboard_interactive_uploads
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>();
                    for request_id in retired_requests {
                        if let Some(request) = shared.by_wire_id.get_mut(&request_id) {
                            request.challenge_retired = true;
                        }
                    }
                    shared.keyboard_interactive_uploads.clear();
                    shared.buffered_challenge_issues.clear();
                }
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
                    let affected_rdp_sessions = shared
                        .rdp_surfaces
                        .values()
                        .map(|pending| pending.wire_session_id.clone())
                        .collect::<Vec<_>>();
                    for session_id in affected_rdp_sessions {
                        self.retire_rdp_surfaces_for_session(&mut shared, &session_id);
                    }
                }
                if advances_lease || control != ApplicationControl::ControlledByThisApplication {
                    shared.import_export.preserve_commit_after_control_change();
                }
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::ControlChanged { control });
            }
            NotificationDto::RdpResizeReady {
                session_id,
                session_generation,
            } => {
                let (local_id, generation) = session_binding(&shared.session_ids, &session_id)
                    .ok_or(WireAdapterError::StaleConnection)?;
                if generation != session_generation.0
                    || !shared.rdp_session_ids.contains(&session_id)
                {
                    return Err(WireAdapterError::StaleConnection);
                }
                let state = shared
                    .rdp_resize_states
                    .entry(local_id)
                    .or_insert_with(|| RdpResizeState::new(generation, false, false));
                if state.generation != generation {
                    return Err(WireAdapterError::StaleConnection);
                }
                let became_ready = state.ready_edge();
                let _ = shared
                    .mailbox
                    .enqueue_notification(AppNotification::RdpResizeReady {
                        session_id: local_id,
                        session_generation: generation,
                    });
                drop(shared);
                if became_ready {
                    self.try_schedule_rdp_resize(local_id, generation);
                }
                return Ok(());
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
            NotificationDto::SecretUploadReady { .. }
            | NotificationDto::ClipboardUploadReady { .. }
            | NotificationDto::ImportUploadReady { .. }
            | NotificationDto::RemoteClipboardOfferedText { .. } => {
                unreachable!("handled above")
            }
            // Surface and clipboard records have no browser-owned consumer yet.
            _ => return Err(WireAdapterError::UnsupportedNotification),
        }
        drop(shared);
        if let Some((session_id, generation)) = resize_wakeup {
            self.try_schedule_rdp_resize(session_id, generation);
        }
        Ok(())
    }

    fn send_clipboard_upload(
        &self,
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        wire_session_id: CanonicalUuid,
        session_generation: u64,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let now_ms = self.transport.now_ms();
        let pending = {
            let mut shared = self.shared.borrow_mut();
            let Some(request) = shared.by_wire_id.get(&request_id) else {
                return Err(WireAdapterError::UnknownRequest);
            };
            if request.session_id.as_ref() != Some(&wire_session_id)
                || request.session_generation != Some(session_generation)
                || request.lease_generation != lease_generation
                || shared.gateway_epoch != gateway_epoch
                || shared.lease_generation != lease_generation
            {
                return Err(WireAdapterError::StaleConnection);
            }
            let pending = shared
                .clipboard_uploads
                .get(&request_id)
                .ok_or(WireAdapterError::UnknownTransfer)?;
            let expected_kind = match pending.target {
                BrowserTextPasteTarget::RdpClipboard => PendingKind::ClipboardPaste {
                    session_id: pending.authority.session_id,
                    generation: session_generation,
                },
                BrowserTextPasteTarget::Terminal => PendingKind::TerminalPaste {
                    session_id: pending.authority.session_id,
                    generation: session_generation,
                },
            };
            if request.kind != expected_kind {
                return Err(WireAdapterError::StaleConnection);
            }
            let pending = shared
                .clipboard_uploads
                .remove(&request_id)
                .ok_or(WireAdapterError::UnknownTransfer)?;
            // Clipboard authority can be revoked after this command was
            // accepted but before its Ready arrives. Keep this pending
            // upload long enough for the branch below to send Cancel.
            if pending.transfer_id != transfer_id
                || pending.authority.gateway_epoch != gateway_epoch
                || pending.authority.lease_generation != lease_generation
                || pending.authority.session_generation != session_generation
                || pending.authority.socket != self.socket.get()
                || shared
                    .session_ids
                    .get(&wire_session_id)
                    .is_none_or(|(local, generation)| {
                        *local != pending.authority.session_id || *generation != session_generation
                    })
            {
                return Err(WireAdapterError::StaleConnection);
            }
            pending
        };

        let permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::BrowserToGateway,
            consumer: match pending.target {
                BrowserTextPasteTarget::RdpClipboard => TransferConsumer::ClipboardPaste,
                BrowserTextPasteTarget::Terminal => TransferConsumer::TerminalPaste,
            },
            request_id: Some(request_id.clone()),
            lease_generation,
            session: Some(TransferSessionBinding {
                session_id: wire_session_id,
                generation: session_generation,
            }),
        };
        let current = {
            let shared = self.shared.borrow();
            Self::text_paste_authority_from(
                &shared,
                self.socket.get(),
                pending.target,
                pending.authority.session_id,
                pending.authority.session_generation,
            )
            .is_some_and(|key| pending.authority == key)
        } && now_ms.saturating_sub(pending.started_ms) < CLIPBOARD_PASTE_TTL_MS;
        let mut transfers = self.transfers.borrow_mut();
        if !current {
            // Cancellation still needs a registered transfer permit. The
            // ordinary DATA path registers atomically inside
            // `queue_outbound_owned` below.
            transfers
                .register_permit(self.socket.get(), permit.clone(), now_ms)
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            let cancel = transfers
                .prepare_cancel(
                    self.socket.get(),
                    transfer_id,
                    TransferDirection::BrowserToGateway,
                )
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&cancel))
            {
                let _ = transfers.outbound_record_failed(cancel, self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
            transfers
                .outbound_record_sent(cancel, self.transport.now_ms())
                .map_err(|_| WireAdapterError::InvalidTransfer)?;
            drop(pending);
            return Ok(());
        }

        let bytes = pending.text.into_bytes();
        let accounted = bytes
            .capacity()
            .checked_add(std::mem::size_of::<ClipboardPayloadRetention>())
            .ok_or(WireAdapterError::InvalidTransfer)?;
        let mut reservation = pending.reservation;
        reservation
            .reconcile(accounted)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        let retention = ClipboardPayloadRetention {
            _credit: reservation.commit(),
        };
        let payload =
            cm_web_protocol::TransferPayload::new_with_retention(bytes, Box::new(retention));
        transfers
            .queue_outbound_owned(self.socket.get(), permit, payload, now_ms)
            .map_err(|_| WireAdapterError::InvalidTransfer)?;
        loop {
            let record = match transfers.prepare_outbound_record(
                self.socket.get(),
                transfer_id.clone(),
                self.transport.now_ms(),
            ) {
                Ok(record) => record,
                Err(cm_web_protocol::TransferError::NotReady) => break,
                Err(_) => {
                    let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                    self.transport.close();
                    return Err(WireAdapterError::InvalidTransfer);
                }
            };
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&record))
            {
                let _ = transfers.outbound_record_failed(record, self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
            if transfers
                .outbound_record_sent(record, self.transport.now_ms())
                .is_err()
            {
                let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
        }
        Ok(())
    }

    fn send_secret_upload(
        &self,
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        kind: TransferKindDto,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let now_ms = self.transport.now_ms();
        let upload = {
            let mut shared = self.shared.borrow_mut();
            let current = self.transport.ready()
                && shared
                    .secret_uploads
                    .get(&request_id)
                    .is_some_and(|pending| {
                        pending.transfer_id == transfer_id
                            && pending.kind == kind
                            && pending.gateway_epoch == gateway_epoch
                            && pending.lease_generation == lease_generation
                            && shared.gateway_epoch == gateway_epoch
                            && shared.lease_generation == lease_generation
                            && shared.control == ApplicationControl::ControlledByThisApplication
                            && now_ms.saturating_sub(pending.created_ms)
                                < cm_web_protocol::PERMIT_TTL_MS
                            && shared
                                .by_wire_id
                                .get(&request_id)
                                .is_some_and(|request| request.lease_generation == lease_generation)
                    });
            if !current {
                shared.secret_uploads.remove(&request_id);
                drop(shared);
                let _ = self
                    .transfers
                    .borrow_mut()
                    .close_connection(self.socket.get(), now_ms);
                self.transport.close();
                return Err(WireAdapterError::StaleConnection);
            }
            shared
                .secret_uploads
                .remove(&request_id)
                .ok_or(WireAdapterError::UnknownRequest)?
        };
        let (bytes, retention) = upload.secret.into_transfer_parts();
        let payload = cm_web_protocol::TransferPayload::from_secret_parts(bytes, retention);
        let consumer = match upload.purpose {
            SecretUploadPurpose::CredentialSshKeyMutation => TransferConsumer::SecretSshKey,
            SecretUploadPurpose::CredentialMutation | SecretUploadPurpose::QuickConnect => {
                TransferConsumer::SecretPassword
            }
        };
        let outbound_permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind,
            direction: TransferDirection::BrowserToGateway,
            consumer,
            request_id: Some(request_id),
            lease_generation,
            session: None,
        };
        let now_ms = self.transport.now_ms();
        let mut transfers = self.transfers.borrow_mut();
        if transfers
            .queue_secret_outbound(self.socket.get(), outbound_permit, payload, now_ms)
            .is_err()
        {
            let _ = transfers.close_connection(self.socket.get(), now_ms);
            self.transport.close();
            return Err(WireAdapterError::InvalidTransfer);
        }
        loop {
            let record = match transfers.prepare_outbound_record(
                self.socket.get(),
                transfer_id.clone(),
                self.transport.now_ms(),
            ) {
                Ok(record) => record,
                Err(cm_web_protocol::TransferError::NotReady) => break,
                Err(_) => {
                    let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                    self.transport.close();
                    return Err(WireAdapterError::InvalidTransfer);
                }
            };
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&record))
            {
                let _ = transfers.outbound_record_failed(record, self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
            if transfers
                .outbound_record_sent(record, self.transport.now_ms())
                .is_err()
            {
                let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
        }
        Ok(())
    }

    fn send_keyboard_interactive_answer(
        &self,
        request_id: CanonicalUuid,
        transfer_id: CanonicalUuid,
        kind: TransferKindDto,
        gateway_epoch: CanonicalUuid,
        lease_generation: u64,
    ) -> Result<(), WireAdapterError> {
        let now_ms = self.transport.now_ms();
        let (answer, captured) = {
            let mut shared = self.shared.borrow_mut();
            let valid = shared
                .keyboard_interactive_uploads
                .get(&request_id)
                .is_some_and(|upload| {
                    let request_valid = shared.by_wire_id.get(&request_id).is_some_and(|request| {
                        request.challenge_id.as_ref() == Some(&upload.challenge_id)
                            && request.session_id.as_ref() == Some(&upload.session_id)
                            && request.session_generation == Some(upload.session_generation)
                            && request.lease_generation == upload.lease_generation
                    });
                    let challenge_valid = shared
                        .challenge_ids
                        .get(&upload.challenge_id)
                        .is_some_and(|binding| {
                            binding.local_id == upload.local_challenge_id
                                && binding.session_id == upload.session_id
                                && binding.generation == upload.session_generation
                                && binding.expires_ms > now_ms
                        });
                    let session_valid = shared.session_ids.get(&upload.session_id).is_some_and(
                        |(local, generation)| {
                            *local == upload.local_session_id
                                && *generation == upload.session_generation
                        },
                    );
                    self.transport.ready()
                        && self.socket.get() == upload.socket
                        && shared.gateway_epoch == upload.gateway_epoch
                        && shared.gateway_epoch == gateway_epoch
                        && shared.lease_generation == upload.lease_generation
                        && shared.lease_generation == lease_generation
                        && shared.control == ApplicationControl::ControlledByThisApplication
                        && upload.expires_ms > now_ms
                        && upload.created_ms <= now_ms
                        && upload.transfer_ids.front() == Some(&transfer_id)
                        && kind == TransferKindDto::SecretPassword
                        && request_valid
                        && challenge_valid
                        && session_valid
                        && !upload.answers.is_empty()
                });
            if !valid {
                shared.keyboard_interactive_uploads.remove(&request_id);
                drop(shared);
                let _ = self
                    .transfers
                    .borrow_mut()
                    .close_connection(self.socket.get(), now_ms);
                self.transport.close();
                return Err(WireAdapterError::StaleConnection);
            }
            let upload = shared
                .keyboard_interactive_uploads
                .get_mut(&request_id)
                .ok_or(WireAdapterError::UnknownRequest)?;
            let _next_transfer = upload
                .transfer_ids
                .pop_front()
                .ok_or(WireAdapterError::UnknownTransfer)?;
            let answer = upload
                .answers
                .pop_front()
                .ok_or(WireAdapterError::UnknownTransfer)?;
            (
                answer,
                TransferSessionBinding {
                    session_id: upload.session_id.clone(),
                    generation: upload.session_generation,
                },
            )
        };

        let (bytes, retention) = answer.into_transfer_parts();
        let payload = cm_web_protocol::TransferPayload::from_secret_parts(bytes, retention);
        let permit = TransferPermit {
            transfer_id: transfer_id.clone(),
            kind,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::KeyboardInteractiveAnswer,
            request_id: Some(request_id.clone()),
            lease_generation,
            session: Some(captured),
        };
        let mut transfers = self.transfers.borrow_mut();
        if transfers
            .queue_secret_outbound(self.socket.get(), permit, payload, now_ms)
            .is_err()
        {
            let _ = transfers.close_connection(self.socket.get(), now_ms);
            drop(transfers);
            self.shared
                .borrow_mut()
                .keyboard_interactive_uploads
                .remove(&request_id);
            self.transport.close();
            return Err(WireAdapterError::InvalidTransfer);
        }
        loop {
            let record = match transfers.prepare_outbound_record(
                self.socket.get(),
                transfer_id.clone(),
                self.transport.now_ms(),
            ) {
                Ok(record) => record,
                Err(cm_web_protocol::TransferError::NotReady) => break,
                Err(_) => {
                    let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                    drop(transfers);
                    self.shared
                        .borrow_mut()
                        .keyboard_interactive_uploads
                        .remove(&request_id);
                    self.transport.close();
                    return Err(WireAdapterError::InvalidTransfer);
                }
            };
            if !self
                .transport
                .send_binary(transfers.outbound_record_bytes(&record))
            {
                let _ = transfers.outbound_record_failed(record, self.transport.now_ms());
                let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                drop(transfers);
                self.shared
                    .borrow_mut()
                    .keyboard_interactive_uploads
                    .remove(&request_id);
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
            if transfers
                .outbound_record_sent(record, self.transport.now_ms())
                .is_err()
            {
                let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
                drop(transfers);
                self.shared
                    .borrow_mut()
                    .keyboard_interactive_uploads
                    .remove(&request_id);
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
        }
        Ok(())
    }

    fn send_cancelled_secret_upload(
        &self,
        cancelled: CancelledSecretUpload,
    ) -> Result<(), WireAdapterError> {
        let (gateway_epoch, lease_generation) = {
            let shared = self.shared.borrow();
            (shared.gateway_epoch.clone(), shared.lease_generation)
        };
        if cancelled.socket != self.socket.get()
            || cancelled.gateway_epoch != gateway_epoch
            || !self.transport.ready()
        {
            let _ = self
                .transfers
                .borrow_mut()
                .close_connection(self.socket.get(), self.transport.now_ms());
            self.transport.close();
            return Err(WireAdapterError::StaleConnection);
        }
        let now_ms = self.transport.now_ms();
        let mut transfers = self.transfers.borrow_mut();
        let record = match transfers.prepare_known_secret_upload_cancel(
            self.socket.get(),
            cancelled.transfer_id.clone(),
            gateway_epoch,
            lease_generation,
        ) {
            Ok(record) => record,
            Err(_) => {
                let _ = transfers.close_connection(self.socket.get(), now_ms);
                drop(transfers);
                self.transport.close();
                return Err(WireAdapterError::InvalidTransfer);
            }
        };
        if !self
            .transport
            .send_binary(transfers.outbound_record_bytes(&record))
        {
            let _ = transfers.outbound_record_failed(record, self.transport.now_ms());
            drop(transfers);
            self.transport.close();
            return Err(WireAdapterError::InvalidTransfer);
        }
        if transfers
            .outbound_record_sent(record, self.transport.now_ms())
            .is_err()
        {
            let _ = transfers.close_connection(self.socket.get(), self.transport.now_ms());
            drop(transfers);
            self.transport.close();
            return Err(WireAdapterError::InvalidTransfer);
        }
        drop(transfers);
        {
            let mut shared = self.shared.borrow_mut();
            shared
                .cancelled_secret_uploads
                .remove(&cancelled.request_id);
            prune_cancelled_secret_uploads(&mut shared, self.transport.now_ms());
        }
        Ok(())
    }

    pub(crate) fn expire_secret_uploads(&self, now_ms: u64) {
        prune_cancelled_secret_uploads(&mut self.shared.borrow_mut(), now_ms);
        let expired = {
            let shared = self.shared.borrow();
            shared
                .secret_uploads
                .iter()
                .filter_map(|(wire_id, pending)| {
                    (now_ms.saturating_sub(pending.created_ms) >= cm_web_protocol::PERMIT_TTL_MS)
                        .then(|| {
                            shared
                                .by_wire_id
                                .get(wire_id)
                                .map(|request| request.local_id)
                        })
                        .flatten()
                })
                .collect::<Vec<_>>()
        };
        self.settle_secret_requests(expired);
    }

    fn settle_pending_secret_uploads(&self) {
        let requests = {
            let shared = self.shared.borrow();
            shared
                .secret_uploads
                .keys()
                .filter_map(|wire_id| {
                    shared
                        .by_wire_id
                        .get(wire_id)
                        .map(|request| request.local_id)
                })
                .collect::<Vec<_>>()
        };
        self.settle_secret_requests(requests);
    }

    fn settle_pending_workspace_transfers(&self) {
        let requests = self
            .shared
            .borrow()
            .workspace_transfers
            .values()
            .map(|pending| pending.local_id)
            .collect::<Vec<_>>();
        for id in requests {
            self.finish_request(id, Err(AppError::TransportUncertain { request_id: id }));
        }
    }

    fn settle_secret_requests(&self, requests: Vec<RequestId>) {
        for id in requests {
            let idempotency_owner = self
                .shared
                .borrow()
                .by_wire_id
                .values()
                .find(|pending| pending.local_id == id)
                .and_then(|pending| pending.outcome_for);
            self.finish_request(id, Err(AppError::TransportUncertain { request_id: id }));
            // This path is terminal: a later readiness notification or reply
            // cannot safely resume the mutation under the old authority.
            let mut shared = self.shared.borrow_mut();
            shared.by_idempotency.remove(&id);
            if let Some(owner) = idempotency_owner {
                shared.by_idempotency.remove(&owner);
            }
        }
    }

    fn finish_request(&self, id: RequestId, result: Result<AppResult, AppError>) {
        let mut shared = self.shared.borrow_mut();
        let now_ms = self.transport.now_ms();
        prune_cancelled_secret_uploads(&mut shared, now_ms);
        let mut tombstone_overflow = false;
        let mut terminal_paste_authority = None;
        shared.clipboard_ready_requests.remove(&id);
        let mut resize_wakeup = None;
        for (session_id, state) in &mut shared.rdp_resize_states {
            if let Some((request_id, target)) = state.in_flight
                && request_id == id
            {
                state.in_flight = None;
                if matches!(&result, Ok(AppResult::RdpResizeAccepted { width, height }) if *width == target.width && *height == target.height)
                {
                    state.accepted = Some(target);
                    state.blocked = None;
                } else {
                    state.blocked = Some(target);
                }
                if state.desired != Some(target) {
                    resize_wakeup = Some((*session_id, state.generation));
                }
                break;
            }
        }
        let completed = shared
            .by_wire_id
            .iter()
            .find_map(|(wire_id, pending)| (pending.local_id == id).then_some(wire_id.clone()))
            .and_then(|wire_id| {
                let request = shared.by_wire_id.get(&wire_id)?;
                if let PendingKind::TerminalPaste {
                    session_id,
                    generation,
                } = request.kind
                    && let Some(authority) = request.clipboard_paste_authority.as_ref()
                    && authority.session_id == session_id
                    && authority.session_generation == generation
                {
                    terminal_paste_authority = Some(authority.clone());
                }
                if let Some(upload) = shared.secret_uploads.remove(&wire_id)
                    && upload.purpose == SecretUploadPurpose::QuickConnect
                {
                    if shared.cancelled_secret_uploads.len() < MAX_CANCELLED_SECRET_UPLOADS {
                        shared.cancelled_secret_uploads.insert(
                            wire_id.clone(),
                            CancelledSecretUpload {
                                request_id: wire_id.clone(),
                                transfer_id: upload.transfer_id,
                                gateway_epoch: upload.gateway_epoch,
                                lease_generation: upload.lease_generation,
                                socket: self.socket.get(),
                                kind: TransferKindDto::SecretPassword,
                                purpose: upload.purpose,
                                cancelled_ms: now_ms,
                            },
                        );
                        if shared.cancelled_secret_uploads.len() >= MAX_CANCELLED_SECRET_UPLOADS {
                            shared.quick_connect_uploads_blocked = true;
                        }
                    } else {
                        shared.quick_connect_uploads_blocked = true;
                        shared.quick_connect_uploads_overflowed = true;
                        tombstone_overflow = true;
                    }
                }
                shared.keyboard_interactive_uploads.remove(&wire_id);
                shared.clipboard_uploads.remove(&wire_id);
                shared
                    .workspace_transfers
                    .retain(|_, pending| pending.local_id != id);
                shared.by_wire_id.remove(&wire_id)
            });
        let clipboard_success = completed.as_ref().and_then(|pending| {
            if matches!(&result, Ok(AppResult::ClipboardAccepted { .. }))
                && let PendingKind::ClipboardPaste {
                    session_id,
                    generation,
                } = pending.kind
            {
                Some((session_id, generation))
            } else {
                None
            }
        });
        let terminal_paste_status = completed.as_ref().and_then(|pending| {
            if !matches!(pending.kind, PendingKind::TerminalPaste { .. }) {
                return None;
            }
            match &result {
                Ok(AppResult::SessionInputAccepted { .. }) => {
                    Some(cm_ui::BrowserClipboardStatus::PasteAccepted)
                }
                Err(AppError::NotController) => {
                    Some(cm_ui::BrowserClipboardStatus::PermissionDenied)
                }
                Err(_) => Some(cm_ui::BrowserClipboardStatus::OperationFailed),
                _ => None,
            }
        });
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
        let completion = if tombstone_overflow {
            Err(AppError::ResourceLimit)
        } else {
            result
        };
        let _ = shared.mailbox.enqueue_completion(id, completion);
        drop(shared);
        if tombstone_overflow {
            self.transport.close();
        }
        if let Some((session_id, generation)) = clipboard_success {
            self.set_clipboard_status(
                session_id,
                generation,
                cm_ui::BrowserClipboardStatus::PasteAccepted,
            );
        }
        if let (Some(authority), Some(status)) =
            (terminal_paste_authority.as_ref(), terminal_paste_status)
        {
            self.report_completed_terminal_paste_status(authority, status);
        }
        if let Some((session_id, generation)) = resize_wakeup {
            self.try_schedule_rdp_resize(session_id, generation);
        }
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
        let (command, keyboard_interactive) = take_keyboard_interactive_answers(command);
        let keyboard_interactive_answer = keyboard_interactive.is_some();
        {
            let mut shared = self.shared.borrow_mut();
            prune_cancelled_secret_uploads(&mut shared, self.transport.now_ms());
        }
        let text_paste_identity = match &command {
            AppCommand::ClipboardPasteText {
                session_id,
                session_generation,
                ..
            } => Some((
                *session_id,
                *session_generation,
                BrowserTextPasteTarget::RdpClipboard,
            )),
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Paste(_),
            } => Some((
                *session_id,
                *session_generation,
                BrowserTextPasteTarget::Terminal,
            )),
            _ => None,
        };
        let resize_request = match &command {
            AppCommand::ResizeRdpSession {
                session_id,
                session_generation,
                width,
                height,
            } => Some((
                *session_id,
                *session_generation,
                RdpResizeTarget {
                    width: *width,
                    height: *height,
                },
            )),
            _ => None,
        };
        let (
            epoch,
            lease,
            revision,
            original_idempotency,
            session_ids,
            close_only_session_ids,
            rdp_session_ids,
            challenge_ids,
            control,
            secret_store_available,
            quick_connect_uploads_blocked,
            search_available,
            has_keyboard_interactive_upload,
        ) = {
            let shared = self.shared.borrow();
            (
                shared.gateway_epoch.clone(),
                shared.lease_generation,
                shared.workspace_revision,
                shared.by_idempotency.clone(),
                shared.session_ids.clone(),
                shared.close_only_session_ids.clone(),
                shared.rdp_session_ids.clone(),
                shared.challenge_ids.clone(),
                shared.control,
                shared.secret_store_available,
                shared.quick_connect_uploads_blocked,
                shared.search_available,
                !shared.keyboard_interactive_uploads.is_empty(),
            )
        };
        if matches!(
            &command,
            AppCommand::StartTerminalSearch { .. }
                | AppCommand::ContinueTerminalSearch { .. }
                | AppCommand::CancelTerminalSearch { .. }
        ) && !search_available
        {
            self.finish_request(
                id,
                Err(AppError::CapabilityUnavailable {
                    capability: Capability::Search,
                }),
            );
            return;
        }
        if let AppCommand::SessionInput {
            session_id,
            input: cm_core::SessionInput::Rdp(_),
            ..
        } = &command
        {
            let is_rdp = session_ids.iter().any(|(wire_id, (local_id, _))| {
                local_id == session_id && rdp_session_ids.contains(wire_id)
            });
            if !is_rdp {
                self.finish_request(
                    id,
                    Err(AppError::CapabilityUnavailable {
                        capability: Capability::Rdp,
                    }),
                );
                return;
            }
        }
        let is_quick_connect = matches!(
            &command,
            AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect { .. },
                ..
            }
        );
        if is_quick_connect && !self.shared.borrow().quick_connect_password_available {
            self.finish_request(
                id,
                Err(AppError::CapabilityUnavailable {
                    capability: Capability::QuickConnectPassword,
                }),
            );
            return;
        }
        if is_quick_connect && quick_connect_uploads_blocked {
            self.finish_request(id, Err(AppError::ResourceLimit));
            return;
        }
        let command_kind = matches!(command, AppCommand::Mutate { .. });
        if is_quick_connect && control != ApplicationControl::ControlledByThisApplication {
            self.finish_request(id, Err(AppError::NotController));
            return;
        }
        let mut challenge_transfer_ids = Vec::new();
        if let Some(submission) = &keyboard_interactive {
            if control != ApplicationControl::ControlledByThisApplication {
                self.finish_request(id, Err(AppError::NotController));
                return;
            }
            if has_keyboard_interactive_upload {
                self.finish_request(id, Err(AppError::ResourceLimit));
                return;
            }
            let challenge = challenge_ids.iter().find_map(|(wire, binding)| {
                (binding.local_id == submission.challenge_id).then_some((wire.clone(), binding))
            });
            let Some((wire_challenge, binding)) = challenge else {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            };
            let current_session = session_ids.get(&binding.session_id);
            if binding.keyboard_prompt_count != Some(submission.answers.len())
                || binding.expires_ms <= self.transport.now_ms()
                || current_session != Some(&(submission.session_id, submission.session_generation))
                || binding.generation != submission.session_generation
            {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            }
            let mut raw_bytes = 0usize;
            for answer in &submission.answers {
                let answer_len = answer.expose().len();
                raw_bytes = match raw_bytes.checked_add(answer_len) {
                    Some(total)
                        if answer_len <= cm_web_protocol::MAX_SECRET_BYTES
                            && total <= MAX_KEYBOARD_INTERACTIVE_ANSWER_BYTES =>
                    {
                        total
                    }
                    _ => {
                        self.finish_request(id, Err(AppError::ResourceLimit));
                        return;
                    }
                };
            }
            let mut unique_ids = HashSet::with_capacity(submission.answers.len());
            for _ in 0..submission.answers.len() {
                let Some(transfer_id) = self.transport.random_uuid() else {
                    self.finish_request(id, Err(AppError::ResourceLimit));
                    return;
                };
                if !unique_ids.insert(transfer_id.clone()) {
                    self.finish_request(id, Err(AppError::ResourceLimit));
                    return;
                }
                challenge_transfer_ids.push(transfer_id);
            }
            // Keep the binding alive through mapping; it is revalidated before
            // every individual answer is handed to the transfer registry.
            let _ = wire_challenge;
        }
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
        let secret_transfer_id = if command_requires_secret_upload(&command) {
            if (command_replaces_password(&command) || command_replaces_ssh_key(&command))
                && !secret_store_available
            {
                self.finish_request(
                    id,
                    Err(AppError::CapabilityUnavailable {
                        capability: Capability::SecretStore,
                    }),
                );
                return;
            }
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
        let clipboard_transfer_id = if text_paste_identity.is_some() {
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
        let upload_transfer_id = secret_transfer_id.clone().or(clipboard_transfer_id);
        let MappedCommand {
            command,
            expected_revision,
            session_id,
            session_generation,
            outcome_for,
            challenge_id: mapped_challenge_id,
            secret_upload,
            clipboard_upload,
        } = match wire_command(
            command,
            &original_idempotency,
            &session_ids,
            &challenge_ids,
            upload_transfer_id.clone(),
            &challenge_transfer_ids,
        ) {
            Ok(mapped) => mapped,
            Err(error) => {
                self.finish_request(id, Err(error));
                return;
            }
        };
        if !matches!(command, CommandDto::CloseSession {})
            && session_id
                .as_ref()
                .is_some_and(|session_id| close_only_session_ids.contains(session_id))
        {
            self.finish_request(id, Err(AppError::StaleSession));
            return;
        }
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
        let clipboard_paste_authority = self
            .shared
            .borrow()
            .clipboard_ready_requests
            .get(&id)
            .map(|pending| pending.authority.clone());
        self.shared.borrow_mut().by_wire_id.insert(
            wire_id.clone(),
            PendingRequest {
                local_id: id,
                kind: if let Some((session_id, generation, target)) = text_paste_identity {
                    match target {
                        BrowserTextPasteTarget::RdpClipboard => PendingKind::ClipboardPaste {
                            session_id,
                            generation,
                        },
                        BrowserTextPasteTarget::Terminal => PendingKind::TerminalPaste {
                            session_id,
                            generation,
                        },
                    }
                } else if let Some((session_id, generation, target)) = resize_request {
                    PendingKind::RdpResize {
                        session_id,
                        generation,
                        target,
                    }
                } else if let CommandDto::StartTerminalSearch { search_id, .. }
                | CommandDto::ContinueTerminalSearch { search_id, .. }
                | CommandDto::CancelTerminalSearch { search_id } = &envelope.command
                {
                    PendingKind::TerminalSearch {
                        search_id: *search_id.as_bytes(),
                    }
                } else if matches!(&envelope.command, CommandDto::ListWorkspace {}) {
                    PendingKind::Workspace
                } else if matches!(&envelope.command, CommandDto::RequestControl {}) {
                    PendingKind::RequestControl
                } else {
                    PendingKind::Simple
                },
                clipboard_paste_authority,
                outcome_for,
                session_id: envelope.session_id.0.clone(),
                session_generation: envelope.session_generation.0.map(|generation| generation.0),
                challenge_id: mapped_challenge_id.clone(),
                keyboard_interactive_answer,
                challenge_retired: false,
                lease_generation: lease,
            },
        );
        if let Some(secret) = secret_upload {
            self.shared.borrow_mut().secret_uploads.insert(
                wire_id.clone(),
                PendingSecretUpload {
                    transfer_id: secret_transfer_id.expect("password replace has transfer ID"),
                    secret,
                    gateway_epoch: envelope.gateway_epoch.clone(),
                    lease_generation: lease,
                    created_ms: self.transport.now_ms(),
                    purpose: if is_quick_connect {
                        SecretUploadPurpose::QuickConnect
                    } else if secret_upload_kind(&envelope.command)
                        == Some(TransferKindDto::SecretSshKey)
                    {
                        SecretUploadPurpose::CredentialSshKeyMutation
                    } else {
                        SecretUploadPurpose::CredentialMutation
                    },
                    kind: secret_upload_kind(&envelope.command)
                        .unwrap_or(TransferKindDto::SecretPassword),
                },
            );
        }
        if let Some(submission) = keyboard_interactive {
            let Some(challenge_id) = mapped_challenge_id.clone() else {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            };
            let Some(binding) = challenge_ids.get(&challenge_id) else {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            };
            let Some((local_session_id, generation)) =
                session_ids.get(&binding.session_id).copied()
            else {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            };
            if local_session_id != submission.session_id
                || generation != submission.session_generation
                || binding.generation != generation
                || binding.keyboard_prompt_count != Some(submission.answers.len())
            {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            }
            self.shared
                .borrow_mut()
                .keyboard_interactive_uploads
                .insert(
                    wire_id.clone(),
                    PendingKeyboardInteractiveUpload {
                        challenge_id,
                        local_challenge_id: binding.local_id,
                        session_id: binding.session_id.clone(),
                        local_session_id,
                        session_generation: generation,
                        socket: self.socket.get(),
                        gateway_epoch: envelope.gateway_epoch.clone(),
                        lease_generation: lease,
                        created_ms: self.transport.now_ms(),
                        expires_ms: binding.expires_ms,
                        transfer_ids: challenge_transfer_ids.into(),
                        answers: submission.answers.into(),
                    },
                );
        }
        if let Some(text) = clipboard_upload {
            let (local_session_id, generation, target) =
                text_paste_identity.expect("text paste has exact identity");
            let pending_paste = self
                .shared
                .borrow_mut()
                .clipboard_ready_requests
                .remove(&id);
            let Some(pending_paste) = pending_paste else {
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            };
            let Some(current) =
                self.current_text_paste_authority(target, local_session_id, generation)
            else {
                drop(pending_paste);
                self.finish_request(id, Err(AppError::NotController));
                return;
            };
            if pending_paste.target != target
                || !pending_paste.matches_authority(&current, self.transport.now_ms())
                || validate_browser_clipboard_text(&text, self.shared.borrow().clipboard_max_bytes)
                    .is_err()
            {
                drop(pending_paste);
                self.finish_request(id, Err(AppError::StaleSession));
                return;
            }
            let transfer_id = upload_transfer_id.expect("clipboard command has transfer ID");
            self.shared.borrow_mut().clipboard_uploads.insert(
                wire_id.clone(),
                PendingBrowserClipboardUpload {
                    target,
                    authority: pending_paste.authority,
                    started_ms: pending_paste.started_ms,
                    transfer_id,
                    text,
                    reservation: pending_paste.reservation,
                },
            );
        }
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
        let resize = match &command {
            AppCommand::ResizeRdpSession {
                session_id,
                session_generation,
                width,
                height,
            } => {
                let target = RdpResizeTarget {
                    width: *width,
                    height: *height,
                };
                let state = shared
                    .rdp_resize_states
                    .get(session_id)
                    .ok_or(SubmitError::Closed)?;
                if !shared.rdp_resize_available
                    || shared.control != ApplicationControl::ControlledByThisApplication
                    || state.generation != *session_generation
                    || !state.connected
                    || state.next_target() != Some(target)
                    || !shared
                        .session_ids
                        .iter()
                        .any(|(wire_id, (local, generation))| {
                            *local == *session_id
                                && *generation == *session_generation
                                && shared.rdp_session_ids.contains(wire_id)
                        })
                {
                    return Err(SubmitError::Closed);
                }
                Some((*session_id, *session_generation, target))
            }
            _ => None,
        };
        let text_paste = match &command {
            AppCommand::ClipboardPasteText {
                session_id,
                session_generation,
                ..
            } => Some((
                *session_id,
                *session_generation,
                BrowserTextPasteTarget::RdpClipboard,
            )),
            AppCommand::SessionInput {
                session_id,
                session_generation,
                input: cm_core::SessionInput::Paste(_),
            } => Some((
                *session_id,
                *session_generation,
                BrowserTextPasteTarget::Terminal,
            )),
            _ => None,
        };
        if let Some((session_id, generation, target)) = text_paste {
            let pending = shared.clipboard_paste.as_ref().ok_or(SubmitError::Closed)?;
            let current = Self::text_paste_authority_from(
                &shared,
                self.socket.get(),
                target,
                session_id,
                generation,
            );
            if pending.target != target
                || !pending.ready
                || current.as_ref().is_none_or(|current| {
                    !pending.matches_authority(current, self.transport.now_ms())
                })
            {
                return Err(SubmitError::Closed);
            }
        }
        let result_class = command.result_class();
        let id = shared.mailbox.accept(command)?;
        let (accepted_id, accepted_command) = shared
            .mailbox
            .take_command()
            .expect("accepted command is queued");
        debug_assert_eq!(accepted_id, id);
        shared.mailbox.reserve_result(id, result_class)?;
        if let Some((session_id, generation, target)) = resize {
            shared
                .rdp_resize_states
                .get_mut(&session_id)
                .expect("preflighted resize session")
                .in_flight = Some((id, target));
            debug_assert_eq!(shared.rdp_resize_states[&session_id].generation, generation);
        }
        if text_paste.is_some() {
            let pending = shared
                .clipboard_paste
                .take()
                .expect("preflighted clipboard paste");
            shared.clipboard_ready_requests.insert(id, pending);
        }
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
        if let Err(failure) =
            self.acknowledge_presented_terminal_surface(session_id, generation, snapshot)
        {
            #[cfg(target_arch = "wasm32")]
            {
                browser_console_error(failure.stage.failure_message());
                let _adapter_error = failure.adapter_error;
            }
            #[cfg(not(target_arch = "wasm32"))]
            let _ = failure;
            self.transport.close();
            self.close_terminal_transfers();
        }
    }

    fn retired(&self, session_id: SessionId, generation: u64, snapshot: Arc<GridSnapshot>) {
        self.retire_presented_terminal_surface(session_id, generation, snapshot);
    }
}

impl cm_ui::RdpPresentationObserver for BrowserApplication {
    fn presented(&self, session_id: SessionId, generation: u64, frame: &Arc<FrameUpdate>) {
        if self
            .acknowledge_presented_rdp_surface(session_id, generation, frame)
            .is_err()
        {
            self.transport.close();
            self.close_rdp_transfers();
        }
    }

    fn retired(&self, session_id: SessionId, generation: u64, frame: Arc<FrameUpdate>) {
        self.retire_presented_rdp_surface(session_id, generation, frame);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum TerminalPresentationAckStage {
    AuthorityCheck = 1,
    DecodedCredit = 2,
    InspectPermit = 3,
    PrepareAck = 4,
    SendAck = 5,
    CommitAck = 6,
    ConsumerComplete = 7,
    ValidateCompleted = 8,
    BindingCheck = 9,
    RemovePending = 10,
}

impl TerminalPresentationAckStage {
    fn failure_message(self) -> &'static str {
        match self {
            Self::AuthorityCheck => {
                "ConMan terminal presentation ACK failed at stage: authority-check"
            }
            Self::DecodedCredit => {
                "ConMan terminal presentation ACK failed at stage: decoded-credit"
            }
            Self::InspectPermit => {
                "ConMan terminal presentation ACK failed at stage: inspect-permit"
            }
            Self::PrepareAck => "ConMan terminal presentation ACK failed at stage: prepare-ack",
            Self::SendAck => "ConMan terminal presentation ACK failed at stage: send-ack",
            Self::CommitAck => "ConMan terminal presentation ACK failed at stage: commit-ack",
            Self::ConsumerComplete => {
                "ConMan terminal presentation ACK failed at stage: consumer-complete"
            }
            Self::ValidateCompleted => {
                "ConMan terminal presentation ACK failed at stage: validate-completed"
            }
            Self::BindingCheck => "ConMan terminal presentation ACK failed at stage: binding-check",
            Self::RemovePending => {
                "ConMan terminal presentation ACK failed at stage: remove-pending"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalPresentationAckFailure {
    stage: TerminalPresentationAckStage,
    adapter_error: Option<WireAdapterError>,
}

impl TerminalPresentationAckFailure {
    fn new(stage: TerminalPresentationAckStage, adapter_error: WireAdapterError) -> Self {
        Self {
            stage,
            adapter_error: Some(adapter_error),
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    #[wasm_bindgen::prelude::wasm_bindgen(js_namespace = console, js_name = error)]
    fn browser_console_error(message: &str);
}

fn take_keyboard_interactive_answers(
    command: AppCommand,
) -> (AppCommand, Option<KeyboardInteractiveSubmission>) {
    match command {
        AppCommand::RespondChallenge {
            session_id,
            session_generation,
            challenge_id,
            response: cm_core::ChallengeResponse::KeyboardInteractive(answers),
        } => (
            AppCommand::RespondChallenge {
                session_id,
                session_generation,
                challenge_id,
                // The answer bytes remain owned by the pending transfer state;
                // the ordinary control command carries only transfer IDs.
                response: cm_core::ChallengeResponse::KeyboardInteractive(Vec::new()),
            },
            Some(KeyboardInteractiveSubmission {
                session_id,
                session_generation,
                challenge_id,
                answers,
            }),
        ),
        command => (command, None),
    }
}

fn register_challenge_issue(
    shared: &mut Shared,
    challenge: cm_web_protocol::ChallengeDto,
    expires_ms: u64,
) -> Result<(), WireAdapterError> {
    let (local_session_id, generation) =
        session_binding(&shared.session_ids, &challenge.session_id)
            .ok_or(WireAdapterError::StaleConnection)?;
    if generation != challenge.session_generation.0
        || shared.challenge_ids.contains_key(&challenge.challenge_id)
        || shared.challenge_ids.len() >= MAX_ACTIVE_CHALLENGES
        || shared.challenge_ids.values().any(|binding| {
            binding.session_id == challenge.session_id
                && binding.generation == challenge.session_generation.0
        })
    {
        return Err(WireAdapterError::StaleConnection);
    }
    let local_id = ChallengeId(shared.next_challenge_id);
    let keyboard_prompt_count = match &challenge.kind {
        cm_web_protocol::ChallengeKindDto::KeyboardInteractive { prompts } => Some(prompts.len()),
        _ => None,
    };
    shared.next_challenge_id = shared
        .next_challenge_id
        .checked_add(1)
        .ok_or(WireAdapterError::MailboxFailure)?;
    shared.challenge_ids.insert(
        challenge.challenge_id,
        ChallengeBinding {
            local_id,
            session_id: challenge.session_id,
            generation,
            keyboard_prompt_count,
            expires_ms,
        },
    );
    let _ = shared
        .mailbox
        .enqueue_notification(AppNotification::ChallengeIssued {
            challenge: cm_core::application::ChallengeDto {
                challenge_id: local_id,
                session_id: local_session_id,
                session_generation: generation,
                remaining_ms: challenge.remaining_ms,
                kind: application_mapping::challenge_kind(challenge.kind),
            },
        });
    Ok(())
}

fn discard_buffered_challenge_issue(
    shared: &mut Shared,
    challenge_id: &CanonicalUuid,
    request_id: &CanonicalUuid,
) {
    if shared
        .buffered_challenge_issues
        .get(challenge_id)
        .is_some_and(|buffered| &buffered.prior_request_id == request_id)
    {
        shared.buffered_challenge_issues.remove(challenge_id);
    }
}

fn wire_command(
    command: AppCommand,
    outcomes: &HashMap<RequestId, CanonicalUuid>,
    session_ids: &HashMap<CanonicalUuid, (cm_core::SessionId, u64)>,
    challenge_ids: &HashMap<CanonicalUuid, ChallengeBinding>,
    secret_transfer_id: Option<CanonicalUuid>,
    challenge_transfer_ids: &[CanonicalUuid],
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
            secret_upload: None,
            clipboard_upload: None,
        }),
        AppCommand::RequestControl => Ok(MappedCommand {
            command: CommandDto::RequestControl {},
            expected_revision: None,
            session_id: None,
            session_generation: None,
            outcome_for: None,
            challenge_id: None,
            secret_upload: None,
            clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::Mutate { meta, operation } => {
            let (operation, secret) = mutation_to_wire(operation, secret_transfer_id)?;
            Ok(MappedCommand {
                command: CommandDto::Mutate { operation },
                expected_revision: Some(DecimalU64(meta.expected_revision.0)),
                session_id: None,
                session_generation: None,
                outcome_for: None,
                challenge_id: None,
                secret_upload: secret,
                clipboard_upload: None,
            })
        }
        AppCommand::OpenSession { target, size } => {
            use cm_core::SessionTarget as T;
            let (target, secret_upload) = match target {
                T::Saved(id) => (
                    cm_web_protocol::SessionTargetDto::Saved {
                        connection_id: DecimalI64(id.get()),
                    },
                    None,
                ),
                T::QuickConnect { target, auth } => {
                    use cm_core::application::{QuickConnectAuth as A, QuickConnectSettings as Q};
                    if !target.matches_auth(&auth) {
                        return Err(AppError::Validation {
                            field: cm_core::application::AppField::Host,
                        });
                    }
                    let transfer_id = secret_transfer_id.ok_or(AppError::ResourceLimit)?;
                    let (target, auth, secret) = match (target, auth) {
                        (
                            Q::Ssh {
                                host,
                                port,
                                username,
                            },
                            A::SshPassword(secret),
                        ) => (
                            cm_web_protocol::QuickConnectTargetDto::Ssh {
                                host,
                                port,
                                username,
                            },
                            cm_web_protocol::QuickConnectAuthDto::SshPassword { transfer_id },
                            secret,
                        ),
                        (
                            Q::Rdp {
                                host,
                                port,
                                username,
                                domain,
                                width,
                                height,
                                color_depth,
                            },
                            A::RdpPassword(secret),
                        ) => (
                            cm_web_protocol::QuickConnectTargetDto::Rdp {
                                host,
                                port,
                                username,
                                domain: RequiredNullable(domain),
                                width,
                                height,
                                color_depth,
                            },
                            cm_web_protocol::QuickConnectAuthDto::RdpPassword { transfer_id },
                            secret,
                        ),
                        _ => return Err(AppError::ResourceLimit),
                    };
                    let secret_upload = if secret.expose().len() <= 64 * 1024 {
                        Some(secret)
                    } else {
                        return Err(AppError::ResourceLimit);
                    };
                    (
                        cm_web_protocol::SessionTargetDto::QuickConnect { target, auth },
                        secret_upload,
                    )
                }
                T::GatewayTerminal => (cm_web_protocol::SessionTargetDto::GatewayTerminal {}, None),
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
                secret_upload,
                clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::ResizeRdpSession {
            session_id: local,
            session_generation: generation,
            width,
            height,
        } => {
            map_session(local, generation)?;
            if width == 0
                || height == 0
                || width > MAX_RDP_RESIZE_WIDTH as u32
                || height > MAX_RDP_RESIZE_HEIGHT as u32
            {
                return Err(AppError::Validation {
                    field: AppField::Input,
                });
            }
            Ok(MappedCommand {
                command: CommandDto::ResizeRdpSession { width, height },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
                secret_upload: None,
                clipboard_upload: None,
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
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::StartTerminalSearch {
            session_id: local,
            session_generation: generation,
            search_id,
            query,
            direction,
            from,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::StartTerminalSearch {
                    search_id: CanonicalUuid::from_bytes(search_id.0),
                    query,
                    direction: match direction {
                        cm_core::TerminalSearchDirection::Forward => {
                            cm_web_protocol::SearchDirectionDto::Forward
                        }
                        cm_core::TerminalSearchDirection::Backward => {
                            cm_web_protocol::SearchDirectionDto::Backward
                        }
                    },
                    from: cm_web_protocol::SearchCursorDto {
                        absolute_line: DecimalU64(from.absolute_line),
                        column: from.column,
                        owner_content_revision: DecimalU64(from.owner_content_revision.get()),
                    },
                },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::ContinueTerminalSearch {
            session_id: local,
            session_generation: generation,
            search_id,
            from,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::ContinueTerminalSearch {
                    search_id: CanonicalUuid::from_bytes(search_id.0),
                    from: cm_web_protocol::SearchCursorDto {
                        absolute_line: DecimalU64(from.absolute_line),
                        column: from.column,
                        owner_content_revision: DecimalU64(from.owner_content_revision.get()),
                    },
                },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::CancelTerminalSearch {
            session_id: local,
            session_generation: generation,
            search_id,
        } => {
            map_session(local, generation)?;
            Ok(MappedCommand {
                command: CommandDto::CancelTerminalSearch {
                    search_id: CanonicalUuid::from_bytes(search_id.0),
                },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::RespondChallenge {
            session_id: local,
            session_generation: generation,
            challenge_id: local_challenge,
            response,
        } => {
            map_session(local, generation)?;
            let (wire_challenge, binding) = challenge_ids
                .iter()
                .find_map(|(wire, binding)| {
                    (binding.local_id == local_challenge).then_some((wire.clone(), binding))
                })
                .ok_or(AppError::StaleSession)?;
            if Some(&binding.session_id) != session_id.as_ref() || binding.generation != generation
            {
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
                R::KeyboardInteractive(_) => {
                    if binding.keyboard_prompt_count != Some(challenge_transfer_ids.len())
                        || challenge_transfer_ids.iter().collect::<HashSet<_>>().len()
                            != challenge_transfer_ids.len()
                    {
                        return Err(AppError::Validation {
                            field: AppField::Credential,
                        });
                    }
                    cm_web_protocol::ChallengeResponseDto::KeyboardInteractive {
                        transfer_ids: challenge_transfer_ids.to_vec(),
                    }
                }
                R::Password(_) | R::PrivateKey { .. } => {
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
                secret_upload: None,
                clipboard_upload: None,
            })
        }
        AppCommand::Bootstrap => Err(AppError::ServiceStopping),
        AppCommand::ImportPreview { .. } => Err(AppError::CapabilityUnavailable {
            capability: Capability::Import,
        }),
        AppCommand::ExportSecretFree => Err(AppError::CapabilityUnavailable {
            capability: Capability::Export,
        }),
        AppCommand::ClipboardPasteText {
            session_id: local,
            session_generation: generation,
            text,
        } => {
            map_session(local, generation)?;
            let transfer_id = secret_transfer_id.ok_or(AppError::ResourceLimit)?;
            Ok(MappedCommand {
                command: CommandDto::ClipboardPasteText { transfer_id },
                expected_revision: None,
                session_id,
                session_generation,
                outcome_for: None,
                challenge_id: None,
                secret_upload: None,
                clipboard_upload: Some(text),
            })
        }
        // Rendered surfaces require their browser decoder and presentation ACK
        // consumer; WIRE DTO presence alone is insufficient.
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
                cm_core::SessionInput::Paste(bytes) => {
                    let transfer_id = secret_transfer_id.ok_or(AppError::ResourceLimit)?;
                    let text = String::from_utf8(bytes).map_err(|_| AppError::Validation {
                        field: AppField::Input,
                    })?;
                    if validate_browser_clipboard_text(
                        &text,
                        cm_web_protocol::TransferKindDto::ClipboardText.max_total_bytes(),
                    )
                    .is_err()
                    {
                        return Err(AppError::Validation {
                            field: AppField::Input,
                        });
                    }
                    return Ok(MappedCommand {
                        command: CommandDto::SessionInput {
                            input: cm_web_protocol::SessionInputDto::Paste { transfer_id },
                        },
                        expected_revision: None,
                        session_id,
                        session_generation,
                        outcome_for: None,
                        challenge_id: None,
                        secret_upload: None,
                        clipboard_upload: Some(text),
                    });
                }
                cm_core::SessionInput::Rdp(events) => {
                    let events = events
                        .into_iter()
                        .map(|event| match event {
                            RdpInputEvent::KeyDown { scancode, extended } => {
                                RdpInputEventDto::KeyDown { scancode, extended }
                            }
                            RdpInputEvent::KeyUp { scancode, extended } => {
                                RdpInputEventDto::KeyUp { scancode, extended }
                            }
                            RdpInputEvent::MouseMove { x, y } => {
                                RdpInputEventDto::MouseMove { x, y }
                            }
                            RdpInputEvent::MouseDown { button, x, y } => {
                                RdpInputEventDto::MouseDown {
                                    button: rdp_mouse_button_to_wire(button),
                                    x,
                                    y,
                                }
                            }
                            RdpInputEvent::MouseUp { button, x, y } => RdpInputEventDto::MouseUp {
                                button: rdp_mouse_button_to_wire(button),
                                x,
                                y,
                            },
                            RdpInputEvent::Scroll {
                                delta,
                                vertical,
                                x,
                                y,
                            } => RdpInputEventDto::Scroll {
                                delta,
                                vertical,
                                x,
                                y,
                            },
                        })
                        .collect();
                    cm_web_protocol::SessionInputDto::Rdp { events }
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
                secret_upload: None,
                clipboard_upload: None,
            })
        }
    }
}

fn terminal_content_revision(
    value: u64,
) -> Result<cm_core::TerminalContentRevision, WireAdapterError> {
    std::num::NonZeroU64::new(value)
        .map(cm_core::TerminalContentRevision::new)
        .ok_or(WireAdapterError::InvalidControlMessage)
}

fn terminal_search_cursor(
    value: cm_web_protocol::SearchCursorDto,
) -> Result<cm_core::TerminalSearchCursor, WireAdapterError> {
    Ok(cm_core::TerminalSearchCursor {
        absolute_line: value.absolute_line.0,
        column: value.column,
        owner_content_revision: terminal_content_revision(value.owner_content_revision.0)?,
    })
}

fn rdp_mouse_button_to_wire(button: RdpMouseButton) -> RdpMouseButtonDto {
    match button {
        RdpMouseButton::Left => RdpMouseButtonDto::Left,
        RdpMouseButton::Middle => RdpMouseButtonDto::Middle,
        RdpMouseButton::Right => RdpMouseButtonDto::Right,
        RdpMouseButton::X1 => RdpMouseButtonDto::X1,
        RdpMouseButton::X2 => RdpMouseButtonDto::X2,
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

fn retain_pending_rdp_for_retirement(shared: &mut Shared, transfer_id: &CanonicalUuid) {
    let Some(mut pending) = shared.rdp_surfaces.remove(transfer_id) else {
        return;
    };
    if let (Some(frame), Some(frame_credit)) = (pending.frame.take(), pending.frame_credit.take()) {
        let pointer = Arc::as_ptr(&frame) as usize;
        shared.retired_rdp_candidates.insert(
            pointer,
            RetiredRdpFrame {
                local_session_id: pending.local_session_id,
                generation: pending.generation,
                frame,
                _frame_credit: frame_credit,
            },
        );
    }
}

fn retain_rdp_baseline_for_retirement(shared: &mut Shared, wire_session_id: &CanonicalUuid) {
    if let Some(baseline) = shared.rdp_baselines.remove(wire_session_id) {
        let pointer = Arc::as_ptr(&baseline.frame) as usize;
        shared.retired_rdp_baselines.insert(pointer, baseline);
    }
}

fn allocate_session_id(shared: &mut Shared) -> Result<SessionId, WireAdapterError> {
    let id = shared.next_session_id;
    shared.next_session_id = id.checked_add(1).ok_or(WireAdapterError::MailboxFailure)?;
    Ok(SessionId(id))
}

fn mutation_to_wire(
    operation: WorkspaceMutation,
    secret_transfer_id: Option<CanonicalUuid>,
) -> Result<(WorkspaceMutationDto, Option<cm_core::Secret>), AppError> {
    let mut secret_owner = None;
    let operation = match operation {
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
        } => {
            if (matches!(&secret_intent.password, cm_core::SecretChange::Replace(_))
                && value.kind != cm_core::CredentialKind::Password)
                || (matches!(&secret_intent.ssh_key, cm_core::SecretChange::Replace(_))
                    && value.kind != cm_core::CredentialKind::SshKey)
                || matches!(
                    &secret_intent.ssh_passphrase,
                    cm_core::SecretChange::Replace(_)
                )
            {
                return Err(AppError::CapabilityUnavailable {
                    capability: Capability::SecretStore,
                });
            }
            let (secret_intent, owner) =
                credential_secret_to_wire(value.kind, secret_intent, secret_transfer_id.clone())?;
            secret_owner = owner;
            WorkspaceMutationDto::UpsertCredential {
                value: CredentialDto {
                    id: DecimalI64(value.id.get()),
                    name: value.name,
                    kind: match value.kind {
                        cm_core::CredentialKind::Password => {
                            cm_web_protocol::CredentialKindDto::Password
                        }
                        cm_core::CredentialKind::SshKey => {
                            cm_web_protocol::CredentialKindDto::SshKey
                        }
                        cm_core::CredentialKind::SshKeyWithPassphrase => {
                            cm_web_protocol::CredentialKindDto::SshKeyWithPassphrase
                        }
                    },
                    folder_id: RequiredNullable(value.folder_id.map(|id| DecimalI64(id.get()))),
                    username: RequiredNullable(value.username),
                },
                secret_intent,
            }
        }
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
    };
    Ok((operation, secret_owner))
}

fn command_replaces_password(command: &AppCommand) -> bool {
    matches!(
        command,
        AppCommand::Mutate {
            operation: WorkspaceMutation::UpsertCredential {
                secret_intent: cm_core::CredentialSecretIntent {
                    password: cm_core::SecretChange::Replace(_),
                    ..
                },
                ..
            },
            ..
        }
    )
}

fn command_replaces_ssh_key(command: &AppCommand) -> bool {
    matches!(
        command,
        AppCommand::Mutate {
            operation: WorkspaceMutation::UpsertCredential {
                value: cm_core::Credential {
                    kind: cm_core::CredentialKind::SshKey,
                    ..
                },
                secret_intent: cm_core::CredentialSecretIntent {
                    ssh_key: cm_core::SecretChange::Replace(_),
                    ..
                },
            },
            ..
        }
    )
}

fn command_requires_secret_upload(command: &AppCommand) -> bool {
    command_replaces_password(command)
        || command_replaces_ssh_key(command)
        || matches!(
            command,
            AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect { .. },
                ..
            }
        )
}

fn secret_upload_kind(command: &CommandDto) -> Option<TransferKindDto> {
    match command {
        CommandDto::Mutate {
            operation:
                WorkspaceMutationDto::UpsertCredential {
                    value,
                    secret_intent,
                },
        } if value.kind == cm_web_protocol::CredentialKindDto::SshKey
            && matches!(&secret_intent.ssh_key, SecretChangeDto::Replace { .. }) =>
        {
            Some(TransferKindDto::SecretSshKey)
        }
        CommandDto::Mutate {
            operation:
                WorkspaceMutationDto::UpsertCredential {
                    secret_intent:
                        CredentialSecretIntentDto {
                            password: SecretChangeDto::Replace { .. },
                            ..
                        },
                    ..
                },
        }
        | CommandDto::OpenSession {
            target:
                cm_web_protocol::SessionTargetDto::QuickConnect {
                    auth: cm_web_protocol::QuickConnectAuthDto::SshPassword { .. },
                    ..
                },
            ..
        } => Some(TransferKindDto::SecretPassword),
        _ => None,
    }
}

fn credential_secret_to_wire(
    kind: cm_core::CredentialKind,
    intent: cm_core::CredentialSecretIntent,
    transfer_id: Option<CanonicalUuid>,
) -> Result<(CredentialSecretIntentDto, Option<cm_core::Secret>), AppError> {
    let (password, ssh_key, ssh_passphrase, owner) = match kind {
        cm_core::CredentialKind::Password => {
            let (password, owner) = transfer_secret_change(intent.password, transfer_id)?;
            (
                password,
                simple_secret_change(intent.ssh_key)?,
                simple_secret_change(intent.ssh_passphrase)?,
                owner,
            )
        }
        cm_core::CredentialKind::SshKey => {
            let (ssh_key, owner) = transfer_secret_change(intent.ssh_key, transfer_id)?;
            (
                simple_secret_change(intent.password)?,
                ssh_key,
                simple_secret_change(intent.ssh_passphrase)?,
                owner,
            )
        }
        cm_core::CredentialKind::SshKeyWithPassphrase => {
            return Err(AppError::CapabilityUnavailable {
                capability: Capability::SecretStore,
            });
        }
    };
    Ok((
        CredentialSecretIntentDto {
            password,
            ssh_key,
            ssh_passphrase,
        },
        owner,
    ))
}

fn simple_secret_change(value: cm_core::SecretChange) -> Result<SecretChangeDto, AppError> {
    match value {
        cm_core::SecretChange::Keep => Ok(SecretChangeDto::Keep {}),
        cm_core::SecretChange::Clear => Ok(SecretChangeDto::Clear {}),
        cm_core::SecretChange::Replace(_) => Err(AppError::CapabilityUnavailable {
            capability: Capability::SecretStore,
        }),
    }
}

fn transfer_secret_change(
    value: cm_core::SecretChange,
    transfer_id: Option<CanonicalUuid>,
) -> Result<(SecretChangeDto, Option<cm_core::Secret>), AppError> {
    match value {
        cm_core::SecretChange::Keep => Ok((SecretChangeDto::Keep {}, None)),
        cm_core::SecretChange::Clear => Ok((SecretChangeDto::Clear {}, None)),
        cm_core::SecretChange::Replace(secret) => {
            if secret.expose().len() > 64 * 1024 {
                return Err(AppError::ResourceLimit);
            }
            Ok((
                SecretChangeDto::Replace {
                    transfer_id: transfer_id.ok_or(AppError::CapabilityUnavailable {
                        capability: Capability::SecretStore,
                    })?,
                },
                Some(secret),
            ))
        }
    }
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

pub(super) fn secret_ref_id(reference: CredentialRefDto) -> cm_core::SecretRefId {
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
    use std::{
        cell::{Cell, RefCell},
        collections::{HashMap, HashSet},
        rc::Rc,
        sync::Arc,
    };

    use cm_core::application::{
        AppCommand, AppError, AppEvent, AppNotification, AppResult, Application,
        ApplicationMailbox, RequestId, WorkspaceMutation, WorkspaceRevision,
    };
    use cm_core::{FrameUpdate, RdpInputEvent, StreamStagingBudget};
    use cm_ui::{RdpPresentationObserver, TerminalPresentationObserver};
    use cm_web_protocol::{
        BinaryRecordHeader, BinaryRecordType, CanonicalUuid, ChallengeDto as WireChallenge,
        ChallengeKindDto as WireChallengeKind, ChallengeResponseDto, CommandDto, CommandEnvelope,
        CredentialRefDto, CredentialSecretIntentDto, DecimalI64, DecimalU64, ErrorDetailsDto,
        ErrorDto, NotificationDto, NotificationEnvelope, RdpInputEventDto, RdpMouseButtonDto,
        ReplyEnvelope, RequiredNullable, ResultDto, RetryHint, SecretChangeDto, SecretOwnerDto,
        SecretPurposeDto, TransferConsumer, TransferDirection, TransferEndpoint, TransferKindDto,
        TransferPermit, TransferProgress, TransferRegistry, TransferSocketContext, WireErrorCode,
        WorkspaceMutationDto, WorkspaceSnapshotPayload, encode_binary_record_header,
        parse_binary_record,
    };

    use super::{
        BrowserApplication, BrowserTextPasteTarget, BrowserTransport,
        CANCELLED_SECRET_UPLOAD_TTL_MS, CLIPBOARD_JS_STRING_METADATA_BYTES,
        CLIPBOARD_PASTE_READ_RESERVATION_BYTES, CLIPBOARD_PASTE_TTL_MS, CancelledSecretUpload,
        ChallengeBinding, ClipboardAuthorityKey, ClipboardTextError, MAX_CANCELLED_SECRET_UPLOADS,
        MAX_CLIPBOARD_TEXT_BYTES, MAX_PENDING, PENDING_TERMINAL_OWNER_BYTES,
        PRESENTED_TERMINAL_OWNER_BYTES, PendingBrowserClipboardPaste, PendingKind, PendingRequest,
        PendingWorkspace, RdpFrameAnnouncement, RdpHeaderError, RdpResizeState, RdpSurfaceGeometry,
        SecretUploadPurpose, TerminalPresentationAckStage, TransferSocketId, WireAdapterError,
        calculate_rdp_resize_target, clipboard_copy_preallocation_bytes,
        clipboard_copy_reservation_bytes, decode_rdp_frame, decode_rdp_png_tile, map_error,
        secret_ref_id, validate_browser_clipboard_text, validate_rdp_frame_header, wire_command,
        workspace_transfer_matches,
    };

    #[test]
    fn browser_clipboard_paste_reserves_before_read_and_expires_from_start() {
        let budget = StreamStagingBudget::with_limit(8 * 1024 * 1024);
        let gateway_epoch: CanonicalUuid =
            cm_web_protocol::parse_strict(b"\"019a1234-5678-0000-0def-0123456789ad\"").unwrap();
        let socket = {
            let mut transfers = TransferRegistry::new();
            transfers
                .open_connection(TransferSocketContext {
                    endpoint: TransferEndpoint::Browser,
                    gateway_epoch: gateway_epoch.clone(),
                    lease_generation: 7,
                })
                .unwrap()
        };
        let authority = ClipboardAuthorityKey {
            socket,
            gateway_epoch,
            lease_generation: 7,
            session_id: cm_core::application::SessionId(3),
            session_generation: 9,
        };
        let pending = PendingBrowserClipboardPaste::begin(
            BrowserTextPasteTarget::RdpClipboard,
            authority.clone(),
            100,
            &budget,
        )
        .unwrap();
        assert!(budget.used_bytes() >= CLIPBOARD_PASTE_READ_RESERVATION_BYTES);
        assert!(pending.matches_authority(&authority, 100 + CLIPBOARD_PASTE_TTL_MS - 1));
        assert!(!pending.matches_authority(&authority, 100 + CLIPBOARD_PASTE_TTL_MS));
        let mut replaced = authority;
        replaced.session_generation += 1;
        assert!(!pending.matches_authority(&replaced, 101));
        drop(pending);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn browser_clipboard_text_enforces_utf16_nul_and_advertised_utf8_limits() {
        assert_eq!(validate_browser_clipboard_text("snowman ☃", 32), Ok(()));
        assert_eq!(
            validate_browser_clipboard_text("ab\0cd", 32),
            Err(ClipboardTextError::ContainsNul)
        );
        assert_eq!(
            validate_browser_clipboard_text("é", 1),
            Err(ClipboardTextError::Utf8Limit)
        );
        let supplementary = "😀".repeat(512 * 1024 + 1);
        assert_eq!(
            validate_browser_clipboard_text(&supplementary, usize::MAX),
            Err(ClipboardTextError::Utf16Limit)
        );
    }

    #[test]
    fn browser_clipboard_copy_pre_reserves_rust_and_wasm_string_live_set_at_boundary() {
        let text = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES);
        let reservation_bytes = clipboard_copy_preallocation_bytes(&text, text.capacity()).unwrap();
        let overhead = std::mem::size_of::<super::PendingBrowserClipboardWrite>()
            + CLIPBOARD_JS_STRING_METADATA_BYTES;
        assert_eq!(
            reservation_bytes,
            text.capacity() + 2 * MAX_CLIPBOARD_TEXT_BYTES + overhead
        );
        assert!(reservation_bytes > 2 * MAX_CLIPBOARD_TEXT_BYTES + overhead);

        let too_small = StreamStagingBudget::with_limit(reservation_bytes - 1);
        assert!(too_small.try_reserve(reservation_bytes).is_err());

        let budget = StreamStagingBudget::with_limit(reservation_bytes);
        let mut reservation = budget.try_reserve(reservation_bytes).unwrap();
        let mut copied = String::new();
        copied.try_reserve_exact(text.len()).unwrap();
        copied.push_str(&text);
        let actual =
            clipboard_copy_reservation_bytes(copied.capacity(), copied.encode_utf16().count())
                .unwrap();
        assert!(actual <= reservation_bytes);
        reservation.reconcile(actual).unwrap();
        assert_eq!(budget.used_bytes(), actual);
    }

    #[test]
    fn browser_clipboard_copy_charge_counts_surrogate_pairs_as_utf16_units() {
        let text = "😀".repeat(64);
        let utf16_units = text.encode_utf16().count();
        assert_eq!(utf16_units, 128);
        assert_eq!(text.len(), 256);
        let charge = clipboard_copy_preallocation_bytes(&text, text.capacity()).unwrap();
        let overhead = std::mem::size_of::<super::PendingBrowserClipboardWrite>()
            + CLIPBOARD_JS_STRING_METADATA_BYTES;
        assert_eq!(charge, 256 + 128 * std::mem::size_of::<u16>() + overhead);
    }

    #[test]
    fn rdp_resize_target_scales_css_box_by_dpr_with_bounded_aspect_ratio() {
        assert_eq!(calculate_rdp_resize_target(0.0, 100.0, 2.0), None);
        assert_eq!(calculate_rdp_resize_target(f64::INFINITY, 1.0, 1.0), None);
        assert_eq!(calculate_rdp_resize_target(100.0, 100.0, f64::NAN), None);
        assert_eq!(calculate_rdp_resize_target(5.5, 3.5, 1.5), Some((8, 5)));
        assert_eq!(
            calculate_rdp_resize_target(975.0, 734.0, 1.0),
            Some((974, 734))
        );
        assert_eq!(
            calculate_rdp_resize_target(650.0, 400.0, 1.5),
            Some((974, 600))
        );
        assert_eq!(calculate_rdp_resize_target(0.01, 10.0, 1.0), Some((2, 10)));
        assert_eq!(
            calculate_rdp_resize_target(1920.0, 1080.0, 1.0),
            Some((1920, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(1921.0, 1080.0, 1.0),
            Some((1920, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(960.25, 540.0, 2.0),
            Some((1920, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(640.4, 360.0, 3.0),
            Some((1920, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(4000.0, 1000.0, 1.0),
            Some((1920, 480))
        );
        assert_eq!(
            calculate_rdp_resize_target(1000.0, 4000.0, 1.0),
            Some((270, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(6000.0, 4000.0, 2.0),
            Some((1620, 1080))
        );
        assert_eq!(
            calculate_rdp_resize_target(3998.0, 4000.0, 1.0),
            Some((1078, 1080))
        );
    }

    fn rdp_png(width: u32, height: u32, pixels: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut bytes, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(pixels).unwrap();
        }
        bytes
    }

    fn idempotency_id() -> CanonicalUuid {
        serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"").unwrap()
    }

    fn request_id() -> RequestId {
        ApplicationMailbox::default()
            .accept(AppCommand::Bootstrap)
            .unwrap()
    }

    #[test]
    fn terminal_search_wire_reply_requires_exact_search_and_session_generation() {
        let session_wire = idempotency_id();
        let fixture = test_application(session_wire.clone(), idempotency_id());
        let expected_search_id = cm_core::TerminalSearchId([0x11; 16]);
        let wire_request = idempotency_id();
        let base_pending = PendingRequest {
            local_id: request_id(),
            kind: PendingKind::TerminalSearch {
                search_id: expected_search_id.0,
            },
            clipboard_paste_authority: None,
            outcome_for: None,
            session_id: Some(session_wire),
            session_generation: Some(4),
            challenge_id: None,
            keyboard_interactive_answer: false,
            challenge_retired: false,
            lease_generation: 3,
        };
        let page = || ResultDto::TerminalSearch {
            search_id: CanonicalUuid::from_bytes(expected_search_id.0),
            owner_content_revision: DecimalU64(9),
            outcome: cm_web_protocol::SearchOutcomeDto::Page {
                matches: Vec::new(),
                next_cursor: RequiredNullable(None),
                truncated: false,
            },
        };
        let cancelled = || ResultDto::TerminalSearchCancelled {
            search_id: CanonicalUuid::from_bytes(expected_search_id.0),
        };

        let wrong_id = ResultDto::TerminalSearch {
            search_id: CanonicalUuid::from_bytes([0x22; 16]),
            owner_content_revision: DecimalU64(9),
            outcome: cm_web_protocol::SearchOutcomeDto::Page {
                matches: Vec::new(),
                next_cursor: RequiredNullable(None),
                truncated: false,
            },
        };
        assert!(matches!(
            fixture
                .app
                .map_result(wire_request.clone(), base_pending.clone(), wrong_id),
            Err(WireAdapterError::StaleConnection)
        ));

        let mut stale_generation = base_pending.clone();
        stale_generation.session_generation = Some(5);
        assert!(matches!(
            fixture
                .app
                .map_result(wire_request.clone(), stale_generation, page()),
            Err(WireAdapterError::StaleConnection)
        ));

        let mut stale_cancel_generation = base_pending.clone();
        stale_cancel_generation.session_generation = Some(5);
        assert!(matches!(
            fixture
                .app
                .map_result(wire_request.clone(), stale_cancel_generation, cancelled(),),
            Err(WireAdapterError::InvalidControlMessage)
        ));

        assert!(matches!(
            fixture
                .app
                .map_result(wire_request.clone(), base_pending.clone(), cancelled()),
            Ok(Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Cancelled { search_id }
            ))) if search_id == expected_search_id
        ));

        assert!(matches!(
            fixture.app.map_result(wire_request, base_pending, page()),
            Ok(Ok(AppResult::TerminalSearch(
                cm_core::TerminalSearchReply::Result {
                    search_id,
                    owner_content_revision,
                    ..
                }
            ))) if search_id == expected_search_id && owner_content_revision.get() == 9
        ));
    }

    fn rdp_announcement(
        epoch: u64,
        sequence: u64,
        base_sequence: Option<u64>,
    ) -> RdpFrameAnnouncement {
        RdpFrameAnnouncement {
            wire_session_id: idempotency_id(),
            generation: 3,
            frame_epoch: epoch,
            frame_sequence: sequence,
            base_sequence,
        }
    }

    #[test]
    fn rdp_keyframes_require_a_non_stale_epoch_and_globally_new_sequence() {
        let frame = Arc::new(FrameUpdate {
            width: 16,
            height: 16,
            rgba: vec![0; 16 * 16 * 4],
        });
        let baseline = Some((4, 20, frame));
        let header = |epoch, sequence| cm_web_protocol::RdpFrameHeader {
            stream_epoch: epoch,
            frame_sequence: sequence,
            base_sequence: None,
            width: 16,
            height: 16,
        };

        assert_eq!(
            validate_rdp_frame_header(
                header(3, 21),
                &rdp_announcement(3, 21, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Err(RdpHeaderError::BaselineMismatch),
            "an older stream epoch cannot replace a presented frame"
        );
        assert_eq!(
            validate_rdp_frame_header(
                header(5, 19),
                &rdp_announcement(5, 19, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Err(RdpHeaderError::BaselineMismatch),
            "a new stream epoch still cannot replay an older frame sequence"
        );
        assert_eq!(
            validate_rdp_frame_header(
                header(4, 21),
                &rdp_announcement(4, 21, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Ok(())
        );
        assert_eq!(
            validate_rdp_frame_header(
                header(5, 21),
                &rdp_announcement(5, 21, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Ok(())
        );
        let changed_dimensions = cm_web_protocol::RdpFrameHeader {
            width: 32,
            height: 16,
            ..header(5, 22)
        };
        assert_eq!(
            validate_rdp_frame_header(
                changed_dimensions,
                &rdp_announcement(5, 22, None),
                None,
                Some((16, 16)),
            ),
            Err(RdpHeaderError::BaselineMismatch),
            "without the acknowledged baseline epoch, a changed size is not trusted"
        );
        assert_eq!(
            validate_rdp_frame_header(
                changed_dimensions,
                &rdp_announcement(5, 22, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Ok(()),
            "a higher-epoch full keyframe may report the server's changed size"
        );
        assert_eq!(
            validate_rdp_frame_header(
                cm_web_protocol::RdpFrameHeader {
                    stream_epoch: 4,
                    ..changed_dimensions
                },
                &rdp_announcement(4, 22, None),
                baseline.clone(),
                Some((16, 16)),
            ),
            Err(RdpHeaderError::BaselineMismatch),
            "a same-epoch keyframe must retain the epoch's dimensions"
        );
        assert_eq!(
            validate_rdp_frame_header(
                cm_web_protocol::RdpFrameHeader {
                    base_sequence: Some(20),
                    ..changed_dimensions
                },
                &rdp_announcement(5, 22, Some(20)),
                baseline,
                Some((16, 16)),
            ),
            Err(RdpHeaderError::BaselineMismatch),
            "a delta cannot cross dimensions or epochs"
        );
    }

    #[test]
    fn rdp_png_decode_checks_rgba_and_rejects_trailing_bytes() {
        let mut bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut bytes, 2, 1);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        }
        assert_eq!(
            decode_rdp_png_tile(&bytes, 2, 1).unwrap(),
            vec![1, 2, 3, 4, 5, 6, 7, 8]
        );
        let mut bad_crc = bytes.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 1;
        assert_eq!(
            decode_rdp_png_tile(&bad_crc, 2, 1),
            Err(super::RdpDecodeError::Malformed)
        );
        bytes.extend_from_slice(b"trailing");
        assert_eq!(
            decode_rdp_png_tile(&bytes, 2, 1),
            Err(super::RdpDecodeError::Malformed)
        );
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
            None,
            &[],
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
            None,
            &[],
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
                None,
                &[],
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
                None,
                &[],
            ),
            Err(AppError::StaleSession)
        ));
    }

    #[test]
    fn failed_session_keeps_closeable_wire_mapping_until_close_reply() {
        let wire = idempotency_id();
        let epoch = idempotency_id();
        let fixture = test_rdp_application(wire.clone(), epoch.clone());
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch,
                lease_generation: DecimalU64(3),
                notification: NotificationDto::SessionChanged {
                    session_id: wire.clone(),
                    session_generation: DecimalU64(4),
                    status: cm_web_protocol::SessionStatusDto::Failed {
                        reason: cm_web_protocol::SessionFailureKindDto::Setup,
                    },
                },
            })
            .unwrap();

        assert_eq!(
            fixture.app.shared.borrow().session_ids.get(&wire),
            Some(&(cm_core::SessionId(7), 4))
        );
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .close_only_session_ids
                .contains(&wire)
        );
        assert!(!fixture.app.shared.borrow().rdp_session_ids.contains(&wire));

        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Notification(
                AppNotification::SessionChanged { .. }
            ))
        ));
        let resize_request = fixture
            .app
            .submit(AppCommand::ResizeSession {
                session_id: cm_core::SessionId(7),
                session_generation: 4,
                cols: 120,
                rows: 40,
            })
            .unwrap();
        assert!(fixture.transport.sent_text.borrow().is_empty());
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                request_id,
                result: Err(AppError::StaleSession),
            }) if request_id == resize_request
        ));

        fixture
            .app
            .submit(AppCommand::CloseSession {
                session_id: cm_core::SessionId(7),
                session_generation: 4,
            })
            .unwrap();
        let sent = fixture.transport.sent_text.borrow();
        let envelope: CommandEnvelope = serde_json::from_slice(sent.last().unwrap()).unwrap();
        assert_eq!(envelope.session_id.0, Some(wire.clone()));
        assert_eq!(envelope.session_generation.0, Some(DecimalU64(4)));
        assert!(matches!(envelope.command, CommandDto::CloseSession {}));

        fixture
            .app
            .receive_reply(ReplyEnvelope {
                request_id: envelope.request_id,
                gateway_epoch: envelope.gateway_epoch,
                lease_generation: envelope.lease_generation,
                result: RequiredNullable(Some(ResultDto::SessionClosed {})),
                error: RequiredNullable(None),
            })
            .unwrap();
        assert!(!fixture.app.shared.borrow().session_ids.contains_key(&wire));
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .close_only_session_ids
                .is_empty()
        );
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
                None,
                &[],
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
    fn session_input_rejects_unknown_and_stale_sessions_and_maps_rdp_events() {
        use cm_core::{Key, KeyEvent, KeyModifiers, SessionInput};
        use cm_web_protocol::SessionInputDto;

        let wire = idempotency_id();
        let local = cm_core::SessionId(7);
        let sessions = HashMap::from([(wire.clone(), (local, 4))]);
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
                None,
                &[],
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
        let paste_transfer_id = idempotency_id();
        let paste = wire_command(
            AppCommand::SessionInput {
                session_id: local,
                session_generation: 4,
                input: SessionInput::Paste(b"paste".to_vec()),
            },
            &HashMap::new(),
            &sessions,
            &HashMap::new(),
            Some(paste_transfer_id.clone()),
            &[],
        )
        .unwrap();
        assert_eq!(
            paste.command,
            CommandDto::SessionInput {
                input: SessionInputDto::Paste {
                    transfer_id: paste_transfer_id,
                },
            }
        );
        assert_eq!(paste.session_id, Some(wire.clone()));
        assert_eq!(paste.session_generation, Some(4));
        assert_eq!(paste.clipboard_upload.as_deref(), Some("paste"));
        let rdp = map(
            local,
            4,
            SessionInput::Rdp(vec![
                RdpInputEvent::KeyDown {
                    scancode: 0x1d,
                    extended: true,
                },
                RdpInputEvent::MouseDown {
                    button: cm_core::RdpMouseButton::X2,
                    x: 640,
                    y: 480,
                },
                RdpInputEvent::Scroll {
                    delta: -120,
                    vertical: false,
                    x: 12,
                    y: 34,
                },
            ]),
        )
        .unwrap();
        assert_eq!(
            rdp.command,
            CommandDto::SessionInput {
                input: cm_web_protocol::SessionInputDto::Rdp {
                    events: vec![
                        RdpInputEventDto::KeyDown {
                            scancode: 0x1d,
                            extended: true,
                        },
                        RdpInputEventDto::MouseDown {
                            button: RdpMouseButtonDto::X2,
                            x: 640,
                            y: 480,
                        },
                        RdpInputEventDto::Scroll {
                            delta: -120,
                            vertical: false,
                            x: 12,
                            y: 34,
                        },
                    ],
                },
            }
        );
        assert_eq!(rdp.session_id, Some(idempotency_id()));
        assert_eq!(rdp.session_generation, Some(4));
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
            ChallengeBinding {
                local_id: local_challenge,
                session_id: wire_session.clone(),
                generation: 4,
                keyboard_prompt_count: None,
                expires_ms: u64::MAX,
            },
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
            None,
            &[],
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
                None,
                &[],
            ),
            Err(AppError::StaleSession)
        ));
    }

    #[derive(Default)]
    struct TestTransport {
        sent_binary: RefCell<Vec<Vec<u8>>>,
        sent_text: RefCell<Vec<Vec<u8>>>,
        fail_binary: Cell<bool>,
        unavailable: Cell<bool>,
        close_calls: Cell<u32>,
    }

    impl BrowserTransport for TestTransport {
        fn ready(&self) -> bool {
            !self.unavailable.get()
        }
        fn send_text(&self, bytes: &[u8]) -> bool {
            self.sent_text.borrow_mut().push(bytes.to_vec());
            true
        }
        fn send_binary(&self, bytes: &[u8]) -> bool {
            if self.fail_binary.get() {
                return false;
            }
            self.sent_binary.borrow_mut().push(bytes.to_vec());
            true
        }
        fn close(&self) {
            self.close_calls.set(self.close_calls.get() + 1);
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
        test_application_with_rdp(session_wire, epoch, false)
    }

    fn test_rdp_application(session_wire: CanonicalUuid, epoch: CanonicalUuid) -> TestApplication {
        test_application_with_rdp(session_wire, epoch, true)
    }

    fn test_application_with_rdp(
        session_wire: CanonicalUuid,
        epoch: CanonicalUuid,
        is_rdp: bool,
    ) -> TestApplication {
        let mut transfers = TransferRegistry::new();
        let socket = transfers
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: 3,
            })
            .unwrap();
        let sessions = HashMap::from([(session_wire.clone(), (cm_core::SessionId(7), 4))]);
        let rdp_session_ids = if is_rdp {
            HashSet::from([session_wire])
        } else {
            HashSet::new()
        };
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
                    recovery_required: Vec::new().into_boxed_slice(),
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
            rdp_session_ids,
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

    fn install_test_rdp_baseline(fixture: &TestApplication, wire_id: CanonicalUuid) {
        let rgba = vec![0; 800 * 600 * 4];
        let frame_credit = fixture
            .budget
            .try_reserve(rgba.capacity())
            .unwrap()
            .commit();
        let frame = Arc::new(FrameUpdate {
            width: 800,
            height: 600,
            rgba,
        });
        fixture.app.shared.borrow_mut().rdp_baselines.insert(
            wire_id,
            super::PresentedRdpBaseline {
                local_session_id: cm_core::SessionId(7),
                generation: 4,
                frame_epoch: 9,
                frame_sequence: 17,
                frame,
                _frame_credit: frame_credit,
            },
        );
    }

    #[test]
    fn reconnect_reset_keeps_application_handle_and_settles_old_work_uncertain() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let app = fixture.app.clone();
        let request = app.submit(AppCommand::ListWorkspace).unwrap();
        fixture
            .transfers
            .borrow_mut()
            .close_connection(fixture.socket, 0)
            .unwrap();
        let replacement_epoch = idempotency_id();
        let socket = fixture
            .transfers
            .borrow_mut()
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: replacement_epoch.clone(),
                lease_generation: 4,
            })
            .unwrap();
        let bootstrap = app.shared.borrow().initial_bootstrap.clone().unwrap();
        app.reset_for_reconnect(
            bootstrap,
            HashMap::new(),
            HashSet::new(),
            replacement_epoch,
            4,
            socket,
        )
        .unwrap();

        assert!(Rc::ptr_eq(&app, &fixture.app));
        assert_eq!(app.shared.borrow().by_wire_id.len(), 0);
        assert!(matches!(app.try_recv(), Some(AppEvent::Completed {
            request_id,
            result: Err(AppError::TransportUncertain { request_id: uncertain }),
        }) if request_id == request && uncertain == request));
    }

    #[test]
    fn rdp_geometry_diagnostic_is_opt_in_and_matches_exact_presented_baseline() {
        let wire_id = idempotency_id();
        let fixture = test_rdp_application(wire_id.clone(), idempotency_id());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ControlledByThisApplication;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());
        fixture.app.set_rdp_geometry_diagnostic_enabled(true);
        fixture.app.observe_rdp_surface_geometry(
            cm_core::SessionId(7),
            4,
            RdpSurfaceGeometry {
                css_x: 12.5,
                css_y: 30.25,
                css_width: 800.0,
                css_height: 600.0,
                dpr: 2.0,
            },
        );
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());

        install_test_rdp_baseline(&fixture, wire_id.clone());
        fixture.app.observe_rdp_surface_geometry(
            cm_core::SessionId(7),
            4,
            RdpSurfaceGeometry {
                css_x: 12.5,
                css_y: 30.25,
                css_width: 800.0,
                css_height: 600.0,
                dpr: 2.0,
            },
        );
        let diagnostic = fixture
            .app
            .rdp_geometry_diagnostic()
            .expect("opted-in sample paired with current presented baseline");
        assert_eq!(diagnostic.session_id, wire_id.0.to_string());
        assert_ne!(diagnostic.session_id, "7");
        assert_eq!(diagnostic.generation, "4");
        assert_eq!(diagnostic.css_x, 12.5);
        assert_eq!(diagnostic.css_y, 30.25);
        assert_eq!(diagnostic.css_width, 800.0);
        assert_eq!(diagnostic.css_height, 600.0);
        assert_eq!(diagnostic.dpr, 2.0);
        assert_eq!(diagnostic.epoch, "9");
        assert_eq!(diagnostic.sequence, "17");
        assert_eq!((diagnostic.width, diagnostic.height), (800, 600));

        fixture.app.set_rdp_geometry_diagnostic_enabled(false);
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());
        fixture.app.set_rdp_geometry_diagnostic_enabled(true);
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture.app.observe_rdp_surface_geometry(
            cm_core::SessionId(7),
            4,
            RdpSurfaceGeometry {
                css_x: 12.5,
                css_y: 30.25,
                css_width: 800.0,
                css_height: 600.0,
                dpr: 2.0,
            },
        );
        assert!(fixture.app.rdp_geometry_diagnostic().is_some());
    }

    #[test]
    fn rdp_geometry_diagnostic_drops_stale_authority_lease_session_and_baseline() {
        let wire_id = idempotency_id();
        let fixture = test_rdp_application(wire_id.clone(), idempotency_id());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ControlledByThisApplication;
        fixture.app.set_rdp_geometry_diagnostic_enabled(true);
        install_test_rdp_baseline(&fixture, wire_id.clone());

        let observe = || {
            fixture.app.observe_rdp_surface_geometry(
                cm_core::SessionId(7),
                4,
                RdpSurfaceGeometry {
                    css_x: 1.0,
                    css_y: 2.0,
                    css_width: 800.0,
                    css_height: 600.0,
                    dpr: 1.0,
                },
            );
        };
        observe();
        assert!(fixture.app.rdp_geometry_diagnostic().is_some());
        fixture.app.invalidate_rdp_geometry_diagnostic();
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        fixture.transport.unavailable.set(true);
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture.transport.unavailable.set(false);
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        fixture.app.shared.borrow_mut().lease_generation += 1;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture.app.shared.borrow_mut().lease_generation -= 1;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        let original_epoch = fixture.app.shared.borrow().gateway_epoch.clone();
        fixture.app.shared.borrow_mut().gateway_epoch =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture.app.shared.borrow_mut().gateway_epoch = original_epoch;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ReadOnlyOtherApplication;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ControlledByThisApplication;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        fixture
            .app
            .shared
            .borrow_mut()
            .session_ids
            .get_mut(&wire_id)
            .expect("exact test session")
            .1 = 5;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        fixture
            .app
            .shared
            .borrow_mut()
            .session_ids
            .get_mut(&wire_id)
            .expect("exact test session")
            .1 = 4;
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        observe();

        fixture.app.shared.borrow_mut().rdp_baselines.clear();
        assert!(fixture.app.rdp_geometry_diagnostic().is_none());
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());
    }

    #[test]
    fn invalid_active_rdp_geometry_and_dpr_clear_the_retained_sample() {
        let fixture = test_rdp_application(idempotency_id(), idempotency_id());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ControlledByThisApplication;
        fixture.app.set_rdp_geometry_diagnostic_enabled(true);
        let observe = |x, width, dpr| {
            fixture.app.observe_rdp_surface_geometry(
                cm_core::SessionId(7),
                4,
                RdpSurfaceGeometry {
                    css_x: x,
                    css_y: 2.0,
                    css_width: width,
                    css_height: 600.0,
                    dpr,
                },
            );
        };

        observe(1.0, 800.0, 1.0);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_some());
        fixture.app.observe_rdp_surface_geometry(
            cm_core::SessionId(8),
            4,
            RdpSurfaceGeometry {
                css_x: 16_385.0,
                css_y: 2.0,
                css_width: 0.0,
                css_height: 600.0,
                dpr: 1.0,
            },
        );
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_some());
        observe(1.0, 0.0, 1.0);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());

        observe(1.0, 800.0, 1.0);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_some());
        observe(1.0, 800.0, 16.01);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());

        observe(16_385.0, 800.0, 1.0);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());
        observe(16_384.0, 800.0, 16.0);
        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_some());
    }

    #[test]
    fn diagnostic_dpr_bound_does_not_change_normal_capped_resize_behavior() {
        let fixture = test_rdp_application(idempotency_id(), idempotency_id());
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
            shared.rdp_resize_available = true;
            shared.rdp_resize_states.insert(
                cm_core::SessionId(7),
                super::RdpResizeState::new(4, true, true),
            );
        }

        fixture.app.observe_rdp_surface_geometry(
            cm_core::SessionId(7),
            4,
            RdpSurfaceGeometry {
                css_x: 0.0,
                css_y: 0.0,
                css_width: 1920.0,
                css_height: 1080.0,
                dpr: 32.0,
            },
        );

        assert!(fixture.app.shared.borrow().rdp_geometry_sample.is_none());
        let sent = fixture.transport.sent_text.borrow();
        let command: CommandEnvelope = serde_json::from_slice(
            sent.last()
                .expect("resize request sent even though diagnostic DPR is out of bounds"),
        )
        .unwrap();
        assert!(matches!(
            command.command,
            CommandDto::ResizeRdpSession {
                width: 1920,
                height: 1080
            }
        ));
    }

    fn password_replace_command(secret: &str) -> AppCommand {
        AppCommand::Mutate {
            meta: cm_core::application::MutationMeta {
                expected_revision: WorkspaceRevision(0),
            },
            operation: WorkspaceMutation::UpsertCredential {
                value: cm_core::Credential {
                    id: cm_core::CredentialId::new(9),
                    name: "primary".to_owned(),
                    kind: cm_core::CredentialKind::Password,
                    folder_id: None,
                    username: Some("operator".to_owned()),
                },
                secret_intent: cm_core::CredentialSecretIntent {
                    password: cm_core::SecretChange::Replace(cm_core::Secret::from_string(
                        secret.to_owned(),
                    )),
                    ssh_key: cm_core::SecretChange::Clear,
                    ssh_passphrase: cm_core::SecretChange::Clear,
                },
            },
        }
    }

    fn enable_secret_mutations(fixture: &TestApplication) {
        let mut shared = fixture.app.shared.borrow_mut();
        shared.secret_store_available = true;
        shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
    }

    fn start_password_replace(fixture: &TestApplication, secret: &str) -> CommandEnvelope {
        enable_secret_mutations(fixture);
        fixture
            .app
            .submit(password_replace_command(secret))
            .unwrap();
        let sent = fixture.transport.sent_text.borrow();
        serde_json::from_slice(sent.last().unwrap()).unwrap()
    }

    fn start_quick_connect_password(
        fixture: &TestApplication,
        secret: &str,
    ) -> (RequestId, CommandEnvelope, CanonicalUuid) {
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.quick_connect_password_available = true;
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
        }
        let local_id = fixture
            .app
            .submit(AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect {
                    target: cm_core::application::QuickConnectSettings::Ssh {
                        host: "host.example".into(),
                        port: 22,
                        username: "user".into(),
                    },
                    auth: cm_core::application::QuickConnectAuth::SshPassword(
                        cm_core::Secret::from_string(secret.into()),
                    ),
                },
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            })
            .unwrap();
        let command: CommandEnvelope =
            serde_json::from_slice(fixture.transport.sent_text.borrow().last().unwrap()).unwrap();
        let transfer_id = match &command.command {
            CommandDto::OpenSession {
                target:
                    cm_web_protocol::SessionTargetDto::QuickConnect {
                        auth: cm_web_protocol::QuickConnectAuthDto::SshPassword { transfer_id },
                        ..
                    },
                ..
            } => transfer_id.clone(),
            _ => panic!("expected Quick Connect password upload"),
        };
        (local_id, command, transfer_id)
    }

    #[test]
    fn clipboard_upload_ready_queues_owned_payload_once_and_retains_credit_until_ack() {
        let epoch = idempotency_id();
        let wire_session = idempotency_id();
        let fixture = test_rdp_application(wire_session.clone(), epoch.clone());
        let local_session = cm_core::SessionId(7);
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.text_clipboard_available = true;
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
            shared
                .rdp_resize_states
                .insert(local_session, super::RdpResizeState::new(4, true, true));
        }

        let key = cm_ui::BrowserClipboardSessionKey {
            session_id: local_session,
            generation: 4,
        };
        let token = fixture.app.begin_clipboard_paste(key).unwrap();
        fixture.app.complete_clipboard_read(token, 0, b"a".to_vec());
        let command: CommandEnvelope =
            serde_json::from_slice(fixture.transport.sent_text.borrow().last().unwrap()).unwrap();
        let transfer_id = match &command.command {
            CommandDto::ClipboardPasteText { transfer_id } => transfer_id.clone(),
            _ => panic!("expected clipboard paste command"),
        };
        assert!(fixture.transport.sent_binary.borrow().is_empty());

        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch.clone(),
                lease_generation: DecimalU64(3),
                notification: NotificationDto::ClipboardUploadReady {
                    request_id: command.request_id,
                    transfer_id: transfer_id.clone(),
                    session_id: wire_session,
                    session_generation: DecimalU64(4),
                },
            })
            .unwrap();

        let sent_binary = fixture.transport.sent_binary.borrow();
        assert_eq!(sent_binary.len(), 1);
        let data =
            parse_binary_record(&sent_binary[0], TransferDirection::BrowserToGateway).unwrap();
        assert_eq!(data.header.kind, TransferKindDto::ClipboardText);
        assert_eq!(
            data.header.record_type,
            BinaryRecordType::Data { final_chunk: true }
        );
        assert_eq!(data.header.transfer_id, transfer_id);
        assert_eq!(data.payload(), b"a");
        drop(sent_binary);
        assert!(fixture.budget.used_bytes() > 0);

        let mut ack = encode_binary_record_header(
            &BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: epoch,
                transfer_id,
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            &[],
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .to_vec();
        assert_eq!(
            fixture
                .transfers
                .borrow_mut()
                .receive_binary(
                    fixture.socket,
                    TransferDirection::GatewayToBrowser,
                    &mut ack,
                    0,
                )
                .unwrap(),
            TransferProgress::Acknowledged
        );
        assert_eq!(fixture.budget.used_bytes(), 0);
    }

    #[test]
    fn stale_clipboard_upload_ready_sends_cancel_without_data() {
        let epoch = idempotency_id();
        let wire_session = idempotency_id();
        let fixture = test_rdp_application(wire_session.clone(), epoch.clone());
        let local_session = cm_core::SessionId(7);
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.text_clipboard_available = true;
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
            shared
                .rdp_resize_states
                .insert(local_session, super::RdpResizeState::new(4, true, true));
        }
        let key = cm_ui::BrowserClipboardSessionKey {
            session_id: local_session,
            generation: 4,
        };
        let token = fixture.app.begin_clipboard_paste(key).unwrap();
        fixture.app.complete_clipboard_read(token, 0, b"a".to_vec());
        let command: CommandEnvelope =
            serde_json::from_slice(fixture.transport.sent_text.borrow().last().unwrap()).unwrap();
        let transfer_id = match &command.command {
            CommandDto::ClipboardPasteText { transfer_id } => transfer_id.clone(),
            _ => panic!("expected clipboard paste command"),
        };

        // Authority can disappear after the command is accepted but before
        // the corresponding readiness notification reaches the browser.
        fixture.app.shared.borrow_mut().text_clipboard_available = false;
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch,
                lease_generation: DecimalU64(3),
                notification: NotificationDto::ClipboardUploadReady {
                    request_id: command.request_id,
                    transfer_id,
                    session_id: wire_session,
                    session_generation: DecimalU64(4),
                },
            })
            .unwrap();

        let sent_binary = fixture.transport.sent_binary.borrow();
        assert_eq!(sent_binary.len(), 1);
        let cancel =
            parse_binary_record(&sent_binary[0], TransferDirection::BrowserToGateway).unwrap();
        assert_eq!(cancel.header.record_type, BinaryRecordType::Cancel);
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 0);
        assert_eq!(fixture.budget.used_bytes(), 0);
    }

    #[test]
    fn password_replace_waits_for_exact_ready_and_sends_one_secret_transfer() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let secret = "browser-secret-marker";
        let command = start_password_replace(&fixture, secret);
        let sent_text = fixture.transport.sent_text.borrow();
        let json = std::str::from_utf8(sent_text.last().unwrap()).unwrap();
        assert!(!json.contains(secret));
        drop(sent_text);
        let transfer_id = match command.command {
            CommandDto::Mutate {
                operation:
                    WorkspaceMutationDto::UpsertCredential {
                        secret_intent:
                            CredentialSecretIntentDto {
                                password: SecretChangeDto::Replace { transfer_id },
                                ssh_key: SecretChangeDto::Clear {},
                                ssh_passphrase: SecretChangeDto::Clear {},
                            },
                        ..
                    },
            } => transfer_id,
            _ => panic!("expected password replacement mutation"),
        };
        assert_eq!(fixture.app.shared.borrow().secret_uploads.len(), 1);
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 0);
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch,
                lease_generation: DecimalU64(3),
                notification: NotificationDto::SecretUploadReady {
                    request_id: command.request_id.clone(),
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::SecretPassword,
                },
            })
            .unwrap();
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 1);
        let sent = fixture.transport.sent_binary.borrow();
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0]
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
        );
        let parsed =
            cm_web_protocol::parse_binary_record(&sent[0], TransferDirection::BrowserToGateway)
                .unwrap();
        assert_eq!(parsed.header.transfer_id, transfer_id);
        assert_eq!(parsed.header.kind, TransferKindDto::SecretPassword);
        drop(sent);
        let acknowledgement = BinaryRecordHeader {
            kind: TransferKindDto::SecretPassword,
            record_type: BinaryRecordType::Ack,
            record_seq: 0,
            gateway_epoch: command.gateway_epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let mut acknowledgement =
            encode_binary_record_header(&acknowledgement, &[], TransferDirection::GatewayToBrowser)
                .unwrap()
                .to_vec();
        assert_eq!(
            fixture.transfers.borrow_mut().receive_binary(
                fixture.socket,
                TransferDirection::GatewayToBrowser,
                &mut acknowledgement,
                1,
            ),
            Ok(TransferProgress::Acknowledged)
        );
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 0);
        assert!(
            fixture
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: command.gateway_epoch,
                    lease_generation: command.lease_generation,
                    notification: NotificationDto::SecretUploadReady {
                        request_id: command.request_id,
                        transfer_id,
                        kind: TransferKindDto::SecretPassword,
                    },
                })
                .is_err()
        );
        assert_eq!(fixture.transport.sent_binary.borrow().len(), 1);
    }

    #[test]
    fn quick_connect_password_waits_for_exact_ready_and_never_serializes_secret() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.quick_connect_password_available = true;
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
        }
        let marker = "qc-password-marker";
        fixture
            .app
            .submit(AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect {
                    target: cm_core::application::QuickConnectSettings::Ssh {
                        host: "host.example".into(),
                        port: 22,
                        username: "user".into(),
                    },
                    auth: cm_core::application::QuickConnectAuth::SshPassword(
                        cm_core::Secret::from_string(marker.into()),
                    ),
                },
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            })
            .unwrap();

        let command: CommandEnvelope =
            serde_json::from_slice(fixture.transport.sent_text.borrow().last().unwrap()).unwrap();
        let transfer_id = match &command.command {
            CommandDto::OpenSession {
                target:
                    cm_web_protocol::SessionTargetDto::QuickConnect {
                        target:
                            cm_web_protocol::QuickConnectTargetDto::Ssh {
                                host,
                                port,
                                username,
                            },
                        auth: cm_web_protocol::QuickConnectAuthDto::SshPassword { transfer_id },
                    },
                ..
            } => {
                assert_eq!(
                    (host.as_str(), *port, username.as_str()),
                    ("host.example", 22, "user")
                );
                transfer_id.clone()
            }
            other => panic!("unexpected command: {other:?}"),
        };
        assert!(
            !fixture
                .transport
                .sent_text
                .borrow()
                .last()
                .unwrap()
                .windows(marker.len())
                .any(|window| window == marker.as_bytes())
        );
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert_eq!(fixture.app.shared.borrow().secret_uploads.len(), 1);

        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch,
                lease_generation: DecimalU64(3),
                notification: NotificationDto::SecretUploadReady {
                    request_id: command.request_id,
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::SecretPassword,
                },
            })
            .unwrap();
        let sent = fixture.transport.sent_binary.borrow();
        assert_eq!(sent.len(), 1);
        let parsed =
            cm_web_protocol::parse_binary_record(&sent[0], TransferDirection::BrowserToGateway)
                .unwrap();
        assert_eq!(parsed.header.transfer_id, transfer_id);
        assert_eq!(parsed.header.kind, TransferKindDto::SecretPassword);
        assert_eq!(parsed.payload(), marker.as_bytes());
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
    }

    #[test]
    fn cancelled_quick_connect_upload_sends_current_context_cancel_and_allows_next_upload() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let (local_id, command, transfer_id) =
            start_quick_connect_password(&fixture, "cancelled-quick-connect-secret");

        // A control lease advance revokes the unready secret locally while
        // retaining only the exact metadata needed to cancel a late Ready.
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
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
        assert_eq!(
            fixture.app.shared.borrow().cancelled_secret_uploads.len(),
            1
        );
        assert!(!fixture.transport.sent_text.borrow().iter().any(|bytes| {
            bytes
                .windows(b"cancelled-quick-connect-secret".len())
                .any(|window| window == b"cancelled-quick-connect-secret")
        }));
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                request_id,
                result: Err(AppError::TransportUncertain { .. }),
            }) if request_id == local_id
        ));

        // Ready retains its original lease tuple. The CANCEL uses the socket's
        // current lease context and next outbound record sequence.
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: command.gateway_epoch.clone(),
                lease_generation: command.lease_generation,
                notification: NotificationDto::SecretUploadReady {
                    request_id: command.request_id,
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::SecretPassword,
                },
            })
            .unwrap();
        let sent = fixture.transport.sent_binary.borrow();
        assert_eq!(sent.len(), 1);
        let cancel = parse_binary_record(&sent[0], TransferDirection::BrowserToGateway).unwrap();
        assert_eq!(cancel.header.record_type, BinaryRecordType::Cancel);
        assert_eq!(cancel.header.kind, TransferKindDto::SecretPassword);
        assert_eq!(cancel.header.transfer_id, transfer_id);
        assert_eq!(cancel.header.gateway_epoch, epoch);
        assert_eq!(cancel.header.record_seq, 0);
        assert!(cancel.payload().is_empty());
        drop(sent);
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 0);
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .cancelled_secret_uploads
                .is_empty()
        );
        assert_eq!(fixture.transport.close_calls.get(), 0);

        // A fresh Quick Connect on the new lease can still upload; sequence
        // continuity proves the sessionless CANCEL committed exactly once.
        let (_next_local, next_command, next_transfer) =
            start_quick_connect_password(&fixture, "next-quick-connect-secret");
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch,
                lease_generation: DecimalU64(4),
                notification: NotificationDto::SecretUploadReady {
                    request_id: next_command.request_id,
                    transfer_id: next_transfer,
                    kind: TransferKindDto::SecretPassword,
                },
            })
            .unwrap();
        let sent = fixture.transport.sent_binary.borrow();
        assert_eq!(sent.len(), 2);
        let data = parse_binary_record(&sent[1], TransferDirection::BrowserToGateway).unwrap();
        assert!(matches!(
            data.header.record_type,
            BinaryRecordType::Data { .. }
        ));
        assert_eq!(data.header.record_seq, 1);
        assert_eq!(data.payload(), b"next-quick-connect-secret");
    }

    #[test]
    fn cancelled_quick_connect_ready_mismatch_fails_closed_without_data() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let (local_id, command, _transfer_id) =
            start_quick_connect_password(&fixture, "must-not-cross-wire");
        fixture.app.finish_request(
            local_id,
            Err(AppError::TransportUncertain {
                request_id: local_id,
            }),
        );
        assert_eq!(
            fixture.app.shared.borrow().cancelled_secret_uploads.len(),
            1
        );

        let wrong_transfer: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        assert!(
            fixture
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: epoch,
                    lease_generation: DecimalU64(3),
                    notification: NotificationDto::SecretUploadReady {
                        request_id: command.request_id,
                        transfer_id: wrong_transfer,
                        kind: TransferKindDto::SecretPassword,
                    },
                })
                .is_err()
        );
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert_eq!(fixture.transport.close_calls.get(), 1);
        assert_eq!(fixture.transfers.borrow().usage().live_permits, 0);

        let unknown = test_application(idempotency_id(), idempotency_id());
        let unknown_id: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        assert!(
            unknown
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: idempotency_id(),
                    lease_generation: DecimalU64(3),
                    notification: NotificationDto::SecretUploadReady {
                        request_id: unknown_id.clone(),
                        transfer_id: unknown_id,
                        kind: TransferKindDto::SecretPassword,
                    },
                })
                .is_err()
        );
        assert!(unknown.transport.sent_binary.borrow().is_empty());
        assert_eq!(unknown.transport.close_calls.get(), 1);
    }

    #[test]
    fn cancelled_quick_connect_tombstones_are_bounded_expiring_metadata() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        {
            let mut shared = fixture.app.shared.borrow_mut();
            for suffix in 2..(2 + MAX_CANCELLED_SECRET_UPLOADS as u64) {
                let request_id: CanonicalUuid =
                    serde_json::from_str(&format!("\"00000000-0000-4000-8000-{suffix:012x}\""))
                        .unwrap();
                let transfer_id: CanonicalUuid = serde_json::from_str(&format!(
                    "\"00000000-0000-4000-8000-{:012x}\"",
                    suffix + 100
                ))
                .unwrap();
                shared.cancelled_secret_uploads.insert(
                    request_id.clone(),
                    CancelledSecretUpload {
                        request_id,
                        transfer_id,
                        gateway_epoch: epoch.clone(),
                        lease_generation: 3,
                        socket: fixture.socket,
                        kind: TransferKindDto::SecretPassword,
                        purpose: SecretUploadPurpose::QuickConnect,
                        cancelled_ms: 0,
                    },
                );
            }
        }
        fixture
            .app
            .expire_secret_uploads(CANCELLED_SECRET_UPLOAD_TTL_MS - 1);
        assert_eq!(
            fixture.app.shared.borrow().cancelled_secret_uploads.len(),
            MAX_CANCELLED_SECRET_UPLOADS
        );
        assert!(fixture.app.shared.borrow().quick_connect_uploads_blocked);
        fixture
            .app
            .expire_secret_uploads(CANCELLED_SECRET_UPLOAD_TTL_MS);
        assert!(
            fixture
                .app
                .shared
                .borrow()
                .cancelled_secret_uploads
                .is_empty()
        );
        assert!(!fixture.app.shared.borrow().quick_connect_uploads_blocked);
    }

    #[test]
    fn quick_connect_tombstone_overflow_fails_closed_and_blocks_new_uploads() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let (local_id, _command, _transfer_id) =
            start_quick_connect_password(&fixture, "overflow-secret");
        {
            let mut shared = fixture.app.shared.borrow_mut();
            for suffix in 2..(2 + MAX_CANCELLED_SECRET_UPLOADS as u64) {
                let request_id: CanonicalUuid =
                    serde_json::from_str(&format!("\"00000000-0000-4000-8000-{suffix:012x}\""))
                        .unwrap();
                let transfer_id: CanonicalUuid = serde_json::from_str(&format!(
                    "\"00000000-0000-4000-8000-{:012x}\"",
                    suffix + 100
                ))
                .unwrap();
                shared.cancelled_secret_uploads.insert(
                    request_id.clone(),
                    CancelledSecretUpload {
                        request_id,
                        transfer_id,
                        gateway_epoch: epoch.clone(),
                        lease_generation: 3,
                        socket: fixture.socket,
                        kind: TransferKindDto::SecretPassword,
                        purpose: SecretUploadPurpose::QuickConnect,
                        cancelled_ms: 0,
                    },
                );
            }
        }
        fixture.app.finish_request(
            local_id,
            Err(AppError::TransportUncertain {
                request_id: local_id,
            }),
        );
        assert!(fixture.app.shared.borrow().quick_connect_uploads_blocked);
        assert!(fixture.app.shared.borrow().quick_connect_uploads_overflowed);
        assert_eq!(fixture.transport.close_calls.get(), 1);
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                request_id,
                result: Err(AppError::ResourceLimit),
            }) if request_id == local_id
        ));

        let sent_before = fixture.transport.sent_text.borrow().len();
        fixture
            .app
            .submit(AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect {
                    target: cm_core::application::QuickConnectSettings::Ssh {
                        host: "host.example".into(),
                        port: 22,
                        username: "user".into(),
                    },
                    auth: cm_core::application::QuickConnectAuth::SshPassword(
                        cm_core::Secret::from_string("blocked-secret".into()),
                    ),
                },
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            })
            .unwrap();
        assert_eq!(fixture.transport.sent_text.borrow().len(), sent_before);
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::ResourceLimit),
                ..
            })
        ));
    }

    #[test]
    fn quick_connect_password_capability_gate_precedes_wire_serialization() {
        let fixture = test_application(idempotency_id(), idempotency_id());
        fixture
            .app
            .submit(AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect {
                    target: cm_core::application::QuickConnectSettings::Rdp {
                        host: "rdp.example".into(),
                        port: 3389,
                        username: "user".into(),
                        domain: None,
                        width: 1280,
                        height: 720,
                        color_depth: 32,
                    },
                    auth: cm_core::application::QuickConnectAuth::RdpPassword(
                        cm_core::Secret::from_string("never-send".into()),
                    ),
                },
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            })
            .unwrap();
        assert!(fixture.transport.sent_text.borrow().is_empty());
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::CapabilityUnavailable {
                    capability: cm_core::application::Capability::QuickConnectPassword
                }),
                ..
            })
        ));
    }

    #[test]
    fn quick_connect_rdp_mapping_keeps_domain_optional_and_password_out_of_json() {
        let marker = "rdp-password-marker";
        let transfer_id = idempotency_id();
        let mapped = wire_command(
            AppCommand::OpenSession {
                target: cm_core::SessionTarget::QuickConnect {
                    target: cm_core::application::QuickConnectSettings::Rdp {
                        host: "rdp.example".into(),
                        port: 3390,
                        username: "admin".into(),
                        domain: Some("CORP".into()),
                        width: 1600,
                        height: 900,
                        color_depth: 32,
                    },
                    auth: cm_core::application::QuickConnectAuth::RdpPassword(
                        cm_core::Secret::from_string(marker.into()),
                    ),
                },
                size: cm_core::TerminalSize { cols: 80, rows: 24 },
            },
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            Some(transfer_id.clone()),
            &[],
        )
        .unwrap();
        let json = serde_json::to_vec(&mapped.command).unwrap();
        assert!(
            !json
                .windows(marker.len())
                .any(|window| window == marker.as_bytes())
        );
        assert!(matches!(
            mapped.command,
            CommandDto::OpenSession {
                target: cm_web_protocol::SessionTargetDto::QuickConnect {
                    target: cm_web_protocol::QuickConnectTargetDto::Rdp {
                        domain: RequiredNullable(Some(ref domain)),
                        width: 1600,
                        height: 900,
                        color_depth: 32,
                        ..
                    },
                    auth: cm_web_protocol::QuickConnectAuthDto::RdpPassword { transfer_id: ref id },
                },
                ..
            } if domain == "CORP" && id == &transfer_id
        ));
        assert_eq!(mapped.secret_upload.unwrap().expose(), marker.as_bytes());
    }

    #[test]
    fn wrong_ready_rejection_expiry_and_authority_change_never_send_secret() {
        let epoch = idempotency_id();
        let fixture = test_application(idempotency_id(), epoch.clone());
        let command = start_password_replace(&fixture, "do-not-send");
        let transfer_id = fixture
            .app
            .shared
            .borrow()
            .secret_uploads
            .get(&command.request_id)
            .unwrap()
            .transfer_id
            .clone();
        let wrong: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"").unwrap();
        assert!(
            fixture
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: epoch.clone(),
                    lease_generation: DecimalU64(3),
                    notification: NotificationDto::SecretUploadReady {
                        request_id: command.request_id.clone(),
                        transfer_id: wrong,
                        kind: TransferKindDto::SecretPassword,
                    },
                })
                .is_err()
        );
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
        assert!(fixture.transport.sent_binary.borrow().is_empty());

        let rejected = test_application(idempotency_id(), epoch.clone());
        let failed = start_password_replace(&rejected, "rejected-secret");
        rejected
            .app
            .receive_reply(ReplyEnvelope {
                request_id: failed.request_id,
                gateway_epoch: failed.gateway_epoch,
                lease_generation: failed.lease_generation,
                result: RequiredNullable(None),
                error: RequiredNullable(Some(ErrorDto {
                    code: cm_web_protocol::WireErrorCode::SecretStoreUnavailable,
                    message: "unavailable".into(),
                    retry: cm_web_protocol::RetryHint::Never,
                    details: RequiredNullable(None),
                })),
            })
            .unwrap();
        assert!(rejected.app.shared.borrow().secret_uploads.is_empty());
        assert!(rejected.transport.sent_binary.borrow().is_empty());

        let expired = test_application(idempotency_id(), epoch.clone());
        let _ = start_password_replace(&expired, "expired-secret");
        expired
            .app
            .expire_secret_uploads(cm_web_protocol::PERMIT_TTL_MS);
        assert!(expired.app.shared.borrow().secret_uploads.is_empty());
        assert!(expired.app.shared.borrow().by_wire_id.is_empty());
        assert!(expired.app.shared.borrow().by_idempotency.is_empty());
        assert!(expired.transport.sent_binary.borrow().is_empty());
        assert!(matches!(
            expired.app.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::TransportUncertain { .. }),
                ..
            })
        ));
        assert!(expired.app.try_recv().is_none());

        let changed = test_application(idempotency_id(), epoch.clone());
        let changed_command = start_password_replace(&changed, "authority-secret");
        changed
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch.clone(),
                lease_generation: DecimalU64(4),
                notification: NotificationDto::ControlChanged {
                    control: cm_web_protocol::ControlStateDto::Available,
                },
            })
            .unwrap();
        assert!(changed.app.shared.borrow().secret_uploads.is_empty());
        assert!(changed.app.shared.borrow().by_wire_id.is_empty());
        assert!(changed.app.shared.borrow().by_idempotency.is_empty());
        assert!(matches!(
            changed.app.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::TransportUncertain { .. }),
                ..
            })
        ));
        assert!(
            changed
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: changed_command.gateway_epoch,
                    lease_generation: DecimalU64(4),
                    notification: NotificationDto::SecretUploadReady {
                        request_id: changed_command.request_id,
                        transfer_id,
                        kind: TransferKindDto::SecretPassword,
                    },
                })
                .is_err()
        );
        assert!(changed.transport.sent_binary.borrow().is_empty());
        assert!(matches!(
            changed.app.try_recv(),
            Some(AppEvent::Notification(AppNotification::ControlChanged {
                control: cm_core::application::ApplicationControl::Available,
            }))
        ));
        assert!(changed.app.try_recv().is_none());
    }

    #[test]
    fn secret_store_capability_gate_precedes_json_and_transfer_creation() {
        let fixture = test_application(idempotency_id(), idempotency_id());
        fixture.app.shared.borrow_mut().control =
            cm_core::application::ApplicationControl::ControlledByThisApplication;
        fixture
            .app
            .submit(password_replace_command("gated-secret"))
            .unwrap();
        assert!(fixture.transport.sent_text.borrow().is_empty());
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        assert!(fixture.app.shared.borrow().secret_uploads.is_empty());
        assert!(matches!(
            fixture.app.try_recv(),
            Some(AppEvent::Completed {
                result: Err(AppError::CapabilityUnavailable {
                    capability: cm_core::application::Capability::SecretStore,
                }),
                ..
            })
        ));
    }

    #[test]
    fn password_keep_and_unused_ssh_intents_remain_metadata_only() {
        let (intent, owner) = super::credential_secret_to_wire(
            cm_core::CredentialKind::Password,
            cm_core::CredentialSecretIntent {
                password: cm_core::SecretChange::Keep,
                ssh_key: cm_core::SecretChange::Clear,
                ssh_passphrase: cm_core::SecretChange::Clear,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            intent,
            CredentialSecretIntentDto {
                password: SecretChangeDto::Keep {},
                ssh_key: SecretChangeDto::Clear {},
                ssh_passphrase: SecretChangeDto::Clear {},
            }
        );
        assert!(owner.is_none());
    }

    #[test]
    fn queued_rdp_frame_credit_survives_retirement_until_exact_arc_callback() {
        let fixture = test_rdp_application(idempotency_id(), idempotency_id());
        let transfer_id: CanonicalUuid =
            serde_json::from_str("\"00000000-0000-4000-8000-000000000012\"").unwrap();
        fixture.app.shared.borrow_mut().rdp_surfaces.insert(
            transfer_id.clone(),
            super::PendingRdpSurface {
                local_session_id: cm_core::SessionId(7),
                wire_session_id: idempotency_id(),
                generation: 4,
                frame_epoch: 1,
                frame_sequence: 1,
                base_sequence: None,
                created_ms: 0,
                frame: None,
                raw_reservation: None,
                raw_credit: None,
                frame_credit: None,
            },
        );
        fixture.app.reserve_rdp_payload(&transfer_id, 16).unwrap();
        let frame = Arc::new(FrameUpdate {
            width: 2,
            height: 2,
            rgba: vec![42; 16],
        });
        fixture
            .app
            .complete_rdp_surface(
                &transfer_id,
                frame,
                16,
                fixture.app.reserve_rdp_decode(2, 2).unwrap(),
            )
            .unwrap();
        assert_eq!(fixture.app.rdp_dimensions(&idempotency_id(), 4), None);
        let queued = fixture.app.try_recv().expect("C1 frame queued");
        let queued_frame = match queued {
            AppEvent::Notification(AppNotification::RdpFrame { frame, .. }) => frame,
            other => panic!("unexpected queued event: {other:?}"),
        };
        let before_retire = fixture.budget.used_bytes();

        fixture.app.close_rdp_transfers();
        let after_retire = fixture.budget.used_bytes();
        assert!(after_retire > 0, "queued frame credit must remain owned");
        assert_eq!(
            fixture.app.rdp_dimensions(&idempotency_id(), 4),
            None,
            "unpresented frames do not replace the acknowledged dimension baseline"
        );

        fixture.app.retire_presented_rdp_surface(
            cm_core::SessionId(7),
            4,
            Arc::new(FrameUpdate {
                width: 2,
                height: 2,
                rgba: vec![0; 16],
            }),
        );
        assert_eq!(fixture.budget.used_bytes(), after_retire);
        fixture
            .app
            .retire_presented_rdp_surface(cm_core::SessionId(8), 4, queued_frame.clone());
        fixture
            .app
            .retire_presented_rdp_surface(cm_core::SessionId(7), 5, queued_frame.clone());
        assert_eq!(
            fixture.budget.used_bytes(),
            after_retire,
            "wrong session identity cannot release the candidate credit"
        );
        fixture
            .app
            .retire_presented_rdp_surface(cm_core::SessionId(7), 4, queued_frame);
        assert!(fixture.budget.used_bytes() < after_retire);
        assert_eq!(fixture.budget.used_bytes(), 0);
        assert_eq!(fixture.app.rdp_dimensions(&idempotency_id(), 4), None);
        assert!(before_retire >= after_retire);
    }

    #[test]
    fn rdp_keyframe_and_delta_ack_only_after_exact_frame_presentation() {
        let session = idempotency_id();
        let epoch = idempotency_id();
        let fixture = test_rdp_application(session.clone(), epoch.clone());
        let mut previous = None;
        for (index, (sequence, base_sequence, pixels)) in
            [(1, None, vec![11; 16]), (2, Some(1), vec![22; 16])]
                .into_iter()
                .enumerate()
        {
            let transfer_id: CanonicalUuid = serde_json::from_str(&format!(
                "\"00000000-0000-4000-8000-0000000000{}\"",
                20 + index
            ))
            .unwrap();
            fixture
                .app
                .receive_notification(NotificationEnvelope {
                    gateway_epoch: epoch.clone(),
                    lease_generation: DecimalU64(3),
                    notification: NotificationDto::RdpFrame {
                        session_id: session.clone(),
                        session_generation: DecimalU64(4),
                        frame_epoch: DecimalU64(1),
                        frame_sequence: DecimalU64(sequence),
                        base_sequence: RequiredNullable(base_sequence.map(DecimalU64)),
                        transfer_id: transfer_id.clone(),
                    },
                })
                .unwrap();
            let png = rdp_png(2, 2, &pixels);
            let payload = cm_web_protocol::encode_rdp_frame(
                cm_web_protocol::RdpFrameHeader {
                    stream_epoch: 1,
                    frame_sequence: sequence,
                    base_sequence,
                    width: 2,
                    height: 2,
                },
                &[cm_web_protocol::RdpPngTile {
                    x: 0,
                    y: 0,
                    width: 2,
                    height: 2,
                    png: &png,
                }],
            )
            .unwrap();
            fixture
                .app
                .reserve_rdp_payload(&transfer_id, payload.len())
                .unwrap();
            let header = BinaryRecordHeader {
                kind: TransferKindDto::RdpFrame,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: index as u32,
                gateway_epoch: epoch.clone(),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: payload.len() as u32,
            };
            let mut record =
                encode_binary_record_header(&header, &payload, TransferDirection::GatewayToBrowser)
                    .unwrap()
                    .to_vec();
            record.extend_from_slice(&payload);
            assert_eq!(
                fixture.transfers.borrow_mut().receive_binary(
                    fixture.socket,
                    TransferDirection::GatewayToBrowser,
                    &mut record,
                    1,
                ),
                Ok(TransferProgress::AckRequired)
            );
            let (binding, announcement) = fixture.app.rdp_surface_binding(&transfer_id).unwrap();
            let baseline = fixture.app.rdp_baseline(&session);
            let expected_dimensions = fixture.app.rdp_dimensions(&session, 4);
            let parsed_header = fixture
                .transfers
                .borrow()
                .inspect_rdp_surface(
                    fixture.socket,
                    &transfer_id,
                    &epoch,
                    3,
                    &binding,
                    2,
                    |bytes, _| cm_web_protocol::parse_rdp_frame(bytes).unwrap().header(),
                )
                .unwrap();
            validate_rdp_frame_header(
                parsed_header,
                &announcement,
                baseline.clone(),
                expected_dimensions,
            )
            .unwrap();
            let reservation = fixture
                .app
                .reserve_rdp_decode(parsed_header.width, parsed_header.height)
                .unwrap();
            let (frame, raw_capacity) = fixture
                .transfers
                .borrow()
                .inspect_rdp_surface(
                    fixture.socket,
                    &transfer_id,
                    &epoch,
                    3,
                    &binding,
                    2,
                    |bytes, capacity| {
                        (
                            decode_rdp_frame(bytes, &announcement, baseline, expected_dimensions)
                                .unwrap(),
                            capacity,
                        )
                    },
                )
                .unwrap();
            let frame = Arc::new(frame);
            fixture
                .app
                .complete_rdp_surface(&transfer_id, frame.clone(), raw_capacity, reservation)
                .unwrap();
            let queued = fixture.app.try_recv().expect("C1 RDP frame queued");
            assert!(matches!(
                queued,
                AppEvent::Notification(AppNotification::RdpFrame { .. })
            ));
            RdpPresentationObserver::presented(
                fixture.app.as_ref(),
                cm_core::SessionId(7),
                4,
                &Arc::new(FrameUpdate {
                    width: 2,
                    height: 2,
                    rgba: pixels.clone(),
                }),
            );
            assert!(fixture.transport.sent_binary.borrow().len() == index);
            RdpPresentationObserver::presented(
                fixture.app.as_ref(),
                cm_core::SessionId(7),
                4,
                &frame,
            );
            assert_eq!(fixture.transport.sent_binary.borrow().len(), index + 1);
            assert!(
                fixture.budget.used_bytes() > 0,
                "presented baseline remains charged"
            );
            assert_eq!(
                parse_binary_record(
                    fixture.transport.sent_binary.borrow().last().unwrap(),
                    TransferDirection::BrowserToGateway,
                )
                .unwrap()
                .header
                .record_type,
                BinaryRecordType::Ack
            );
            if let Some(old) = previous.replace(frame.clone()) {
                RdpPresentationObserver::retired(
                    fixture.app.as_ref(),
                    cm_core::SessionId(7),
                    4,
                    old,
                );
            }
            assert_eq!(
                fixture
                    .app
                    .rdp_baseline(&session)
                    .map(|(epoch, seq, _)| (epoch, seq)),
                Some((1, sequence))
            );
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

    #[test]
    fn remote_clipboard_offer_ack_handoff_preserves_exact_session_correlation() {
        let wire_session = idempotency_id();
        let epoch = idempotency_id();
        let transfer_id = idempotency_id();
        let fixture = test_rdp_application(wire_session.clone(), epoch.clone());
        {
            let mut shared = fixture.app.shared.borrow_mut();
            shared.text_clipboard_available = true;
            shared.clipboard_max_bytes = MAX_CLIPBOARD_TEXT_BYTES;
            shared.control = cm_core::application::ApplicationControl::ControlledByThisApplication;
            shared
                .rdp_resize_states
                .insert(cm_core::SessionId(7), RdpResizeState::new(4, true, true));
        }
        fixture
            .app
            .receive_notification(NotificationEnvelope {
                gateway_epoch: epoch.clone(),
                lease_generation: DecimalU64(3),
                notification: NotificationDto::RemoteClipboardOfferedText {
                    session_id: wire_session.clone(),
                    session_generation: DecimalU64(4),
                    revision: DecimalU64(1),
                    transfer_id: transfer_id.clone(),
                },
            })
            .unwrap();
        let payload = b"REMOTE_CLIPBOARD_FIXTURE";
        fixture
            .app
            .reserve_clipboard_payload(&transfer_id, payload.len())
            .unwrap();
        let header = cm_web_protocol::BinaryRecordHeader {
            kind: TransferKindDto::ClipboardText,
            record_type: BinaryRecordType::Data { final_chunk: true },
            record_seq: 0,
            gateway_epoch: epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 1,
            total_bytes: payload.len() as u32,
        };
        let mut record = cm_web_protocol::encode_binary_record_header(
            &header,
            payload,
            TransferDirection::GatewayToBrowser,
        )
        .unwrap()
        .to_vec();
        record.extend_from_slice(payload);
        assert_eq!(
            fixture.transfers.borrow_mut().receive_binary(
                fixture.socket,
                TransferDirection::GatewayToBrowser,
                &mut record,
                1,
            ),
            Ok(cm_web_protocol::TransferProgress::AckRequired)
        );
        let session = fixture.app.clipboard_offer_binding(&transfer_id).unwrap();
        fixture
            .transfers
            .borrow()
            .inspect_clipboard_offer(
                fixture.socket,
                &transfer_id,
                &epoch,
                3,
                &session,
                2,
                |bytes, _capacity| {
                    fixture
                        .app
                        .complete_clipboard_offer(&transfer_id, bytes)
                        .map_err(|_| cm_web_protocol::TransferError::ProtocolViolation)
                },
            )
            .unwrap();

        let mut registry = fixture.transfers.borrow_mut();
        let ack = registry
            .prepare_ack(fixture.socket, transfer_id.clone(), 3)
            .unwrap();
        let ack_bytes = registry.outbound_record_bytes(&ack).to_vec();
        fixture
            .transport
            .sent_binary
            .borrow_mut()
            .push(ack_bytes.clone());
        registry.outbound_record_sent(ack, 3).unwrap();
        assert_eq!(
            parse_binary_record(&ack_bytes, TransferDirection::BrowserToGateway)
                .unwrap()
                .header
                .record_type,
            BinaryRecordType::Ack
        );
        let completed = registry
            .acknowledge_received(fixture.socket, transfer_id.clone(), 3)
            .unwrap();
        let validated = super::validate_remote_clipboard_offer_handoff(
            &registry,
            completed,
            &transfer_id,
            &session,
        )
        .unwrap();
        assert_eq!(validated.transfer_id(), &transfer_id);
        assert_eq!(validated.kind(), TransferKindDto::ClipboardText);
        assert_eq!(validated.consumer(), TransferConsumer::RemoteClipboardOffer);
        assert_eq!(validated.request_id(), None);
        assert_eq!(validated.as_bytes(), payload);
        drop(validated);
        assert_eq!(registry.usage().pending_handoffs, 0);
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

    fn presentable_terminal_transfer() -> (
        TestApplication,
        CanonicalUuid,
        CanonicalUuid,
        Arc<cm_core::GridSnapshot>,
        usize,
        usize,
        cm_core::GridSnapshot,
    ) {
        let session = idempotency_id();
        let epoch = idempotency_id();
        let transfer = idempotency_id();
        let fixture = test_application(session.clone(), epoch.clone());
        fixture
            .app
            .receive_notification(terminal_surface_envelope(
                session.clone(),
                epoch.clone(),
                transfer.clone(),
                1,
                4,
            ))
            .unwrap();
        let source = cm_core::GridSnapshot {
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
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
        receive_terminal_bytes(&fixture, &epoch, &transfer, &payload, 0);
        let binding = fixture.app.terminal_surface_binding(&transfer).unwrap();
        let decode_reservation = fixture.app.reserve_terminal_decode().unwrap();
        let (snapshot, raw_capacity, decoded_capacity) = fixture
            .transfers
            .borrow()
            .inspect_terminal_surface(
                fixture.socket,
                &transfer,
                &epoch,
                3,
                &binding,
                2,
                |bytes, raw_capacity| {
                    let (snapshot, decoded_capacity) =
                        crate::terminal_mapping::decode_grid_snapshot(bytes).unwrap();
                    (snapshot, raw_capacity, decoded_capacity)
                },
            )
            .unwrap();
        let mut decode_reservation = decode_reservation;
        decode_reservation
            .reconcile(decoded_capacity + PRESENTED_TERMINAL_OWNER_BYTES)
            .unwrap();
        let decoded_credit = decode_reservation.commit();
        let snapshot = Arc::new(snapshot);
        fixture
            .app
            .complete_terminal_surface(&transfer, snapshot.clone(), raw_capacity, decoded_credit)
            .unwrap();
        (
            fixture,
            session,
            transfer,
            snapshot,
            raw_capacity,
            decoded_capacity,
            source,
        )
    }

    #[test]
    fn terminal_presentation_ack_failure_reports_authority_stage_and_closes_without_ack() {
        let (fixture, _, _, snapshot, ..) = presentable_terminal_transfer();
        fixture
            .app
            .shared
            .borrow_mut()
            .session_ids
            .values_mut()
            .next()
            .unwrap()
            .1 += 1;
        let failure = fixture
            .app
            .acknowledge_presented_terminal_surface(cm_core::SessionId(7), 4, &snapshot)
            .unwrap_err();
        assert_eq!(failure.stage, TerminalPresentationAckStage::AuthorityCheck);
        assert_eq!(
            failure.adapter_error,
            Some(WireAdapterError::StaleConnection)
        );
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &snapshot,
        );
        assert_eq!(fixture.transport.close_calls.get(), 1);
        assert!(fixture.transport.sent_binary.borrow().is_empty());
    }

    #[test]
    fn terminal_presentation_ack_failure_reports_send_stage_and_closes_without_ack() {
        let (fixture, _, _, snapshot, ..) = presentable_terminal_transfer();
        fixture.transport.fail_binary.set(true);
        let failure = fixture
            .app
            .acknowledge_presented_terminal_surface(cm_core::SessionId(7), 4, &snapshot)
            .unwrap_err();
        assert_eq!(failure.stage, TerminalPresentationAckStage::SendAck);
        assert_eq!(
            failure.adapter_error,
            Some(WireAdapterError::InvalidTransfer)
        );
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &snapshot,
        );
        assert_eq!(fixture.transport.close_calls.get(), 1);
        assert!(fixture.transport.sent_binary.borrow().is_empty());
    }

    #[test]
    fn terminal_snapshot_holds_raw_and_decoded_credits_until_presented_ack() {
        let (fixture, session, _, snapshot, raw_capacity, decoded_capacity, source) =
            presentable_terminal_transfer();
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
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &nonidentical,
        );
        assert!(fixture.transport.sent_binary.borrow().is_empty());
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &snapshot,
        );
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &snapshot,
        );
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
        TerminalPresentationObserver::retired(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            snapshot,
        );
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
        let workspace_payload = br#"{"workspace":{"revision":"0","connections":[],"groups":[],"credentials":[],"credential_folders":[],"recovery_required":[]}}"#;
        let missing_recovery_field = br#"{"workspace":{"revision":"0","connections":[],"groups":[],"credentials":[],"credential_folders":[]}}"#;
        assert!(
            serde_json::from_slice::<WorkspaceSnapshotPayload>(missing_recovery_field).is_err()
        );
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
            owner_content_revision: cm_core::TerminalContentRevision::new(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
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
        TerminalPresentationObserver::presented(
            fixture.app.as_ref(),
            cm_core::SessionId(7),
            4,
            &snapshot,
        );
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
            clipboard_paste_authority: None,
            outcome_for: None,
            session_id: Some(wire_session),
            session_generation: Some(4),
            challenge_id: None,
            keyboard_interactive_answer: false,
            challenge_retired: false,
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

#[cfg(test)]
mod generated_rdp_properties;
