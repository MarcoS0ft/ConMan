//! Fixed-header WIRE2 framing plus a process-wide, single-owner transfer
//! registry. Call [`TransferRegistry::expire_socket`] from each socket owner's
//! timer and forward returned timeouts to their originating requests. Install the
//! binary-message limit in the WebSocket transport before it buffers input.

use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::CanonicalUuid;

pub const BINARY_RECORD_HEADER_BYTES: usize = 60;
pub const MAX_BINARY_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_BINARY_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_TRANSFER_CHUNKS: u32 = 64;
pub const MAX_TERMINAL_SNAPSHOT_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_TERMINAL_SNAPSHOT_CHUNKS: u32 = 256;
pub const MAX_RDP_FRAME_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_RDP_FRAME_CHUNKS: u32 = 256;
const BINARY_MAGIC: [u8; 4] = *b"CMW2";
const FLAG_DATA_NON_FINAL: u8 = 0x00;
const FLAG_DATA_FINAL: u8 = 0x01;
const FLAG_CANCEL: u8 = 0x02;
const FLAG_ACK: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKindDto {
    Import,
    Export,
    ClipboardText,
    SecretPassword,
    SecretSshKey,
    SecretSshPassphrase,
    WorkspaceSnapshot,
    TerminalSnapshot,
    RdpFrame,
}

impl TransferKindDto {
    pub const fn max_total_bytes(self) -> usize {
        match self {
            Self::Import | Self::Export | Self::WorkspaceSnapshot => 16 * 1024 * 1024,
            Self::TerminalSnapshot => crate::MAX_TERMINAL_SNAPSHOT_BYTES,
            Self::RdpFrame => crate::MAX_RDP_FRAME_BYTES,
            Self::ClipboardText => 1024 * 1024,
            Self::SecretPassword | Self::SecretSshKey | Self::SecretSshPassphrase => 64 * 1024,
        }
    }

    const fn wire_value(self) -> u8 {
        match self {
            Self::Import => 0x01,
            Self::Export => 0x02,
            Self::ClipboardText => 0x03,
            Self::SecretPassword => 0x04,
            Self::SecretSshKey => 0x05,
            Self::SecretSshPassphrase => 0x06,
            Self::WorkspaceSnapshot => 0x07,
            Self::TerminalSnapshot => 0x08,
            Self::RdpFrame => 0x09,
        }
    }

    fn from_wire_value(value: u8) -> Result<Self, BinaryRecordError> {
        match value {
            0x01 => Ok(Self::Import),
            0x02 => Ok(Self::Export),
            0x03 => Ok(Self::ClipboardText),
            0x04 => Ok(Self::SecretPassword),
            0x05 => Ok(Self::SecretSshKey),
            0x06 => Ok(Self::SecretSshPassphrase),
            0x07 => Ok(Self::WorkspaceSnapshot),
            0x08 => Ok(Self::TerminalSnapshot),
            0x09 => Ok(Self::RdpFrame),
            _ => Err(BinaryRecordError::UnknownKind),
        }
    }

    pub const fn max_chunk_bytes(self) -> usize {
        match self {
            Self::TerminalSnapshot => MAX_TERMINAL_SNAPSHOT_CHUNK_BYTES,
            Self::RdpFrame => MAX_RDP_FRAME_CHUNK_BYTES,
            _ => MAX_BINARY_PAYLOAD_BYTES,
        }
    }

    pub const fn max_chunks(self) -> u32 {
        match self {
            Self::TerminalSnapshot => MAX_TERMINAL_SNAPSHOT_CHUNKS,
            Self::RdpFrame => MAX_RDP_FRAME_CHUNKS,
            _ => MAX_TRANSFER_CHUNKS,
        }
    }

    const fn allows_empty(self) -> bool {
        matches!(
            self,
            Self::Import | Self::ClipboardText | Self::SecretPassword | Self::SecretSshPassphrase
        )
    }

    const fn allows_upload(self) -> bool {
        matches!(
            self,
            Self::Import | Self::SecretPassword | Self::SecretSshKey | Self::SecretSshPassphrase
        )
    }

    const fn allows_download(self) -> bool {
        matches!(
            self,
            Self::Export | Self::WorkspaceSnapshot | Self::TerminalSnapshot | Self::RdpFrame
        )
    }

    const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::SecretPassword | Self::SecretSshKey | Self::SecretSshPassphrase
        )
    }

    /// Transfer kinds whose DATA may carry confidential user content and
    /// therefore must be zeroized at transport-buffer boundaries.
    pub const fn contains_sensitive_payload(self) -> bool {
        matches!(
            self,
            Self::Import | Self::SecretPassword | Self::SecretSshKey | Self::SecretSshPassphrase
        )
    }
}

/// Direction of DATA bytes relative to the gateway. ACK and CANCEL direction is
/// checked by the stateful permit owner because it depends on the named transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    BrowserToGateway,
    GatewayToBrowser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryRecordType {
    Data { final_chunk: bool },
    Cancel,
    Ack,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryRecordHeader {
    pub kind: TransferKindDto,
    pub record_type: BinaryRecordType,
    pub record_seq: u32,
    pub gateway_epoch: CanonicalUuid,
    pub transfer_id: CanonicalUuid,
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub total_bytes: u32,
}

/// One validated CMW2 record. Payload bytes borrow from the input message and
/// are intentionally omitted from diagnostic formatting.
pub struct BinaryRecord<'a> {
    pub header: BinaryRecordHeader,
    payload: &'a [u8],
}

impl<'a> BinaryRecord<'a> {
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

impl fmt::Debug for BinaryRecord<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BinaryRecord")
            .field("header", &self.header)
            .field(
                "payload",
                &format_args!("<redacted: {} bytes>", self.payload.len()),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryRecordError {
    TooShort,
    MessageTooLarge,
    InvalidMagic,
    UnknownKind,
    InvalidFlags,
    InvalidHeaderLength,
    PayloadLengthMismatch,
    InvalidChunkCount,
    InvalidChunkIndex,
    InvalidTotalBytes,
    InvalidPayloadLength,
    InvalidDirection,
    InvalidControlRecord,
}

/// Parses and structurally validates one complete CMW2 binary message.
/// Connection sequence, authentication, transfer permit, and authority checks
/// are deliberately left to the stateful caller.
pub fn parse_binary_record(
    message: &[u8],
    direction: TransferDirection,
) -> Result<BinaryRecord<'_>, BinaryRecordError> {
    if message.len() < BINARY_RECORD_HEADER_BYTES {
        return Err(BinaryRecordError::TooShort);
    }
    if message.len() > MAX_BINARY_MESSAGE_BYTES {
        return Err(BinaryRecordError::MessageTooLarge);
    }

    let header = &message[..BINARY_RECORD_HEADER_BYTES];
    if header[..4] != BINARY_MAGIC {
        return Err(BinaryRecordError::InvalidMagic);
    }
    let kind = TransferKindDto::from_wire_value(header[4])?;
    let record_type = match header[5] {
        FLAG_DATA_NON_FINAL => BinaryRecordType::Data { final_chunk: false },
        FLAG_DATA_FINAL => BinaryRecordType::Data { final_chunk: true },
        FLAG_CANCEL => BinaryRecordType::Cancel,
        FLAG_ACK => BinaryRecordType::Ack,
        _ => return Err(BinaryRecordError::InvalidFlags),
    };
    if read_u16(header, 6) != BINARY_RECORD_HEADER_BYTES as u16 {
        return Err(BinaryRecordError::InvalidHeaderLength);
    }

    let payload_len = read_u32(header, 8) as usize;
    if payload_len > kind.max_chunk_bytes() {
        return Err(BinaryRecordError::InvalidPayloadLength);
    }
    let expected_message_len = BINARY_RECORD_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(BinaryRecordError::PayloadLengthMismatch)?;
    if expected_message_len != message.len() {
        return Err(BinaryRecordError::PayloadLengthMismatch);
    }

    let parsed = BinaryRecordHeader {
        kind,
        record_type,
        record_seq: read_u32(header, 12),
        gateway_epoch: CanonicalUuid(Uuid::from_bytes(header[16..32].try_into().unwrap())),
        transfer_id: CanonicalUuid(Uuid::from_bytes(header[32..48].try_into().unwrap())),
        chunk_index: read_u32(header, 48),
        chunk_count: read_u32(header, 52),
        total_bytes: read_u32(header, 56),
    };
    let payload = &message[BINARY_RECORD_HEADER_BYTES..];
    validate_record(&parsed, payload.len(), direction)?;

    Ok(BinaryRecord {
        header: parsed,
        payload,
    })
}

/// Encodes the fixed 60-byte header for a record. The caller appends `payload`
/// to the returned header without introducing an intermediate owned buffer.
pub fn encode_binary_record_header(
    header: &BinaryRecordHeader,
    payload: &[u8],
    direction: TransferDirection,
) -> Result<[u8; BINARY_RECORD_HEADER_BYTES], BinaryRecordError> {
    validate_record(header, payload.len(), direction)?;
    let mut encoded = [0_u8; BINARY_RECORD_HEADER_BYTES];
    encoded[..4].copy_from_slice(&BINARY_MAGIC);
    encoded[4] = header.kind.wire_value();
    encoded[5] = match header.record_type {
        BinaryRecordType::Data { final_chunk: false } => FLAG_DATA_NON_FINAL,
        BinaryRecordType::Data { final_chunk: true } => FLAG_DATA_FINAL,
        BinaryRecordType::Cancel => FLAG_CANCEL,
        BinaryRecordType::Ack => FLAG_ACK,
    };
    write_u16(&mut encoded, 6, BINARY_RECORD_HEADER_BYTES as u16);
    write_u32(&mut encoded, 8, payload.len() as u32);
    write_u32(&mut encoded, 12, header.record_seq);
    encoded[16..32].copy_from_slice(header.gateway_epoch.0.as_bytes());
    encoded[32..48].copy_from_slice(header.transfer_id.0.as_bytes());
    write_u32(&mut encoded, 48, header.chunk_index);
    write_u32(&mut encoded, 52, header.chunk_count);
    write_u32(&mut encoded, 56, header.total_bytes);
    Ok(encoded)
}

fn validate_record(
    header: &BinaryRecordHeader,
    payload_len: usize,
    direction: TransferDirection,
) -> Result<(), BinaryRecordError> {
    if payload_len > header.kind.max_chunk_bytes() {
        return Err(BinaryRecordError::InvalidPayloadLength);
    }
    match header.record_type {
        BinaryRecordType::Data { final_chunk } => {
            validate_direction(header.kind, direction)?;
            if header.chunk_count == 0 || header.chunk_count > header.kind.max_chunks() {
                return Err(BinaryRecordError::InvalidChunkCount);
            }
            if header.chunk_index >= header.chunk_count {
                return Err(BinaryRecordError::InvalidChunkIndex);
            }
            let total = header.total_bytes as usize;
            if total > header.kind.max_total_bytes() || (total == 0 && !header.kind.allows_empty())
            {
                return Err(BinaryRecordError::InvalidTotalBytes);
            }
            let max_chunk_bytes = header.kind.max_chunk_bytes();
            let expected_count = total.div_ceil(max_chunk_bytes).max(1);
            if expected_count != header.chunk_count as usize {
                return Err(BinaryRecordError::InvalidChunkCount);
            }
            let should_be_final = header.chunk_index + 1 == header.chunk_count;
            if final_chunk != should_be_final {
                return Err(BinaryRecordError::InvalidFlags);
            }
            let expected_len = if should_be_final {
                total - max_chunk_bytes * (header.chunk_count as usize - 1)
            } else {
                max_chunk_bytes
            };
            if expected_len != payload_len {
                return Err(BinaryRecordError::InvalidPayloadLength);
            }
        }
        BinaryRecordType::Cancel | BinaryRecordType::Ack => {
            if payload_len != 0
                || header.chunk_index != 0
                || header.chunk_count != 0
                || header.total_bytes != 0
            {
                return Err(BinaryRecordError::InvalidControlRecord);
            }
        }
    }
    Ok(())
}

fn validate_direction(
    kind: TransferKindDto,
    direction: TransferDirection,
) -> Result<(), BinaryRecordError> {
    let valid = match direction {
        TransferDirection::BrowserToGateway => {
            kind.allows_upload() || kind == TransferKindDto::ClipboardText
        }
        TransferDirection::GatewayToBrowser => {
            kind.allows_download() || kind == TransferKindDto::ClipboardText
        }
    };
    if valid {
        Ok(())
    } else {
        Err(BinaryRecordError::InvalidDirection)
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// Stateful WIRE2 transfer admission and ownership. This is intentionally a
// single-owner actor API: callers serialize access through their connection
// task and supply monotonic milliseconds from the platform clock.
pub const MAX_AUTHENTICATED_CONNECTIONS: usize = 16;
pub const MAX_CONNECTION_PERMITS: usize = 32;
pub const MAX_PROCESS_PERMITS: usize = 512;
pub const MAX_PROCESS_TOMBSTONES: usize = 4096;
pub const MAX_ACTIVE_ASSEMBLERS_PER_DIRECTION: usize = 16;
pub const MAX_CONNECTION_RESERVED_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PROCESS_RESERVED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CONNECTION_FRAME_STAGING_BYTES: usize = 1024 * 1024;
pub const MAX_PROCESS_FRAME_STAGING_BYTES: usize =
    MAX_AUTHENTICATED_CONNECTIONS * MAX_BINARY_MESSAGE_BYTES;
pub const PERMIT_TTL_MS: u64 = 30_000;
pub const ASSEMBLY_IDLE_TTL_MS: u64 = 5_000;
pub const TOMBSTONE_TTL_MS: u64 = 600_000;

fn empty_slots<T>(len: usize) -> Box<[Option<T>]> {
    let mut slots = Vec::with_capacity(len);
    slots.resize_with(len, || None);
    slots.into_boxed_slice()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransferSocketId(u64);

/// Local role of a WIRE2 socket. Transfer directions remain relative to the
/// gateway; the endpoint role determines which direction may carry DATA out
/// of or into this registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferEndpoint {
    Gateway,
    Browser,
}

impl TransferEndpoint {
    const fn outbound_direction(self) -> TransferDirection {
        match self {
            Self::Gateway => TransferDirection::GatewayToBrowser,
            Self::Browser => TransferDirection::BrowserToGateway,
        }
    }

    const fn inbound_direction(self) -> TransferDirection {
        match self {
            Self::Gateway => TransferDirection::BrowserToGateway,
            Self::Browser => TransferDirection::GatewayToBrowser,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferSocketContext {
    pub endpoint: TransferEndpoint,
    pub gateway_epoch: CanonicalUuid,
    pub lease_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferConsumer {
    ImportPreview,
    Export,
    TerminalPaste,
    ClipboardPaste,
    RdpClipboardPublish,
    RemoteClipboardOffer,
    KeyboardInteractiveAnswer,
    SecretPassword,
    QuickConnectSshPassword,
    QuickConnectRdpPassword,
    SecretSshKey,
    SecretSshPassphrase,
    WorkspaceSnapshot,
    TerminalSurface,
    RdpSurface,
}

impl TransferConsumer {
    const fn accepts(self, kind: TransferKindDto) -> bool {
        matches!(
            (self, kind),
            (Self::ImportPreview, TransferKindDto::Import)
                | (Self::Export, TransferKindDto::Export)
                | (
                    Self::TerminalPaste
                        | Self::ClipboardPaste
                        | Self::RdpClipboardPublish
                        | Self::RemoteClipboardOffer,
                    TransferKindDto::ClipboardText
                )
                | (Self::SecretPassword, TransferKindDto::SecretPassword)
                | (
                    Self::KeyboardInteractiveAnswer,
                    TransferKindDto::SecretPassword
                )
                | (
                    Self::QuickConnectSshPassword,
                    TransferKindDto::SecretPassword
                )
                | (
                    Self::QuickConnectRdpPassword,
                    TransferKindDto::SecretPassword
                )
                | (Self::SecretSshKey, TransferKindDto::SecretSshKey)
                | (
                    Self::SecretSshPassphrase,
                    TransferKindDto::SecretSshPassphrase
                )
                | (Self::WorkspaceSnapshot, TransferKindDto::WorkspaceSnapshot)
                | (Self::TerminalSurface, TransferKindDto::TerminalSnapshot)
                | (Self::RdpSurface, TransferKindDto::RdpFrame)
        )
    }

    const fn requires_session(self) -> bool {
        matches!(
            self,
            Self::TerminalPaste
                | Self::ClipboardPaste
                | Self::RdpClipboardPublish
                | Self::RemoteClipboardOffer
                | Self::KeyboardInteractiveAnswer
                | Self::TerminalSurface
                | Self::RdpSurface
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferSessionBinding {
    pub session_id: CanonicalUuid,
    pub generation: u64,
}

/// Private immutable authority captured with a completed handoff. Only the
/// registry may compare socket/lease authority; session authority comes from
/// the caller's current session actor binding.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TransferHandoffContext {
    endpoint: TransferEndpoint,
    socket: TransferSocketId,
    gateway_epoch: CanonicalUuid,
    lease_generation: u64,
    direction: TransferDirection,
    session: Option<TransferSessionBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferPermit {
    pub transfer_id: CanonicalUuid,
    pub kind: TransferKindDto,
    /// Direction of DATA records, relative to the gateway.
    pub direction: TransferDirection,
    pub consumer: TransferConsumer,
    pub request_id: Option<CanonicalUuid>,
    pub lease_generation: u64,
    pub session: Option<TransferSessionBinding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferError {
    ConnectionLimit,
    UnknownConnection,
    PermitLimit,
    DuplicateTransferId,
    TombstoneLimit,
    InvalidPermit,
    ProtocolViolation,
    ResourceLimit,
    AllocationFailed,
    Expired,
    NotReady,
    OutboundBusy,
    AuthorityChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferProgress {
    AcceptedChunk {
        next_chunk: u32,
        chunk_count: u32,
    },
    AckRequired,
    Cancelled,
    /// A peer CANCEL arrived after this endpoint had already committed the
    /// ACK for that exact transfer. The record was consumed as a no-op; no
    /// application or transfer ownership state was changed.
    LateCancelIgnored,
    Acknowledged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredTransfer {
    pub transfer_id: CanonicalUuid,
    pub kind: TransferKindDto,
    pub consumer: TransferConsumer,
    pub request_id: Option<CanonicalUuid>,
}

pub struct ExpirationBatch {
    items: [Option<ExpiredTransfer>; MAX_PROCESS_PERMITS],
    len: usize,
}

impl ExpirationBatch {
    fn new() -> Self {
        Self {
            items: std::array::from_fn(|_| None),
            len: 0,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &ExpiredTransfer> {
        self.items[..self.len].iter().filter_map(Option::as_ref)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for ExpirationBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpirationBatch")
            .field("len", &self.len)
            .finish()
    }
}

/// Immutable single-owner payload. No Debug/Clone or raw Vec extraction is
/// provided; bytes are zeroized on drop. An optional opaque retention guard
/// moves with the allocation and is dropped with it on every terminal path.
pub struct TransferPayload {
    bytes: Zeroizing<Vec<u8>>,
    _retention: Option<Box<dyn Send + Sync + 'static>>,
}

impl TransferPayload {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            _retention: None,
        }
    }

    /// Own `bytes` without copying and retain an opaque accounting guard for
    /// exactly the same lifetime. The caller must reserve before allocating
    /// `bytes` and include this fixed owner metadata in its stream budget.
    /// The guard is never exposed, cloned, or copied by the protocol layer.
    pub fn new_with_retention(bytes: Vec<u8>, retention: Box<dyn Send + Sync + 'static>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            _retention: Some(retention),
        }
    }

    /// Takes a Core-owned zeroizing allocation and its opaque retention guard
    /// without copying bytes. This is the reverse half of
    /// [`TransferPayload::into_secret_parts`].
    pub fn from_secret_parts(
        bytes: Zeroizing<Vec<u8>>,
        retention: Option<Box<dyn Send + Sync + 'static>>,
    ) -> Self {
        Self {
            bytes,
            _retention: retention,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Moves the zeroizing allocation and its opaque owner into Core without
    /// copying the payload. The owner must be retained for the allocation's
    /// full lifetime.
    pub fn into_secret_parts(self) -> (Zeroizing<Vec<u8>>, Option<Box<dyn Send + Sync + 'static>>) {
        (self.bytes, self._retention)
    }

    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for TransferPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TransferPayload")
            .field(&format_args!("<redacted: {} bytes>", self.len()))
            .finish()
    }
}

/// Complete, immutable, single-owner payload. The registry reservation moves
/// with it and is released only when the consumer drops this owner.
pub struct CompletedTransfer {
    pub transfer_id: CanonicalUuid,
    pub kind: TransferKindDto,
    pub consumer: TransferConsumer,
    pub request_id: Option<CanonicalUuid>,
    context: TransferHandoffContext,
    bytes: TransferPayload,
    _reservation: TransferReservation,
    _handoff: HandoffLease,
    handoff_validity: Arc<AtomicBool>,
}

struct HandoffLease {
    global: Arc<AtomicUsize>,
    connection: Arc<AtomicUsize>,
}

impl Drop for HandoffLease {
    fn drop(&mut self) {
        self.global.fetch_sub(1, Ordering::Relaxed);
        self.connection.fetch_sub(1, Ordering::Relaxed);
    }
}

impl CompletedTransfer {
    /// Socket identity is exposed only to locate its current session actor.
    /// It is never sufficient authority for dispatch.
    pub const fn target_socket(&self) -> TransferSocketId {
        self.context.socket
    }

    /// Return the immutable binding only as a lookup key for the target
    /// session actor. Its generation is captured handoff data, not current
    /// authority; callers must fetch the actor's live binding independently
    /// and pass that value to [`TransferRegistry::validate_completed`].
    pub fn target_session_binding(&self) -> Option<&TransferSessionBinding> {
        self.context.session.as_ref()
    }
}

impl fmt::Debug for CompletedTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedTransfer")
            .field("transfer_id", &self.transfer_id)
            .field("kind", &self.kind)
            .field("consumer", &self.consumer)
            .field("request_id", &self.request_id)
            .field("context", &self.context)
            .field(
                "bytes",
                &format_args!("<redacted: {} bytes>", self.bytes.len()),
            )
            .finish()
    }
}

/// A completed payload whose authority scope has been checked at dispatch.
/// Secret and workspace bytes are accessible only through this validated type.
pub struct ValidatedCompletedTransfer {
    transfer: CompletedTransfer,
}

/// UTF-8 clipboard text moved out of WIRE2 without copying. The opaque owner
/// keeps the completed transfer reservation and socket handoff alive until the
/// caller has admitted the text into its next bounded owner.
pub struct ClipboardTextPayload {
    text: String,
    retention: ClipboardTextRetention,
}

/// UTF-8 terminal paste bytes moved out of WIRE2 without copying. The opaque
/// owner keeps the completed transfer reservation and socket handoff alive
/// until the caller has admitted the paste into Core.
pub struct TerminalPastePayload {
    bytes: Vec<u8>,
    retention: ClipboardTextRetention,
}

/// Transfer authority and allocation credit retained while clipboard text is
/// being admitted into the next bounded owner.
pub struct ClipboardTextRetention {
    handoff_validity: Arc<AtomicBool>,
    _guard: Box<dyn Send + Sync + 'static>,
}

/// Bounded import bytes moved out of an authenticated WIRE2 transfer without
/// copying. Keep the opaque retention value alive until the Core import
/// command accepts the bytes.
pub struct ImportPayload {
    bytes: Zeroizing<Vec<u8>>,
    retention: ImportPayloadRetention,
}

pub struct ImportPayloadRetention {
    handoff_validity: Arc<AtomicBool>,
    _guard: Box<dyn Send + Sync + 'static>,
}

impl ImportPayloadRetention {
    #[must_use]
    pub fn is_authority_valid(&self) -> bool {
        self.handoff_validity.load(Ordering::Acquire)
    }
}

impl fmt::Debug for ImportPayloadRetention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportPayloadRetention")
            .field("authority_valid", &self.is_authority_valid())
            .finish_non_exhaustive()
    }
}

impl ImportPayload {
    pub fn into_parts(self) -> (Zeroizing<Vec<u8>>, ImportPayloadRetention) {
        (self.bytes, self.retention)
    }
}

impl fmt::Debug for ImportPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportPayload")
            .field(
                "bytes",
                &format_args!("<redacted: {} bytes>", self.bytes.len()),
            )
            .field("retention", &self.retention)
            .finish()
    }
}

impl ClipboardTextRetention {
    /// Recheck transfer/socket authority immediately before Core admission.
    #[must_use]
    pub fn is_authority_valid(&self) -> bool {
        self.handoff_validity.load(Ordering::Acquire)
    }
}

impl fmt::Debug for ClipboardTextRetention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardTextRetention")
            .field("authority_valid", &self.is_authority_valid())
            .finish_non_exhaustive()
    }
}

impl ClipboardTextPayload {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Moves the exact text allocation and transfer owner to the caller.
    /// Keep the second tuple member alive until the next owner accepts `text`.
    pub fn into_parts(self) -> (String, ClipboardTextRetention) {
        (self.text, self.retention)
    }
}

impl TerminalPastePayload {
    /// Moves the exact UTF-8 byte allocation and transfer owner to the caller.
    /// Keep the second tuple member alive until Core accepts the paste.
    pub fn into_parts(self) -> (Vec<u8>, ClipboardTextRetention) {
        (self.bytes, self.retention)
    }
}

impl fmt::Debug for TerminalPastePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalPastePayload")
            .field(
                "bytes",
                &format_args!("<redacted: {} bytes>", self.bytes.len()),
            )
            .field("retention", &self.retention)
            .finish()
    }
}

impl fmt::Debug for ClipboardTextPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardTextPayload")
            .field(
                "text",
                &format_args!("<redacted: {} bytes>", self.text.len()),
            )
            .finish_non_exhaustive()
    }
}

impl ValidatedCompletedTransfer {
    pub fn transfer_id(&self) -> &CanonicalUuid {
        &self.transfer.transfer_id
    }

    pub fn kind(&self) -> TransferKindDto {
        self.transfer.kind
    }

    pub fn consumer(&self) -> TransferConsumer {
        self.transfer.consumer
    }

    pub fn request_id(&self) -> Option<&CanonicalUuid> {
        self.transfer.request_id.as_ref()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.transfer.bytes.as_bytes()
    }

    /// Consume a validated, request-bound secret upload and move its bytes,
    /// reservation, and socket handoff lease across the Core boundary.
    pub fn into_secret_payload(self) -> Result<TransferPayload, TransferError> {
        if self.transfer.context.direction != TransferDirection::BrowserToGateway
            || !matches!(
                (self.transfer.kind, self.transfer.consumer),
                (
                    TransferKindDto::SecretPassword,
                    TransferConsumer::SecretPassword
                        | TransferConsumer::QuickConnectSshPassword
                        | TransferConsumer::QuickConnectRdpPassword
                        | TransferConsumer::KeyboardInteractiveAnswer
                ) | (
                    TransferKindDto::SecretSshKey,
                    TransferConsumer::SecretSshKey
                ) | (
                    TransferKindDto::SecretSshPassphrase,
                    TransferConsumer::SecretSshPassphrase
                )
            )
            || self.transfer.request_id.is_none()
        {
            return Err(TransferError::InvalidPermit);
        }

        let CompletedTransfer {
            bytes,
            _reservation,
            _handoff,
            handoff_validity,
            ..
        } = self.transfer;
        if !handoff_validity.load(Ordering::Acquire) {
            return Err(TransferError::AuthorityChanged);
        }
        let TransferPayload { bytes, _retention } = bytes;
        let retention = Box::new(SecretHandoffRetention {
            _payload_retention: _retention,
            _reservation,
            _handoff,
        });
        Ok(TransferPayload {
            bytes,
            _retention: Some(retention),
        })
    }

    /// Consume an exact browser import upload and move its zeroizing byte
    /// allocation and transfer credit to the next bounded owner.
    pub fn into_import_payload(
        self,
        expected_request_id: &CanonicalUuid,
    ) -> Result<ImportPayload, TransferError> {
        if self.transfer.context.direction != TransferDirection::BrowserToGateway
            || self.transfer.kind != TransferKindDto::Import
            || self.transfer.consumer != TransferConsumer::ImportPreview
            || self.transfer.request_id.as_ref() != Some(expected_request_id)
        {
            return Err(TransferError::InvalidPermit);
        }
        if !self.transfer.handoff_validity.load(Ordering::Acquire) {
            return Err(TransferError::AuthorityChanged);
        }
        if self.transfer.bytes.len() > crate::MAX_IMPORT_BYTES {
            return Err(TransferError::ResourceLimit);
        }

        let CompletedTransfer {
            bytes,
            _reservation,
            _handoff,
            handoff_validity,
            ..
        } = self.transfer;
        let TransferPayload {
            bytes,
            _retention: payload_retention,
        } = bytes;
        Ok(ImportPayload {
            bytes,
            retention: ImportPayloadRetention {
                handoff_validity,
                _guard: Box::new(ImportHandoffRetention {
                    _payload_retention: payload_retention,
                    _reservation,
                    _handoff,
                }),
            },
        })
    }

    /// Consume a validated, request-bound browser clipboard upload and move
    /// its existing byte allocation into a UTF-8 `String` without copying.
    /// The returned retention owner must stay alive until the next bounded
    /// owner (normally Core ingress) accepts the string.
    pub fn into_clipboard_text(self) -> Result<ClipboardTextPayload, TransferError> {
        if self.transfer.context.direction != TransferDirection::BrowserToGateway
            || self.transfer.kind != TransferKindDto::ClipboardText
            || self.transfer.consumer != TransferConsumer::ClipboardPaste
            || self.transfer.request_id.is_none()
        {
            return Err(TransferError::InvalidPermit);
        }
        if !self.transfer.handoff_validity.load(Ordering::Acquire) {
            return Err(TransferError::AuthorityChanged);
        }
        let source = self.transfer.bytes.as_bytes();
        if source.len() > TransferKindDto::ClipboardText.max_total_bytes()
            || source.contains(&0)
            || std::str::from_utf8(source).is_err()
        {
            return Err(TransferError::ProtocolViolation);
        }

        let CompletedTransfer {
            bytes,
            _reservation,
            _handoff,
            handoff_validity,
            ..
        } = self.transfer;
        let TransferPayload {
            mut bytes,
            _retention: payload_retention,
        } = bytes;
        let text_bytes = std::mem::take(&mut *bytes);
        let text = String::from_utf8(text_bytes).map_err(|_| TransferError::ProtocolViolation)?;
        Ok(ClipboardTextPayload {
            text,
            retention: ClipboardTextRetention {
                handoff_validity,
                _guard: Box::new(ClipboardHandoffRetention {
                    _payload_retention: payload_retention,
                    _reservation,
                    _handoff,
                }),
            },
        })
    }

    /// Consume a validated terminal-paste upload and move its UTF-8 bytes
    /// into a bounded Core input command without copying.
    pub fn into_terminal_paste(self) -> Result<TerminalPastePayload, TransferError> {
        if self.transfer.context.direction != TransferDirection::BrowserToGateway
            || self.transfer.kind != TransferKindDto::ClipboardText
            || self.transfer.consumer != TransferConsumer::TerminalPaste
            || self.transfer.request_id.is_none()
        {
            return Err(TransferError::InvalidPermit);
        }
        if !self.transfer.handoff_validity.load(Ordering::Acquire) {
            return Err(TransferError::AuthorityChanged);
        }
        let source = self.transfer.bytes.as_bytes();
        if source.len() > TransferKindDto::ClipboardText.max_total_bytes()
            || source.contains(&0)
            || std::str::from_utf8(source).is_err()
        {
            return Err(TransferError::ProtocolViolation);
        }

        let CompletedTransfer {
            bytes,
            _reservation,
            _handoff,
            handoff_validity,
            ..
        } = self.transfer;
        let TransferPayload {
            mut bytes,
            _retention: payload_retention,
        } = bytes;
        let paste_bytes = std::mem::take(&mut *bytes);
        let text = String::from_utf8(paste_bytes).map_err(|_| TransferError::ProtocolViolation)?;
        Ok(TerminalPastePayload {
            bytes: text.into_bytes(),
            retention: ClipboardTextRetention {
                handoff_validity,
                _guard: Box::new(ClipboardHandoffRetention {
                    _payload_retention: payload_retention,
                    _reservation,
                    _handoff,
                }),
            },
        })
    }
}

struct ClipboardHandoffRetention {
    _payload_retention: Option<Box<dyn Send + Sync + 'static>>,
    _reservation: TransferReservation,
    _handoff: HandoffLease,
}

struct ImportHandoffRetention {
    _payload_retention: Option<Box<dyn Send + Sync + 'static>>,
    _reservation: TransferReservation,
    _handoff: HandoffLease,
}

struct SecretHandoffRetention {
    _payload_retention: Option<Box<dyn Send + Sync + 'static>>,
    _reservation: TransferReservation,
    _handoff: HandoffLease,
}

impl fmt::Debug for ValidatedCompletedTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ValidatedCompletedTransfer")
            .field(&self.transfer)
            .finish()
    }
}

struct SocketState {
    id: TransferSocketId,
    context: TransferSocketContext,
    recv_seq: [u32; 2],
    send_seq: [u32; 2],
    active: [Option<usize>; 2],
    send_pending: [Arc<AtomicBool>; 2],
    reserved_bytes: Arc<AtomicUsize>,
    frame_staging_bytes: Arc<AtomicUsize>,
    handoffs: Arc<AtomicUsize>,
    handoff_validity: Arc<AtomicBool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermitState {
    Registered,
    Assembling,
    AckPending,
    AckSentAwaitingConsumer,
    CompleteAwaitingAck,
}

struct PermitEntry {
    socket: TransferSocketId,
    permit: TransferPermit,
    state: PermitState,
    created_ms: u64,
    last_progress_ms: u64,
    chunk_count: u32,
    next_chunk: u32,
    total_bytes: u32,
    payload: Option<TransferPayload>,
    queued_for_send: Option<TransferPayload>,
    reservation: Option<TransferReservation>,
    active_send: bool,
}

impl PermitEntry {
    fn new(socket: TransferSocketId, permit: TransferPermit, now_ms: u64) -> Self {
        Self {
            socket,
            permit,
            state: PermitState::Registered,
            created_ms: now_ms,
            last_progress_ms: now_ms,
            chunk_count: 0,
            next_chunk: 0,
            total_bytes: 0,
            payload: None,
            queued_for_send: None,
            reservation: None,
            active_send: false,
        }
    }
}

struct TransferReservation {
    global: Arc<AtomicUsize>,
    connection: Arc<AtomicUsize>,
    bytes: usize,
}

impl TransferReservation {
    fn resize(&mut self, bytes: usize) -> Result<(), TransferError> {
        if bytes > self.bytes {
            let additional = bytes - self.bytes;
            if self
                .global
                .load(Ordering::Relaxed)
                .saturating_add(additional)
                > MAX_PROCESS_RESERVED_BYTES
                || self
                    .connection
                    .load(Ordering::Relaxed)
                    .saturating_add(additional)
                    > MAX_CONNECTION_RESERVED_BYTES
            {
                return Err(TransferError::ResourceLimit);
            }
            self.global.fetch_add(additional, Ordering::Relaxed);
            self.connection.fetch_add(additional, Ordering::Relaxed);
        } else {
            let released = self.bytes - bytes;
            self.global.fetch_sub(released, Ordering::Relaxed);
            self.connection.fetch_sub(released, Ordering::Relaxed);
        }
        self.bytes = bytes;
        Ok(())
    }
}

impl Drop for TransferReservation {
    fn drop(&mut self) {
        self.global.fetch_sub(self.bytes, Ordering::Relaxed);
        self.connection.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

struct FrameReservation {
    global: Arc<AtomicUsize>,
    connection: Arc<AtomicUsize>,
    bytes: usize,
}

impl FrameReservation {
    fn reserve(
        global: &Arc<AtomicUsize>,
        connection: &Arc<AtomicUsize>,
        bytes: usize,
    ) -> Result<Self, TransferError> {
        if global.load(Ordering::Relaxed).saturating_add(bytes) > MAX_PROCESS_FRAME_STAGING_BYTES
            || connection.load(Ordering::Relaxed).saturating_add(bytes)
                > MAX_CONNECTION_FRAME_STAGING_BYTES
        {
            return Err(TransferError::ResourceLimit);
        }
        global.fetch_add(bytes, Ordering::Relaxed);
        connection.fetch_add(bytes, Ordering::Relaxed);
        Ok(Self {
            global: global.clone(),
            connection: connection.clone(),
            bytes,
        })
    }

    fn resize(&mut self, bytes: usize) -> Result<(), TransferError> {
        if bytes > self.bytes {
            let additional = bytes - self.bytes;
            if self
                .global
                .load(Ordering::Relaxed)
                .saturating_add(additional)
                > MAX_PROCESS_FRAME_STAGING_BYTES
                || self
                    .connection
                    .load(Ordering::Relaxed)
                    .saturating_add(additional)
                    > MAX_CONNECTION_FRAME_STAGING_BYTES
            {
                return Err(TransferError::ResourceLimit);
            }
            self.global.fetch_add(additional, Ordering::Relaxed);
            self.connection.fetch_add(additional, Ordering::Relaxed);
        } else {
            let released = self.bytes - bytes;
            self.global.fetch_sub(released, Ordering::Relaxed);
            self.connection.fetch_sub(released, Ordering::Relaxed);
        }
        self.bytes = bytes;
        Ok(())
    }
}

impl Drop for FrameReservation {
    fn drop(&mut self) {
        self.global.fetch_sub(self.bytes, Ordering::Relaxed);
        self.connection.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct Tombstone {
    id: CanonicalUuid,
    expires_ms: u64,
    late_cancel: Option<LateCancelBinding>,
}

#[derive(Clone)]
struct LateCancelBinding {
    socket: TransferSocketId,
    gateway_epoch: CanonicalUuid,
    kind: TransferKindDto,
    direction: TransferDirection,
}

// WIRE2 keeps tombstones in a fixed-length, heap-backed process-wide table.
// Keep the binding bounded to the reviewed 64-byte per-entry ceiling
// (256 KiB for 4,096 slots).
const _: () = assert!(std::mem::size_of::<Option<Tombstone>>() <= 64);

/// Process-wide WIRE2 owner. Keep one instance in the gateway/browser actor;
/// dropping it releases every live reservation and zeroizes retained payloads.
pub struct TransferRegistry {
    sockets: Box<[Option<SocketState>]>,
    permits: Box<[Option<PermitEntry>]>,
    tombstones: Box<[Option<Tombstone>]>,
    next_socket_id: u64,
    reserved_bytes: Arc<AtomicUsize>,
    frame_staging_bytes: Arc<AtomicUsize>,
    pending_handoffs: Arc<AtomicUsize>,
    active_assemblers: [usize; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferUsage {
    pub authenticated_connections: usize,
    pub live_permits: usize,
    pub pending_handoffs: usize,
    pub reserved_transfer_bytes: usize,
    pub outbound_frame_staging_bytes: usize,
    pub active_assemblers_by_direction: [usize; 2],
}

impl fmt::Debug for TransferRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferRegistry")
            .field("connections", &self.sockets.iter().flatten().count())
            .field("permits", &self.permits.iter().flatten().count())
            .field(
                "reserved_bytes",
                &self.reserved_bytes.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Default for TransferRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TransferRegistry {
    fn drop(&mut self) {
        for socket in self.sockets.iter().flatten() {
            socket.handoff_validity.store(false, Ordering::Release);
        }
    }
}

impl TransferRegistry {
    pub fn new() -> Self {
        Self {
            sockets: empty_slots(MAX_AUTHENTICATED_CONNECTIONS),
            permits: empty_slots(MAX_PROCESS_PERMITS),
            tombstones: empty_slots(MAX_PROCESS_TOMBSTONES),
            next_socket_id: 1,
            reserved_bytes: Arc::new(AtomicUsize::new(0)),
            frame_staging_bytes: Arc::new(AtomicUsize::new(0)),
            pending_handoffs: Arc::new(AtomicUsize::new(0)),
            active_assemblers: [0; 2],
        }
    }

    pub fn usage(&self) -> TransferUsage {
        TransferUsage {
            authenticated_connections: self.sockets.iter().flatten().count(),
            live_permits: self.permits.iter().flatten().count(),
            pending_handoffs: self.pending_handoffs.load(Ordering::Relaxed),
            reserved_transfer_bytes: self.reserved_bytes.load(Ordering::Relaxed),
            outbound_frame_staging_bytes: self.frame_staging_bytes.load(Ordering::Relaxed),
            active_assemblers_by_direction: self.active_assemblers,
        }
    }

    /// Validate a payload against authority currently held by this registry.
    /// Session-bound consumers must pass the binding looked up immediately
    /// before this call from the current session actor; the registry does not
    /// own session truth. A stale handoff is terminally dropped and zeroized.
    pub fn validate_completed(
        &self,
        transfer: CompletedTransfer,
        current_session: Option<&TransferSessionBinding>,
    ) -> Result<ValidatedCompletedTransfer, TransferError> {
        let context_matches = self.socket(transfer.context.socket).is_some_and(|socket| {
            socket.context.endpoint == transfer.context.endpoint
                && socket.context.gateway_epoch == transfer.context.gateway_epoch
                && socket.context.lease_generation == transfer.context.lease_generation
        });
        let session_matches = transfer.context.session.as_ref() == current_session;
        if context_matches && session_matches && transfer.handoff_validity.load(Ordering::Acquire) {
            Ok(ValidatedCompletedTransfer { transfer })
        } else {
            drop(transfer);
            Err(TransferError::AuthorityChanged)
        }
    }

    /// Inspect terminal-surface bytes while an inbound terminal permit is
    /// complete and awaiting its presentation-gated ACK. The closure borrows
    /// the registry-owned payload directly; encoded bytes are not copied or
    /// handed off. All captured connection, lease, session, kind, consumer,
    /// state, and absolute-deadline predicates are checked before inspection.
    // Keep the full authority tuple explicit at the borrowed inspection boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_terminal_surface<T>(
        &self,
        socket: TransferSocketId,
        transfer_id: &CanonicalUuid,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        session: &TransferSessionBinding,
        now_ms: u64,
        inspect: impl FnOnce(&[u8], usize) -> T,
    ) -> Result<T, TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if socket_state.context.endpoint != TransferEndpoint::Browser
            || &socket_state.context.gateway_epoch != gateway_epoch
            || socket_state.context.lease_generation != lease_generation
        {
            return Err(TransferError::AuthorityChanged);
        }
        let index = self
            .find_permit(socket, transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.permit.kind != TransferKindDto::TerminalSnapshot
            || entry.permit.consumer != TransferConsumer::TerminalSurface
            || entry.permit.direction != TransferDirection::GatewayToBrowser
            || entry.permit.lease_generation != lease_generation
            || entry.permit.session.as_ref() != Some(session)
        {
            return Err(TransferError::AuthorityChanged);
        }
        if entry.state != PermitState::AckPending {
            return Err(TransferError::NotReady);
        }
        if now_ms.saturating_sub(entry.created_ms) >= PERMIT_TTL_MS {
            return Err(TransferError::Expired);
        }
        let payload = entry.payload.as_ref().ok_or(TransferError::NotReady)?;
        Ok(inspect(payload.as_bytes(), payload.capacity()))
    }

    /// Inspect an RDP frame while its gateway-to-browser transfer is complete
    /// and awaiting the presentation-gated ACK. The closure borrows registry
    /// owned bytes; captured socket, epoch, lease, session, permit, and deadline
    /// authority are checked before inspection.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_rdp_surface<T>(
        &self,
        socket: TransferSocketId,
        transfer_id: &CanonicalUuid,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        session: &TransferSessionBinding,
        now_ms: u64,
        inspect: impl FnOnce(&[u8], usize) -> T,
    ) -> Result<T, TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if socket_state.context.endpoint != TransferEndpoint::Browser
            || &socket_state.context.gateway_epoch != gateway_epoch
            || socket_state.context.lease_generation != lease_generation
        {
            return Err(TransferError::AuthorityChanged);
        }
        let index = self
            .find_permit(socket, transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.permit.kind != TransferKindDto::RdpFrame
            || entry.permit.consumer != TransferConsumer::RdpSurface
            || entry.permit.direction != TransferDirection::GatewayToBrowser
            || entry.permit.lease_generation != lease_generation
            || entry.permit.session.as_ref() != Some(session)
        {
            return Err(TransferError::AuthorityChanged);
        }
        if entry.state != PermitState::AckPending {
            return Err(TransferError::NotReady);
        }
        if now_ms.saturating_sub(entry.created_ms) >= PERMIT_TTL_MS {
            return Err(TransferError::Expired);
        }
        let payload = entry.payload.as_ref().ok_or(TransferError::NotReady)?;
        Ok(inspect(payload.as_bytes(), payload.capacity()))
    }

    /// Inspect a completed remote clipboard offer before its ACK is sent.
    /// The closure borrows registry-owned bytes so the browser can reserve its
    /// destination first and copy only after exact socket, epoch, lease,
    /// session, direction, consumer, deadline, and text predicates pass.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_clipboard_offer<T>(
        &self,
        socket: TransferSocketId,
        transfer_id: &CanonicalUuid,
        gateway_epoch: &CanonicalUuid,
        lease_generation: u64,
        session: &TransferSessionBinding,
        now_ms: u64,
        inspect: impl FnOnce(&[u8], usize) -> Result<T, TransferError>,
    ) -> Result<T, TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if socket_state.context.endpoint != TransferEndpoint::Browser
            || &socket_state.context.gateway_epoch != gateway_epoch
            || socket_state.context.lease_generation != lease_generation
        {
            return Err(TransferError::AuthorityChanged);
        }
        let index = self
            .find_permit(socket, transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.permit.kind != TransferKindDto::ClipboardText
            || entry.permit.consumer != TransferConsumer::RemoteClipboardOffer
            || entry.permit.direction != TransferDirection::GatewayToBrowser
            || entry.permit.lease_generation != lease_generation
            || entry.permit.session.as_ref() != Some(session)
        {
            return Err(TransferError::AuthorityChanged);
        }
        if entry.state != PermitState::AckPending {
            return Err(TransferError::NotReady);
        }
        if now_ms.saturating_sub(entry.created_ms) >= PERMIT_TTL_MS {
            return Err(TransferError::Expired);
        }
        let payload = entry.payload.as_ref().ok_or(TransferError::NotReady)?;
        let bytes = payload.as_bytes();
        if bytes.len() > TransferKindDto::ClipboardText.max_total_bytes()
            || bytes.contains(&0)
            || std::str::from_utf8(bytes).is_err()
        {
            return Err(TransferError::ProtocolViolation);
        }
        inspect(bytes, payload.capacity())
    }

    pub fn open_connection(
        &mut self,
        context: TransferSocketContext,
    ) -> Result<TransferSocketId, TransferError> {
        let slot = self
            .sockets
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(TransferError::ConnectionLimit)?;
        let id = TransferSocketId(self.next_socket_id);
        self.next_socket_id = self
            .next_socket_id
            .checked_add(1)
            .ok_or(TransferError::ResourceLimit)?;
        *slot = Some(SocketState {
            id,
            context,
            recv_seq: [0; 2],
            send_seq: [0; 2],
            active: [None; 2],
            send_pending: std::array::from_fn(|_| Arc::new(AtomicBool::new(false))),
            reserved_bytes: Arc::new(AtomicUsize::new(0)),
            frame_staging_bytes: Arc::new(AtomicUsize::new(0)),
            handoffs: Arc::new(AtomicUsize::new(0)),
            handoff_validity: Arc::new(AtomicBool::new(true)),
        });
        Ok(id)
    }

    pub fn register_permit(
        &mut self,
        socket: TransferSocketId,
        permit: TransferPermit,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if !permit.consumer.accepts(permit.kind)
            || permit.lease_generation != socket_state.context.lease_generation
            || validate_direction(permit.kind, permit.direction).is_err()
            || permit.consumer.requires_session() != permit.session.is_some()
            || permit
                .session
                .as_ref()
                .is_some_and(|session| session.generation == 0)
        {
            return Err(TransferError::InvalidPermit);
        }
        if self
            .permits
            .iter()
            .flatten()
            .filter(|entry| entry.socket == socket)
            .count()
            + socket_state.handoffs.load(Ordering::Relaxed)
            >= MAX_CONNECTION_PERMITS
        {
            return Err(TransferError::PermitLimit);
        }
        if self.permits.iter().flatten().count() + self.pending_handoffs.load(Ordering::Relaxed)
            >= MAX_PROCESS_PERMITS
        {
            return Err(TransferError::PermitLimit);
        }
        if self
            .permits
            .iter()
            .flatten()
            .any(|entry| entry.permit.transfer_id == permit.transfer_id)
            || self
                .tombstones
                .iter()
                .flatten()
                .any(|tombstone| tombstone.id == permit.transfer_id)
        {
            return Err(TransferError::DuplicateTransferId);
        }
        if self.tombstones.iter().flatten().count() + self.permits.iter().flatten().count()
            >= MAX_PROCESS_TOMBSTONES
        {
            return Err(TransferError::TombstoneLimit);
        }
        let slot = self
            .permits
            .iter_mut()
            .position(|slot| slot.is_none())
            .ok_or(TransferError::PermitLimit)?;
        self.permits[slot] = Some(PermitEntry::new(socket, permit, now_ms));
        Ok(())
    }

    /// Revoke the one active browser answer permit when its challenge is
    /// cancelled or its socket-local answer sequence expires. This is limited
    /// to the dedicated session-bound keyboard-interactive lane.
    pub fn cancel_keyboard_interactive_permit(
        &mut self,
        socket: TransferSocketId,
        transfer_id: &CanonicalUuid,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        let index = self
            .find_permit(socket, transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.permit.consumer != TransferConsumer::KeyboardInteractiveAnswer
            || entry.permit.direction != TransferDirection::BrowserToGateway
            || entry.permit.session.is_none()
            || entry.state == PermitState::CompleteAwaitingAck
        {
            return Err(TransferError::InvalidPermit);
        }
        self.release_permit(index, now_ms)
    }

    /// Validate and accept one complete WebSocket binary message. The completed
    /// payload remains internal until the ACK record has been sent and
    /// `acknowledge_received` is called.
    pub fn receive_binary(
        &mut self,
        socket: TransferSocketId,
        direction: TransferDirection,
        bytes: &mut [u8],
        now_ms: u64,
    ) -> Result<TransferProgress, TransferError> {
        let result = self.receive_binary_inner(socket, direction, bytes, now_ms);
        if matches!(
            result,
            Err(TransferError::ProtocolViolation
                | TransferError::ResourceLimit
                | TransferError::AllocationFailed)
        ) {
            let _ = self.close_connection(socket, now_ms);
        }
        if bytes.get(4).is_some_and(|kind| {
            TransferKindDto::from_wire_value(*kind)
                .is_ok_and(TransferKindDto::contains_sensitive_payload)
        }) {
            bytes.zeroize();
        }
        result
    }

    fn receive_binary_inner(
        &mut self,
        socket: TransferSocketId,
        direction: TransferDirection,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<TransferProgress, TransferError> {
        let record =
            parse_binary_record(bytes, direction).map_err(|_| TransferError::ProtocolViolation)?;
        let direction_index = direction_index(direction);
        let (gateway_epoch, recv_seq, endpoint, lease_generation, active) = {
            let socket_state = self
                .socket(socket)
                .ok_or(TransferError::UnknownConnection)?;
            (
                socket_state.context.gateway_epoch.clone(),
                socket_state.recv_seq[direction_index],
                socket_state.context.endpoint,
                socket_state.context.lease_generation,
                socket_state.active[direction_index],
            )
        };
        if record.header.gateway_epoch != gateway_epoch
            || record.header.record_seq != recv_seq
            || recv_seq == u32::MAX
        {
            return Err(TransferError::ProtocolViolation);
        }
        let Some(permit_index) = self.find_permit(socket, &record.header.transfer_id) else {
            if record.header.record_type == BinaryRecordType::Cancel
                && direction == endpoint.inbound_direction()
                && let Some(tombstone_index) = self.find_late_cancel_tombstone(
                    socket,
                    &record.header.transfer_id,
                    &gateway_epoch,
                    record.header.kind,
                    direction,
                    now_ms,
                )
            {
                let next_sequence = recv_seq
                    .checked_add(1)
                    .ok_or(TransferError::ProtocolViolation)?;
                let tombstone = self.tombstones[tombstone_index]
                    .as_mut()
                    .ok_or(TransferError::ProtocolViolation)?;
                // One peer-side CANCEL is tolerated only for the exact
                // transfer whose ACK was already committed locally.
                tombstone.late_cancel = None;
                self.socket_mut(socket)
                    .ok_or(TransferError::UnknownConnection)?
                    .recv_seq[direction_index] = next_sequence;
                return Ok(TransferProgress::LateCancelIgnored);
            }
            return Err(TransferError::ProtocolViolation);
        };
        let entry = self.permits[permit_index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.permit.kind != record.header.kind {
            return Err(TransferError::ProtocolViolation);
        }
        self.reject_expired_permit(permit_index, now_ms)?;
        let entry = self.permits[permit_index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        match record.header.record_type {
            BinaryRecordType::Data { .. } => {
                if entry.permit.direction != direction
                    || direction != endpoint.inbound_direction()
                    || entry.permit.lease_generation != lease_generation
                {
                    return Err(TransferError::ProtocolViolation);
                }
                let active_index = direction_index;
                if let Some(active) = active {
                    if active != permit_index {
                        return Err(TransferError::ProtocolViolation);
                    }
                } else if entry.state != PermitState::Registered || record.header.chunk_index != 0 {
                    return Err(TransferError::ProtocolViolation);
                }
                let declared = record.header.total_bytes as usize;
                if entry.state == PermitState::Registered {
                    if self.active_assemblers[active_index] >= MAX_ACTIVE_ASSEMBLERS_PER_DIRECTION {
                        return Err(TransferError::ResourceLimit);
                    }
                    let mut reservation = self.reserve_transfer(socket, declared)?;
                    let mut payload = Vec::new();
                    payload
                        .try_reserve_exact(declared)
                        .map_err(|_| TransferError::AllocationFailed)?;
                    reservation.resize(payload.capacity())?;
                    self.active_assemblers[active_index] += 1;
                    let entry = self.permits[permit_index].as_mut().expect("permit exists");
                    entry.payload = Some(TransferPayload::new(payload));
                    entry.reservation = Some(reservation);
                    entry.state = PermitState::Assembling;
                    entry.chunk_count = record.header.chunk_count;
                    entry.total_bytes = record.header.total_bytes;
                    self.socket_mut(socket).expect("socket exists").active[active_index] =
                        Some(permit_index);
                } else if entry.state != PermitState::Assembling
                    || entry.chunk_count != record.header.chunk_count
                    || entry.total_bytes != record.header.total_bytes
                    || entry.next_chunk != record.header.chunk_index
                {
                    return Err(TransferError::ProtocolViolation);
                }
                let outcome = {
                    let entry = self.permits[permit_index].as_mut().expect("permit exists");
                    let payload = entry.payload.as_mut().expect("assembling payload exists");
                    if payload
                        .bytes
                        .len()
                        .checked_add(record.payload().len())
                        .is_none_or(|length| length > declared)
                    {
                        return Err(TransferError::ProtocolViolation);
                    }
                    payload.bytes.extend_from_slice(record.payload());
                    entry.next_chunk += 1;
                    entry.last_progress_ms = now_ms;
                    if entry.next_chunk == entry.chunk_count {
                        if payload.len() != declared {
                            return Err(TransferError::ProtocolViolation);
                        }
                        if entry.permit.kind == TransferKindDto::ClipboardText
                            && std::str::from_utf8(payload.as_bytes()).is_err()
                        {
                            return Err(TransferError::ProtocolViolation);
                        }
                        if entry.permit.kind == TransferKindDto::WorkspaceSnapshot
                            && serde_json::from_slice::<crate::WorkspaceSnapshotPayload>(
                                payload.as_bytes(),
                            )
                            .is_err()
                        {
                            return Err(TransferError::ProtocolViolation);
                        }
                        entry.state = PermitState::AckPending;
                        TransferProgress::AckRequired
                    } else {
                        TransferProgress::AcceptedChunk {
                            next_chunk: entry.next_chunk,
                            chunk_count: entry.chunk_count,
                        }
                    }
                };
                if outcome == TransferProgress::AckRequired {
                    self.release_assembler(permit_index)?;
                }
                let sequence =
                    &mut self.socket_mut(socket).expect("socket exists").recv_seq[direction_index];
                *sequence = sequence
                    .checked_add(1)
                    .ok_or(TransferError::ProtocolViolation)?;
                Ok(outcome)
            }
            BinaryRecordType::Cancel => {
                if direction != endpoint.inbound_direction() {
                    return Err(TransferError::ProtocolViolation);
                }
                let sequence = &mut self
                    .socket_mut(socket)
                    .ok_or(TransferError::UnknownConnection)?
                    .recv_seq[direction_index];
                *sequence = sequence
                    .checked_add(1)
                    .ok_or(TransferError::ProtocolViolation)?;
                self.release_permit(permit_index, now_ms)?;
                Ok(TransferProgress::Cancelled)
            }
            BinaryRecordType::Ack => {
                if entry.permit.direction == direction
                    || direction != opposite_direction(entry.permit.direction)
                    || direction != endpoint.inbound_direction()
                    || entry.state != PermitState::CompleteAwaitingAck
                    || entry.next_chunk != entry.chunk_count
                {
                    return Err(TransferError::ProtocolViolation);
                }
                let sequence = &mut self
                    .socket_mut(socket)
                    .ok_or(TransferError::UnknownConnection)?
                    .recv_seq[direction_index];
                *sequence = sequence
                    .checked_add(1)
                    .ok_or(TransferError::ProtocolViolation)?;
                self.release_permit(permit_index, now_ms)?;
                Ok(TransferProgress::Acknowledged)
            }
        }
    }

    /// Call only after the generated ACK bytes have been accepted by the
    /// WebSocket sink. This is the sole payload handoff path for received data.
    pub fn acknowledge_received(
        &mut self,
        socket: TransferSocketId,
        transfer_id: CanonicalUuid,
        now_ms: u64,
    ) -> Result<CompletedTransfer, TransferError> {
        let index = self
            .find_permit(socket, &transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        self.reject_expired_permit(index, now_ms)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.state != PermitState::AckSentAwaitingConsumer {
            return Err(TransferError::NotReady);
        }
        let socket_context = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?
            .context
            .clone();
        let entry = self.permits[index].as_ref().expect("permit exists");
        if entry.permit.direction != socket_context.endpoint.inbound_direction() {
            return Err(TransferError::ProtocolViolation);
        }
        let late_cancel = LateCancelBinding {
            socket,
            gateway_epoch: socket_context.gateway_epoch.clone(),
            kind: entry.permit.kind,
            direction: entry.permit.direction,
        };
        let entry = self.permits[index].take().expect("permit exists");
        self.finish_assembly(&entry, index)?;
        self.add_tombstone(transfer_id.clone(), now_ms, Some(late_cancel))?;
        let payload = entry.payload.ok_or(TransferError::ProtocolViolation)?;
        let reservation = entry.reservation.ok_or(TransferError::ProtocolViolation)?;
        self.pending_handoffs.fetch_add(1, Ordering::Relaxed);
        let connection_handoffs = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?
            .handoffs
            .clone();
        let handoff_validity = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?
            .handoff_validity
            .clone();
        connection_handoffs.fetch_add(1, Ordering::Relaxed);
        Ok(CompletedTransfer {
            transfer_id,
            kind: entry.permit.kind,
            consumer: entry.permit.consumer,
            request_id: entry.permit.request_id,
            context: TransferHandoffContext {
                endpoint: socket_context.endpoint,
                socket,
                gateway_epoch: socket_context.gateway_epoch,
                lease_generation: socket_context.lease_generation,
                direction: entry.permit.direction,
                session: entry.permit.session,
            },
            bytes: payload,
            _reservation: reservation,
            _handoff: HandoffLease {
                global: self.pending_handoffs.clone(),
                connection: connection_handoffs,
            },
            handoff_validity,
        })
    }

    /// Queue bounded immutable DATA for transmission. The sender retains its
    /// zeroizing owner until a matching peer ACK is accepted.
    pub fn queue_outbound(
        &mut self,
        socket: TransferSocketId,
        permit: TransferPermit,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(), TransferError> {
        if self
            .socket(socket)
            .is_none_or(|state| state.context.endpoint.outbound_direction() != permit.direction)
        {
            return Err(TransferError::InvalidPermit);
        }
        if payload.len() > permit.kind.max_total_bytes()
            || payload.len() > u32::MAX as usize
            || (payload.is_empty() && !permit.kind.allows_empty())
            || permit.kind.is_secret()
        {
            return Err(TransferError::ResourceLimit);
        }
        if permit.kind == TransferKindDto::ClipboardText && std::str::from_utf8(payload).is_err() {
            return Err(TransferError::InvalidPermit);
        }
        self.preflight_transfer(socket, payload.len())?;
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(payload.len())
            .map_err(|_| TransferError::AllocationFailed)?;
        owned.extend_from_slice(payload);
        self.queue_outbound_owned(socket, permit, TransferPayload::new(owned), now_ms)
    }

    /// Secret uploads enter by moving their zeroizing owner. This avoids
    /// copying a password, key, or passphrase into an ordinary retry buffer.
    pub fn queue_secret_outbound(
        &mut self,
        socket: TransferSocketId,
        permit: TransferPermit,
        payload: TransferPayload,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        if !permit.kind.is_secret()
            || permit.direction != TransferDirection::BrowserToGateway
            || self
                .socket(socket)
                .is_none_or(|state| state.context.endpoint != TransferEndpoint::Browser)
            || payload.len() > permit.kind.max_total_bytes()
            || payload.len() > u32::MAX as usize
            || (payload.is_empty() && !permit.kind.allows_empty())
        {
            return Err(TransferError::InvalidPermit);
        }
        self.queue_outbound_owned(socket, permit, payload, now_ms)
    }

    pub fn queue_outbound_owned(
        &mut self,
        socket: TransferSocketId,
        permit: TransferPermit,
        payload: TransferPayload,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        if self.socket(socket).is_none() {
            return Err(TransferError::UnknownConnection);
        }
        if self
            .socket(socket)
            .is_none_or(|state| state.context.endpoint.outbound_direction() != permit.direction)
        {
            return Err(TransferError::InvalidPermit);
        }
        let size = payload.len();
        if size > permit.kind.max_total_bytes()
            || payload.capacity() > permit.kind.max_total_bytes()
            || payload.len() > u32::MAX as usize
            || (payload.is_empty() && !permit.kind.allows_empty())
            || !permit.consumer.accepts(permit.kind)
            || validate_direction(permit.kind, permit.direction).is_err()
        {
            return Err(TransferError::ResourceLimit);
        }
        if permit.kind == TransferKindDto::ClipboardText
            && std::str::from_utf8(payload.as_bytes()).is_err()
        {
            return Err(TransferError::InvalidPermit);
        }
        let reservation = self.reserve_transfer(socket, payload.capacity())?;
        self.register_permit(socket, permit.clone(), now_ms)?;
        let index = self
            .find_permit(socket, &permit.transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let total_bytes = size as u32;
        let chunk_count = (size.div_ceil(permit.kind.max_chunk_bytes())).max(1) as u32;
        let entry = self.permits[index].as_mut().expect("permit exists");
        entry.queued_for_send = Some(payload);
        entry.state = PermitState::CompleteAwaitingAck;
        entry.reservation = Some(reservation);
        entry.total_bytes = total_bytes;
        entry.chunk_count = chunk_count;
        Ok(())
    }

    /// Creates one bounded DATA record. The caller must call
    /// `outbound_record_sent` only after the WebSocket accepts these bytes.
    pub fn prepare_outbound_record(
        &mut self,
        socket: TransferSocketId,
        transfer_id: CanonicalUuid,
        now_ms: u64,
    ) -> Result<PreparedTransferRecord, TransferError> {
        let index = self
            .find_permit(socket, &transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        self.reject_expired_permit(index, now_ms)?;
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        let payload = entry
            .queued_for_send
            .as_ref()
            .ok_or(TransferError::NotReady)?;
        if entry.next_chunk >= entry.chunk_count {
            return Err(TransferError::NotReady);
        }
        if entry.permit.direction != socket_state.context.endpoint.outbound_direction() {
            return Err(TransferError::InvalidPermit);
        }
        let send_direction = direction_index(entry.permit.direction);
        if socket_state.active[send_direction].is_some_and(|active| active != index) {
            return Err(TransferError::OutboundBusy);
        }
        if socket_state.send_pending[send_direction].load(Ordering::Relaxed) {
            return Err(TransferError::NotReady);
        }
        if socket_state.send_seq[send_direction] == u32::MAX {
            return Err(TransferError::ProtocolViolation);
        }
        let chunk_bytes = entry.permit.kind.max_chunk_bytes();
        let start = entry.next_chunk as usize * chunk_bytes;
        let end = (start + chunk_bytes).min(payload.len());
        let chunk = &payload.as_bytes()[start..end];
        let final_chunk = entry.next_chunk + 1 == entry.chunk_count;
        let transfer_direction = entry.permit.direction;
        let chunk_index = entry.next_chunk;
        let header = BinaryRecordHeader {
            kind: entry.permit.kind,
            record_type: BinaryRecordType::Data { final_chunk },
            record_seq: socket_state.send_seq[send_direction],
            gateway_epoch: socket_state.context.gateway_epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index,
            chunk_count: entry.chunk_count,
            total_bytes: entry.total_bytes,
        };
        let encoded = encode_binary_record_header(&header, chunk, transfer_direction)
            .map_err(|_| TransferError::ProtocolViolation)?;
        let mut staging = self.reserve_frame(socket, BINARY_RECORD_HEADER_BYTES + chunk.len())?;
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(BINARY_RECORD_HEADER_BYTES + chunk.len())
            .map_err(|_| TransferError::AllocationFailed)?;
        frame.extend_from_slice(&encoded);
        frame.extend_from_slice(chunk);
        staging.resize(frame.capacity())?;
        let pending =
            self.socket(socket).expect("socket exists").send_pending[send_direction].clone();
        pending.store(true, Ordering::Relaxed);
        self.socket_mut(socket).expect("socket exists").active[send_direction] = Some(index);
        self.permits[index]
            .as_mut()
            .expect("permit exists")
            .active_send = true;
        Ok(PreparedTransferRecord {
            socket,
            transfer_id,
            direction: transfer_direction,
            record_seq: header.record_seq,
            chunk_index,
            record_type: BinaryRecordType::Data { final_chunk },
            bytes: Zeroizing::new(frame),
            _staging: staging,
            pending,
            known_secret_upload_cancel_context: None,
            committed: false,
        })
    }

    pub fn outbound_record_bytes<'a>(&self, record: &'a PreparedTransferRecord) -> &'a [u8] {
        record.bytes.as_slice()
    }

    /// A failed or uncertain transport write invalidates the socket and its
    /// retained transfers; WIRE2 does not retry prepared payload bytes.
    pub fn outbound_record_failed(
        &mut self,
        record: PreparedTransferRecord,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        self.close_connection(record.socket, now_ms)
    }

    pub fn outbound_record_sent(
        &mut self,
        mut record: PreparedTransferRecord,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        if let Some((expected_gateway_epoch, expected_lease_generation)) =
            &record.known_secret_upload_cancel_context
        {
            let direction = direction_index(record.direction);
            let socket_state = self
                .socket(record.socket)
                .ok_or(TransferError::UnknownConnection)?;
            if record.record_type != BinaryRecordType::Cancel
                || record.direction != TransferDirection::BrowserToGateway
                || socket_state.context.endpoint != TransferEndpoint::Browser
                || &socket_state.context.gateway_epoch != expected_gateway_epoch
                || socket_state.context.lease_generation != *expected_lease_generation
                || self
                    .find_permit(record.socket, &record.transfer_id)
                    .is_some()
                || socket_state.send_seq[direction] != record.record_seq
                || !socket_state.send_pending[direction].load(Ordering::Relaxed)
            {
                return Err(TransferError::AuthorityChanged);
            }
            let socket = self.socket_mut(record.socket).expect("socket exists");
            socket.send_seq[direction] = socket.send_seq[direction]
                .checked_add(1)
                .ok_or(TransferError::ProtocolViolation)?;
            socket.send_pending[direction].store(false, Ordering::Relaxed);
            record.committed = true;
            return Ok(());
        }
        let index = self
            .find_permit(record.socket, &record.transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        self.reject_expired_permit(index, now_ms)?;
        {
            let entry = self.permits[index]
                .as_ref()
                .ok_or(TransferError::ProtocolViolation)?;
            let expected_direction = match record.record_type {
                BinaryRecordType::Ack => opposite_direction(entry.permit.direction),
                BinaryRecordType::Data { .. } | BinaryRecordType::Cancel => record.direction,
            };
            let direction_index = direction_index(record.direction);
            let socket_state = self
                .socket(record.socket)
                .ok_or(TransferError::UnknownConnection)?;
            if record.direction != socket_state.context.endpoint.outbound_direction()
                || record.direction != expected_direction
                || socket_state.send_seq[direction_index] != record.record_seq
                || !socket_state.send_pending[direction_index].load(Ordering::Relaxed)
                || (record.record_type == BinaryRecordType::Ack
                    && entry.state != PermitState::AckPending)
                || (matches!(record.record_type, BinaryRecordType::Data { .. })
                    && (entry.state != PermitState::CompleteAwaitingAck
                        || entry.permit.direction != record.direction
                        || entry.next_chunk != record.chunk_index))
                || (record.record_type == BinaryRecordType::Cancel
                    && entry.state == PermitState::AckSentAwaitingConsumer)
            {
                return Err(TransferError::ProtocolViolation);
            }
        }
        let socket = self
            .socket_mut(record.socket)
            .ok_or(TransferError::UnknownConnection)?;
        let sequence = &mut socket.send_seq[direction_index(record.direction)];
        *sequence = sequence
            .checked_add(1)
            .ok_or(TransferError::ProtocolViolation)?;
        match record.record_type {
            BinaryRecordType::Ack => {
                let entry = self.permits[index].as_mut().expect("permit exists");
                entry.state = PermitState::AckSentAwaitingConsumer;
            }
            BinaryRecordType::Data { .. } => {
                self.permits[index]
                    .as_mut()
                    .expect("permit exists")
                    .next_chunk += 1;
            }
            BinaryRecordType::Cancel => {}
        }
        let send_direction = direction_index(record.direction);
        let socket = self.socket_mut(record.socket).expect("socket exists");
        socket.send_pending[send_direction].store(false, Ordering::Relaxed);
        if matches!(
            record.record_type,
            BinaryRecordType::Data { final_chunk: true }
        ) {
            let data_direction = direction_index(record.direction);
            let socket = self.socket_mut(record.socket).expect("socket exists");
            if socket.active[data_direction] == Some(index) {
                socket.active[data_direction] = None;
            }
            self.permits[index]
                .as_mut()
                .expect("permit exists")
                .active_send = false;
        }
        if record.record_type == BinaryRecordType::Cancel {
            self.release_permit(index, now_ms)?;
        }
        record.committed = true;
        Ok(())
    }

    /// Prepare the required ACK for a fully validated inbound transfer.
    pub fn prepare_ack(
        &mut self,
        socket: TransferSocketId,
        transfer_id: CanonicalUuid,
        now_ms: u64,
    ) -> Result<PreparedTransferRecord, TransferError> {
        let index = self
            .find_permit(socket, &transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        self.reject_expired_permit(index, now_ms)?;
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.state != PermitState::AckPending {
            return Err(TransferError::NotReady);
        }
        let send_direction = opposite_direction(entry.permit.direction);
        if send_direction != socket_state.context.endpoint.outbound_direction() {
            return Err(TransferError::InvalidPermit);
        }
        let direction = direction_index(send_direction);
        if socket_state.send_pending[direction].load(Ordering::Relaxed) {
            return Err(TransferError::NotReady);
        }
        if socket_state.send_seq[direction] == u32::MAX {
            return Err(TransferError::ProtocolViolation);
        }
        let header = BinaryRecordHeader {
            kind: entry.permit.kind,
            record_type: BinaryRecordType::Ack,
            record_seq: socket_state.send_seq[direction],
            gateway_epoch: socket_state.context.gateway_epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let encoded = encode_binary_record_header(&header, &[], send_direction)
            .map_err(|_| TransferError::ProtocolViolation)?;
        let mut staging = self.reserve_frame(socket, encoded.len())?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(encoded.len())
            .map_err(|_| TransferError::AllocationFailed)?;
        bytes.extend_from_slice(&encoded);
        staging.resize(bytes.capacity())?;
        let pending = self.socket(socket).expect("socket exists").send_pending[direction].clone();
        pending.store(true, Ordering::Relaxed);
        Ok(PreparedTransferRecord {
            socket,
            transfer_id,
            direction: send_direction,
            record_seq: header.record_seq,
            chunk_index: 0,
            record_type: BinaryRecordType::Ack,
            bytes: Zeroizing::new(bytes),
            _staging: staging,
            pending,
            known_secret_upload_cancel_context: None,
            committed: false,
        })
    }

    /// Prepare a local cancellation record in the endpoint's outbound control direction.
    pub fn prepare_cancel(
        &mut self,
        socket: TransferSocketId,
        transfer_id: CanonicalUuid,
        direction: TransferDirection,
    ) -> Result<PreparedTransferRecord, TransferError> {
        let index = self
            .find_permit(socket, &transfer_id)
            .ok_or(TransferError::ProtocolViolation)?;
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        let entry = self.permits[index]
            .as_ref()
            .ok_or(TransferError::ProtocolViolation)?;
        if entry.state == PermitState::AckSentAwaitingConsumer {
            return Err(TransferError::NotReady);
        }
        if direction != socket_state.context.endpoint.outbound_direction() {
            return Err(TransferError::InvalidPermit);
        }
        let direction_slot = direction_index(direction);
        if socket_state.send_pending[direction_slot].load(Ordering::Relaxed) {
            return Err(TransferError::NotReady);
        }
        if socket_state.send_seq[direction_slot] == u32::MAX {
            return Err(TransferError::ProtocolViolation);
        }
        let header = BinaryRecordHeader {
            kind: entry.permit.kind,
            record_type: BinaryRecordType::Cancel,
            record_seq: socket_state.send_seq[direction_slot],
            gateway_epoch: socket_state.context.gateway_epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let encoded = encode_binary_record_header(&header, &[], direction)
            .map_err(|_| TransferError::ProtocolViolation)?;
        let mut staging = self.reserve_frame(socket, encoded.len())?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(encoded.len())
            .map_err(|_| TransferError::AllocationFailed)?;
        bytes.extend_from_slice(&encoded);
        staging.resize(bytes.capacity())?;
        let pending =
            self.socket(socket).expect("socket exists").send_pending[direction_slot].clone();
        pending.store(true, Ordering::Relaxed);
        Ok(PreparedTransferRecord {
            socket,
            transfer_id,
            direction,
            record_seq: header.record_seq,
            chunk_index: 0,
            record_type: BinaryRecordType::Cancel,
            bytes: Zeroizing::new(bytes),
            _staging: staging,
            pending,
            known_secret_upload_cancel_context: None,
            committed: false,
        })
    }

    /// Prepare a sessionless SecretPassword CANCEL after its Ready permit was
    /// revoked locally. The caller must independently verify the Ready lease
    /// and authority; this helper binds only the healthy current socket
    /// context and never creates or retains a transfer permit.
    pub fn prepare_known_secret_upload_cancel(
        &mut self,
        socket: TransferSocketId,
        transfer_id: CanonicalUuid,
        expected_gateway_epoch: CanonicalUuid,
        expected_lease_generation: u64,
    ) -> Result<PreparedTransferRecord, TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if socket_state.context.endpoint != TransferEndpoint::Browser
            || socket_state.context.gateway_epoch != expected_gateway_epoch
            || socket_state.context.lease_generation != expected_lease_generation
            || expected_lease_generation == 0
            || self.find_permit(socket, &transfer_id).is_some()
        {
            return Err(TransferError::AuthorityChanged);
        }
        let direction = TransferDirection::BrowserToGateway;
        let direction_slot = direction_index(direction);
        if socket_state.send_pending[direction_slot].load(Ordering::Relaxed) {
            return Err(TransferError::NotReady);
        }
        if socket_state.send_seq[direction_slot] == u32::MAX {
            return Err(TransferError::ProtocolViolation);
        }
        let header = BinaryRecordHeader {
            kind: TransferKindDto::SecretPassword,
            record_type: BinaryRecordType::Cancel,
            record_seq: socket_state.send_seq[direction_slot],
            gateway_epoch: socket_state.context.gateway_epoch.clone(),
            transfer_id: transfer_id.clone(),
            chunk_index: 0,
            chunk_count: 0,
            total_bytes: 0,
        };
        let encoded = encode_binary_record_header(&header, &[], direction)
            .map_err(|_| TransferError::ProtocolViolation)?;
        let mut staging = self.reserve_frame(socket, encoded.len())?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(encoded.len())
            .map_err(|_| TransferError::AllocationFailed)?;
        bytes.extend_from_slice(&encoded);
        staging.resize(bytes.capacity())?;
        let pending =
            self.socket(socket).expect("socket exists").send_pending[direction_slot].clone();
        pending.store(true, Ordering::Relaxed);
        Ok(PreparedTransferRecord {
            socket,
            transfer_id,
            direction,
            record_seq: header.record_seq,
            chunk_index: 0,
            record_type: BinaryRecordType::Cancel,
            bytes: Zeroizing::new(bytes),
            _staging: staging,
            pending,
            known_secret_upload_cancel_context: Some((
                expected_gateway_epoch,
                expected_lease_generation,
            )),
            committed: false,
        })
    }

    pub fn close_connection(
        &mut self,
        socket: TransferSocketId,
        now_ms: u64,
    ) -> Result<(), TransferError> {
        let slot = self
            .sockets
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|state| state.id == socket))
            .ok_or(TransferError::UnknownConnection)?;
        if let Some(state) = slot.as_ref() {
            state.handoff_validity.store(false, Ordering::Release);
        }
        *slot = None;
        for index in 0..MAX_PROCESS_PERMITS {
            if self.permits[index]
                .as_ref()
                .is_some_and(|entry| entry.socket == socket)
            {
                self.release_permit(index, now_ms)?;
            }
        }
        Ok(())
    }

    pub fn expire(&mut self, now_ms: u64) -> ExpirationBatch {
        self.expire_matching(None, now_ms)
    }

    /// Expire only transfers owned by `socket`. Each WebSocket owner must use
    /// this method so its maintenance timer cannot consume another socket's
    /// timeout events.
    pub fn expire_socket(
        &mut self,
        socket: TransferSocketId,
        now_ms: u64,
    ) -> Result<ExpirationBatch, TransferError> {
        self.socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        Ok(self.expire_matching(Some(socket), now_ms))
    }

    fn expire_matching(
        &mut self,
        socket: Option<TransferSocketId>,
        now_ms: u64,
    ) -> ExpirationBatch {
        let mut expired = ExpirationBatch::new();
        for slot in &mut self.tombstones {
            if slot
                .as_ref()
                .is_some_and(|tombstone| tombstone.expires_ms <= now_ms)
            {
                *slot = None;
            }
        }
        for index in 0..MAX_PROCESS_PERMITS {
            let Some(entry) = self.permits[index].as_ref() else {
                continue;
            };
            if socket.is_some_and(|socket| entry.socket != socket) {
                continue;
            }
            if permit_expired(entry, now_ms) {
                let event = ExpiredTransfer {
                    transfer_id: entry.permit.transfer_id.clone(),
                    kind: entry.permit.kind,
                    consumer: entry.permit.consumer,
                    request_id: entry.permit.request_id.clone(),
                };
                if self.release_permit(index, now_ms).is_ok() {
                    expired.items[expired.len] = Some(event);
                    expired.len += 1;
                }
            }
        }
        expired
    }

    fn reject_expired_permit(&mut self, index: usize, now_ms: u64) -> Result<(), TransferError> {
        if self
            .permits
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|entry| permit_expired(entry, now_ms))
        {
            let _ = self.release_permit(index, now_ms);
            return Err(TransferError::Expired);
        }
        Ok(())
    }

    /// Epoch or lease changes invalidate all permits on the socket before new
    /// authority becomes active. Sequence counters reset only for a new epoch.
    pub fn update_context(
        &mut self,
        socket: TransferSocketId,
        context: TransferSocketContext,
        now_ms: u64,
    ) -> Result<usize, TransferError> {
        let old = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?
            .context
            .clone();
        if old == context {
            return Ok(0);
        }
        if old.gateway_epoch != context.gateway_epoch {
            self.close_connection(socket, now_ms)?;
            return Err(TransferError::UnknownConnection);
        }
        let mut removed = 0;
        if let Some(state) = self.socket(socket) {
            state.handoff_validity.store(false, Ordering::Release);
        }
        for index in 0..MAX_PROCESS_PERMITS {
            if self.permits[index]
                .as_ref()
                .is_some_and(|entry| entry.socket == socket)
            {
                self.release_permit(index, now_ms)?;
                removed += 1;
            }
        }
        let state = self
            .socket_mut(socket)
            .ok_or(TransferError::UnknownConnection)?;
        state.context = context;
        state.handoff_validity = Arc::new(AtomicBool::new(true));
        Ok(removed)
    }

    /// Invalidate transfers bound to a session generation that is no longer
    /// current; `None` means the session is closed.
    pub fn update_session_generation(
        &mut self,
        socket: TransferSocketId,
        session_id: &CanonicalUuid,
        current_generation: Option<u64>,
        now_ms: u64,
    ) -> Result<usize, TransferError> {
        if self.socket(socket).is_none() {
            return Err(TransferError::UnknownConnection);
        }
        let mut removed = 0;
        for index in 0..MAX_PROCESS_PERMITS {
            let invalid = self.permits[index].as_ref().is_some_and(|entry| {
                entry.socket == socket
                    && entry.permit.session.as_ref().is_some_and(|binding| {
                        &binding.session_id == session_id
                            && Some(binding.generation) != current_generation
                    })
            });
            if invalid {
                self.release_permit(index, now_ms)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Close one exact session generation, invalidating its permits while
    /// retaining fully sent gateway RDP frames whose ACK may still be in
    /// flight. The returned transfer IDs remain subject to the ordinary
    /// inbound ACK validation and permit expiry rules.
    ///
    /// This is deliberately separate from `update_session_generation`, which
    /// remains the strict invalidation path for session-generation changes.
    pub fn close_session_generation(
        &mut self,
        socket: TransferSocketId,
        session_id: &CanonicalUuid,
        generation: u64,
        now_ms: u64,
    ) -> Result<Vec<CanonicalUuid>, TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        let endpoint = socket_state.context.endpoint;
        let lease_generation = socket_state.context.lease_generation;

        let matches_closed_generation = |entry: &PermitEntry| {
            entry.socket == socket
                && entry.permit.session.as_ref().is_some_and(|binding| {
                    &binding.session_id == session_id && binding.generation == generation
                })
        };
        let can_finish_rdp_ack = |entry: &PermitEntry| {
            endpoint == TransferEndpoint::Gateway
                && lease_generation == entry.permit.lease_generation
                && entry.permit.kind == TransferKindDto::RdpFrame
                && entry.permit.direction == TransferDirection::GatewayToBrowser
                && entry.state == PermitState::CompleteAwaitingAck
                && entry.next_chunk == entry.chunk_count
                && !entry.active_send
        };

        // Reserve before mutating the registry so allocation failure leaves
        // every permit untouched. The result is bounded by the fixed permit
        // table, never by peer-provided data.
        let preserve_count = self
            .permits
            .iter()
            .flatten()
            .filter(|entry| matches_closed_generation(entry) && can_finish_rdp_ack(entry))
            .count();
        let mut preserved = Vec::new();
        preserved
            .try_reserve_exact(preserve_count.min(MAX_PROCESS_PERMITS))
            .map_err(|_| TransferError::AllocationFailed)?;

        for index in 0..MAX_PROCESS_PERMITS {
            let Some(entry) = self.permits[index].as_ref() else {
                continue;
            };
            if !matches_closed_generation(entry) {
                continue;
            }
            if can_finish_rdp_ack(entry) {
                preserved.push(entry.permit.transfer_id.clone());
            } else {
                self.release_permit(index, now_ms)?;
            }
        }
        Ok(preserved)
    }

    fn socket(&self, socket: TransferSocketId) -> Option<&SocketState> {
        self.sockets
            .iter()
            .flatten()
            .find(|state| state.id == socket)
    }

    fn socket_mut(&mut self, socket: TransferSocketId) -> Option<&mut SocketState> {
        self.sockets
            .iter_mut()
            .flatten()
            .find(|state| state.id == socket)
    }

    fn find_permit(&self, socket: TransferSocketId, transfer_id: &CanonicalUuid) -> Option<usize> {
        self.permits.iter().position(|entry| {
            entry.as_ref().is_some_and(|entry| {
                entry.socket == socket && &entry.permit.transfer_id == transfer_id
            })
        })
    }

    fn find_late_cancel_tombstone(
        &self,
        socket: TransferSocketId,
        transfer_id: &CanonicalUuid,
        gateway_epoch: &CanonicalUuid,
        kind: TransferKindDto,
        direction: TransferDirection,
        now_ms: u64,
    ) -> Option<usize> {
        self.tombstones.iter().position(|slot| {
            slot.as_ref().is_some_and(|tombstone| {
                &tombstone.id == transfer_id
                    && tombstone.expires_ms > now_ms
                    && tombstone.late_cancel.as_ref().is_some_and(|binding| {
                        binding.socket == socket
                            && &binding.gateway_epoch == gateway_epoch
                            && binding.kind == kind
                            && binding.direction == direction
                    })
            })
        })
    }

    fn preflight_transfer(
        &self,
        socket: TransferSocketId,
        bytes: usize,
    ) -> Result<(), TransferError> {
        let socket_state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        if socket_state
            .reserved_bytes
            .load(Ordering::Relaxed)
            .saturating_add(bytes)
            > MAX_CONNECTION_RESERVED_BYTES
            || self
                .reserved_bytes
                .load(Ordering::Relaxed)
                .saturating_add(bytes)
                > MAX_PROCESS_RESERVED_BYTES
        {
            return Err(TransferError::ResourceLimit);
        }
        Ok(())
    }

    fn reserve_frame(
        &self,
        socket: TransferSocketId,
        requested: usize,
    ) -> Result<FrameReservation, TransferError> {
        let state = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?;
        FrameReservation::reserve(
            &self.frame_staging_bytes,
            &state.frame_staging_bytes,
            requested,
        )
    }

    fn reserve_transfer(
        &self,
        socket: TransferSocketId,
        bytes: usize,
    ) -> Result<TransferReservation, TransferError> {
        self.preflight_transfer(socket, bytes)?;
        let connection = self
            .socket(socket)
            .ok_or(TransferError::UnknownConnection)?
            .reserved_bytes
            .clone();
        self.reserved_bytes.fetch_add(bytes, Ordering::Relaxed);
        connection.fetch_add(bytes, Ordering::Relaxed);
        Ok(TransferReservation {
            global: self.reserved_bytes.clone(),
            connection,
            bytes,
        })
    }

    fn release_assembler(&mut self, index: usize) -> Result<(), TransferError> {
        let (entry_socket, direction) = self.permits[index]
            .as_ref()
            .map(|entry| (entry.socket, direction_index(entry.permit.direction)))
            .ok_or(TransferError::ProtocolViolation)?;
        let socket_owns_slot = self
            .socket(entry_socket)
            .is_some_and(|socket| socket.active[direction] == Some(index));
        if socket_owns_slot {
            self.active_assemblers[direction] = self.active_assemblers[direction]
                .checked_sub(1)
                .ok_or(TransferError::ProtocolViolation)?;
            self.socket_mut(entry_socket)
                .expect("validated socket exists")
                .active[direction] = None;
        } else {
            return Err(TransferError::ProtocolViolation);
        }
        Ok(())
    }

    fn finish_assembly(&mut self, entry: &PermitEntry, index: usize) -> Result<(), TransferError> {
        let direction = direction_index(entry.permit.direction);
        if entry.state == PermitState::Assembling {
            self.active_assemblers[direction] = self.active_assemblers[direction]
                .checked_sub(1)
                .ok_or(TransferError::ProtocolViolation)?;
        }
        if (entry.active_send || entry.state == PermitState::Assembling)
            && let Some(socket) = self.socket_mut(entry.socket)
            && socket.active[direction] == Some(index)
        {
            socket.active[direction] = None;
        }
        Ok(())
    }

    fn release_permit(&mut self, index: usize, now_ms: u64) -> Result<(), TransferError> {
        let entry = self.permits[index]
            .take()
            .ok_or(TransferError::ProtocolViolation)?;
        self.finish_assembly(&entry, index)?;
        self.add_tombstone(entry.permit.transfer_id, now_ms, None)
    }

    fn add_tombstone(
        &mut self,
        id: CanonicalUuid,
        now_ms: u64,
        late_cancel: Option<LateCancelBinding>,
    ) -> Result<(), TransferError> {
        if self
            .tombstones
            .iter()
            .flatten()
            .any(|tombstone| tombstone.id == id)
        {
            return Err(TransferError::DuplicateTransferId);
        }
        let Some(slot) = self.tombstones.iter_mut().find(|slot| slot.is_none()) else {
            return Err(TransferError::TombstoneLimit);
        };
        *slot = Some(Tombstone {
            id,
            expires_ms: now_ms.saturating_add(TOMBSTONE_TTL_MS),
            late_cancel,
        });
        Ok(())
    }
}

fn direction_index(direction: TransferDirection) -> usize {
    match direction {
        TransferDirection::BrowserToGateway => 0,
        TransferDirection::GatewayToBrowser => 1,
    }
}

fn permit_expired(entry: &PermitEntry, now_ms: u64) -> bool {
    now_ms.saturating_sub(entry.created_ms) >= PERMIT_TTL_MS
        || (entry.state == PermitState::Assembling
            && now_ms.saturating_sub(entry.last_progress_ms) >= ASSEMBLY_IDLE_TTL_MS)
}

fn opposite_direction(direction: TransferDirection) -> TransferDirection {
    match direction {
        TransferDirection::BrowserToGateway => TransferDirection::GatewayToBrowser,
        TransferDirection::GatewayToBrowser => TransferDirection::BrowserToGateway,
    }
}

/// A one-record WebSocket staging buffer. It owns no retry copy of the full
/// transfer and zeroizes even the bounded frame copy when dropped.
pub struct PreparedTransferRecord {
    socket: TransferSocketId,
    transfer_id: CanonicalUuid,
    direction: TransferDirection,
    record_seq: u32,
    chunk_index: u32,
    record_type: BinaryRecordType,
    bytes: Zeroizing<Vec<u8>>,
    _staging: FrameReservation,
    pending: Arc<AtomicBool>,
    known_secret_upload_cancel_context: Option<(CanonicalUuid, u64)>,
    committed: bool,
}

impl Drop for PreparedTransferRecord {
    fn drop(&mut self) {
        if !self.committed {
            self.pending.store(false, Ordering::Relaxed);
        }
    }
}

impl fmt::Debug for PreparedTransferRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedTransferRecord")
            .field("transfer_id", &self.transfer_id)
            .field("direction", &self.direction)
            .field("chunk_index", &self.chunk_index)
            .field(
                "bytes",
                &format_args!("<redacted: {} bytes>", self.bytes.len()),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DropSignal(Arc<AtomicUsize>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn quick_connect_password_consumers_are_secret_password_and_sessionless() {
        for consumer in [
            TransferConsumer::QuickConnectSshPassword,
            TransferConsumer::QuickConnectRdpPassword,
        ] {
            assert!(consumer.accepts(TransferKindDto::SecretPassword));
            assert!(!consumer.accepts(TransferKindDto::SecretSshKey));
            assert!(!consumer.requires_session());
        }
    }

    #[test]
    fn keyboard_interactive_answers_are_session_bound_secret_passwords() {
        assert!(
            TransferConsumer::KeyboardInteractiveAnswer.accepts(TransferKindDto::SecretPassword)
        );
        assert!(
            !TransferConsumer::KeyboardInteractiveAnswer.accepts(TransferKindDto::SecretSshKey)
        );
        assert!(TransferConsumer::KeyboardInteractiveAnswer.requires_session());
    }

    #[test]
    fn keyboard_interactive_permit_can_be_revoked_without_affecting_other_lanes() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let permit = TransferPermit {
            transfer_id: test_id(701),
            kind: TransferKindDto::SecretPassword,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::KeyboardInteractiveAnswer,
            request_id: Some(test_id(702)),
            lease_generation: 1,
            session: Some(TransferSessionBinding {
                session_id: test_id(703),
                generation: 4,
            }),
        };
        registry.register_permit(socket, permit, 10).unwrap();
        registry
            .cancel_keyboard_interactive_permit(socket, &test_id(701), 11)
            .unwrap();
        assert_eq!(
            registry.cancel_keyboard_interactive_permit(socket, &test_id(701), 12),
            Err(TransferError::ProtocolViolation)
        );
    }

    #[test]
    fn sensitive_content_classification_does_not_change_secret_transfer_permission() {
        assert!(TransferKindDto::Import.contains_sensitive_payload());
        assert!(!TransferKindDto::Import.is_secret());
        assert!(TransferKindDto::SecretPassword.contains_sensitive_payload());
        assert!(TransferKindDto::SecretPassword.is_secret());
        assert!(!TransferKindDto::Export.contains_sensitive_payload());
        assert!(!TransferKindDto::Export.is_secret());
    }

    #[test]
    fn secret_parts_round_trip_without_copy_and_keep_retention_until_drop() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let bytes = Zeroizing::new(b"secret-payload".to_vec());
        let allocation = bytes.as_ptr();
        let payload =
            TransferPayload::from_secret_parts(bytes, Some(Box::new(DropSignal(dropped.clone()))));
        assert_eq!(payload.as_bytes().as_ptr(), allocation);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        let (bytes, retention) = payload.into_secret_parts();
        assert_eq!(bytes.as_ptr(), allocation);
        assert_eq!(bytes.as_slice(), b"secret-payload");
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        drop(retention);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    fn id(value: &str) -> CanonicalUuid {
        serde_json::from_str(&format!("\"00000000-0000-4000-8000-{value}\"")).unwrap()
    }

    fn test_id(value: u128) -> CanonicalUuid {
        CanonicalUuid(Uuid::from_u128(value))
    }

    fn test_socket(
        registry: &mut TransferRegistry,
        endpoint: TransferEndpoint,
    ) -> TransferSocketId {
        registry
            .open_connection(TransferSocketContext {
                endpoint,
                gateway_epoch: test_id(1),
                lease_generation: 1,
            })
            .unwrap()
    }

    fn test_clipboard_permit(transfer_id: u128, direction: TransferDirection) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::ClipboardText,
            direction,
            consumer: TransferConsumer::ClipboardPaste,
            request_id: Some(test_id(transfer_id + 10_000)),
            lease_generation: 1,
            session: Some(TransferSessionBinding {
                session_id: test_id(2),
                generation: 1,
            }),
        }
    }

    #[test]
    fn known_secret_upload_cancel_is_permit_free_and_advances_browser_sequence() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let transfer_id = test_id(0x55);
        let epoch = test_id(1);
        let cancel = registry
            .prepare_known_secret_upload_cancel(socket, transfer_id.clone(), epoch.clone(), 1)
            .unwrap();
        let frame = registry.outbound_record_bytes(&cancel);
        let record = parse_binary_record(frame, TransferDirection::BrowserToGateway).unwrap();
        assert_eq!(record.header.kind, TransferKindDto::SecretPassword);
        assert_eq!(record.header.record_type, BinaryRecordType::Cancel);
        assert_eq!(record.header.record_seq, 0);
        assert_eq!(record.header.gateway_epoch, epoch);
        assert_eq!(record.header.transfer_id, transfer_id);
        assert_eq!(record.header.chunk_index, 0);
        assert_eq!(record.header.chunk_count, 0);
        assert_eq!(record.header.total_bytes, 0);
        assert!(record.payload().is_empty());

        registry.outbound_record_sent(cancel, 1).unwrap();
        let next = registry
            .prepare_known_secret_upload_cancel(socket, test_id(0x56), test_id(1), 1)
            .unwrap();
        let next = parse_binary_record(
            registry.outbound_record_bytes(&next),
            TransferDirection::BrowserToGateway,
        )
        .unwrap();
        assert_eq!(next.header.record_seq, 1);
    }

    #[test]
    fn known_secret_upload_cancel_rejects_stale_socket_context() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        assert!(matches!(
            registry.prepare_known_secret_upload_cancel(socket, test_id(0x57), test_id(2), 1),
            Err(TransferError::AuthorityChanged)
        ));
        assert!(matches!(
            registry.prepare_known_secret_upload_cancel(socket, test_id(0x58), test_id(1), 2),
            Err(TransferError::AuthorityChanged)
        ));
        let gateway_socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        assert!(matches!(
            registry.prepare_known_secret_upload_cancel(
                gateway_socket,
                test_id(0x59),
                test_id(1),
                1
            ),
            Err(TransferError::AuthorityChanged)
        ));
    }

    #[test]
    fn known_secret_upload_cancel_never_bypasses_a_registered_permit() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let transfer_id = test_id(0x5a);
        registry
            .register_permit(
                socket,
                TransferPermit {
                    transfer_id: transfer_id.clone(),
                    kind: TransferKindDto::SecretPassword,
                    direction: TransferDirection::BrowserToGateway,
                    consumer: TransferConsumer::QuickConnectSshPassword,
                    request_id: Some(test_id(0x5b)),
                    lease_generation: 1,
                    session: None,
                },
                1,
            )
            .unwrap();
        assert!(matches!(
            registry.prepare_known_secret_upload_cancel(socket, transfer_id, test_id(1), 1),
            Err(TransferError::AuthorityChanged)
        ));
    }

    fn test_clipboard_offer_permit(transfer_id: u128) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::ClipboardText,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::RemoteClipboardOffer,
            request_id: None,
            lease_generation: 1,
            session: Some(TransferSessionBinding {
                session_id: test_id(2),
                generation: 1,
            }),
        }
    }

    fn test_workspace_permit(transfer_id: u128) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::WorkspaceSnapshot,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::WorkspaceSnapshot,
            request_id: Some(test_id(transfer_id + 10_000)),
            lease_generation: 1,
            session: None,
        }
    }

    fn test_import_permit(transfer_id: u128, request_id: Option<u128>) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::Import,
            direction: TransferDirection::BrowserToGateway,
            consumer: TransferConsumer::ImportPreview,
            request_id: request_id.map(test_id),
            lease_generation: 1,
            session: None,
        }
    }

    fn test_record(
        header: BinaryRecordHeader,
        direction: TransferDirection,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut bytes = encode_binary_record_header(&header, payload, direction)
            .unwrap()
            .to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    fn acknowledge_test_inbound_transfer(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        permit: TransferPermit,
        direction: TransferDirection,
    ) {
        let transfer_id = permit.transfer_id.clone();
        let transfer_kind = permit.kind;
        let session = permit.session.clone();
        registry.register_permit(socket, permit, 0).unwrap();
        let mut data = test_record(
            BinaryRecordHeader {
                kind: transfer_kind,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 1,
            },
            direction,
            b"x",
        );
        assert_eq!(
            registry.receive_binary(socket, direction, &mut data, 1),
            Ok(TransferProgress::AckRequired)
        );
        let ack = registry
            .prepare_ack(socket, transfer_id.clone(), 2)
            .unwrap();
        registry.outbound_record_sent(ack, 3).unwrap();
        let completed = registry
            .acknowledge_received(socket, transfer_id, 3)
            .unwrap();
        drop(
            registry
                .validate_completed(completed, session.as_ref())
                .unwrap(),
        );
    }

    fn acknowledge_test_inbound_clipboard(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        transfer_id: u128,
        direction: TransferDirection,
    ) {
        let permit = match direction {
            TransferDirection::BrowserToGateway => test_clipboard_permit(transfer_id, direction),
            TransferDirection::GatewayToBrowser => test_clipboard_offer_permit(transfer_id),
        };
        acknowledge_test_inbound_transfer(registry, socket, permit, direction);
    }

    fn complete_test_import(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        transfer_id: u128,
        with_request: bool,
    ) -> ValidatedCompletedTransfer {
        let permit = test_import_permit(transfer_id, with_request.then_some(transfer_id + 10_000));
        registry.register_permit(socket, permit, 0).unwrap();
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::Import,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(transfer_id),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 7,
            },
            TransferDirection::BrowserToGateway,
            b"import!",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut data, 1,),
            Ok(TransferProgress::AckRequired)
        );
        let ack = registry
            .prepare_ack(socket, test_id(transfer_id), 2)
            .unwrap();
        registry.outbound_record_sent(ack, 3).unwrap();
        let completed = registry
            .acknowledge_received(socket, test_id(transfer_id), 3)
            .unwrap();
        registry.validate_completed(completed, None).unwrap()
    }

    #[test]
    fn import_payload_moves_zeroizing_allocation_and_transfer_credit() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let completed = complete_test_import(&mut registry, socket, 130, true);
        let allocation = completed.as_bytes().as_ptr();
        let payload = completed.into_import_payload(&test_id(10_130)).unwrap();
        let (bytes, retention) = payload.into_parts();
        assert_eq!(bytes.as_ptr(), allocation);
        assert_eq!(bytes.as_slice(), b"import!");
        assert!(retention.is_authority_valid());
        assert_eq!(registry.usage().pending_handoffs, 1);
        drop(retention);
        assert_eq!(registry.usage().pending_handoffs, 0);
    }

    #[test]
    fn import_payload_requires_exact_request_bound_browser_import() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let completed = complete_test_import(&mut registry, socket, 131, false);
        assert_eq!(
            completed.into_import_payload(&test_id(10_131)).unwrap_err(),
            TransferError::InvalidPermit
        );
    }

    #[test]
    fn import_payload_rejects_a_different_request_even_with_import_permit() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let completed = complete_test_import(&mut registry, socket, 132, true);
        assert_eq!(
            completed.into_import_payload(&test_id(99_999)).unwrap_err(),
            TransferError::InvalidPermit
        );
    }

    fn test_rdp_surface_permit(transfer_id: u128) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::RdpFrame,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::RdpSurface,
            request_id: None,
            lease_generation: 1,
            session: Some(TransferSessionBinding {
                session_id: test_id(2),
                generation: 1,
            }),
        }
    }

    fn test_rdp_permit_for(transfer_id: u128, session_id: u128, generation: u64) -> TransferPermit {
        TransferPermit {
            transfer_id: test_id(transfer_id),
            kind: TransferKindDto::RdpFrame,
            direction: TransferDirection::GatewayToBrowser,
            consumer: TransferConsumer::RdpSurface,
            request_id: None,
            lease_generation: 1,
            session: Some(TransferSessionBinding {
                session_id: test_id(session_id),
                generation,
            }),
        }
    }

    fn queue_and_send_rdp(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        transfer_id: u128,
        session_id: u128,
        generation: u64,
        payload: &[u8],
        now_ms: u64,
    ) {
        registry
            .queue_outbound(
                socket,
                test_rdp_permit_for(transfer_id, session_id, generation),
                payload,
                now_ms,
            )
            .unwrap();
        let chunk_count = payload.len().div_ceil(MAX_RDP_FRAME_CHUNK_BYTES);
        for _ in 0..chunk_count {
            let record = registry
                .prepare_outbound_record(socket, test_id(transfer_id), now_ms + 1)
                .unwrap();
            registry.outbound_record_sent(record, now_ms + 1).unwrap();
        }
    }

    fn closed_rdp_registry(
        transfer_id: u128,
        session_id: u128,
    ) -> (TransferRegistry, TransferSocketId) {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let session_id = test_id(session_id);
        queue_and_send_rdp(
            &mut registry,
            socket,
            transfer_id,
            session_id.0.as_u128(),
            1,
            b"fully-sent-frame",
            0,
        );
        assert_eq!(
            registry
                .close_session_generation(socket, &session_id, 1, 2)
                .unwrap(),
            vec![test_id(transfer_id)]
        );
        (registry, socket)
    }

    fn receive_outbound_rdp_ack(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        transfer_id: u128,
        record_seq: u32,
        now_ms: u64,
    ) -> Result<TransferProgress, TransferError> {
        let mut ack = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::RdpFrame,
                record_type: BinaryRecordType::Ack,
                record_seq,
                gateway_epoch: test_id(1),
                transfer_id: test_id(transfer_id),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::BrowserToGateway,
            &[],
        );
        registry.receive_binary(
            socket,
            TransferDirection::BrowserToGateway,
            &mut ack,
            now_ms,
        )
    }

    fn test_cancel_record(
        kind: TransferKindDto,
        transfer_id: u128,
        direction: TransferDirection,
        record_seq: u32,
        gateway_epoch: u128,
    ) -> Vec<u8> {
        test_record(
            BinaryRecordHeader {
                kind,
                record_type: BinaryRecordType::Cancel,
                record_seq,
                gateway_epoch: test_id(gateway_epoch),
                transfer_id: test_id(transfer_id),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            direction,
            &[],
        )
    }

    #[test]
    fn tombstones_remain_within_the_fixed_memory_budget() {
        let slot_bytes = std::mem::size_of::<Option<Tombstone>>();
        assert!(slot_bytes <= 64);
        assert!(MAX_PROCESS_TOMBSTONES * slot_bytes <= 256 * 1024);

        let registry = TransferRegistry::new();
        assert_eq!(registry.sockets.len(), MAX_AUTHENTICATED_CONNECTIONS);
        assert_eq!(registry.permits.len(), MAX_PROCESS_PERMITS);
        assert_eq!(registry.tombstones.len(), MAX_PROCESS_TOMBSTONES);
        assert!(std::mem::size_of_val(&registry) < 256);

        let expired = ExpirationBatch::new();
        assert_eq!(expired.items.len(), MAX_PROCESS_PERMITS);
    }

    #[test]
    fn late_cancel_is_one_shot_inert_and_preserves_another_active_assembly() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let acknowledged_id = 0xabc1;
        acknowledge_test_inbound_transfer(
            &mut registry,
            socket,
            test_rdp_surface_permit(acknowledged_id),
            TransferDirection::GatewayToBrowser,
        );

        let active_id = 0xabc2;
        registry
            .register_permit(socket, test_clipboard_offer_permit(active_id), 4)
            .unwrap();
        let mut first_chunk = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(active_id),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            &vec![b'b'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut first_chunk,
                5
            ),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));
        let before_late_cancel = registry.usage();

        let mut late_cancel = test_cancel_record(
            TransferKindDto::RdpFrame,
            acknowledged_id,
            TransferDirection::GatewayToBrowser,
            2,
            1,
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut late_cancel,
                6
            ),
            Ok(TransferProgress::LateCancelIgnored)
        );
        assert_eq!(registry.usage(), before_late_cancel);

        // The accepted late CANCEL consumed inbound sequence 2 without
        // disturbing the active transfer; its final record remains sequence 3.
        let mut final_chunk = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 3,
                gateway_epoch: test_id(1),
                transfer_id: test_id(active_id),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            b"c",
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut final_chunk,
                7
            ),
            Ok(TransferProgress::AckRequired)
        );

        let mut duplicate_cancel = test_cancel_record(
            TransferKindDto::RdpFrame,
            acknowledged_id,
            TransferDirection::GatewayToBrowser,
            4,
            1,
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut duplicate_cancel,
                8
            ),
            Err(TransferError::ProtocolViolation)
        );
    }

    #[test]
    fn gateway_receiver_ignores_one_matching_late_cancel_after_its_ack() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let acknowledged_id = 0xabc3;
        acknowledge_test_inbound_clipboard(
            &mut registry,
            socket,
            acknowledged_id,
            TransferDirection::BrowserToGateway,
        );
        let mut late_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            acknowledged_id,
            TransferDirection::BrowserToGateway,
            1,
            1,
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut late_cancel,
                4
            ),
            Ok(TransferProgress::LateCancelIgnored)
        );
    }

    #[test]
    fn late_cancel_requires_exact_tombstone_tuple_and_unexpired_sequence() {
        let cases = [
            (
                "kind",
                TransferKindDto::RdpFrame,
                TransferDirection::GatewayToBrowser,
                1,
                1,
                4,
            ),
            (
                "direction",
                TransferKindDto::ClipboardText,
                TransferDirection::BrowserToGateway,
                1,
                0,
                4,
            ),
            (
                "epoch",
                TransferKindDto::ClipboardText,
                TransferDirection::GatewayToBrowser,
                2,
                1,
                4,
            ),
            (
                "sequence",
                TransferKindDto::ClipboardText,
                TransferDirection::GatewayToBrowser,
                1,
                2,
                4,
            ),
            (
                "expired",
                TransferKindDto::ClipboardText,
                TransferDirection::GatewayToBrowser,
                1,
                1,
                TOMBSTONE_TTL_MS + 4,
            ),
        ];
        for (label, kind, direction, epoch, sequence, now_ms) in cases {
            let mut registry = TransferRegistry::new();
            let socket = test_socket(&mut registry, TransferEndpoint::Browser);
            let transfer_id = 0xabc4;
            acknowledge_test_inbound_clipboard(
                &mut registry,
                socket,
                transfer_id,
                TransferDirection::GatewayToBrowser,
            );
            let mut invalid = test_cancel_record(kind, transfer_id, direction, sequence, epoch);
            assert_eq!(
                registry.receive_binary(socket, direction, &mut invalid, now_ms),
                Err(TransferError::ProtocolViolation),
                "{label} mismatch must stay fatal"
            );
        }

        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let other_socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let transfer_id = 0xabc5;
        acknowledge_test_inbound_clipboard(
            &mut registry,
            socket,
            transfer_id,
            TransferDirection::GatewayToBrowser,
        );
        let mut wrong_socket = test_cancel_record(
            TransferKindDto::ClipboardText,
            transfer_id,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            registry.receive_binary(
                other_socket,
                TransferDirection::GatewayToBrowser,
                &mut wrong_socket,
                4
            ),
            Err(TransferError::ProtocolViolation)
        );

        let mut duplicate_ack = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Ack,
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(transfer_id),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::GatewayToBrowser,
            &[],
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut duplicate_ack,
                5
            ),
            Err(TransferError::ProtocolViolation)
        );

        let mut unknown_registry = TransferRegistry::new();
        let unknown_socket = test_socket(&mut unknown_registry, TransferEndpoint::Browser);
        let mut unknown_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            0xabc6,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            unknown_registry.receive_binary(
                unknown_socket,
                TransferDirection::GatewayToBrowser,
                &mut unknown_cancel,
                4
            ),
            Err(TransferError::ProtocolViolation)
        );
    }

    #[test]
    fn non_ack_retirements_never_enable_a_late_cancel() {
        // A peer CANCEL retires an active permit without an ACK provenance.
        let mut peer_cancel_registry = TransferRegistry::new();
        let peer_cancel_socket = test_socket(&mut peer_cancel_registry, TransferEndpoint::Browser);
        let peer_cancel_id = 0xabc7;
        peer_cancel_registry
            .register_permit(
                peer_cancel_socket,
                test_clipboard_offer_permit(peer_cancel_id),
                0,
            )
            .unwrap();
        let mut initial_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            peer_cancel_id,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            peer_cancel_registry.receive_binary(
                peer_cancel_socket,
                TransferDirection::GatewayToBrowser,
                &mut initial_cancel,
                1
            ),
            Ok(TransferProgress::Cancelled)
        );
        let mut late_peer_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            peer_cancel_id,
            TransferDirection::GatewayToBrowser,
            1,
            1,
        );
        assert_eq!(
            peer_cancel_registry.receive_binary(
                peer_cancel_socket,
                TransferDirection::GatewayToBrowser,
                &mut late_peer_cancel,
                2
            ),
            Err(TransferError::ProtocolViolation)
        );

        // A locally sent CANCEL also creates only an ordinary replay tombstone.
        let mut local_cancel_registry = TransferRegistry::new();
        let local_cancel_socket =
            test_socket(&mut local_cancel_registry, TransferEndpoint::Browser);
        let local_cancel_id = 0xabc8;
        local_cancel_registry
            .register_permit(
                local_cancel_socket,
                test_clipboard_permit(local_cancel_id, TransferDirection::BrowserToGateway),
                0,
            )
            .unwrap();
        let cancel = local_cancel_registry
            .prepare_cancel(
                local_cancel_socket,
                test_id(local_cancel_id),
                TransferDirection::BrowserToGateway,
            )
            .unwrap();
        local_cancel_registry
            .outbound_record_sent(cancel, 1)
            .unwrap();
        let mut late_local_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            local_cancel_id,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            local_cancel_registry.receive_binary(
                local_cancel_socket,
                TransferDirection::GatewayToBrowser,
                &mut late_local_cancel,
                2
            ),
            Err(TransferError::ProtocolViolation)
        );

        // Expiration cannot be mistaken for an ACKed inbound transfer.
        let mut expired_registry = TransferRegistry::new();
        let expired_socket = test_socket(&mut expired_registry, TransferEndpoint::Browser);
        let expired_id = 0xabc9;
        expired_registry
            .register_permit(expired_socket, test_clipboard_offer_permit(expired_id), 0)
            .unwrap();
        expired_registry
            .expire_socket(expired_socket, PERMIT_TTL_MS)
            .unwrap();
        let mut late_expired_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            expired_id,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            expired_registry.receive_binary(
                expired_socket,
                TransferDirection::GatewayToBrowser,
                &mut late_expired_cancel,
                PERMIT_TTL_MS + 1
            ),
            Err(TransferError::ProtocolViolation)
        );

        // A closed socket's tombstones cannot authorize a cancel on a new
        // socket instance, even when the process epoch is unchanged.
        let mut closed_registry = TransferRegistry::new();
        let closed_socket = test_socket(&mut closed_registry, TransferEndpoint::Browser);
        let closed_id = 0xabca;
        closed_registry
            .register_permit(closed_socket, test_clipboard_offer_permit(closed_id), 0)
            .unwrap();
        closed_registry.close_connection(closed_socket, 1).unwrap();
        let new_socket = test_socket(&mut closed_registry, TransferEndpoint::Browser);
        let mut late_closed_cancel = test_cancel_record(
            TransferKindDto::ClipboardText,
            closed_id,
            TransferDirection::GatewayToBrowser,
            0,
            1,
        );
        assert_eq!(
            closed_registry.receive_binary(
                new_socket,
                TransferDirection::GatewayToBrowser,
                &mut late_closed_cancel,
                2
            ),
            Err(TransferError::ProtocolViolation)
        );
    }

    #[test]
    fn clipboard_completion_moves_exact_utf8_allocation_and_retains_handoff_until_drop() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let transfer_id = test_id(75);
        let binding = TransferSessionBinding {
            session_id: test_id(2),
            generation: 1,
        };
        registry
            .register_permit(
                socket,
                test_clipboard_permit(75, TransferDirection::BrowserToGateway),
                0,
            )
            .unwrap();
        let text = "clipboard 😀";
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: text.len() as u32,
            },
            TransferDirection::BrowserToGateway,
            text.as_bytes(),
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut data, 1),
            Ok(TransferProgress::AckRequired)
        );
        let ack = registry
            .prepare_ack(socket, transfer_id.clone(), 2)
            .unwrap();
        registry.outbound_record_sent(ack, 3).unwrap();
        let completed = registry
            .acknowledge_received(socket, transfer_id, 4)
            .unwrap();
        let completed = registry
            .validate_completed(completed, Some(&binding))
            .unwrap();
        let allocation = completed.as_bytes().as_ptr();
        let retained = completed.into_clipboard_text().unwrap();
        assert_eq!(retained.as_str(), text);
        assert_eq!(retained.as_str().as_ptr(), allocation);
        assert_eq!(registry.usage().pending_handoffs, 1);
        assert!(registry.usage().reserved_transfer_bytes > 0);
        let debug = format!("{retained:?}");
        assert!(!debug.contains(text));
        assert!(debug.contains("redacted"));

        let (owned_text, retention) = retained.into_parts();
        assert_eq!(owned_text, text);
        assert_eq!(owned_text.as_ptr(), allocation);
        assert!(retention.is_authority_valid());
        assert_eq!(registry.usage().pending_handoffs, 1);
        registry.close_connection(socket, 5).unwrap();
        assert!(!retention.is_authority_valid());
        drop(retention);
        assert_eq!(registry.usage().pending_handoffs, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }

    #[test]
    fn terminal_paste_extracts_exact_utf8_allocation_and_retains_handoff_until_drop() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let transfer_id = test_id(76);
        let binding = TransferSessionBinding {
            session_id: test_id(2),
            generation: 1,
        };
        let mut permit = test_clipboard_permit(76, TransferDirection::BrowserToGateway);
        permit.consumer = TransferConsumer::TerminalPaste;
        registry.register_permit(socket, permit, 0).unwrap();
        let text = "terminal paste 😀";
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: text.len() as u32,
            },
            TransferDirection::BrowserToGateway,
            text.as_bytes(),
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut data, 1),
            Ok(TransferProgress::AckRequired)
        );
        let ack = registry
            .prepare_ack(socket, transfer_id.clone(), 2)
            .unwrap();
        registry.outbound_record_sent(ack, 3).unwrap();
        let completed = registry
            .acknowledge_received(socket, transfer_id, 4)
            .unwrap();
        let completed = registry
            .validate_completed(completed, Some(&binding))
            .unwrap();
        let allocation = completed.as_bytes().as_ptr();
        let retained = completed.into_terminal_paste().unwrap();
        let (bytes, retention) = retained.into_parts();
        assert_eq!(bytes, text.as_bytes());
        assert_eq!(bytes.as_ptr(), allocation);
        assert!(retention.is_authority_valid());
        assert_eq!(registry.usage().pending_handoffs, 1);
        registry.close_connection(socket, 5).unwrap();
        assert!(!retention.is_authority_valid());
        drop(retention);
        assert_eq!(registry.usage().pending_handoffs, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }

    #[test]
    fn pending_ack_does_not_own_direction_after_completion() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        for id in [81, 82] {
            registry
                .register_permit(
                    socket,
                    test_clipboard_permit(id, TransferDirection::BrowserToGateway),
                    0,
                )
                .unwrap();
        }

        let mut a = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(81),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 1,
            },
            TransferDirection::BrowserToGateway,
            b"a",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut a, 1),
            Ok(TransferProgress::AckRequired)
        );
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);

        let mut b_first = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(82),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            &vec![b'b'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut b_first, 2),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);

        let ack_a = registry.prepare_ack(socket, test_id(81), 3).unwrap();
        registry.outbound_record_sent(ack_a, 4).unwrap();
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);
        let completed_a = registry
            .acknowledge_received(socket, test_id(81), 5)
            .unwrap();
        drop(completed_a);
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);

        let mut b_final = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 2,
                gateway_epoch: test_id(1),
                transfer_id: test_id(82),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut b_final, 6),
            Ok(TransferProgress::AckRequired)
        );
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    }

    #[test]
    fn cancelling_completed_permit_cannot_clear_new_assembler() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        for id in [83, 84] {
            registry
                .register_permit(
                    socket,
                    test_clipboard_permit(id, TransferDirection::BrowserToGateway),
                    0,
                )
                .unwrap();
        }
        let mut a = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(83),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 1,
            },
            TransferDirection::BrowserToGateway,
            b"a",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut a, 1),
            Ok(TransferProgress::AckRequired)
        );
        let mut b_first = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(84),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            &vec![b'b'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut b_first, 2),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));

        let mut cancel_a = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Cancel,
                record_seq: 2,
                gateway_epoch: test_id(1),
                transfer_id: test_id(83),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::BrowserToGateway,
            &[],
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut cancel_a,
                3
            ),
            Ok(TransferProgress::Cancelled)
        );
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);

        let mut b_final = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 3,
                gateway_epoch: test_id(1),
                transfer_id: test_id(84),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut b_final, 4),
            Ok(TransferProgress::AckRequired)
        );
    }

    #[test]
    fn expiring_completed_permit_cannot_clear_new_assembler() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        registry
            .register_permit(
                socket,
                test_clipboard_permit(85, TransferDirection::BrowserToGateway),
                0,
            )
            .unwrap();
        let mut a = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(85),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 1,
            },
            TransferDirection::BrowserToGateway,
            b"a",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut a, 1),
            Ok(TransferProgress::AckRequired)
        );
        registry
            .register_permit(
                socket,
                test_clipboard_permit(86, TransferDirection::BrowserToGateway),
                PERMIT_TTL_MS - 1_000,
            )
            .unwrap();
        let mut b_first = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(86),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            &vec![b'b'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut b_first,
                PERMIT_TTL_MS - 1_000
            ),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));
        let expired = registry.expire_socket(socket, PERMIT_TTL_MS).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired.iter().next().unwrap().transfer_id, test_id(85));
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);
        let mut b_final = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 2,
                gateway_epoch: test_id(1),
                transfer_id: test_id(86),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut b_final,
                PERMIT_TTL_MS + 1
            ),
            Ok(TransferProgress::AckRequired)
        );
    }

    #[test]
    fn incomplete_assembler_still_rejects_interleaved_data() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        for id in [87, 88] {
            registry
                .register_permit(
                    socket,
                    test_clipboard_permit(id, TransferDirection::BrowserToGateway),
                    0,
                )
                .unwrap();
        }
        let mut a_first = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(87),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            &vec![b'a'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut a_first, 1),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));
        let mut b = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(88),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 1,
            },
            TransferDirection::BrowserToGateway,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut b, 2),
            Err(TransferError::ProtocolViolation)
        );
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(
            registry.close_connection(socket, 3),
            Err(TransferError::UnknownConnection)
        );
    }

    #[test]
    fn closing_socket_releases_incomplete_assembler_count() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        registry
            .register_permit(
                socket,
                test_clipboard_permit(89, TransferDirection::BrowserToGateway),
                0,
            )
            .unwrap();
        let mut first = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(89),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::BrowserToGateway,
            &vec![b'a'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert!(matches!(
            registry.receive_binary(socket, TransferDirection::BrowserToGateway, &mut first, 1),
            Ok(TransferProgress::AcceptedChunk { .. })
        ));
        assert_eq!(registry.usage().active_assemblers_by_direction, [1, 0]);
        registry.close_connection(socket, 2).unwrap();
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    }

    #[test]
    fn clipboard_offer_is_inspectable_only_after_exact_authority_and_text_validation() {
        let epoch = test_id(1);
        let session = TransferSessionBinding {
            session_id: test_id(2),
            generation: 1,
        };
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let transfer_id = test_id(76);
        registry
            .register_permit(socket, test_clipboard_offer_permit(76), 0)
            .unwrap();
        let text = "remote text 😀";
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: epoch.clone(),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: text.len() as u32,
            },
            TransferDirection::GatewayToBrowser,
            text.as_bytes(),
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 1),
            Ok(TransferProgress::AckRequired)
        );
        let copied = registry
            .inspect_clipboard_offer(
                socket,
                &transfer_id,
                &epoch,
                1,
                &session,
                2,
                |bytes, capacity| {
                    assert_eq!(bytes, text.as_bytes());
                    assert!(capacity >= bytes.len());
                    let mut owned = Vec::new();
                    owned
                        .try_reserve_exact(bytes.len())
                        .map_err(|_| TransferError::AllocationFailed)?;
                    owned.extend_from_slice(bytes);
                    Ok(owned)
                },
            )
            .unwrap();
        assert_eq!(copied, text.as_bytes());

        let not_called = std::cell::Cell::new(false);
        assert_eq!(
            registry.inspect_clipboard_offer(
                socket,
                &transfer_id,
                &epoch,
                2,
                &session,
                2,
                |_, _| {
                    not_called.set(true);
                    Ok(())
                },
            ),
            Err(TransferError::AuthorityChanged)
        );
        assert!(!not_called.get());
    }

    #[test]
    fn clipboard_offer_rejects_nul_before_inspector_can_ack_it() {
        let epoch = test_id(1);
        let session = TransferSessionBinding {
            session_id: test_id(2),
            generation: 1,
        };
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let transfer_id = test_id(77);
        registry
            .register_permit(socket, test_clipboard_offer_permit(77), 0)
            .unwrap();
        let payload = b"bad\0text";
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: epoch.clone(),
                transfer_id: transfer_id.clone(),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: payload.len() as u32,
            },
            TransferDirection::GatewayToBrowser,
            payload,
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 1),
            Ok(TransferProgress::AckRequired)
        );
        let not_called = std::cell::Cell::new(false);
        assert_eq!(
            registry.inspect_clipboard_offer(
                socket,
                &transfer_id,
                &epoch,
                1,
                &session,
                2,
                |_, _| {
                    not_called.set(true);
                    Ok(())
                },
            ),
            Err(TransferError::ProtocolViolation)
        );
        assert!(!not_called.get());
    }

    #[test]
    fn socket_expiry_isolated_and_idle_deadline_reclaims_assembly_credits() {
        let mut registry = TransferRegistry::new();
        let expired_socket = test_socket(&mut registry, TransferEndpoint::Browser);
        let other_socket = test_socket(&mut registry, TransferEndpoint::Browser);
        registry
            .register_permit(
                expired_socket,
                test_clipboard_permit(31, TransferDirection::GatewayToBrowser),
                0,
            )
            .unwrap();
        registry
            .register_permit(
                other_socket,
                test_clipboard_permit(32, TransferDirection::GatewayToBrowser),
                0,
            )
            .unwrap();

        let mut first_chunk = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(31),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            &vec![b'a'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert_eq!(
            registry.receive_binary(
                expired_socket,
                TransferDirection::GatewayToBrowser,
                &mut first_chunk,
                1_000,
            ),
            Ok(TransferProgress::AcceptedChunk {
                next_chunk: 1,
                chunk_count: 2,
            })
        );
        assert_eq!(registry.usage().live_permits, 2);
        assert!(registry.usage().reserved_transfer_bytes > 0);

        assert!(
            registry
                .expire_socket(expired_socket, 5_999)
                .unwrap()
                .is_empty()
        );
        let expired = registry.expire_socket(expired_socket, 6_000).unwrap();
        let event = expired.iter().next().expect("idle timeout event");
        assert_eq!(event.transfer_id, test_id(31));
        assert_eq!(event.kind, TransferKindDto::ClipboardText);
        assert_eq!(event.consumer, TransferConsumer::ClipboardPaste);
        assert_eq!(event.request_id, Some(test_id(10_031)));
        assert_eq!(expired.len(), 1);
        assert_eq!(registry.usage().live_permits, 1);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);

        let mut late_data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(31),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(
                expired_socket,
                TransferDirection::GatewayToBrowser,
                &mut late_data,
                6_001,
            ),
            Err(TransferError::ProtocolViolation)
        );
        assert_eq!(registry.usage().live_permits, 1);
        assert!(
            registry
                .expire_socket(other_socket, PERMIT_TTL_MS - 1)
                .unwrap()
                .is_empty()
        );
        let other_expired = registry.expire_socket(other_socket, PERMIT_TTL_MS).unwrap();
        assert_eq!(other_expired.len(), 1);
        assert_eq!(
            other_expired.iter().next().unwrap().transfer_id,
            test_id(32)
        );
        assert_eq!(registry.usage().live_permits, 0);
    }

    #[test]
    fn absolute_deadline_is_not_extended_by_accepted_chunks() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        registry
            .register_permit(socket, test_workspace_permit(41), 0)
            .unwrap();
        let payload = vec![b'x'; MAX_BINARY_PAYLOAD_BYTES];
        let total_bytes = 8 * MAX_BINARY_PAYLOAD_BYTES + 1;
        for chunk_index in 0..8 {
            let mut chunk = test_record(
                BinaryRecordHeader {
                    kind: TransferKindDto::WorkspaceSnapshot,
                    record_type: BinaryRecordType::Data { final_chunk: false },
                    record_seq: chunk_index,
                    gateway_epoch: test_id(1),
                    transfer_id: test_id(41),
                    chunk_index,
                    chunk_count: 9,
                    total_bytes: total_bytes as u32,
                },
                TransferDirection::GatewayToBrowser,
                &payload,
            );
            let progress_ms = 1 + u64::from(chunk_index) * 4_000;
            assert!(matches!(
                registry.receive_binary(
                    socket,
                    TransferDirection::GatewayToBrowser,
                    &mut chunk,
                    progress_ms,
                ),
                Ok(TransferProgress::AcceptedChunk { .. })
            ));
            if chunk_index < 7 {
                assert!(
                    registry
                        .expire_socket(socket, progress_ms + 3_999)
                        .unwrap()
                        .is_empty()
                );
            }
        }
        assert!(
            registry
                .expire_socket(socket, PERMIT_TTL_MS - 1)
                .unwrap()
                .is_empty()
        );
        let expired = registry.expire_socket(socket, PERMIT_TTL_MS).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired.iter().next().unwrap().transfer_id, test_id(41));
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    }

    #[test]
    fn late_ack_after_socket_expiry_is_rejected() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        registry
            .register_permit(
                socket,
                test_clipboard_permit(51, TransferDirection::GatewayToBrowser),
                0,
            )
            .unwrap();
        assert_eq!(
            registry.expire_socket(socket, PERMIT_TTL_MS).unwrap().len(),
            1
        );

        let mut late_ack = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(51),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::BrowserToGateway,
            &[],
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut late_ack,
                PERMIT_TTL_MS + 1,
            ),
            Err(TransferError::ProtocolViolation)
        );
        assert_eq!(registry.usage().live_permits, 0);
    }

    #[test]
    fn late_data_releases_assembly_without_waiting_for_socket_timer() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        registry
            .register_permit(
                socket,
                test_clipboard_permit(61, TransferDirection::GatewayToBrowser),
                0,
            )
            .unwrap();
        let mut first_chunk = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: false },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(61),
                chunk_index: 0,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            &vec![b'a'; MAX_BINARY_PAYLOAD_BYTES],
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut first_chunk,
                0,
            ),
            Ok(TransferProgress::AcceptedChunk {
                next_chunk: 1,
                chunk_count: 2,
            })
        );
        assert!(registry.usage().reserved_transfer_bytes > 0);

        let mut late_chunk = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 1,
                gateway_epoch: test_id(1),
                transfer_id: test_id(61),
                chunk_index: 1,
                chunk_count: 2,
                total_bytes: (MAX_BINARY_PAYLOAD_BYTES + 1) as u32,
            },
            TransferDirection::GatewayToBrowser,
            b"b",
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut late_chunk,
                ASSEMBLY_IDLE_TTL_MS,
            ),
            Err(TransferError::Expired)
        );
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
        assert!(
            registry
                .expire_socket(socket, ASSEMBLY_IDLE_TTL_MS)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn late_ack_releases_outbound_reservation_without_waiting_for_timer() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        registry
            .queue_outbound(
                socket,
                test_clipboard_permit(62, TransferDirection::GatewayToBrowser),
                b"outbound",
                0,
            )
            .unwrap();
        assert!(registry.usage().reserved_transfer_bytes > 0);
        let mut late_ack = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(62),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::BrowserToGateway,
            &[],
        );
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::BrowserToGateway,
                &mut late_ack,
                PERMIT_TTL_MS,
            ),
            Err(TransferError::Expired)
        );
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert!(
            registry
                .expire_socket(socket, PERMIT_TTL_MS)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn close_session_generation_preserves_only_fully_sent_rdp_for_exact_ack() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let session_id = test_id(500);
        let transfer_id = 501;
        let payload = vec![b'r'; MAX_RDP_FRAME_CHUNK_BYTES + 3];
        queue_and_send_rdp(
            &mut registry,
            socket,
            transfer_id,
            session_id.0.as_u128(),
            4,
            &payload,
            10,
        );

        assert_eq!(
            registry
                .close_session_generation(socket, &session_id, 4, 12)
                .unwrap(),
            vec![test_id(transfer_id)]
        );
        assert_eq!(registry.usage().live_permits, 1);

        // The exact ACK consumes the retiring permit normally.
        assert_eq!(
            receive_outbound_rdp_ack(&mut registry, socket, transfer_id, 0, 13),
            Ok(TransferProgress::Acknowledged)
        );
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);

        // Negative ACKs are isolated because the transport owner closes a
        // socket after each protocol violation.
        let (mut unknown_registry, unknown_socket) = closed_rdp_registry(503, 504);
        assert_eq!(
            receive_outbound_rdp_ack(&mut unknown_registry, unknown_socket, 505, 0, 3),
            Err(TransferError::ProtocolViolation)
        );

        let (mut wrong_kind_registry, wrong_kind_socket) = closed_rdp_registry(506, 507);
        let mut wrong_kind = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::TerminalSnapshot,
                record_type: BinaryRecordType::Ack,
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(506),
                chunk_index: 0,
                chunk_count: 0,
                total_bytes: 0,
            },
            TransferDirection::BrowserToGateway,
            &[],
        );
        assert_eq!(
            wrong_kind_registry.receive_binary(
                wrong_kind_socket,
                TransferDirection::BrowserToGateway,
                &mut wrong_kind,
                3,
            ),
            Err(TransferError::ProtocolViolation)
        );
    }

    #[test]
    fn close_session_generation_expires_preserved_rdp_ack_permit() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let session_id = test_id(510);
        let transfer_id = 511;
        queue_and_send_rdp(
            &mut registry,
            socket,
            transfer_id,
            session_id.0.as_u128(),
            2,
            b"fully-sent-frame",
            0,
        );
        assert_eq!(
            registry
                .close_session_generation(socket, &session_id, 2, 1)
                .unwrap(),
            vec![test_id(transfer_id)]
        );

        let expired = registry.expire_socket(socket, PERMIT_TTL_MS).unwrap();
        assert_eq!(expired.len(), 1);
        assert!(
            expired
                .iter()
                .any(|item| item.transfer_id == test_id(transfer_id))
        );
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }

    #[test]
    fn close_session_generation_invalidates_partial_non_rdp_and_exact_scope_only() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let sibling_socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        let session_id = test_id(520);

        queue_and_send_rdp(
            &mut registry,
            socket,
            521,
            session_id.0.as_u128(),
            1,
            b"fully-sent-rdp",
            0,
        );

        let mut non_rdp = test_clipboard_offer_permit(523);
        non_rdp.lease_generation = 1;
        non_rdp.session = Some(TransferSessionBinding {
            session_id: session_id.clone(),
            generation: 1,
        });
        registry
            .queue_outbound(socket, non_rdp, b"offer", 0)
            .unwrap();
        let non_rdp_record = registry
            .prepare_outbound_record(socket, test_id(523), 1)
            .unwrap();
        registry.outbound_record_sent(non_rdp_record, 1).unwrap();

        // Same session with a different generation, and the same binding on
        // another socket, are outside this close operation's exact scope.
        queue_and_send_rdp(
            &mut registry,
            socket,
            524,
            session_id.0.as_u128(),
            2,
            b"new-generation",
            0,
        );
        queue_and_send_rdp(
            &mut registry,
            sibling_socket,
            525,
            session_id.0.as_u128(),
            1,
            b"other-socket",
            0,
        );

        let partial_payload = vec![b'p'; MAX_RDP_FRAME_CHUNK_BYTES + 1];
        registry
            .queue_outbound(
                socket,
                test_rdp_permit_for(522, session_id.0.as_u128(), 1),
                &partial_payload,
                0,
            )
            .unwrap();
        let first_chunk = registry
            .prepare_outbound_record(socket, test_id(522), 1)
            .unwrap();
        registry.outbound_record_sent(first_chunk, 1).unwrap();

        assert_eq!(
            registry
                .close_session_generation(socket, &session_id, 1, 2)
                .unwrap(),
            vec![test_id(521)]
        );
        assert_eq!(registry.usage().live_permits, 3);

        assert_eq!(
            receive_outbound_rdp_ack(&mut registry, socket, 521, 0, 3),
            Ok(TransferProgress::Acknowledged)
        );
        assert_eq!(
            receive_outbound_rdp_ack(&mut registry, socket, 524, 1, 3),
            Ok(TransferProgress::Acknowledged)
        );
        assert_eq!(
            receive_outbound_rdp_ack(&mut registry, sibling_socket, 525, 0, 3),
            Ok(TransferProgress::Acknowledged)
        );
        assert_eq!(registry.usage().live_permits, 0);
    }

    #[test]
    fn outbound_record_preparation_rejects_and_releases_expired_permit() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Gateway);
        registry
            .queue_outbound(
                socket,
                test_clipboard_permit(63, TransferDirection::GatewayToBrowser),
                b"outbound",
                0,
            )
            .unwrap();
        assert!(matches!(
            registry.prepare_outbound_record(socket, test_id(63), PERMIT_TTL_MS),
            Err(TransferError::Expired)
        ));
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
    }

    #[test]
    fn ack_preparation_rejects_expired_completed_assembly() {
        let mut registry = TransferRegistry::new();
        let socket = test_socket(&mut registry, TransferEndpoint::Browser);
        registry
            .register_permit(
                socket,
                test_clipboard_permit(64, TransferDirection::GatewayToBrowser),
                0,
            )
            .unwrap();
        let mut data = test_record(
            BinaryRecordHeader {
                kind: TransferKindDto::ClipboardText,
                record_type: BinaryRecordType::Data { final_chunk: true },
                record_seq: 0,
                gateway_epoch: test_id(1),
                transfer_id: test_id(64),
                chunk_index: 0,
                chunk_count: 1,
                total_bytes: 4,
            },
            TransferDirection::GatewayToBrowser,
            b"data",
        );
        assert_eq!(
            registry.receive_binary(socket, TransferDirection::GatewayToBrowser, &mut data, 0,),
            Ok(TransferProgress::AckRequired)
        );
        assert!(matches!(
            registry.prepare_ack(socket, test_id(64), PERMIT_TTL_MS),
            Err(TransferError::Expired)
        ));
        assert_eq!(registry.usage().live_permits, 0);
        assert_eq!(registry.usage().reserved_transfer_bytes, 0);
        assert_eq!(registry.usage().active_assemblers_by_direction, [0, 0]);
    }

    fn terminal_registry(
        now_ms: u64,
    ) -> (
        TransferRegistry,
        TransferSocketId,
        CanonicalUuid,
        TransferSessionBinding,
    ) {
        let epoch = id("000000000001");
        let session = TransferSessionBinding {
            session_id: id("000000000002"),
            generation: 9,
        };
        let transfer = id("000000000003");
        let mut registry = TransferRegistry::new();
        let socket = registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: 4,
            })
            .unwrap();
        registry
            .register_permit(
                socket,
                TransferPermit {
                    transfer_id: transfer.clone(),
                    kind: TransferKindDto::TerminalSnapshot,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::TerminalSurface,
                    request_id: None,
                    lease_generation: 4,
                    session: Some(session.clone()),
                },
                now_ms,
            )
            .unwrap();
        (registry, socket, transfer, session)
    }

    fn complete_terminal(
        registry: &mut TransferRegistry,
        socket: TransferSocketId,
        transfer: &CanonicalUuid,
        now_ms: u64,
    ) {
        let epoch = id("000000000001");
        let payload = b"terminal-payload";
        let header = BinaryRecordHeader {
            kind: TransferKindDto::TerminalSnapshot,
            record_type: BinaryRecordType::Data { final_chunk: true },
            record_seq: 0,
            gateway_epoch: epoch,
            transfer_id: transfer.clone(),
            chunk_index: 0,
            chunk_count: 1,
            total_bytes: payload.len() as u32,
        };
        let prefix =
            encode_binary_record_header(&header, payload, TransferDirection::GatewayToBrowser)
                .unwrap();
        let mut message = prefix.to_vec();
        message.extend_from_slice(payload);
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut message,
                now_ms,
            ),
            Ok(TransferProgress::AckRequired)
        );
    }

    #[test]
    fn terminal_chunk_limits_do_not_change_other_transfer_limits() {
        let mut terminal = BinaryRecordHeader {
            kind: TransferKindDto::TerminalSnapshot,
            record_type: BinaryRecordType::Data { final_chunk: false },
            record_seq: 0,
            gateway_epoch: id("000000000001"),
            transfer_id: id("000000000003"),
            chunk_index: 0,
            chunk_count: 256,
            total_bytes: 16 * 1024 * 1024,
        };
        assert!(
            encode_binary_record_header(
                &terminal,
                &vec![0; MAX_TERMINAL_SNAPSHOT_CHUNK_BYTES],
                TransferDirection::GatewayToBrowser
            )
            .is_ok()
        );
        assert_eq!(
            encode_binary_record_header(
                &terminal,
                &vec![0; MAX_TERMINAL_SNAPSHOT_CHUNK_BYTES + 1],
                TransferDirection::GatewayToBrowser
            ),
            Err(BinaryRecordError::InvalidPayloadLength)
        );
        terminal.kind = TransferKindDto::WorkspaceSnapshot;
        terminal.chunk_count = 64;
        terminal.total_bytes = 16 * 1024 * 1024;
        assert!(
            encode_binary_record_header(
                &terminal,
                &vec![0; MAX_BINARY_PAYLOAD_BYTES],
                TransferDirection::GatewayToBrowser
            )
            .is_ok()
        );
        assert_eq!(
            TransferKindDto::RdpFrame.max_total_bytes(),
            16 * 1024 * 1024
        );
        assert_eq!(TransferKindDto::RdpFrame.max_chunk_bytes(), 64 * 1024);
        assert_eq!(TransferKindDto::RdpFrame.max_chunks(), 256);
        assert_eq!(TransferKindDto::RdpFrame.wire_value(), 0x09);
        assert_eq!(
            TransferKindDto::from_wire_value(0x09),
            Ok(TransferKindDto::RdpFrame)
        );
    }

    #[test]
    fn rdp_surface_inspection_requires_exact_ack_pending_authority() {
        let epoch = id("000000000001");
        let session = TransferSessionBinding {
            session_id: id("000000000002"),
            generation: 9,
        };
        let transfer = id("000000000003");
        let mut registry = TransferRegistry::new();
        let socket = registry
            .open_connection(TransferSocketContext {
                endpoint: TransferEndpoint::Browser,
                gateway_epoch: epoch.clone(),
                lease_generation: 4,
            })
            .unwrap();
        registry
            .register_permit(
                socket,
                TransferPermit {
                    transfer_id: transfer.clone(),
                    kind: TransferKindDto::RdpFrame,
                    direction: TransferDirection::GatewayToBrowser,
                    consumer: TransferConsumer::RdpSurface,
                    request_id: None,
                    lease_generation: 4,
                    session: Some(session.clone()),
                },
                100,
            )
            .unwrap();
        let payload = b"frame";
        let header = BinaryRecordHeader {
            kind: TransferKindDto::RdpFrame,
            record_type: BinaryRecordType::Data { final_chunk: true },
            record_seq: 0,
            gateway_epoch: epoch.clone(),
            transfer_id: transfer.clone(),
            chunk_index: 0,
            chunk_count: 1,
            total_bytes: payload.len() as u32,
        };
        let mut message =
            encode_binary_record_header(&header, payload, TransferDirection::GatewayToBrowser)
                .unwrap()
                .to_vec();
        message.extend_from_slice(payload);
        assert_eq!(
            registry.receive_binary(
                socket,
                TransferDirection::GatewayToBrowser,
                &mut message,
                101,
            ),
            Ok(TransferProgress::AckRequired)
        );
        let mut inspected = false;
        assert_eq!(
            registry.inspect_rdp_surface(
                socket,
                &transfer,
                &epoch,
                4,
                &session,
                102,
                |bytes, capacity| {
                    inspected = true;
                    assert_eq!(bytes, payload);
                    assert!(capacity >= bytes.len());
                },
            ),
            Ok(())
        );
        assert!(inspected);
        let wrong_session = TransferSessionBinding {
            session_id: id("000000000004"),
            generation: 9,
        };
        assert_eq!(
            registry.inspect_rdp_surface(
                socket,
                &transfer,
                &epoch,
                4,
                &wrong_session,
                102,
                |_, _| (),
            ),
            Err(TransferError::AuthorityChanged)
        );
    }

    #[test]
    fn terminal_payload_inspection_requires_exact_ack_pending_authority_and_deadline() {
        let (mut registry, socket, transfer, session) = terminal_registry(100);
        let epoch = id("000000000001");
        assert_eq!(
            registry.inspect_terminal_surface(
                socket,
                &transfer,
                &epoch,
                4,
                &session,
                101,
                |_, _| (),
            ),
            Err(TransferError::NotReady)
        );
        complete_terminal(&mut registry, socket, &transfer, 200);
        let mut inspected = false;
        let wrong_epoch = id("000000000009");
        assert_eq!(
            registry.inspect_terminal_surface(
                socket,
                &transfer,
                &wrong_epoch,
                4,
                &session,
                201,
                |_, _| inspected = true,
            ),
            Err(TransferError::AuthorityChanged)
        );
        assert!(!inspected);
        assert_eq!(
            registry.inspect_terminal_surface(
                socket,
                &transfer,
                &epoch,
                5,
                &session,
                201,
                |_, _| { inspected = true },
            ),
            Err(TransferError::AuthorityChanged)
        );
        let stale_session = TransferSessionBinding {
            session_id: session.session_id.clone(),
            generation: session.generation + 1,
        };
        assert_eq!(
            registry.inspect_terminal_surface(
                socket,
                &transfer,
                &epoch,
                4,
                &stale_session,
                201,
                |_, _| inspected = true,
            ),
            Err(TransferError::AuthorityChanged)
        );
        assert!(!inspected);
        assert_eq!(
            registry.inspect_terminal_surface(
                socket,
                &transfer,
                &epoch,
                4,
                &session,
                30_100,
                |_, _| inspected = true,
            ),
            Err(TransferError::Expired)
        );
        assert!(!inspected);
        let bytes = registry
            .inspect_terminal_surface(socket, &transfer, &epoch, 4, &session, 202, |bytes, _| {
                bytes.to_vec()
            })
            .unwrap();
        assert_eq!(bytes, b"terminal-payload");
    }
}
