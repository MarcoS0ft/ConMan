use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cm_core::{
    ClipboardPublishResult, ClipboardSnapshot, LocalClipboardRevision, RdpClipboardEvent,
    RemoteClipboardContent, RemoteClipboardRevision, StagedArc, StagingCredit, StreamStagingBudget,
};
use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
    FileContentsFlags, FileContentsRequest, FileContentsResponse, FileDescriptor,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const CF_UNICODETEXT: ClipboardFormatId = ClipboardFormatId(13);
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_TEXT_UTF16_UNITS: usize = 1024 * 1024;
const MAX_FILE_PATH_BYTES: usize = 1024 * 1024;
const ACK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FILES: usize = 256;
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILE_CHUNK: u32 = 1024 * 1024;
const MAX_LOCKED_CATALOGS: usize = 100;
const MAX_PENDING_FORMAT_REQUESTS: usize = 32;
const STAGED_ARC_OVERHEAD_BYTES: usize = 2 * std::mem::size_of::<usize>();
const DIAGNOSTIC_INTERVAL: Duration = Duration::from_secs(5);
const MAX_DIAGNOSTIC_SUMMARIES: u8 = 12;

/// Release-safe clipboard path counters. This deliberately records only
/// protocol stages and booleans; it must never grow into a payload logger.
#[derive(Debug)]
struct ClipboardDiagnostics {
    enabled: bool,
    started: Instant,
    last_summary: Instant,
    summaries: u8,
    final_emitted: bool,
    format_lists: u64,
    unicode_text_offers: u64,
    last_offer_had_unicode_text: bool,
    monitor_ready: u64,
    set_active_true: u64,
    set_active_false: u64,
    backend_active: bool,
    backend_ready: bool,
    channel_disabled: bool,
    tx_disabled: bool,
    local_credit_present: u64,
    local_credit_missing: u64,
    local_advertised: u64,
    local_rejected: u64,
    work_queued: u64,
    work_sent: u64,
    local_format_list_ack_ok: u64,
    local_format_list_ack_error: u64,
    remote_format_data_requests: u64,
    remote_unicode_text_requests: u64,
    remote_data_responses: u64,
    remote_text_decode_ok: u64,
    remote_text_decode_rejected: u64,
}

impl ClipboardDiagnostics {
    fn new() -> Self {
        Self::with_enabled(
            std::env::var_os("CONMAN_RDP_CLIPBOARD_DIAGNOSTICS").is_some_and(|value| value == "1"),
        )
    }

    fn with_enabled(enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            enabled,
            started: now,
            last_summary: now,
            summaries: 0,
            final_emitted: false,
            format_lists: 0,
            unicode_text_offers: 0,
            last_offer_had_unicode_text: false,
            monitor_ready: 0,
            set_active_true: 0,
            set_active_false: 0,
            backend_active: false,
            backend_ready: false,
            channel_disabled: false,
            tx_disabled: false,
            local_credit_present: 0,
            local_credit_missing: 0,
            local_advertised: 0,
            local_rejected: 0,
            work_queued: 0,
            work_sent: 0,
            local_format_list_ack_ok: 0,
            local_format_list_ack_error: 0,
            remote_format_data_requests: 0,
            remote_unicode_text_requests: 0,
            remote_data_responses: 0,
            remote_text_decode_ok: 0,
            remote_text_decode_rejected: 0,
        }
    }

    fn tick(&mut self) {
        if self.periodic_due() {
            self.emit("periodic");
        }
    }

    fn periodic_due(&mut self) -> bool {
        if !self.enabled
            || self.summaries >= MAX_DIAGNOSTIC_SUMMARIES
            || self.last_summary.elapsed() < DIAGNOSTIC_INTERVAL
        {
            return false;
        }
        self.summaries += 1;
        self.last_summary = Instant::now();
        true
    }

    fn emit_final(&mut self) {
        if self.final_due() {
            self.emit("final");
        }
    }

    fn final_due(&mut self) -> bool {
        if !self.enabled || self.final_emitted {
            return false;
        }
        self.final_emitted = true;
        true
    }

    fn emit(&self, kind: &'static str) {
        use std::io::Write as _;
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "conman_rdp_clipboard_diagnostics summary={kind} elapsed_secs={} format_lists={} unicode_text_offers={} last_offer_had_unicode_text={} monitor_ready={} set_active_true={} set_active_false={} backend_active={} backend_ready={} channel_disabled={} tx_disabled={} local_credit_present={} local_credit_missing={} local_advertised={} local_rejected={} work_queued={} work_sent={} local_format_list_ack_ok={} local_format_list_ack_error={} remote_format_data_requests={} remote_unicode_text_requests={} remote_data_responses={} remote_text_decode_ok={} remote_text_decode_rejected={}",
            self.started.elapsed().as_secs(),
            self.format_lists,
            self.unicode_text_offers,
            self.last_offer_had_unicode_text,
            self.monitor_ready,
            self.set_active_true,
            self.set_active_false,
            self.backend_active,
            self.backend_ready,
            self.channel_disabled,
            self.tx_disabled,
            self.local_credit_present,
            self.local_credit_missing,
            self.local_advertised,
            self.local_rejected,
            self.work_queued,
            self.work_sent,
            self.local_format_list_ack_ok,
            self.local_format_list_ack_error,
            self.remote_format_data_requests,
            self.remote_unicode_text_requests,
            self.remote_data_responses,
            self.remote_text_decode_ok,
            self.remote_text_decode_rejected,
        );
    }
}

#[derive(Debug, Default)]
struct EventSlots {
    advertised: Option<RdpClipboardEvent>,
    remote: Option<RdpClipboardEvent>,
}

#[derive(Debug)]
pub(crate) struct ClipboardEventMailbox {
    slots: Mutex<EventSlots>,
    secure_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
}

impl ClipboardEventMailbox {
    pub(crate) fn new(
        secure_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    ) -> Self {
        Self {
            slots: Mutex::new(EventSlots::default()),
            secure_root,
        }
    }

    pub(crate) fn drain(&self) -> Vec<RdpClipboardEvent> {
        let Ok(mut slots) = self.slots.lock() else {
            return Vec::new();
        };
        let mut events = Vec::with_capacity(2);
        if let Some(event) = slots.advertised.take() {
            events.push(event);
        }
        if let Some(event) = slots.remote.take() {
            events.push(event);
        }
        events
    }

    fn advertise_result(
        &self,
        revision: LocalClipboardRevision,
        result: ClipboardPublishResult,
    ) -> bool {
        let Ok(mut slots) = self.slots.lock() else {
            return false;
        };
        if slots.advertised.is_some() {
            return false;
        }
        slots.advertised = Some(RdpClipboardEvent::LocalAdvertiseResult { revision, result });
        true
    }

    fn remote_text(&self, revision: RemoteClipboardRevision, text: StagedArc<String>) {
        if let Ok(mut slots) = self.slots.lock() {
            cleanup_replaced_remote_event(self.secure_root.as_deref(), slots.remote.take());
            slots.remote = Some(RdpClipboardEvent::RemoteContent {
                revision,
                content: RemoteClipboardContent::Text(text),
            });
        }
    }

    fn remote_files(
        &self,
        revision: RemoteClipboardRevision,
        staging_root: PathBuf,
        paths: Vec<PathBuf>,
    ) {
        if let Ok(mut slots) = self.slots.lock() {
            cleanup_replaced_remote_event(self.secure_root.as_deref(), slots.remote.take());
            slots.remote = Some(RdpClipboardEvent::RemoteContent {
                revision,
                content: RemoteClipboardContent::Files {
                    staging_root,
                    paths,
                },
            });
        }
    }
}

impl Default for ClipboardEventMailbox {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Drop for ClipboardEventMailbox {
    fn drop(&mut self) {
        let slots = self
            .slots
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner());
        cleanup_replaced_remote_event(self.secure_root.as_deref(), slots.remote.take());
    }
}

fn cleanup_replaced_remote_event(
    root: Option<&cm_platform::secure_temp::SecureClipboardRoot>,
    event: Option<RdpClipboardEvent>,
) {
    if let (
        Some(root),
        Some(RdpClipboardEvent::RemoteContent {
            content: RemoteClipboardContent::Files { staging_root, .. },
            ..
        }),
    ) = (root, event)
    {
        let _ = root.cleanup_staging_path(&staging_root);
    }
}

#[derive(Debug)]
pub(crate) struct LocalFileEntry {
    name: String,
    size: u64,
    modified: Option<std::time::SystemTime>,
    file: tokio::sync::Mutex<tokio::fs::File>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(windows)]
    identity: cm_platform::secure_temp::WindowsFileIdentity,
}

#[derive(Debug)]
pub(crate) struct LocalFileCatalog {
    revision: LocalClipboardRevision,
    entries: Vec<Arc<LocalFileEntry>>,
}

impl LocalFileCatalog {
    pub(crate) fn descriptors(&self) -> Vec<FileDescriptor> {
        self.entries
            .iter()
            .map(|entry| {
                FileDescriptor::new(entry.name.clone())
                    .with_attributes(ClipboardFileAttributes::NORMAL)
                    .with_file_size(entry.size)
            })
            .collect()
    }
}

#[derive(Debug)]
pub(crate) struct RemoteFileEntry {
    name: String,
    partial_name: String,
    size: u64,
    file: tokio::sync::Mutex<Option<tokio::fs::File>>,
}

#[derive(Debug)]
pub(crate) struct RemoteDownload {
    revision: RemoteClipboardRevision,
    root: Arc<cm_platform::secure_temp::SecureClipboardRoot>,
    pub(crate) directory: Arc<cm_platform::secure_temp::SecureStagingDirectory>,
    entries: Vec<Arc<RemoteFileEntry>>,
    paths: Vec<PathBuf>,
    clip_data_id: Option<u32>,
    file_index: usize,
    offset: u64,
    phase: RemoteFilePhase,
    started: Instant,
    last_activity: Instant,
    adopted: bool,
}

impl Drop for RemoteDownload {
    fn drop(&mut self) {
        if !self.adopted {
            let _ = self.root.cleanup_staging_path(self.directory.path());
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum RemoteFilePhase {
    NeedSize,
    NeedRange,
    AwaitingSize { stream_id: u32 },
    AwaitingRange { stream_id: u32, requested: u32 },
    Storing { last: bool },
}

pub(crate) enum ClipboardWork {
    InitiateCopy {
        kind: AdvertiseKind,
        formats: Vec<ClipboardFormat>,
    },
    PrepareFileCopy {
        kind: AdvertiseKind,
        revision: LocalClipboardRevision,
        paths: Vec<PathBuf>,
    },
    InitiateFileCopy {
        kind: AdvertiseKind,
        catalog: Arc<LocalFileCatalog>,
    },
    InitiatePaste(ClipboardFormatId),
    SubmitFormatData {
        response: Option<OwnedFormatDataResponse>,
        _credit: Option<StagingCredit>,
    },
    ServeFile {
        request: FileContentsRequest,
        entry: Option<Arc<LocalFileEntry>>,
    },
    PrepareRemoteFiles {
        revision: RemoteClipboardRevision,
        root: Arc<cm_platform::secure_temp::SecureClipboardRoot>,
        endpoint: cm_core::SessionEndpointId,
        descriptors: Vec<FileDescriptor>,
        clip_data_id: Option<u32>,
    },
    RequestRemoteFile(FileContentsRequest),
    StoreRemoteChunk {
        download: Arc<Mutex<RemoteDownload>>,
        entry: Arc<RemoteFileEntry>,
        offset: u64,
        data: Vec<u8>,
        last: bool,
    },
}

impl fmt::Debug for ClipboardWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitiateCopy { kind, formats } => f
                .debug_struct("InitiateCopy")
                .field("kind", kind)
                .field("format_count", &formats.len())
                .finish(),
            Self::PrepareFileCopy {
                kind,
                revision,
                paths,
            } => f
                .debug_struct("PrepareFileCopy")
                .field("kind", kind)
                .field("revision", revision)
                .field("path_count", &paths.len())
                .finish(),
            Self::InitiateFileCopy { kind, catalog } => f
                .debug_struct("InitiateFileCopy")
                .field("kind", kind)
                .field("catalog", &catalog)
                .finish(),
            Self::InitiatePaste(format) => f.debug_tuple("InitiatePaste").field(format).finish(),
            Self::SubmitFormatData { .. } => f.write_str("SubmitFormatData([REDACTED])"),
            Self::ServeFile { request, entry } => f
                .debug_struct("ServeFile")
                .field("request", request)
                .field("entry_present", &entry.is_some())
                .finish(),
            Self::PrepareRemoteFiles {
                revision,
                descriptors,
                clip_data_id,
                ..
            } => f
                .debug_struct("PrepareRemoteFiles")
                .field("revision", revision)
                .field("descriptor_count", &descriptors.len())
                .field("clip_data_id", clip_data_id)
                .finish(),
            Self::RequestRemoteFile(request) => {
                f.debug_tuple("RequestRemoteFile").field(request).finish()
            }
            Self::StoreRemoteChunk {
                offset, data, last, ..
            } => f
                .debug_struct("StoreRemoteChunk")
                .field("offset", offset)
                .field("data_bytes", &data.len())
                .field("last", last)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdvertiseKind {
    Initial,
    Local(LocalClipboardRevision),
}

#[derive(Debug)]
pub(crate) struct ClipboardBackend {
    temporary_directory: String,
    events: Arc<ClipboardEventMailbox>,
    active: bool,
    ready: bool,
    queued_advertise: Option<(AdvertiseKind, u8, Instant)>,
    emitting_ack: Option<(AdvertiseKind, u8)>,
    pending_ack: Option<(AdvertiseKind, u8, Instant)>,
    channel_disabled: bool,
    tx_disabled: bool,
    local: Option<(LocalClipboardRevision, ClipboardSnapshot)>,
    local_text_credit: Option<StagingCredit>,
    publish_after_ready: bool,
    remote_request: Option<(RemoteClipboardRevision, ClipboardFormatId)>,
    remote_rx: RemoteRxState,
    pending_format_requests: VecDeque<ClipboardFormatId>,
    pending_format_failure: bool,
    format_serve_disabled: bool,
    next_remote_revision: u64,
    files_available: bool,
    negotiated_capabilities: ClipboardGeneralCapabilityFlags,
    local_catalog: Option<Arc<LocalFileCatalog>>,
    locked_catalogs: HashMap<u32, Arc<LocalFileCatalog>>,
    pending_file_requests: VecDeque<FileContentsRequest>,
    pending_file_failure: Option<FileContentsRequest>,
    file_serve_disabled: bool,
    secure_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
    stream_staging: StreamStagingBudget,
    endpoint_id: cm_core::SessionEndpointId,
    pending_remote_prepare: Option<(RemoteClipboardRevision, Vec<FileDescriptor>, Option<u32>)>,
    preparing_remote_revision: Option<RemoteClipboardRevision>,
    remote_download: Option<Arc<Mutex<RemoteDownload>>>,
    pending_remote_store: Option<(u64, Vec<u8>, bool)>,
    next_stream_id: u32,
    diagnostics: ClipboardDiagnostics,
}

#[derive(Debug)]
enum RemoteRxState {
    Idle,
    Awaiting {
        revision: RemoteClipboardRevision,
        format: ClipboardFormatId,
        deadline: Instant,
    },
    Draining {
        latest: Option<(RemoteClipboardRevision, ClipboardFormatId)>,
        deadline: Instant,
        resume_allowed: bool,
    },
    Disabled,
}

impl ClipboardBackend {
    fn refresh_diagnostic_state(&mut self) {
        self.diagnostics.backend_active = self.active;
        self.diagnostics.backend_ready = self.ready;
        self.diagnostics.channel_disabled = self.channel_disabled;
        self.diagnostics.tx_disabled = self.tx_disabled;
    }

    pub(crate) fn new(
        events: Arc<ClipboardEventMailbox>,
        secure_root: Option<Arc<cm_platform::secure_temp::SecureClipboardRoot>>,
        endpoint_id: cm_core::SessionEndpointId,
        stream_staging: StreamStagingBudget,
    ) -> Self {
        let temporary_directory = secure_root
            .as_ref()
            .and_then(|root| root.path().to_str())
            .filter(|path| path.encode_utf16().count() <= 259)
            .unwrap_or("")
            .to_owned();
        let files_available = secure_root.is_some() && !temporary_directory.is_empty();
        Self {
            temporary_directory,
            events,
            active: false,
            ready: false,
            queued_advertise: None,
            emitting_ack: None,
            pending_ack: None,
            channel_disabled: false,
            tx_disabled: false,
            local: None,
            local_text_credit: None,
            publish_after_ready: false,
            remote_request: None,
            remote_rx: RemoteRxState::Idle,
            pending_format_requests: VecDeque::new(),
            pending_format_failure: false,
            format_serve_disabled: false,
            next_remote_revision: 1,
            files_available,
            negotiated_capabilities: ClipboardGeneralCapabilityFlags::empty(),
            local_catalog: None,
            locked_catalogs: HashMap::new(),
            pending_file_requests: VecDeque::new(),
            pending_file_failure: None,
            file_serve_disabled: false,
            secure_root,
            stream_staging,
            endpoint_id,
            pending_remote_prepare: None,
            preparing_remote_revision: None,
            remote_download: None,
            pending_remote_store: None,
            next_stream_id: 1,
            diagnostics: ClipboardDiagnostics::new(),
        }
    }

    pub(crate) fn set_active(&mut self, active: bool) {
        if active {
            self.diagnostics.set_active_true = self.diagnostics.set_active_true.saturating_add(1);
        } else {
            self.diagnostics.set_active_false = self.diagnostics.set_active_false.saturating_add(1);
        }
        self.active = active;
        if !active {
            self.remote_request = None;
            self.pending_remote_prepare = None;
            self.preparing_remote_revision = None;
            self.pending_remote_store = None;
            self.remote_download = None;
            if let RemoteRxState::Awaiting { deadline, .. } = self.remote_rx {
                self.remote_rx = RemoteRxState::Draining {
                    latest: None,
                    deadline,
                    resume_allowed: false,
                };
            }
        }
    }

    pub(crate) fn publish_local(
        &mut self,
        revision: LocalClipboardRevision,
        snapshot: ClipboardSnapshot,
        credit: Option<StagingCredit>,
    ) {
        if matches!(snapshot, ClipboardSnapshot::Text(_)) {
            if credit.is_some() {
                self.diagnostics.local_credit_present =
                    self.diagnostics.local_credit_present.saturating_add(1);
            } else {
                self.diagnostics.local_credit_missing =
                    self.diagnostics.local_credit_missing.saturating_add(1);
            }
        }
        if self.channel_disabled
            || self.tx_disabled
            || !valid_snapshot(&snapshot)
            || (matches!(snapshot, ClipboardSnapshot::Text(_)) && credit.is_none())
            || (matches!(snapshot, ClipboardSnapshot::Files(_))
                && (!self.files_available || (self.ready && !self.file_transfer_enabled())))
        {
            self.emit_advertise_result(revision, ClipboardPublishResult::Rejected);
            return;
        }
        self.local = Some((revision, snapshot));
        self.local_text_credit = credit;
        self.publish_after_ready = true;
    }

    pub(crate) fn take_work(&mut self) -> Option<ClipboardWork> {
        let work = self.take_work_inner();
        if work.is_some() {
            self.diagnostics.work_queued = self.diagnostics.work_queued.saturating_add(1);
        }
        self.diagnostics.tick();
        work
    }

    fn take_work_inner(&mut self) -> Option<ClipboardWork> {
        self.tick();
        if self.pending_ack.is_none()
            && self.emitting_ack.is_none()
            && let Some((kind, attempt, due)) = self.queued_advertise
            && Instant::now() >= due
        {
            self.queued_advertise = None;
            let formats = match kind {
                AdvertiseKind::Initial => Vec::new(),
                AdvertiseKind::Local(revision) => self
                    .local
                    .as_ref()
                    .filter(|(current, _)| *current == revision)
                    .map_or_else(Vec::new, |(_, snapshot)| formats_for(snapshot)),
            };
            if let AdvertiseKind::Local(revision) = kind
                && let Some((_, ClipboardSnapshot::Files(paths))) = self
                    .local
                    .as_ref()
                    .filter(|(current, _)| *current == revision)
            {
                if let Some(catalog) = self
                    .local_catalog
                    .as_ref()
                    .filter(|catalog| catalog.revision == revision)
                {
                    self.emitting_ack = Some((kind, attempt));
                    return Some(ClipboardWork::InitiateFileCopy {
                        kind,
                        catalog: Arc::clone(catalog),
                    });
                }
                self.emitting_ack = Some((kind, attempt));
                return Some(ClipboardWork::PrepareFileCopy {
                    kind,
                    revision,
                    paths: paths.clone(),
                });
            }
            // Reserve response ownership before returning the work. The ACK
            // deadline starts only after IronRDP emitted and the driver wrote
            // the FormatList successfully.
            self.emitting_ack = Some((kind, attempt));
            return Some(ClipboardWork::InitiateCopy { kind, formats });
        }
        if self.ready
            && !self.tx_disabled
            && self.publish_after_ready
            && self.pending_ack.is_none()
            && self.emitting_ack.is_none()
        {
            self.publish_after_ready = false;
            if let Some((revision, snapshot)) = &self.local {
                if let ClipboardSnapshot::Files(paths) = snapshot {
                    if !self.file_transfer_enabled() {
                        self.emit_advertise_result(*revision, ClipboardPublishResult::Rejected);
                        return None;
                    }
                    let kind = AdvertiseKind::Local(*revision);
                    self.emitting_ack = Some((kind, 1));
                    return Some(ClipboardWork::PrepareFileCopy {
                        kind,
                        revision: *revision,
                        paths: paths.clone(),
                    });
                }
                let formats = formats_for(snapshot);
                let kind = AdvertiseKind::Local(*revision);
                self.emitting_ack = Some((kind, 1));
                return Some(ClipboardWork::InitiateCopy { kind, formats });
            }
        }
        if let Some((revision, format)) = self.remote_request.take() {
            self.remote_rx = RemoteRxState::Awaiting {
                revision,
                format,
                deadline: Instant::now() + ACK_TIMEOUT,
            };
            return Some(ClipboardWork::InitiatePaste(format));
        }
        if let Some(format) = self.pending_format_requests.pop_front() {
            let (response, credit) = if format == CF_UNICODETEXT {
                match self.local.as_ref().map(|(_, snapshot)| snapshot) {
                    Some(ClipboardSnapshot::Text(text)) => {
                        match encode_windows_text_staged(text, &self.stream_staging) {
                            Some((encoded, credit)) => {
                                (OwnedFormatDataResponse::new_data(encoded), Some(credit))
                            }
                            None => (OwnedFormatDataResponse::new_error(), None),
                        }
                    }
                    _ => (OwnedFormatDataResponse::new_error(), None),
                }
            } else {
                (OwnedFormatDataResponse::new_error(), None)
            };
            return Some(ClipboardWork::SubmitFormatData {
                response: Some(response),
                _credit: credit,
            });
        }
        if self.pending_format_failure {
            self.pending_format_failure = false;
            return Some(ClipboardWork::SubmitFormatData {
                response: Some(OwnedFormatDataResponse::new_error()),
                _credit: None,
            });
        }
        if let Some(request) = self.pending_file_requests.pop_front() {
            let entry = self.catalog_for_request(&request).and_then(|catalog| {
                usize::try_from(request.index)
                    .ok()
                    .and_then(|index| catalog.entries.get(index).cloned())
            });
            return Some(ClipboardWork::ServeFile { request, entry });
        }
        if let Some(request) = self.pending_file_failure.take() {
            return Some(ClipboardWork::ServeFile {
                request,
                entry: None,
            });
        }
        if let Some((revision, descriptors, clip_data_id)) = self.pending_remote_prepare.take()
            && let Some(root) = self.secure_root.as_ref()
        {
            self.preparing_remote_revision = Some(revision);
            return Some(ClipboardWork::PrepareRemoteFiles {
                revision,
                root: Arc::clone(root),
                endpoint: self.endpoint_id,
                descriptors,
                clip_data_id,
            });
        }
        if let Some((offset, data, last)) = self.pending_remote_store.take()
            && let Some(download) = self.remote_download.as_ref()
            && let Ok(guard) = download.lock()
            && let Some(entry) = guard.entries.get(guard.file_index).cloned()
        {
            drop(guard);
            return Some(ClipboardWork::StoreRemoteChunk {
                download: Arc::clone(download),
                entry,
                offset,
                data,
                last,
            });
        }
        if let Some(download) = self.remote_download.as_ref()
            && let Ok(mut download) = download.lock()
        {
            let stream_id = self.next_stream_id;
            let Some(next_stream_id) = self.next_stream_id.checked_add(1) else {
                self.remote_rx = RemoteRxState::Disabled;
                return None;
            };
            let request = match download.phase {
                RemoteFilePhase::NeedSize => {
                    download.phase = RemoteFilePhase::AwaitingSize { stream_id };
                    Some(FileContentsRequest {
                        stream_id,
                        index: download.file_index as i32,
                        flags: FileContentsFlags::SIZE,
                        position: 0,
                        requested_size: 8,
                        data_id: download.clip_data_id,
                    })
                }
                RemoteFilePhase::NeedRange => {
                    let remaining = download.entries[download.file_index]
                        .size
                        .saturating_sub(download.offset);
                    let requested = remaining.min(u64::from(MAX_FILE_CHUNK)) as u32;
                    download.phase = RemoteFilePhase::AwaitingRange {
                        stream_id,
                        requested,
                    };
                    Some(FileContentsRequest {
                        stream_id,
                        index: download.file_index as i32,
                        flags: FileContentsFlags::RANGE,
                        position: download.offset,
                        requested_size: requested,
                        data_id: download.clip_data_id,
                    })
                }
                RemoteFilePhase::AwaitingSize { .. }
                | RemoteFilePhase::AwaitingRange { .. }
                | RemoteFilePhase::Storing { .. } => None,
            };
            if let Some(request) = request {
                self.next_stream_id = next_stream_id;
                return Some(ClipboardWork::RequestRemoteFile(request));
            }
        }
        None
    }

    pub(crate) fn install_local_catalog(
        &mut self,
        revision: LocalClipboardRevision,
        catalog: Arc<LocalFileCatalog>,
    ) -> bool {
        if self
            .local
            .as_ref()
            .is_some_and(|(current, _)| *current == revision)
            && self
                .emitting_ack
                .is_some_and(|(kind, _)| kind == AdvertiseKind::Local(revision))
        {
            self.local_catalog = Some(catalog);
            true
        } else {
            false
        }
    }

    pub(crate) fn install_remote_download(&mut self, download: Arc<Mutex<RemoteDownload>>) {
        let revision = download.lock().ok().map(|state| state.revision);
        if revision.is_none()
            || revision != self.preparing_remote_revision.take()
            || !self.active
            || !matches!(self.remote_rx, RemoteRxState::Idle)
        {
            return;
        }
        self.remote_download = Some(download);
    }

    pub(crate) fn remote_store_completed(
        &mut self,
        expected: &Arc<Mutex<RemoteDownload>>,
        succeeded: bool,
        written: u64,
    ) {
        let Some(download) = self
            .remote_download
            .as_ref()
            .filter(|current| Arc::ptr_eq(current, expected))
            .cloned()
        else {
            return;
        };
        let Ok(mut state) = download.lock() else {
            self.remote_download = None;
            return;
        };
        let RemoteFilePhase::Storing { last } = state.phase else {
            return;
        };
        if !succeeded {
            drop(state);
            self.remote_download = None;
            return;
        }
        state.last_activity = Instant::now();
        state.offset = state.offset.saturating_add(written);
        if last {
            state.file_index += 1;
            state.offset = 0;
            if state.file_index == state.entries.len() {
                let revision = state.revision;
                let root = state.directory.path().to_path_buf();
                let paths = state.paths.clone();
                state.adopted = true;
                drop(state);
                self.remote_download = None;
                self.events.remote_files(revision, root, paths);
                return;
            }
            state.phase = RemoteFilePhase::NeedSize;
        } else {
            state.phase = RemoteFilePhase::NeedRange;
        }
    }

    pub(crate) fn work_succeeded(&mut self, work: &ClipboardWork) {
        self.diagnostics.work_sent = self.diagnostics.work_sent.saturating_add(1);
        let kind = match work {
            ClipboardWork::InitiateCopy { kind, .. }
            | ClipboardWork::PrepareFileCopy { kind, .. }
            | ClipboardWork::InitiateFileCopy { kind, .. } => *kind,
            ClipboardWork::InitiatePaste(_)
            | ClipboardWork::SubmitFormatData { .. }
            | ClipboardWork::ServeFile { .. }
            | ClipboardWork::PrepareRemoteFiles { .. }
            | ClipboardWork::RequestRemoteFile(_)
            | ClipboardWork::StoreRemoteChunk { .. } => return,
        };
        if self
            .emitting_ack
            .is_some_and(|(emitted, _)| emitted == kind)
            && let Some((_, attempt)) = self.emitting_ack.take()
        {
            self.pending_ack = Some((kind, attempt, Instant::now() + ACK_TIMEOUT));
        }
    }

    fn catalog_for_request(&self, request: &FileContentsRequest) -> Option<&Arc<LocalFileCatalog>> {
        match request.data_id {
            Some(id) => self.locked_catalogs.get(&id),
            None => self.current_local_catalog(),
        }
    }

    fn current_local_catalog(&self) -> Option<&Arc<LocalFileCatalog>> {
        self.local_catalog.as_ref().filter(|catalog| {
            self.local.as_ref().is_some_and(|(revision, snapshot)| {
                *revision == catalog.revision && matches!(snapshot, ClipboardSnapshot::Files(_))
            })
        })
    }

    fn file_transfer_enabled(&self) -> bool {
        self.files_available
            && self.negotiated_capabilities.contains(
                ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                    | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS,
            )
    }

    pub(crate) fn work_failed(&mut self, work: &ClipboardWork) {
        match work {
            ClipboardWork::InitiateCopy { kind, .. } => {
                self.emitting_ack = None;
                self.pending_ack = None;
                self.reject_unsent_advertisement(*kind);
            }
            ClipboardWork::PrepareFileCopy { kind, .. }
            | ClipboardWork::InitiateFileCopy { kind, .. } => {
                self.emitting_ack = None;
                self.pending_ack = None;
                self.reject_unsent_advertisement(*kind);
            }
            ClipboardWork::InitiatePaste(_) => {
                self.remote_rx = RemoteRxState::Idle;
            }
            ClipboardWork::SubmitFormatData { .. } | ClipboardWork::ServeFile { .. } => {}
            ClipboardWork::PrepareRemoteFiles { revision, .. } => {
                if self.preparing_remote_revision == Some(*revision) {
                    self.preparing_remote_revision = None;
                }
            }
            ClipboardWork::StoreRemoteChunk { download, .. } => {
                self.remote_store_completed(download, false, 0);
            }
            ClipboardWork::RequestRemoteFile(_) => {
                self.remote_download = None;
                self.pending_remote_store = None;
            }
        }
    }

    pub(crate) fn local_prepare_failed(&mut self, kind: AdvertiseKind) {
        self.emitting_ack = None;
        self.pending_ack = None;
        self.reject_unsent_advertisement(kind);
    }

    pub(crate) fn remote_prepare_failed(&mut self, revision: RemoteClipboardRevision) {
        if self.preparing_remote_revision == Some(revision) {
            self.preparing_remote_revision = None;
        }
    }

    pub(crate) fn tick(&mut self) {
        self.refresh_diagnostic_state();
        self.diagnostics.tick();
        if self
            .pending_ack
            .as_ref()
            .is_some_and(|(_, _, deadline)| Instant::now() >= *deadline)
            && let Some((kind, _, _)) = self.pending_ack.take()
        {
            // FormatListResponse has no request ID. After a timeout any late
            // response makes future ownership ambiguous, so never retransmit.
            self.disable_advertisement(kind);
        }
        let rx_expired = match self.remote_rx {
            RemoteRxState::Awaiting { deadline, .. } | RemoteRxState::Draining { deadline, .. } => {
                Instant::now() >= deadline
            }
            RemoteRxState::Idle | RemoteRxState::Disabled => false,
        };
        if rx_expired {
            self.remote_request = None;
            self.remote_rx = RemoteRxState::Disabled;
        }
        let download_expired = self.remote_download.as_ref().is_some_and(|download| {
            download.lock().is_ok_and(|state| {
                state.started.elapsed() >= Duration::from_secs(30 * 60)
                    || state.last_activity.elapsed() >= Duration::from_secs(60)
            })
        });
        if download_expired {
            self.remote_download = None;
            self.pending_remote_store = None;
        }
    }

    fn disable_advertisement(&mut self, kind: AdvertiseKind) {
        match kind {
            AdvertiseKind::Initial => {
                self.channel_disabled = true;
                self.queued_advertise = None;
                if let Some((revision, _)) = self.local.take() {
                    self.emit_advertise_result(revision, ClipboardPublishResult::Rejected);
                }
            }
            AdvertiseKind::Local(revision) => {
                self.tx_disabled = true;
                self.publish_after_ready = false;
                self.emit_advertise_result(revision, ClipboardPublishResult::Rejected);
            }
        }
    }

    fn reject_unsent_advertisement(&mut self, kind: AdvertiseKind) {
        match kind {
            AdvertiseKind::Initial => self.disable_advertisement(kind),
            AdvertiseKind::Local(revision) => {
                self.publish_after_ready = false;
                self.emit_advertise_result(revision, ClipboardPublishResult::Rejected);
            }
        }
    }

    fn emit_advertise_result(
        &mut self,
        revision: LocalClipboardRevision,
        result: ClipboardPublishResult,
    ) {
        match result {
            ClipboardPublishResult::Advertised => {
                self.diagnostics.local_advertised =
                    self.diagnostics.local_advertised.saturating_add(1);
            }
            ClipboardPublishResult::Rejected => {
                self.diagnostics.local_rejected = self.diagnostics.local_rejected.saturating_add(1);
            }
        }
        if !self.events.advertise_result(revision, result) {
            // A FormatListResponse has no wire correlation. Losing a result
            // would let the controller advance while this backend still owns
            // an older response, so fail the publishing direction closed.
            self.tx_disabled = true;
            self.publish_after_ready = false;
        }
    }
}

impl Drop for ClipboardBackend {
    fn drop(&mut self) {
        self.refresh_diagnostic_state();
        self.diagnostics.emit_final();
    }
}

ironrdp_core::impl_as_any!(ClipboardBackend);

impl CliprdrBackend for ClipboardBackend {
    fn temporary_directory(&self) -> &str {
        &self.temporary_directory
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        if self.files_available {
            ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
                | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
        } else {
            ClipboardGeneralCapabilityFlags::empty()
        }
    }

    fn on_ready(&mut self) {
        self.ready = true;
        self.diagnostics.monitor_ready = self.diagnostics.monitor_ready.saturating_add(1);
    }

    fn on_request_format_list(&mut self) {
        if !self.channel_disabled {
            self.queued_advertise = Some((AdvertiseKind::Initial, 1, Instant::now()));
        }
    }

    fn on_format_list_response(&mut self, ok: bool) {
        if ok {
            self.diagnostics.local_format_list_ack_ok =
                self.diagnostics.local_format_list_ack_ok.saturating_add(1);
        } else {
            self.diagnostics.local_format_list_ack_error = self
                .diagnostics
                .local_format_list_ack_error
                .saturating_add(1);
        }
        let Some((kind, attempt, _)) = self.pending_ack.take() else {
            return;
        };
        if ok {
            if let AdvertiseKind::Local(revision) = kind {
                self.emit_advertise_result(revision, ClipboardPublishResult::Advertised);
            }
            return;
        }
        if attempt < 4 {
            let delay = match attempt {
                1 => Duration::from_millis(100),
                2 => Duration::from_millis(250),
                _ => Duration::from_millis(500),
            };
            self.queued_advertise = Some((kind, attempt + 1, Instant::now() + delay));
        } else {
            self.disable_advertisement(kind);
        }
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        capabilities: ClipboardGeneralCapabilityFlags,
    ) {
        self.negotiated_capabilities = capabilities;
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let has_unicode_text = available_formats
            .iter()
            .any(|format| format.id == CF_UNICODETEXT);
        self.diagnostics.format_lists = self.diagnostics.format_lists.saturating_add(1);
        self.diagnostics.last_offer_had_unicode_text = has_unicode_text;
        if has_unicode_text {
            self.diagnostics.unicode_text_offers =
                self.diagnostics.unicode_text_offers.saturating_add(1);
        }
        let revision = RemoteClipboardRevision(self.next_remote_revision);
        let Some(next) = self.next_remote_revision.checked_add(1) else {
            self.remote_request = None;
            self.remote_rx = RemoteRxState::Disabled;
            return;
        };
        self.next_remote_revision = next;
        let file_offer = self.file_transfer_enabled().then(|| {
            available_formats.iter().find_map(|format| {
                format
                    .name()
                    .is_some_and(|name| name.value() == ironrdp_cliprdr::pdu::FORMAT_NAME_FILE_LIST)
                    .then_some((revision, format.id))
            })
        });
        let text_offer = has_unicode_text.then_some((revision, CF_UNICODETEXT));
        let offer = file_offer.flatten().or(text_offer);
        self.remote_download = None;
        self.pending_remote_prepare = None;
        self.preparing_remote_revision = None;
        self.pending_remote_store = None;
        match &mut self.remote_rx {
            RemoteRxState::Awaiting { deadline, .. } => {
                self.remote_request = None;
                self.remote_rx = RemoteRxState::Draining {
                    latest: self.active.then_some(offer).flatten(),
                    deadline: *deadline,
                    resume_allowed: self.active,
                };
            }
            RemoteRxState::Draining {
                latest,
                resume_allowed,
                ..
            } => {
                *latest = (*resume_allowed && self.active).then_some(offer).flatten();
            }
            RemoteRxState::Idle if !self.channel_disabled && self.active => {
                self.remote_request = offer;
            }
            RemoteRxState::Idle | RemoteRxState::Disabled => {}
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.diagnostics.remote_format_data_requests = self
            .diagnostics
            .remote_format_data_requests
            .saturating_add(1);
        if request.format == CF_UNICODETEXT {
            self.diagnostics.remote_unicode_text_requests = self
                .diagnostics
                .remote_unicode_text_requests
                .saturating_add(1);
        }
        if self.format_serve_disabled {
            return;
        }
        if self.pending_format_requests.len() < MAX_PENDING_FORMAT_REQUESTS {
            self.pending_format_requests.push_back(request.format);
        } else {
            // The response has no correlation ID, so fail the triggering
            // request in FIFO order and close this serving direction rather
            // than silently overwrite or grow without bound.
            self.pending_format_failure = true;
            self.format_serve_disabled = true;
        }
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        self.diagnostics.remote_data_responses =
            self.diagnostics.remote_data_responses.saturating_add(1);
        let state = std::mem::replace(&mut self.remote_rx, RemoteRxState::Idle);
        let (revision, format) = match state {
            RemoteRxState::Awaiting {
                revision, format, ..
            } => (revision, format),
            RemoteRxState::Draining {
                latest,
                resume_allowed,
                ..
            } => {
                if resume_allowed && self.active {
                    self.remote_request = latest;
                }
                return;
            }
            RemoteRxState::Idle => return,
            RemoteRxState::Disabled => {
                self.remote_rx = RemoteRxState::Disabled;
                return;
            }
        };
        if response.is_error() {
            self.diagnostics.remote_text_decode_rejected = self
                .diagnostics
                .remote_text_decode_rejected
                .saturating_add(1);
            return;
        }
        if format == CF_UNICODETEXT {
            if let Some(text) = decode_remote_text(response.data(), &self.stream_staging) {
                self.diagnostics.remote_text_decode_ok =
                    self.diagnostics.remote_text_decode_ok.saturating_add(1);
                self.events.remote_text(revision, text);
            } else {
                self.diagnostics.remote_text_decode_rejected = self
                    .diagnostics
                    .remote_text_decode_rejected
                    .saturating_add(1);
            }
        }
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        if self.file_serve_disabled {
            return;
        }
        if self.pending_file_requests.len() < MAX_FILES {
            self.pending_file_requests.push_back(request);
        } else {
            // FILECONTENTS responses carry stream_id, so the triggering
            // overflow receives an explicit error after queued work drains.
            // Then fail this serving direction closed to keep memory bounded.
            self.pending_file_failure = Some(request);
            self.file_serve_disabled = true;
        }
    }
    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let Some(download) = self.remote_download.as_ref() else {
            return;
        };
        let Ok(mut state) = download.lock() else {
            return;
        };
        if response.is_error() {
            drop(state);
            self.remote_download = None;
            return;
        }
        match state.phase {
            RemoteFilePhase::AwaitingSize { stream_id } if stream_id == response.stream_id() => {
                let Ok(size) = response.data_as_size() else {
                    drop(state);
                    self.remote_download = None;
                    return;
                };
                if size != state.entries[state.file_index].size {
                    drop(state);
                    self.remote_download = None;
                    return;
                }
                state.last_activity = Instant::now();
                if size == 0 {
                    state.phase = RemoteFilePhase::Storing { last: true };
                    self.pending_remote_store = Some((0, Vec::new(), true));
                } else {
                    state.phase = RemoteFilePhase::NeedRange;
                }
            }
            RemoteFilePhase::AwaitingRange {
                stream_id,
                requested,
            } if stream_id == response.stream_id()
                && response.data().len() == requested as usize =>
            {
                let offset = state.offset;
                let last = offset + u64::from(requested) == state.entries[state.file_index].size;
                state.phase = RemoteFilePhase::Storing { last };
                self.pending_remote_store = Some((offset, response.data().to_vec(), last));
            }
            _ => {}
        }
    }
    fn on_lock(&mut self, data_id: LockDataId) {
        if self.locked_catalogs.len() < MAX_LOCKED_CATALOGS
            && let Some(catalog) = self.current_local_catalog()
        {
            self.locked_catalogs.insert(data_id.0, Arc::clone(catalog));
        }
    }
    fn on_unlock(&mut self, data_id: LockDataId) {
        self.locked_catalogs.remove(&data_id.0);
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        let state = std::mem::replace(&mut self.remote_rx, RemoteRxState::Idle);
        let revision = match state {
            RemoteRxState::Awaiting { revision, .. } => revision,
            RemoteRxState::Draining {
                latest,
                resume_allowed,
                ..
            } => {
                if resume_allowed && self.active {
                    self.remote_request = latest;
                }
                return;
            }
            RemoteRxState::Idle => return,
            RemoteRxState::Disabled => {
                self.remote_rx = RemoteRxState::Disabled;
                return;
            }
        };
        if self.active && self.file_transfer_enabled() && valid_remote_file_list(files) {
            self.pending_remote_prepare = Some((revision, files.to_vec(), clip_data_id));
        }
    }
}

fn formats_for(snapshot: &ClipboardSnapshot) -> Vec<ClipboardFormat> {
    match snapshot {
        ClipboardSnapshot::Text(_) => vec![ClipboardFormat {
            id: CF_UNICODETEXT,
            name: None,
        }],
        ClipboardSnapshot::Empty | ClipboardSnapshot::Files(_) => Vec::new(),
    }
}

fn valid_snapshot(snapshot: &ClipboardSnapshot) -> bool {
    match snapshot {
        ClipboardSnapshot::Text(text) => valid_text_source(text),
        ClipboardSnapshot::Empty => true,
        ClipboardSnapshot::Files(paths) => {
            !paths.is_empty()
                && paths.len() <= MAX_FILES
                && paths
                    .iter()
                    .try_fold(0usize, |total, path| {
                        total.checked_add(path.as_os_str().len())
                    })
                    .is_some_and(|bytes| bytes <= MAX_FILE_PATH_BYTES)
        }
    }
}

pub(crate) async fn prepare_local_catalog(
    revision: LocalClipboardRevision,
    paths: &[PathBuf],
) -> Result<Arc<LocalFileCatalog>, ()> {
    if paths.is_empty() || paths.len() > MAX_FILES {
        return Err(());
    }
    let mut entries = Vec::with_capacity(paths.len());
    let mut names = std::collections::HashSet::with_capacity(paths.len());
    let mut total = 0_u64;
    for path in paths {
        if !path.is_absolute() {
            return Err(());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_flat_file_name(name))
            .ok_or(())?
            .to_owned();
        if !names.insert(name.to_lowercase()) {
            return Err(());
        }
        let symlink_metadata = tokio::fs::symlink_metadata(path).await.map_err(|_| ())?;
        if symlink_metadata.file_type().is_symlink() || !symlink_metadata.is_file() {
            return Err(());
        }
        let file = open_local_no_follow(path).await?;
        let metadata = file.metadata().await.map_err(|_| ())?;
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return Err(());
        }
        total = total.checked_add(metadata.len()).ok_or(())?;
        if total > MAX_TOTAL_FILE_BYTES {
            return Err(());
        }
        #[cfg(windows)]
        let identity = cm_platform::secure_temp::windows_file_identity(&file).map_err(|_| ())?;
        entries.push(Arc::new(LocalFileEntry {
            name,
            size: metadata.len(),
            modified: metadata.modified().ok(),
            file: tokio::sync::Mutex::new(file),
            #[cfg(unix)]
            device: std::os::unix::fs::MetadataExt::dev(&metadata),
            #[cfg(unix)]
            inode: std::os::unix::fs::MetadataExt::ino(&metadata),
            #[cfg(windows)]
            identity,
        }));
    }
    Ok(Arc::new(LocalFileCatalog { revision, entries }))
}

async fn open_local_no_follow(path: &std::path::Path) -> Result<tokio::fs::File, ()> {
    let path = path.to_path_buf();
    let file = tokio::task::spawn_blocking(move || {
        cm_platform::secure_temp::open_regular_file_nofollow(&path)
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    Ok(tokio::fs::File::from_std(file))
}

pub(crate) async fn serve_local_file(
    entry: &Option<Arc<LocalFileEntry>>,
    request: &FileContentsRequest,
) -> FileContentsResponse<'static> {
    let Some(entry) = entry else {
        return FileContentsResponse::new_error(request.stream_id);
    };
    let mut file = entry.file.lock().await;
    let Ok(metadata) = file.metadata().await else {
        return FileContentsResponse::new_error(request.stream_id);
    };
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::dev(&metadata) != entry.device
        || std::os::unix::fs::MetadataExt::ino(&metadata) != entry.inode
    {
        return FileContentsResponse::new_error(request.stream_id);
    }
    #[cfg(windows)]
    if !matches!(
        cm_platform::secure_temp::windows_file_identity(&*file),
        Ok(identity) if identity == entry.identity
    ) {
        return FileContentsResponse::new_error(request.stream_id);
    }
    if !metadata.is_file()
        || metadata.len() != entry.size
        || metadata.modified().ok() != entry.modified
    {
        return FileContentsResponse::new_error(request.stream_id);
    }
    if request.flags.contains(FileContentsFlags::SIZE) {
        return FileContentsResponse::new_size_response(request.stream_id, entry.size);
    }
    if !request.flags.contains(FileContentsFlags::RANGE)
        || request.requested_size == 0
        || request.requested_size > MAX_FILE_CHUNK
        || request
            .position
            .checked_add(u64::from(request.requested_size))
            .is_none_or(|end| end > entry.size)
    {
        return FileContentsResponse::new_error(request.stream_id);
    }
    let mut data = vec![0; request.requested_size as usize];
    if file
        .seek(std::io::SeekFrom::Start(request.position))
        .await
        .is_err()
        || file.read_exact(&mut data).await.is_err()
    {
        return FileContentsResponse::new_error(request.stream_id);
    }
    FileContentsResponse::new_data_response(request.stream_id, data)
}

pub(crate) async fn prepare_remote_download(
    root: Arc<cm_platform::secure_temp::SecureClipboardRoot>,
    endpoint: cm_core::SessionEndpointId,
    revision: RemoteClipboardRevision,
    descriptors: &[FileDescriptor],
    clip_data_id: Option<u32>,
) -> Result<Arc<Mutex<RemoteDownload>>, ()> {
    if descriptors.is_empty() || descriptors.len() > MAX_FILES {
        return Err(());
    }
    let mut names = std::collections::HashSet::with_capacity(descriptors.len());
    let mut total = 0_u64;
    for descriptor in descriptors {
        if descriptor.relative_path.is_some()
            || descriptor
                .attributes
                .is_some_and(|attributes| attributes.contains(ClipboardFileAttributes::DIRECTORY))
            || !valid_flat_file_name(&descriptor.name)
            || !names.insert(descriptor.name.to_lowercase())
        {
            return Err(());
        }
        let size = descriptor.file_size.ok_or(())?;
        if size > MAX_FILE_BYTES {
            return Err(());
        }
        total = total.checked_add(size).ok_or(())?;
        if total > MAX_TOTAL_FILE_BYTES {
            return Err(());
        }
    }
    let directory = Arc::new(
        root.create_transfer_directory(endpoint.0, revision.0)
            .map_err(|_| ())?,
    );
    let mut entries = Vec::with_capacity(descriptors.len());
    let mut paths = Vec::with_capacity(descriptors.len());
    for (index, descriptor) in descriptors.iter().enumerate() {
        let partial_name = format!("{index}.partial");
        let file = match directory.create_new_file(&partial_name) {
            Ok(file) => file,
            Err(_) => {
                let _ = root.cleanup_staging_path(directory.path());
                return Err(());
            }
        };
        paths.push(directory.path().join(&descriptor.name));
        entries.push(Arc::new(RemoteFileEntry {
            name: descriptor.name.clone(),
            partial_name,
            size: descriptor.file_size.ok_or(())?,
            file: tokio::sync::Mutex::new(Some(tokio::fs::File::from_std(file))),
        }));
    }
    let now = Instant::now();
    Ok(Arc::new(Mutex::new(RemoteDownload {
        revision,
        root,
        directory,
        entries,
        paths,
        clip_data_id,
        file_index: 0,
        offset: 0,
        phase: RemoteFilePhase::NeedSize,
        started: now,
        last_activity: now,
        adopted: false,
    })))
}

pub(crate) async fn store_remote_chunk(
    entry: &Arc<RemoteFileEntry>,
    directory: &Arc<cm_platform::secure_temp::SecureStagingDirectory>,
    offset: u64,
    data: &[u8],
    last: bool,
) -> Result<(), ()> {
    let mut slot = entry.file.lock().await;
    let file = slot.as_mut().ok_or(())?;
    file.seek(std::io::SeekFrom::Start(offset))
        .await
        .map_err(|_| ())?;
    file.write_all(data).await.map_err(|_| ())?;
    if last {
        file.flush().await.map_err(|_| ())?;
        file.sync_all().await.map_err(|_| ())?;
        let closed = slot.take();
        drop(closed);
        directory
            .rename_leaf(&entry.partial_name, &entry.name)
            .map_err(|_| ())?;
    }
    Ok(())
}

fn valid_flat_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.encode_utf16().count() <= 255
        && !name
            .chars()
            .any(|ch| ch == '\0' || ch.is_control() || ch == '/' || ch == '\\')
        && !ironrdp_cliprdr::is_windows_device_name(name)
        && !name.ends_with(['.', ' '])
}

fn valid_text_source(text: &str) -> bool {
    if text.len() > MAX_TEXT_BYTES || text.contains('\0') {
        return false;
    }
    windows_utf16_units(text).is_some_and(|units| units <= MAX_TEXT_UTF16_UNITS)
}

fn windows_utf16_units(text: &str) -> Option<usize> {
    let mut count = 0usize;
    let mut previous_cr = false;
    for ch in text.chars() {
        if ch == '\n' && previous_cr {
            previous_cr = false;
            continue;
        }
        let units = match ch {
            '\r' | '\n' => 2,
            _ => ch.len_utf16(),
        };
        count = count.checked_add(units)?;
        if count > MAX_TEXT_UTF16_UNITS {
            return None;
        }
        previous_cr = ch == '\r';
    }
    Some(count)
}

#[cfg(test)]
fn encode_windows_text(text: &str) -> Option<Vec<u8>> {
    let units = windows_utf16_units(text)?;
    let payload_bytes = units.checked_add(1)?.checked_mul(2)?;
    let budget =
        StreamStagingBudget::with_limit(std::mem::size_of::<Vec<u8>>().checked_add(payload_bytes)?);
    encode_windows_text_staged(text, &budget).map(|(encoded, _credit)| encoded)
}

fn encode_windows_text_staged(
    text: &str,
    budget: &StreamStagingBudget,
) -> Option<(Vec<u8>, StagingCredit)> {
    if !valid_text_source(text) {
        return None;
    }
    let units = windows_utf16_units(text)?;
    let expected_bytes = units.checked_add(1)?.checked_mul(2)?;
    let reservation_bytes = std::mem::size_of::<Vec<u8>>().checked_add(expected_bytes)?;
    let mut reservation = budget.try_reserve(reservation_bytes).ok()?;
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(expected_bytes).ok()?;
    let mut previous_cr = false;
    for ch in text.chars() {
        if ch == '\n' && previous_cr {
            previous_cr = false;
            continue;
        }
        match ch {
            '\r' | '\n' => {
                encoded.extend_from_slice(&[b'\r', 0, b'\n', 0]);
            }
            other => {
                let mut pair = [0_u16; 2];
                for unit in other.encode_utf16(&mut pair).iter().copied() {
                    encoded.extend_from_slice(&unit.to_le_bytes());
                }
            }
        }
        previous_cr = ch == '\r';
    }
    encoded.extend_from_slice(&[0, 0]);
    reservation
        .reconcile(std::mem::size_of::<Vec<u8>>().checked_add(encoded.capacity())?)
        .ok()?;
    Some((encoded, reservation.commit()))
}

fn decode_remote_text(data: &[u8], budget: &StreamStagingBudget) -> Option<StagedArc<String>> {
    if data.len() < 2 || !data.len().is_multiple_of(2) || data.len() > MAX_TEXT_BYTES * 2 + 2 {
        return None;
    }
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let (terminator, _) = units.enumerate().find(|(_, unit)| *unit == 0)?;
    if data[(terminator + 1) * 2..]
        .chunks_exact(2)
        .any(|pair| pair != [0, 0])
    {
        return None;
    }
    let reservation_bytes = std::mem::size_of::<String>()
        .checked_add(STAGED_ARC_OVERHEAD_BYTES)?
        .checked_add(MAX_TEXT_BYTES)?;
    let mut reservation = budget.try_reserve(reservation_bytes).ok()?;
    let mut text = String::new();
    text.try_reserve_exact(MAX_TEXT_BYTES).ok()?;
    let mut previous_cr = false;
    for decoded in std::char::decode_utf16(
        data[..terminator * 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
    ) {
        let ch = decoded.ok()?;
        if ch == '\n' && previous_cr {
            previous_cr = false;
            continue;
        }
        let was_cr = ch == '\r';
        let ch = if was_cr { '\n' } else { ch };
        if text.len().checked_add(ch.len_utf8())? > MAX_TEXT_BYTES {
            return None;
        }
        text.push(ch);
        previous_cr = was_cr;
    }
    reservation
        .reconcile(
            std::mem::size_of::<String>()
                .checked_add(STAGED_ARC_OVERHEAD_BYTES)?
                .checked_add(text.capacity())?,
        )
        .ok()?;
    Some(StagedArc::new(text, reservation.commit()))
}

fn valid_remote_file_list(files: &[FileDescriptor]) -> bool {
    if files.is_empty() || files.len() > MAX_FILES {
        return false;
    }
    let mut total = 0usize;
    let mut names = std::collections::HashSet::with_capacity(files.len());
    for descriptor in files {
        if descriptor.relative_path.is_some()
            || descriptor
                .attributes
                .is_some_and(|attributes| attributes.contains(ClipboardFileAttributes::DIRECTORY))
            || !valid_flat_file_name(&descriptor.name)
            || !names.insert(descriptor.name.to_lowercase())
        {
            return false;
        }
        total = match total.checked_add(descriptor.name.len()) {
            Some(total) if total <= MAX_FILE_PATH_BYTES => total,
            _ => return false,
        };
        let Some(size) = descriptor.file_size else {
            return false;
        };
        if size > MAX_FILE_BYTES {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_are_opt_in_and_periodic_summaries_are_capped() {
        let mut disabled = ClipboardDiagnostics::with_enabled(false);
        disabled.last_summary = Instant::now() - DIAGNOSTIC_INTERVAL;
        for _ in 0..MAX_DIAGNOSTIC_SUMMARIES + 2 {
            assert!(!disabled.periodic_due());
        }
        assert_eq!(disabled.summaries, 0);

        let mut enabled = ClipboardDiagnostics::with_enabled(true);
        for _ in 0..MAX_DIAGNOSTIC_SUMMARIES + 2 {
            enabled.last_summary = Instant::now() - DIAGNOSTIC_INTERVAL;
            let expected = enabled.summaries < MAX_DIAGNOSTIC_SUMMARIES;
            assert_eq!(enabled.periodic_due(), expected);
        }
        assert_eq!(enabled.summaries, MAX_DIAGNOSTIC_SUMMARIES);
        enabled.last_summary = Instant::now() - DIAGNOSTIC_INTERVAL;
        assert!(!enabled.periodic_due());
    }

    #[test]
    fn diagnostics_final_summary_is_emitted_at_most_once() {
        let mut disabled = ClipboardDiagnostics::with_enabled(false);
        assert!(!disabled.final_due());
        assert!(!disabled.final_emitted);

        let mut enabled = ClipboardDiagnostics::with_enabled(true);
        assert!(enabled.final_due());
        assert!(!enabled.final_due());
        assert!(enabled.final_emitted);
    }

    fn text_backend(events: Arc<ClipboardEventMailbox>) -> ClipboardBackend {
        ClipboardBackend::new(
            events,
            None,
            cm_core::SessionEndpointId(1),
            StreamStagingBudget::with_limit(8 * MAX_TEXT_BYTES),
        )
    }

    fn publish_text(backend: &mut ClipboardBackend, revision: LocalClipboardRevision, value: &str) {
        let text = value.to_owned();
        let bytes = std::mem::size_of::<String>() + text.capacity();
        let credit = backend
            .stream_staging
            .try_reserve(bytes)
            .expect("test staging budget")
            .commit();
        backend.publish_local(revision, ClipboardSnapshot::Text(text), Some(credit));
    }

    fn decode_text(data: &[u8]) -> Option<StagedArc<String>> {
        decode_remote_text(
            data,
            &StreamStagingBudget::with_limit(
                2 * (MAX_TEXT_BYTES + std::mem::size_of::<String>() + STAGED_ARC_OVERHEAD_BYTES),
            ),
        )
    }

    #[test]
    fn remote_unicode_text_is_normalized_and_bounded() {
        let bytes = "one\r\ntwo\rthree"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            decode_text(&bytes).as_deref().map(String::as_str),
            Some("one\ntwo\nthree")
        );
        assert!(decode_text(&[1]).is_none());
        assert_eq!(
            decode_text(
                &"x".encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>()
            )
            .as_deref()
            .map(String::as_str),
            Some("x")
        );
        let over_limit = "x".repeat(MAX_TEXT_BYTES + 1);
        let over_limit_wire = over_limit
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(decode_text(&over_limit_wire).is_none());
    }

    #[test]
    fn remote_text_reserves_before_materializing_and_holds_exact_owner_credit() {
        let backing = MAX_TEXT_BYTES + std::mem::size_of::<String>() + STAGED_ARC_OVERHEAD_BYTES;
        let inline = std::mem::size_of::<cm_core::AppNotification>();
        let budget = StreamStagingBudget::with_limit(backing + inline);
        let bytes = "x"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let text = decode_remote_text(&bytes, &budget).expect("small text fits reservation");
        let expected_backing =
            std::mem::size_of::<String>() + STAGED_ARC_OVERHEAD_BYTES + text.capacity();
        assert_eq!(text.credit().bytes(), expected_backing);
        let text_ptr = text.as_ptr();
        let notifications =
            cm_core::application::NotificationBudget::with_stream_staging_budget(budget.clone());
        let delivery = notifications
            .prepare_staged_clipboard_text(cm_core::SessionId(1), 1, 1, text)
            .expect("Core adopts the exact decoder credit");
        let cm_core::AppNotification::RemoteClipboardOfferedText { text, .. } =
            delivery.notification()
        else {
            panic!("clipboard offer remains a text notification");
        };
        assert_eq!(text.as_ptr(), text_ptr);
        assert_eq!(budget.used_bytes(), expected_backing + inline);
        drop(delivery);
        assert_eq!(budget.used_bytes(), 0);

        let tiny = StreamStagingBudget::with_limit(1);
        assert!(decode_remote_text(&bytes, &tiny).is_none());
        assert_eq!(tiny.used_bytes(), 0);
    }

    #[test]
    fn local_text_credit_is_replaced_and_released_with_backend_snapshot() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        let budget = backend.stream_staging.clone();
        publish_text(&mut backend, LocalClipboardRevision(1), "first");
        let first_bytes = std::mem::size_of::<String>() + String::from("first").capacity();
        assert_eq!(budget.used_bytes(), first_bytes);
        publish_text(&mut backend, LocalClipboardRevision(2), "replacement");
        assert_eq!(
            budget.used_bytes(),
            std::mem::size_of::<String>() + String::from("replacement").capacity()
        );
        drop(backend);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn encoded_format_response_credit_is_held_by_work_until_delivery_finishes() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        publish_text(
            &mut backend,
            LocalClipboardRevision(1),
            "clipboard response 😀",
        );
        let budget = backend.stream_staging.clone();
        let snapshot_bytes = budget.used_bytes();
        backend.pending_format_requests.push_back(CF_UNICODETEXT);

        let work = backend.take_work().expect("format response work");
        let ClipboardWork::SubmitFormatData {
            response: Some(response),
            _credit: Some(credit),
        } = &work
        else {
            panic!("text format response carries encoded-allocation credit");
        };
        assert!(credit.bytes() >= std::mem::size_of::<Vec<u8>>() + response.data().len());
        assert_eq!(budget.used_bytes(), snapshot_bytes + credit.bytes());
        drop(work);
        assert_eq!(budget.used_bytes(), snapshot_bytes);
    }

    #[test]
    fn local_text_without_admission_credit_is_rejected() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events.clone());
        backend.publish_local(
            LocalClipboardRevision(4),
            ClipboardSnapshot::Text("uncredited secret".into()),
            None,
        );
        assert!(backend.local.is_none());
        assert!(matches!(
            events.drain().as_slice(),
            [RdpClipboardEvent::LocalAdvertiseResult {
                result: ClipboardPublishResult::Rejected,
                ..
            }]
        ));
    }

    #[test]
    fn clipboard_debug_redacts_text_and_serialized_responses() {
        let marker = "clipboard-secret-marker";
        let work = ClipboardWork::SubmitFormatData {
            response: Some(OwnedFormatDataResponse::new_data(
                marker.as_bytes().to_vec(),
            )),
            _credit: None,
        };
        assert!(!format!("{work:?}").contains(marker));

        let budget = StreamStagingBudget::with_limit(128);
        let text = marker.to_owned();
        let credit = budget
            .try_reserve(std::mem::size_of::<String>() + text.capacity())
            .unwrap()
            .commit();
        let event = RdpClipboardEvent::RemoteContent {
            revision: RemoteClipboardRevision(3),
            content: RemoteClipboardContent::Text(StagedArc::new(text, credit)),
        };
        assert!(!format!("{event:?}").contains(marker));
        assert!(!format!("{:?}", ClipboardSnapshot::Text(marker.to_owned())).contains(marker));
    }

    #[test]
    fn windows_text_conversion_charges_utf8_and_expanded_utf16_limits() {
        let max = "x".repeat(MAX_TEXT_BYTES);
        assert!(valid_text_source(&max));
        let encoded = encode_windows_text(&max).expect("max accepted text");
        assert_eq!(encoded.len(), MAX_TEXT_BYTES * 2 + 2);
        assert_eq!(encoded.capacity(), encoded.len());
        assert!(!valid_text_source(&(max + "x")));
        assert!(!valid_text_source(
            &"\n".repeat(MAX_TEXT_UTF16_UNITS / 2 + 1)
        ));
        assert!(valid_text_source("one\r\ntwo\nthree"));
        assert_eq!(
            decode_text(&encode_windows_text("one\r\ntwo\nthree").unwrap())
                .as_deref()
                .map(String::as_str),
            Some("one\ntwo\nthree")
        );
    }

    #[test]
    fn file_list_rejects_paths_before_the_backend_clones_them() {
        let files = vec![FileDescriptor::new("a".repeat(256))];
        assert!(!valid_remote_file_list(&files));
    }

    #[test]
    fn advertised_is_distinct_from_content_transfer() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events.clone());
        backend.ready = true;
        publish_text(&mut backend, LocalClipboardRevision(7), "value");
        let work = backend.take_work().unwrap();
        assert!(matches!(work, ClipboardWork::InitiateCopy { .. }));
        backend.work_succeeded(&work);
        backend.on_format_list_response(true);
        assert!(matches!(
            events.drain().as_slice(),
            [RdpClipboardEvent::LocalAdvertiseResult {
                revision: LocalClipboardRevision(7),
                result: ClipboardPublishResult::Advertised
            }]
        ));
    }

    #[test]
    fn advertise_deadline_starts_only_after_driver_reports_success() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        backend.ready = true;
        publish_text(&mut backend, LocalClipboardRevision(8), "value");
        let work = backend.take_work().unwrap();
        assert!(backend.pending_ack.is_none());
        assert!(backend.emitting_ack.is_some());
        backend.tick();
        assert!(!backend.tx_disabled);
        backend.work_succeeded(&work);
        assert!(backend.pending_ack.is_some());
    }

    #[test]
    fn full_result_mailbox_disables_future_publication() {
        let events = Arc::new(ClipboardEventMailbox::default());
        assert!(
            events.advertise_result(LocalClipboardRevision(1), ClipboardPublishResult::Rejected)
        );
        let mut backend = text_backend(events);
        backend.ready = true;
        publish_text(&mut backend, LocalClipboardRevision(2), "value");
        let work = backend.take_work().unwrap();
        backend.work_succeeded(&work);
        backend.on_format_list_response(true);
        assert!(backend.tx_disabled);
        publish_text(&mut backend, LocalClipboardRevision(3), "later");
        assert!(backend.take_work().is_none());
    }

    #[test]
    fn explicit_fail_retries_but_ack_timeout_disables_tx_and_late_ok_is_ignored() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events.clone());
        backend.ready = true;
        publish_text(&mut backend, LocalClipboardRevision(9), "value");
        let work = backend.take_work().unwrap();
        assert!(matches!(work, ClipboardWork::InitiateCopy { .. }));
        backend.work_succeeded(&work);
        backend.on_format_list_response(false);
        assert!(backend.queued_advertise.is_some());
        backend.queued_advertise.as_mut().unwrap().2 = Instant::now();
        let work = backend.take_work().unwrap();
        assert!(matches!(work, ClipboardWork::InitiateCopy { .. }));
        backend.work_succeeded(&work);
        backend.pending_ack.as_mut().unwrap().2 = Instant::now() - Duration::from_millis(1);
        backend.tick();
        assert!(backend.tx_disabled);
        backend.on_format_list_response(true);
        assert!(matches!(
            events.drain().as_slice(),
            [RdpClipboardEvent::LocalAdvertiseResult {
                revision: LocalClipboardRevision(9),
                result: ClipboardPublishResult::Rejected
            }]
        ));
        publish_text(&mut backend, LocalClipboardRevision(10), "new");
        assert!(backend.take_work().is_none());
    }

    #[test]
    fn new_offer_drains_uncorrelated_old_format_response_before_requesting_latest() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        backend.active = true;
        backend.ready = true;
        let text = ClipboardFormat {
            id: CF_UNICODETEXT,
            name: None,
        };
        backend.on_remote_copy(std::slice::from_ref(&text));
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::InitiatePaste(_))
        ));
        backend.on_remote_copy(std::slice::from_ref(&text));
        assert!(matches!(backend.remote_rx, RemoteRxState::Draining { .. }));
        let old = "old"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        backend.on_format_data_response(FormatDataResponse::new_data(old));
        assert!(matches!(backend.remote_rx, RemoteRxState::Idle));
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::InitiatePaste(_))
        ));
    }

    #[test]
    fn absent_drained_format_response_disables_remote_direction() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        backend.active = true;
        backend.ready = true;
        let text = ClipboardFormat {
            id: CF_UNICODETEXT,
            name: None,
        };
        backend.on_remote_copy(std::slice::from_ref(&text));
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::InitiatePaste(_))
        ));
        backend.on_remote_copy(std::slice::from_ref(&text));
        let RemoteRxState::Draining { deadline, .. } = &mut backend.remote_rx else {
            panic!("expected an uncorrelated-response drain");
        };
        *deadline = Instant::now() - Duration::from_millis(1);
        backend.tick();
        assert!(matches!(backend.remote_rx, RemoteRxState::Disabled));

        let late = "old"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        backend.on_format_data_response(FormatDataResponse::new_data(late));
        assert!(backend.take_work().is_none());
    }

    #[test]
    fn flat_file_policy_counts_utf16_and_rejects_windows_hazards() {
        assert!(valid_flat_file_name("report.txt"));
        assert!(!valid_flat_file_name("../report.txt"));
        assert!(!valid_flat_file_name("NUL.txt"));
        assert!(!valid_flat_file_name("trailing. "));
        assert!(!valid_flat_file_name(&"a".repeat(256)));
        assert!(!valid_flat_file_name(&"😀".repeat(128)));
    }

    #[test]
    fn pipelined_format_requests_are_served_fifo_without_overwrite() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        backend.local = Some((
            LocalClipboardRevision(1),
            ClipboardSnapshot::Text("synthetic".into()),
        ));
        backend.on_format_data_request(FormatDataRequest {
            format: CF_UNICODETEXT,
        });
        backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId(999),
        });
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::SubmitFormatData { .. })
        ));
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::SubmitFormatData { .. })
        ));
        assert!(backend.take_work().is_none());
    }

    #[test]
    fn format_request_overflow_is_bounded_and_schedules_explicit_failure() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        for _ in 0..MAX_PENDING_FORMAT_REQUESTS {
            backend.on_format_data_request(FormatDataRequest {
                format: CF_UNICODETEXT,
            });
        }
        backend.on_format_data_request(FormatDataRequest {
            format: CF_UNICODETEXT,
        });
        assert!(backend.format_serve_disabled);
        assert_eq!(
            backend.pending_format_requests.len(),
            MAX_PENDING_FORMAT_REQUESTS
        );
        for _ in 0..MAX_PENDING_FORMAT_REQUESTS {
            assert!(matches!(
                backend.take_work(),
                Some(ClipboardWork::SubmitFormatData { .. })
            ));
        }
        assert!(backend.pending_format_failure);
        assert!(matches!(
            backend.take_work(),
            Some(ClipboardWork::SubmitFormatData { .. })
        ));
        assert!(!backend.pending_format_failure);
    }

    fn file_request(stream_id: u32) -> FileContentsRequest {
        FileContentsRequest {
            stream_id,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 8,
            data_id: None,
        }
    }

    #[test]
    fn file_request_overflow_returns_correlated_failure_and_fails_closed() {
        let events = Arc::new(ClipboardEventMailbox::default());
        let mut backend = text_backend(events);
        for stream_id in 0..MAX_FILES as u32 {
            backend.on_file_contents_request(file_request(stream_id));
        }
        backend.on_file_contents_request(file_request(999));
        assert!(backend.file_serve_disabled);
        assert_eq!(backend.pending_file_requests.len(), MAX_FILES);
        for expected in 0..MAX_FILES as u32 {
            let Some(ClipboardWork::ServeFile { request, .. }) = backend.take_work() else {
                panic!("queued file request missing");
            };
            assert_eq!(request.stream_id, expected);
        }
        let Some(ClipboardWork::ServeFile { request, entry }) = backend.take_work() else {
            panic!("overflow failure missing");
        };
        assert_eq!(request.stream_id, 999);
        assert!(entry.is_none());
    }

    #[test]
    fn prepared_catalog_serves_exact_bounded_ranges() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic.bin");
        std::fs::write(&path, b"0123456789").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let catalog = prepare_local_catalog(LocalClipboardRevision(3), &[path])
                .await
                .unwrap();
            assert_eq!(catalog.descriptors()[0].file_size, Some(10));
            let entry = Some(Arc::clone(&catalog.entries[0]));
            let size = serve_local_file(
                &entry,
                &FileContentsRequest {
                    stream_id: 1,
                    index: 0,
                    flags: FileContentsFlags::SIZE,
                    position: 0,
                    requested_size: 8,
                    data_id: None,
                },
            )
            .await;
            assert_eq!(size.data_as_size().unwrap(), 10);
            let range = serve_local_file(
                &entry,
                &FileContentsRequest {
                    stream_id: 2,
                    index: 0,
                    flags: FileContentsFlags::RANGE,
                    position: 3,
                    requested_size: 4,
                    data_id: None,
                },
            )
            .await;
            assert_eq!(range.data(), b"3456");
        });
    }

    #[test]
    fn remote_file_is_staged_then_atomically_exposed() {
        let root = Arc::new(
            cm_platform::secure_temp::SecureClipboardRoot::bootstrap().expect("secure root"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let descriptor = FileDescriptor::new("received.bin")
                .with_attributes(ClipboardFileAttributes::NORMAL)
                .with_file_size(6);
            let download = prepare_remote_download(
                Arc::clone(&root),
                cm_core::SessionEndpointId(77),
                RemoteClipboardRevision(4),
                &[descriptor],
                Some(9),
            )
            .await
            .unwrap();
            let (entry, directory, final_path) = {
                let state = download.lock().unwrap();
                (
                    Arc::clone(&state.entries[0]),
                    Arc::clone(&state.directory),
                    state.paths[0].clone(),
                )
            };
            store_remote_chunk(&entry, &directory, 0, b"abcdef", true)
                .await
                .unwrap();
            assert_eq!(tokio::fs::read(&final_path).await.unwrap(), b"abcdef");
            drop(download);
            assert!(!final_path.exists());
        });
    }

    #[test]
    fn remote_file_descriptor_rejects_paths_and_declared_oversize() {
        let root = Arc::new(
            cm_platform::secure_temp::SecureClipboardRoot::bootstrap().expect("secure root"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let nested = FileDescriptor::new("file.txt")
                .with_relative_path("folder")
                .with_file_size(1);
            assert!(
                prepare_remote_download(
                    Arc::clone(&root),
                    cm_core::SessionEndpointId(78),
                    RemoteClipboardRevision(5),
                    &[nested],
                    None,
                )
                .await
                .is_err()
            );
            let huge = FileDescriptor::new("huge.bin").with_file_size(MAX_FILE_BYTES + 1);
            assert!(
                prepare_remote_download(
                    root,
                    cm_core::SessionEndpointId(78),
                    RemoteClipboardRevision(6),
                    &[huge],
                    None,
                )
                .await
                .is_err()
            );
        });
    }

    #[test]
    fn undrained_mailbox_drop_cleans_adopted_file_staging() {
        let root = Arc::new(
            cm_platform::secure_temp::SecureClipboardRoot::bootstrap().expect("secure root"),
        );
        let directory = root
            .create_transfer_directory(91, 7)
            .expect("transfer directory");
        let staging_root = directory.path().to_path_buf();
        let path = staging_root.join("received.bin");
        std::fs::write(&path, b"synthetic").expect("fixture");
        drop(directory);

        let mailbox = ClipboardEventMailbox::new(Some(Arc::clone(&root)));
        mailbox.remote_files(RemoteClipboardRevision(7), staging_root.clone(), vec![path]);
        drop(mailbox);

        assert!(!staging_root.exists());
    }

    #[test]
    fn stale_remote_prepare_completion_cannot_revive_after_deactivation() {
        let root = Arc::new(
            cm_platform::secure_temp::SecureClipboardRoot::bootstrap().expect("secure root"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let revision = RemoteClipboardRevision(20);
            let descriptor = FileDescriptor::new("stale.bin").with_file_size(0);
            let download = prepare_remote_download(
                Arc::clone(&root),
                cm_core::SessionEndpointId(92),
                revision,
                &[descriptor],
                None,
            )
            .await
            .unwrap();
            let path = download.lock().unwrap().directory.path().to_path_buf();
            let events = Arc::new(ClipboardEventMailbox::new(Some(Arc::clone(&root))));
            let mut backend = ClipboardBackend::new(
                events,
                Some(Arc::clone(&root)),
                cm_core::SessionEndpointId(92),
                StreamStagingBudget::with_limit(8 * MAX_TEXT_BYTES),
            );
            backend.active = true;
            backend.preparing_remote_revision = Some(revision);
            backend.set_active(false);
            backend.install_remote_download(download);
            assert!(backend.remote_download.is_none());
            assert!(!path.exists());
        });
    }

    #[test]
    fn stale_store_completion_cannot_advance_a_newer_download() {
        let root = Arc::new(
            cm_platform::secure_temp::SecureClipboardRoot::bootstrap().expect("secure root"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let make = |revision| {
                let root = Arc::clone(&root);
                async move {
                    let descriptors =
                        vec![FileDescriptor::new(format!("{revision:?}.bin")).with_file_size(1)];
                    prepare_remote_download(
                        root,
                        cm_core::SessionEndpointId(93),
                        revision,
                        &descriptors,
                        None,
                    )
                    .await
                }
            };
            let old = make(RemoteClipboardRevision(1)).await.unwrap();
            let current = make(RemoteClipboardRevision(2)).await.unwrap();
            current.lock().unwrap().phase = RemoteFilePhase::Storing { last: true };
            let events = Arc::new(ClipboardEventMailbox::new(Some(Arc::clone(&root))));
            let mut backend = ClipboardBackend::new(
                events,
                Some(root),
                cm_core::SessionEndpointId(93),
                StreamStagingBudget::with_limit(8 * MAX_TEXT_BYTES),
            );
            backend.remote_download = Some(Arc::clone(&current));
            backend.remote_store_completed(&old, true, 1);
            assert!(
                backend
                    .remote_download
                    .as_ref()
                    .is_some_and(|download| Arc::ptr_eq(download, &current))
            );
            assert_eq!(current.lock().unwrap().offset, 0);
        });
    }
}
