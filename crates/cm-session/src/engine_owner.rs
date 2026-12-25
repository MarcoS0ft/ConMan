//! Shared byte-pump engine-owner thread.
//!
//! Both the local PTY session and the SSH session drive the **same** `!Send`
//! [`LibghosttyEngine`] from a single owner thread: only raw bytes and owned
//! [`GridSnapshot`]s cross the channel — the engine never moves. The only
//! difference between transports is *where* encoded input/response bytes go and
//! how a resize is applied to the transport; that is captured by [`Transport`].

use cm_core::latest::LatestSender;
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

#[cfg(test)]
use cm_core::terminal::KeyEvent;
use cm_core::terminal::{
    BufferVisitStop, GridSnapshot, Key, RetainedBufferInfo, TerminalContentRevision,
    TerminalEngine, TerminalSearchCursor, TerminalSearchDirection, TerminalSearchId,
    TerminalSearchMatch, TerminalSearchOperation, TerminalSearchOutcome, TerminalSearchReply,
    TerminalSize,
};
use cm_core::{StagedArc, StreamStagingBudget, TerminalOptions};

use crate::admission::{AdmissionConsumer, AdmittedCommand};
use crate::libghostty::{EngineError, LibghosttyEngine};
use crate::output::OUTPUT_CHUNK_BYTES;
use crate::remote::RemoteReceiver;
use crate::wake::OwnerWake;

/// Bracketed-paste wire markers (xterm ctlseqs / VT100.net, DECSET 2004).
/// Single source of truth for the escape bytes, shared by
/// [`wrap_paste`] and its tests.
const BRACKETED_PASTE_START: &[u8] = b"\x1b[200~";
const BRACKETED_PASTE_END: &[u8] = b"\x1b[201~";

/// Wrap `bytes` in the bracketed-paste start/end markers when
/// `bracketed` is true (the app enabled DECSET 2004 — `Msg::Paste`'s handler
/// below queries this via [`TerminalEngine::bracketed_paste_enabled`]);
/// otherwise return them unchanged. This is the "raw otherwise" half of the
/// paste contract — deliberately a byte-for-byte
/// passthrough in the non-bracketed case (no newline-to-CR translation or
/// control-byte stripping), matching `paste`'s earlier behavior exactly so
/// existing callers/tests see no change unless the app actually asked for
/// bracketed paste.
#[cfg(test)]
pub(crate) fn wrap_paste(bytes: &[u8], bracketed: bool) -> Vec<u8> {
    if !bracketed {
        return bytes.to_vec();
    }
    let mut out =
        Vec::with_capacity(BRACKETED_PASTE_START.len() + bytes.len() + BRACKETED_PASTE_END.len());
    out.extend_from_slice(BRACKETED_PASTE_START);
    out.extend_from_slice(bytes);
    out.extend_from_slice(BRACKETED_PASTE_END);
    out
}

/// Control messages sent to the engine-owner thread. Only `Vec<u8>` byte
/// payloads and small value types cross the channel — never the engine.
pub(crate) enum Msg {
    /// Bytes received from the transport (PTY output / SSH channel data).
    Bytes(Vec<u8>),
    #[cfg(test)]
    Key(KeyEvent),
    #[cfg(test)]
    Paste(Vec<u8>),
    #[cfg(test)]
    Resize(TerminalSize),
    /// Set the viewport's scroll offset (lines above the live tail,
    /// `0` = tail/follow — see [`ScrollState`]). The offset is the caller's
    /// (`cm-ui`'s) best absolute guess computed from the last `GridSnapshot`
    /// it saw; the owner loop clamps/tracks it from here. A fresh snapshot at
    /// the new position is pushed immediately so a scroll action is not
    /// delayed until the next PTY byte.
    #[cfg(test)]
    SetScroll(u32),
    /// Submit one bounded search operation; the engine owner returns an owned
    /// typed outcome and retains only fixed per-query state.
    SearchTerminal {
        operation: TerminalSearchOperation,
        reply: Sender<TerminalSearchReply>,
    },
    ExportTerminalBuffer {
        reply: Sender<cm_core::TerminalBufferExportReply>,
    },
    Shutdown,
    Admitted(AdmittedCommand),
}

/// Follow-tail / freeze scroll bookkeeping for the engine-owner loop.
///
/// `Tail` always resolves to the live bottom (offset `0`), so new output
/// naturally keeps showing the tail with no compensation needed. `Frozen`
/// pins the view at the buffer growth-point distance it had when the user
/// last scrolled: as more lines are fed, `scrollback_len` grows by the same
/// amount the tail does, so `offset0 + (scrollback_len_now -
/// scrollback_len0)` keeps the *same absolute content* on screen instead of
/// drifting forward with the tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScrollState {
    Tail,
    Frozen { offset0: u32, scrollback_len0: u32 },
}

impl ScrollState {
    /// The `scroll_offset` to pass to `TerminalEngine::snapshot` right now,
    /// given the engine's current `scrollback_len`.
    fn effective_offset(self, scrollback_len_now: u32) -> u32 {
        match self {
            ScrollState::Tail => 0,
            ScrollState::Frozen {
                offset0,
                scrollback_len0,
            } => offset0.saturating_add(scrollback_len_now.saturating_sub(scrollback_len0)),
        }
    }

    /// Transition on a user-requested absolute offset-from-tail (already
    /// clamped by the caller against `scrollback_len_now`). `0` always means
    /// "resume following the tail," never a `Frozen` pin at distance zero
    /// (which would otherwise drift away from the tail as output arrives).
    fn set(scrollback_len_now: u32, requested: u32) -> Self {
        let clamped = requested.min(scrollback_len_now);
        if clamped == 0 {
            ScrollState::Tail
        } else {
            ScrollState::Frozen {
                offset0: clamped,
                scrollback_len0: scrollback_len_now,
            }
        }
    }
}

/// The transport-specific sink for the engine owner: where encoded input and
/// engine responses are written, and how a resize is propagated.
pub(crate) trait Transport: Send {
    /// Write encoded input / engine response bytes to the transport.
    fn write(&mut self, bytes: &[u8]);
    /// Write bytes generated from one key event. TELNET needs the semantic
    /// distinction between Enter (NVT newline) and a literal CR such as
    /// Ctrl+M; byte-stream transports retain the existing default behavior.
    fn write_key(&mut self, bytes: &[u8], _newline_intent: bool) {
        self.write(bytes);
    }
    /// Write one piece of a logical output record and indicate whether the
    /// record boundary may flush transport-specific pending state.
    fn write_chunk(&mut self, bytes: &[u8], _flush_after: bool) {
        self.write(bytes);
    }
    /// Propagate a grid resize to the transport (PTY `set_size` / SSH
    /// `window_change`). The engine itself is resized by the owner loop.
    fn resize(&mut self, size: TerminalSize);
    /// Report a terminal resource failure that prevents complete surface
    /// delivery, including bounded engine responses or snapshot staging.
    fn resource_limit_exceeded(&mut self) {}
}

fn write_paste<T: Transport>(transport: &mut T, bytes: &[u8], bracketed: bool) {
    if bracketed {
        transport.write_chunk(BRACKETED_PASTE_START, false);
    }
    let chunks = bytes.chunks(OUTPUT_CHUNK_BYTES);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        transport.write_chunk(chunk, !bracketed && index + 1 == count);
    }
    if bracketed {
        transport.write_chunk(BRACKETED_PASTE_END, true);
    }
}

/// Transport-neutral snapshot delivery through a replaceable latest slot.
pub(crate) trait SnapshotSink {
    /// Returns `false` only when the consumer has disconnected.
    fn send_snapshot(&self, snapshot: StagedArc<GridSnapshot>) -> bool;
}

impl SnapshotSink for LatestSender<StagedArc<GridSnapshot>> {
    fn send_snapshot(&self, snapshot: StagedArc<GridSnapshot>) -> bool {
        self.publish(snapshot).is_ok()
    }
}

fn snapshot_owned_capacity(snapshot: &GridSnapshot) -> Option<usize> {
    let mut bytes = std::mem::size_of::<GridSnapshot>()
        .checked_add(2 * std::mem::size_of::<usize>())?
        .checked_add(
            snapshot
                .cells
                .capacity()
                .checked_mul(std::mem::size_of::<cm_core::terminal::Cell>())?,
        )?;
    for cell in &snapshot.cells {
        bytes = bytes.checked_add(cell.grapheme.capacity())?;
    }
    Some(bytes)
}

fn staged_snapshot(
    engine: &LibghosttyEngine,
    scroll_offset: u32,
    staging: &StreamStagingBudget,
) -> Option<StagedArc<GridSnapshot>> {
    let bound = engine.snapshot_allocation_upper_bound()?;
    let mut reservation = staging.try_reserve(bound).ok()?;
    let snapshot = engine.snapshot(scroll_offset);
    let actual_capacity = snapshot_owned_capacity(&snapshot)?;
    if actual_capacity > bound {
        return None;
    }
    reservation.reconcile(actual_capacity).ok()?;
    Some(StagedArc::new(snapshot, reservation.commit()))
}

/// Transport-neutral source of engine control messages. Providers supply a
/// priority-ordered source backed by bounded admission and remote-byte lanes;
/// the plain receiver adapter remains for isolated owner-loop tests.
pub(crate) trait ControlSource {
    fn recv_msg_timeout(&self, timeout: std::time::Duration) -> Result<Option<Msg>, ()>;

    /// Non-blocking pull of the next remote output chunk during a bounded
    /// burst drain. Must yield (`None`) whenever shutdown, admitted input, or
    /// a control message is pending without dropping any control message.
    fn try_recv_bytes(&self) -> Option<Vec<u8>> {
        None
    }

    /// Returns `true` when `recv_msg_timeout` returned `Err(())` due to a
    /// clean remote-EOF drain rather than an explicit shutdown/cancellation,
    /// so a pending coalesced snapshot must be flushed before owner exit.
    fn should_flush_on_close(&self) -> bool {
        false
    }

    /// Returns `true` when an explicit shutdown or remote cancellation has
    /// been requested, so coalesced trailing snapshots must not be published.
    fn is_cancelled(&self) -> bool {
        false
    }
}

impl ControlSource for Receiver<Msg> {
    fn recv_msg_timeout(&self, timeout: std::time::Duration) -> Result<Option<Msg>, ()> {
        match self.recv_timeout(timeout) {
            Ok(message) => Ok(Some(message)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(()),
        }
    }

    fn should_flush_on_close(&self) -> bool {
        true
    }
}

pub(crate) struct AdmissionControlSource<'a> {
    pub controls: &'a Receiver<Msg>,
    pub admission: &'a AdmissionConsumer,
    pub remote: &'a RemoteReceiver,
    pub shutdown: Option<&'a AtomicBool>,
    wake: Arc<OwnerWake>,
    pending_control: RefCell<Option<Msg>>,
}

impl<'a> AdmissionControlSource<'a> {
    pub(crate) fn new(
        controls: &'a Receiver<Msg>,
        admission: &'a AdmissionConsumer,
        remote: &'a RemoteReceiver,
        shutdown: Option<&'a AtomicBool>,
    ) -> Self {
        let wake = admission.get_or_install_wake(|| {
            remote
                .wake()
                .cloned()
                .unwrap_or_else(|| Arc::new(OwnerWake::new()))
        });
        let remote_wake = remote.install_wake(Arc::clone(&wake));
        debug_assert!(
            Arc::ptr_eq(&wake, &remote_wake),
            "admission and remote channels must share one OwnerWake"
        );
        Self {
            controls,
            admission,
            remote,
            shutdown,
            wake,
            pending_control: RefCell::new(None),
        }
    }
}

impl ControlSource for AdmissionControlSource<'_> {
    fn recv_msg_timeout(&self, timeout: std::time::Duration) -> Result<Option<Msg>, ()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let observed_gen = self.wake.generation();
            if self
                .shutdown
                .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                return Err(());
            }
            if let Some(message) = self.pending_control.borrow_mut().take() {
                return Ok(Some(message));
            }
            if let Some(command) = self.admission.try_recv() {
                return Ok(Some(Msg::Admitted(command)));
            }
            match self.controls.try_recv() {
                Ok(message) => return Ok(Some(message)),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(()),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            if let Some(bytes) = self.remote.try_recv() {
                return Ok(Some(Msg::Bytes(bytes)));
            }
            if self.remote.is_finished() {
                return Err(());
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            self.wake.wait_timeout_if_unchanged(observed_gen, remaining);
        }
    }

    fn try_recv_bytes(&self) -> Option<Vec<u8>> {
        if self
            .shutdown
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return None;
        }
        if self.admission.has_pending() {
            return None;
        }
        if self.pending_control.borrow().is_some() {
            return None;
        }
        match self.controls.try_recv() {
            Ok(message) => {
                *self.pending_control.borrow_mut() = Some(message);
                return None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return None,
        }
        self.remote.try_recv()
    }

    fn should_flush_on_close(&self) -> bool {
        self.remote.is_finished()
            && !self.remote.is_cancelled()
            && !self
                .shutdown
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn is_cancelled(&self) -> bool {
        self.remote.is_cancelled()
            || self
                .shutdown
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

/// Byte budget per contiguous VT burst drain (8 full `REMOTE_CHUNK_BYTES` chunks).
const BURST_DRAIN_MAX_BYTES: usize = 64 * 1024;
/// Explicit chunk-count bound for each burst drain (CONVENTIONS §2 bounded loops).
const BURST_DRAIN_MAX_CHUNKS: usize = crate::remote::REMOTE_QUEUE_ITEMS;
/// Trailing-edge dirty-snapshot coalescing window (~60 Hz ceiling, aligned with
/// `cm-ui`'s 16 ms redraw interval). Leading-edge publish after quiet remains
/// immediate (0 ms first-frame typing latency).
const SNAPSHOT_COALESCE_WINDOW: std::time::Duration = std::time::Duration::from_millis(16);

const SEARCH_QUERY_BYTES: usize = 4 * 1024;
const SEARCH_NORMALIZED_BYTES: usize = 16 * 1024;
const SEARCH_PAGE_MATCHES: usize = 200;
const SEARCH_TOTAL_MATCHES: usize = 5_000;
const SEARCH_SLICE_ROWS: usize = 256;
const SEARCH_SLICE_CELLS: usize = 65_535;
const SEARCH_SLICE_BYTES: u32 = 1024 * 1024;
const SEARCH_SLICE_TIME: std::time::Duration = std::time::Duration::from_millis(20);
const SEARCH_STREAM_TTL: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_SOURCE_CELL_BYTES: u32 = 64;
const OWNER_IDLE_POLL: std::time::Duration = std::time::Duration::from_millis(16);
const EXPORT_MAX_BYTES: usize = 16 * 1024 * 1024;
const EXPORT_MAX_ROW_PENDING_BYTES: usize = u16::MAX as usize * MAX_SOURCE_CELL_BYTES as usize;

#[derive(Clone, Copy)]
struct SliceLimits {
    rows: usize,
    cells: usize,
    bytes: u32,
    time: std::time::Duration,
}

const OWNER_SLICE_LIMITS: SliceLimits = SliceLimits {
    rows: SEARCH_SLICE_ROWS,
    cells: SEARCH_SLICE_CELLS,
    bytes: SEARCH_SLICE_BYTES,
    time: SEARCH_SLICE_TIME,
};

struct SearchContext {
    id: TerminalSearchId,
    revision: TerminalContentRevision,
    _original_query: Box<str>,
    query_chars: Vec<char>,
    direction: TerminalSearchDirection,
    deadline: Instant,
    total_matches: usize,
    candidate: TerminalSearchCursor,
    candidate_scan_column: u16,
    query_scalar_offset: usize,
    last_matched_column: u16,
    boundary_line: Option<u64>,
    boundary_scan_column: u16,
    last_nonblank_column: Option<u16>,
    boundary_ready: bool,
}

enum SearchSlot {
    Active(SearchContext),
    Expired { id: TerminalSearchId },
    Failed { id: TerminalSearchId },
    Complete { id: TerminalSearchId },
}

#[derive(Default)]
struct TerminalSearchState {
    slot: Option<SearchSlot>,
}

struct SearchSliceBudget {
    started: Instant,
    limits: SliceLimits,
    rows: usize,
    cells: usize,
    bytes: u32,
    last_row: Option<u32>,
}

impl SearchSliceBudget {
    fn new(started: Instant, limits: SliceLimits) -> Self {
        Self {
            started,
            limits,
            rows: 0,
            cells: 0,
            bytes: 0,
            last_row: None,
        }
    }

    fn enter_row(&mut self, row: u32) -> bool {
        if self.last_row != Some(row) {
            if self.rows >= self.limits.rows {
                return false;
            }
            self.rows += 1;
            self.last_row = Some(row);
        }
        true
    }

    fn remaining_cells(&self) -> u16 {
        u16::try_from(self.limits.cells.saturating_sub(self.cells)).unwrap_or(u16::MAX)
    }

    fn remaining_bytes_for_visit(&self) -> Option<u32> {
        let left = self.limits.bytes.saturating_sub(self.bytes);
        (left >= MAX_SOURCE_CELL_BYTES).then_some(left - MAX_SOURCE_CELL_BYTES)
    }

    fn exhausted(&self) -> bool {
        self.cells >= self.limits.cells
            || self.bytes >= self.limits.bytes
            || self.started.elapsed() >= self.limits.time
    }

    fn account(&mut self, visit: &cm_core::terminal::BufferRowVisit) {
        self.cells = self.cells.saturating_add(usize::from(visit.visited_cells));
        self.bytes = self.bytes.saturating_add(visit.grapheme_utf8_bytes);
    }
}

impl TerminalSearchState {
    fn next_timeout(&self) -> std::time::Duration {
        match &self.slot {
            Some(SearchSlot::Active(context)) => context
                .deadline
                .saturating_duration_since(Instant::now())
                .min(OWNER_IDLE_POLL),
            _ => OWNER_IDLE_POLL,
        }
    }

    fn expire_due(&mut self, now: Instant) {
        let expired =
            matches!(&self.slot, Some(SearchSlot::Active(context)) if context.deadline <= now);
        if expired && let Some(SearchSlot::Active(context)) = self.slot.take() {
            self.slot = Some(SearchSlot::Expired { id: context.id });
        }
    }

    fn process(
        &mut self,
        engine: &LibghosttyEngine,
        operation: TerminalSearchOperation,
    ) -> TerminalSearchReply {
        let invocation_started = Instant::now();
        self.expire_due(Instant::now());
        if let TerminalSearchOperation::Cancel { search_id } = &operation {
            if matches!(&self.slot, Some(SearchSlot::Active(context)) if context.id == *search_id)
                || matches!(&self.slot, Some(SearchSlot::Expired { id } | SearchSlot::Failed { id } | SearchSlot::Complete { id }) if id == search_id)
            {
                self.slot = None;
            }
            return TerminalSearchReply::Cancelled {
                search_id: *search_id,
            };
        }

        match operation {
            TerminalSearchOperation::Start {
                search_id,
                query,
                direction,
                from,
            } => {
                if matches!(&self.slot, Some(SearchSlot::Active(context)) if context.id == search_id)
                    || matches!(&self.slot, Some(SearchSlot::Expired { id } | SearchSlot::Failed { id } | SearchSlot::Complete { id }) if *id == search_id)
                {
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::InvalidStream,
                    );
                }
                self.slot = None;
                let info = match engine.retained_buffer_info() {
                    Ok(info) => info,
                    Err(_) => {
                        self.slot = Some(SearchSlot::Failed { id: search_id });
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::ResourceLimit,
                        );
                    }
                };
                if from.owner_content_revision != info.content_revision {
                    self.slot = Some(SearchSlot::Failed { id: search_id });
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::StaleSurface {
                            current_owner_content_revision: info.content_revision,
                        },
                    );
                }
                if query.is_empty() || query.len() > SEARCH_QUERY_BYTES || !valid_cursor(from, info)
                {
                    self.slot = Some(SearchSlot::Failed { id: search_id });
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::InvalidStream,
                    );
                }
                // Retain only the bounded query bytes, not excess String
                // capacity supplied by an internal caller.
                let original_query = query.into_boxed_str();
                let mut normalized =
                    String::with_capacity(original_query.len().min(SEARCH_NORMALIZED_BYTES));
                for scalar in original_query.chars() {
                    for lower in scalar.to_lowercase() {
                        if normalized
                            .len()
                            .checked_add(lower.len_utf8())
                            .is_none_or(|n| n > SEARCH_NORMALIZED_BYTES)
                        {
                            self.slot = Some(SearchSlot::Failed { id: search_id });
                            return result(
                                search_id,
                                from.owner_content_revision,
                                TerminalSearchOutcome::ResourceLimit,
                            );
                        }
                        normalized.push(lower);
                    }
                }
                let query_chars: Vec<char> = normalized.chars().collect();
                let Some(deadline) = invocation_started.checked_add(SEARCH_STREAM_TTL) else {
                    self.slot = Some(SearchSlot::Failed { id: search_id });
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::ResourceLimit,
                    );
                };
                let mut context = SearchContext {
                    id: search_id,
                    revision: info.content_revision,
                    _original_query: original_query,
                    query_chars,
                    direction,
                    deadline,
                    total_matches: 0,
                    candidate: from,
                    candidate_scan_column: from.column,
                    query_scalar_offset: 0,
                    last_matched_column: from.column,
                    boundary_line: None,
                    boundary_scan_column: 0,
                    last_nonblank_column: None,
                    boundary_ready: false,
                };
                let (outcome, complete, expired, failed) =
                    scan_terminal_slice(engine, info, &mut context, invocation_started);
                self.store_after_slice(context, complete, expired, failed);
                result(search_id, from.owner_content_revision, outcome)
            }
            TerminalSearchOperation::Continue { search_id, from } => {
                match &self.slot {
                    Some(SearchSlot::Expired { id }) if *id == search_id => {
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::SearchExpired,
                        );
                    }
                    Some(SearchSlot::Failed { id } | SearchSlot::Complete { id })
                        if *id == search_id =>
                    {
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::InvalidStream,
                        );
                    }
                    Some(SearchSlot::Active(context)) if context.id != search_id => {
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::InvalidStream,
                        );
                    }
                    Some(SearchSlot::Active(_)) => {}
                    _ => {
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::InvalidStream,
                        );
                    }
                }
                let info = match engine.retained_buffer_info() {
                    Ok(info) => info,
                    Err(_) => {
                        if let Some(SearchSlot::Active(context)) = self.slot.take() {
                            self.slot = Some(SearchSlot::Failed { id: context.id });
                        }
                        return result(
                            search_id,
                            from.owner_content_revision,
                            TerminalSearchOutcome::ResourceLimit,
                        );
                    }
                };
                let Some(SearchSlot::Active(mut context)) = self.slot.take() else {
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::InvalidStream,
                    );
                };
                if context.revision != info.content_revision {
                    let current = info.content_revision;
                    self.slot = Some(SearchSlot::Complete { id: context.id });
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::StaleSurface {
                            current_owner_content_revision: current,
                        },
                    );
                }
                if from != context.candidate {
                    self.slot = Some(SearchSlot::Active(context));
                    return result(
                        search_id,
                        from.owner_content_revision,
                        TerminalSearchOutcome::InvalidStream,
                    );
                }
                let (outcome, complete, expired, failed) =
                    scan_terminal_slice(engine, info, &mut context, invocation_started);
                self.store_after_slice(context, complete, expired, failed);
                result(search_id, from.owner_content_revision, outcome)
            }
            TerminalSearchOperation::Cancel { .. } => unreachable!(),
        }
    }

    fn store_after_slice(
        &mut self,
        context: SearchContext,
        complete: bool,
        expired: bool,
        failed: bool,
    ) {
        self.slot = if expired {
            Some(SearchSlot::Expired { id: context.id })
        } else if failed {
            Some(SearchSlot::Failed { id: context.id })
        } else if complete {
            Some(SearchSlot::Complete { id: context.id })
        } else {
            Some(SearchSlot::Active(context))
        };
    }
}

fn result(
    search_id: TerminalSearchId,
    owner_content_revision: TerminalContentRevision,
    outcome: TerminalSearchOutcome,
) -> TerminalSearchReply {
    TerminalSearchReply::Result {
        search_id,
        owner_content_revision,
        outcome,
    }
}

fn valid_cursor(cursor: TerminalSearchCursor, info: RetainedBufferInfo) -> bool {
    cursor.absolute_line < u64::from(info.row_count) && cursor.column < info.column_count
}

fn scan_terminal_slice(
    engine: &LibghosttyEngine,
    info: RetainedBufferInfo,
    context: &mut SearchContext,
    started: Instant,
) -> (TerminalSearchOutcome, bool, bool, bool) {
    let mut budget = SearchSliceBudget::new(started, OWNER_SLICE_LIMITS);
    let mut matches = Vec::with_capacity(SEARCH_PAGE_MATCHES);
    loop {
        if Instant::now() >= context.deadline {
            return (TerminalSearchOutcome::SearchExpired, false, true, false);
        }
        if started.elapsed() >= SEARCH_SLICE_TIME
            || budget.exhausted()
            || matches.len() >= SEARCH_PAGE_MATCHES
        {
            break;
        }
        if context.candidate.absolute_line >= u64::from(info.row_count) {
            return page_outcome(matches, None, false, true);
        }
        let row = context.candidate.absolute_line as u32;
        if context.boundary_line != Some(context.candidate.absolute_line) {
            context.boundary_line = Some(context.candidate.absolute_line);
            context.boundary_scan_column = 0;
            context.last_nonblank_column = None;
            context.boundary_ready = false;
        }

        if !context.boundary_ready {
            if !budget.enter_row(row) || !search_visit_capacity(&budget) {
                break;
            }
            let mut time_stop = false;
            let visit = match engine.visit_retained_row(
                row,
                context.boundary_scan_column,
                budget.remaining_cells(),
                budget.remaining_bytes_for_visit().unwrap_or(0),
                &mut |column, cell| {
                    if !matches!(
                        cell.width,
                        cm_core::terminal::TerminalCellWidth::SpacerTail
                            | cm_core::terminal::TerminalCellWidth::SpacerHead
                    ) && cell.grapheme.iter().any(|ch| !ch.is_whitespace())
                    {
                        context.last_nonblank_column = Some(column);
                    }
                    if started.elapsed() >= SEARCH_SLICE_TIME {
                        time_stop = true;
                        return ControlFlow::Break(());
                    }
                    ControlFlow::Continue(())
                },
            ) {
                Ok(visit) => visit,
                Err(_) => return (TerminalSearchOutcome::ResourceLimit, false, false, true),
            };
            budget.account(&visit);
            context.boundary_scan_column = visit.next_column;
            if visit.stop == BufferVisitStop::RowComplete || visit.next_column == info.column_count
            {
                context.boundary_ready = true;
            }
            if time_stop {
                break;
            }
            if !context.boundary_ready {
                break;
            }
            if context.last_nonblank_column.is_none() {
                if !advance_to_adjacent_row(context, info) {
                    return page_outcome(matches, None, false, true);
                }
                continue;
            }
        }

        let last_nonblank = context.last_nonblank_column.expect("boundary established");
        if context.candidate.column > last_nonblank {
            if !advance_to_adjacent_row(context, info) {
                return page_outcome(matches, None, false, true);
            }
            continue;
        }
        if !budget.enter_row(row) || !search_visit_capacity(&budget) {
            break;
        }
        if context.candidate_scan_column >= info.column_count {
            context.query_scalar_offset = 0;
            if !advance_candidate(context, info) {
                return page_outcome(matches, None, false, true);
            }
            continue;
        }
        let mut mismatch = false;
        let mut matched = false;
        let mut time_stop = false;
        let mut resource_failure = false;
        let start_column = context.candidate_scan_column;
        let visit = match engine.visit_retained_row(
            row,
            start_column,
            budget.remaining_cells(),
            budget.remaining_bytes_for_visit().unwrap_or(0),
            &mut |column, cell| {
                if column > last_nonblank {
                    mismatch = true;
                    return ControlFlow::Break(());
                }
                if cell
                    .grapheme
                    .iter()
                    .map(|ch| ch.to_lowercase().map(char::len_utf8).sum::<usize>())
                    .sum::<usize>()
                    > SEARCH_NORMALIZED_BYTES
                {
                    resource_failure = true;
                    return ControlFlow::Break(());
                }
                if matches!(
                    cell.width,
                    cm_core::terminal::TerminalCellWidth::SpacerTail
                        | cm_core::terminal::TerminalCellWidth::SpacerHead
                ) {
                    if context.query_scalar_offset == 0 && column == context.candidate.column {
                        mismatch = true;
                        return ControlFlow::Break(());
                    }
                    context.candidate_scan_column = column.saturating_add(1);
                    if started.elapsed() >= SEARCH_SLICE_TIME {
                        time_stop = true;
                        return ControlFlow::Break(());
                    }
                    return ControlFlow::Continue(());
                }
                let mut compared = false;
                let mut compare_scalar = |folded: char| {
                    compared = true;
                    if context.query_chars.get(context.query_scalar_offset) != Some(&folded) {
                        mismatch = true;
                        return false;
                    }
                    context.query_scalar_offset += 1;
                    context.last_matched_column =
                        if cell.width == cm_core::terminal::TerminalCellWidth::Wide {
                            column
                                .saturating_add(1)
                                .min(info.column_count.saturating_sub(1))
                        } else {
                            column
                        };
                    if context.query_scalar_offset == context.query_chars.len() {
                        matched = true;
                        return false;
                    }
                    true
                };
                if cell.grapheme.is_empty() {
                    if !compare_scalar(' ') {
                        return ControlFlow::Break(());
                    }
                } else {
                    for source_scalar in cell.grapheme {
                        for folded in source_scalar.to_lowercase() {
                            if !compare_scalar(folded) {
                                return ControlFlow::Break(());
                            }
                        }
                    }
                }
                if !compared {
                    mismatch = true;
                    return ControlFlow::Break(());
                }
                context.candidate_scan_column = column.saturating_add(1);
                if started.elapsed() >= SEARCH_SLICE_TIME {
                    time_stop = true;
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        ) {
            Ok(visit) => visit,
            Err(_) => return (TerminalSearchOutcome::ResourceLimit, false, false, true),
        };
        budget.account(&visit);
        if resource_failure {
            return (TerminalSearchOutcome::ResourceLimit, false, false, true);
        }
        if matched {
            if context.total_matches >= SEARCH_TOTAL_MATCHES {
                return page_outcome(matches, None, true, true);
            }
            matches.push(TerminalSearchMatch {
                absolute_line: context.candidate.absolute_line,
                start_column: context.candidate.column,
                end_column: context.last_matched_column,
            });
            context.total_matches += 1;
            if !advance_candidate(context, info) {
                return page_outcome(matches, None, false, true);
            }
            continue;
        }
        if mismatch
            || visit.stop == BufferVisitStop::RowComplete
            || visit.next_column == info.column_count
        {
            context.query_scalar_offset = 0;
            context.candidate_scan_column = context.candidate.column;
            if !advance_candidate(context, info) {
                return page_outcome(matches, None, false, true);
            }
            continue;
        }
        if time_stop
            || visit.stop == BufferVisitStop::CellLimit
            || visit.stop == BufferVisitStop::ByteLimit
            || budget.exhausted()
        {
            context.candidate_scan_column = visit.next_column;
            break;
        }
        context.candidate_scan_column = visit.next_column;
        break;
    }
    let next_cursor = Some(context.candidate);
    page_outcome(matches, next_cursor, false, false)
}

fn search_visit_capacity(budget: &SearchSliceBudget) -> bool {
    budget.remaining_cells() > 0 && budget.remaining_bytes_for_visit().is_some()
}

fn page_outcome(
    matches: Vec<TerminalSearchMatch>,
    next_cursor: Option<TerminalSearchCursor>,
    truncated: bool,
    complete: bool,
) -> (TerminalSearchOutcome, bool, bool, bool) {
    let outcome = TerminalSearchOutcome::Page {
        matches,
        next_cursor,
        truncated,
    };
    (outcome, complete, false, false)
}

fn advance_candidate(context: &mut SearchContext, info: RetainedBufferInfo) -> bool {
    context.query_scalar_offset = 0;
    match context.direction {
        TerminalSearchDirection::Forward => {
            if context.candidate.column + 1 < info.column_count {
                context.candidate.column += 1;
            } else if context.candidate.absolute_line + 1 < u64::from(info.row_count) {
                context.candidate.absolute_line += 1;
                context.candidate.column = 0;
            } else {
                return false;
            }
        }
        TerminalSearchDirection::Backward => {
            if context.candidate.column > 0 {
                context.candidate.column -= 1;
            } else if context.candidate.absolute_line > 0 {
                context.candidate.absolute_line -= 1;
                context.candidate.column = info.column_count.saturating_sub(1);
            } else {
                return false;
            }
        }
    }
    context.last_matched_column = context.candidate.column;
    context.candidate_scan_column = context.candidate.column;
    true
}

fn advance_to_adjacent_row(context: &mut SearchContext, info: RetainedBufferInfo) -> bool {
    context.query_scalar_offset = 0;
    context.boundary_line = None;
    context.boundary_scan_column = 0;
    context.last_nonblank_column = None;
    context.boundary_ready = false;
    match context.direction {
        TerminalSearchDirection::Forward => {
            let next_line = context.candidate.absolute_line.saturating_add(1);
            if next_line >= u64::from(info.row_count) {
                return false;
            }
            context.candidate.absolute_line = next_line;
            context.candidate.column = 0;
        }
        TerminalSearchDirection::Backward => {
            if context.candidate.absolute_line == 0 {
                return false;
            }
            context.candidate.absolute_line -= 1;
            context.candidate.column = info.column_count.saturating_sub(1);
        }
    }
    context.candidate_scan_column = context.candidate.column;
    context.last_matched_column = context.candidate.column;
    true
}

struct TerminalBufferExportJob {
    reply: Sender<cm_core::TerminalBufferExportReply>,
    revision: TerminalContentRevision,
    started: Instant,
    row: u32,
    column: u16,
    text: String,
    pending_whitespace: String,
}

impl TerminalBufferExportJob {
    fn new(
        reply: Sender<cm_core::TerminalBufferExportReply>,
        revision: TerminalContentRevision,
    ) -> Self {
        Self {
            reply,
            revision,
            started: Instant::now(),
            row: 0,
            column: 0,
            text: String::new(),
            pending_whitespace: String::new(),
        }
    }

    fn reserve_text(&mut self, additional: usize) -> bool {
        let Some(new_len) = self.text.len().checked_add(additional) else {
            return false;
        };
        if new_len > EXPORT_MAX_BYTES {
            return false;
        }
        if self.text.capacity() < new_len
            && (self
                .text
                .try_reserve_exact(new_len - self.text.len())
                .is_err()
                || self.text.capacity() > EXPORT_MAX_BYTES)
        {
            return false;
        }
        true
    }

    fn append_text(&mut self, text: &str) -> bool {
        if !self.reserve_text(text.len()) {
            return false;
        }
        self.text.push_str(text);
        true
    }

    fn append_pending_whitespace(&mut self, scalar: char) -> bool {
        let Some(new_len) = self.pending_whitespace.len().checked_add(scalar.len_utf8()) else {
            return false;
        };
        if new_len > EXPORT_MAX_ROW_PENDING_BYTES {
            return false;
        }
        if self.pending_whitespace.capacity() < new_len
            && (self
                .pending_whitespace
                .try_reserve_exact(new_len - self.pending_whitespace.len())
                .is_err()
                || self.pending_whitespace.capacity() > EXPORT_MAX_ROW_PENDING_BYTES)
        {
            return false;
        }
        self.pending_whitespace.push(scalar);
        true
    }

    fn flush_pending_whitespace(&mut self) -> bool {
        if !self.reserve_text(self.pending_whitespace.len()) {
            return false;
        }
        self.text.push_str(&self.pending_whitespace);
        self.pending_whitespace.clear();
        true
    }

    fn finish(self, reply: cm_core::TerminalBufferExportReply) {
        let _ = self.reply.send(reply);
    }

    fn complete(self) {
        let _ = self
            .reply
            .send(cm_core::TerminalBufferExportReply::Complete {
                owner_content_revision: self.revision,
                text: self.text,
            });
    }
}

enum ExportProgress {
    Pending,
    Complete,
    Stale(TerminalContentRevision),
    ResourceLimit,
}

fn owner_wait_timeout(
    search: &TerminalSearchState,
    export: Option<&TerminalBufferExportJob>,
    dirty_snapshot: bool,
    last_snapshot_at: Option<Instant>,
) -> std::time::Duration {
    let mut timeout = export.map_or(search.next_timeout(), |job| {
        let remaining = job
            .started
            .checked_add(SEARCH_STREAM_TTL)
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_default();
        search.next_timeout().min(remaining).min(OWNER_IDLE_POLL)
    });
    if dirty_snapshot {
        let coalesce_remaining = SNAPSHOT_COALESCE_WINDOW
            .saturating_sub(last_snapshot_at.map_or(std::time::Duration::ZERO, |t| t.elapsed()));
        timeout = timeout.min(coalesce_remaining);
    }
    timeout
}

/// Advance one export slice without holding the owner against input/output.
/// The owner holds at most one job, and all non-pending outcomes release it.
fn advance_buffer_export(
    engine: &LibghosttyEngine,
    job: &mut TerminalBufferExportJob,
) -> ExportProgress {
    advance_buffer_export_with_limits(engine, job, OWNER_SLICE_LIMITS)
}

fn advance_buffer_export_with_limits(
    engine: &LibghosttyEngine,
    job: &mut TerminalBufferExportJob,
    limits: SliceLimits,
) -> ExportProgress {
    let slice_started = Instant::now();
    if job.started.elapsed() >= SEARCH_STREAM_TTL {
        return ExportProgress::ResourceLimit;
    }
    let info = match engine.retained_buffer_info() {
        Ok(info) => info,
        Err(_) => return ExportProgress::ResourceLimit,
    };
    if info.content_revision != job.revision {
        return ExportProgress::Stale(info.content_revision);
    }

    let mut budget = SearchSliceBudget::new(slice_started, limits);
    while !budget.exhausted() && job.started.elapsed() < SEARCH_STREAM_TTL {
        if job.row >= info.row_count {
            while job.text.ends_with('\n') {
                job.text.pop();
            }
            return ExportProgress::Complete;
        }
        if !budget.enter_row(job.row) || !search_visit_capacity(&budget) {
            break;
        }
        let mut resource_failure = false;
        let visit = match engine.visit_retained_row(
            job.row,
            job.column,
            budget.remaining_cells(),
            budget.remaining_bytes_for_visit().unwrap_or(0),
            &mut |column, cell| {
                if !matches!(
                    cell.width,
                    cm_core::terminal::TerminalCellWidth::SpacerHead
                        | cm_core::terminal::TerminalCellWidth::SpacerTail
                ) {
                    if cell.grapheme.is_empty()
                        && cell.width == cm_core::terminal::TerminalCellWidth::Narrow
                        && !job.append_pending_whitespace(' ')
                    {
                        resource_failure = true;
                        return ControlFlow::Break(());
                    }
                    for scalar in cell.grapheme {
                        if scalar.is_whitespace() {
                            if !job.append_pending_whitespace(*scalar) {
                                resource_failure = true;
                                return ControlFlow::Break(());
                            }
                        } else {
                            let mut encoded = [0; 4];
                            let scalar_text = scalar.encode_utf8(&mut encoded);
                            if !job.flush_pending_whitespace() || !job.append_text(scalar_text) {
                                resource_failure = true;
                                return ControlFlow::Break(());
                            }
                        }
                    }
                }
                job.column = column.saturating_add(1);
                if budget.started.elapsed() >= SEARCH_SLICE_TIME
                    || job.started.elapsed() >= SEARCH_STREAM_TTL
                {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        ) {
            Ok(visit) => visit,
            Err(_) => return ExportProgress::ResourceLimit,
        };
        budget.account(&visit);
        if resource_failure {
            return ExportProgress::ResourceLimit;
        }
        job.column = visit.next_column;
        if visit.stop == BufferVisitStop::RowComplete || visit.next_column == info.column_count {
            // Unflushed whitespace is row suffix, matching trim_end without
            // building a temporary String for the complete row.
            job.pending_whitespace.clear();
            job.row += 1;
            job.column = 0;
            if job.row < info.row_count && !job.append_text("\n") {
                return ExportProgress::ResourceLimit;
            }
            continue;
        }
        if budget.exhausted() || job.started.elapsed() >= SEARCH_STREAM_TTL {
            break;
        }
        // VisitorStopped is used for the time check; CellLimit and ByteLimit
        // also preserve the first unvisited column for the next slice.
        break;
    }
    if job.started.elapsed() >= SEARCH_STREAM_TTL {
        ExportProgress::ResourceLimit
    } else {
        ExportProgress::Pending
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_snapshot<T: Transport, S: SnapshotSink>(
    engine: &LibghosttyEngine,
    offset: u32,
    terminal_staging: &StreamStagingBudget,
    transport: &mut T,
    snapshot_tx: &S,
    start: Instant,
    logged_nonempty: &mut bool,
    dirty_snapshot: &mut bool,
    last_snapshot_at: &mut Option<Instant>,
) -> bool {
    let Some(snapshot) = staged_snapshot(engine, offset, terminal_staging) else {
        transport.resource_limit_exceeded();
        return false;
    };
    if !*logged_nonempty && snapshot.cells.iter().any(|c| !c.grapheme.is_empty()) {
        timing(start, "owner: first NON-EMPTY snapshot");
        // D4/§5.3: parallel `debug!` (the existing `timing`
        // trace line above is untouched - this promotes the same
        // event to a level an operator can see without full trace
        // spam). This loop is shared by local PTY *and* SSH
        // sessions (both call `run_engine_owner`), so the message
        // says "terminal", not "local" - ttfr_ms (time to first
        // rendered content) is exactly as meaningful for an SSH
        // shell as a local one, and this is distinct from the
        // SSH driver's own "ssh: shell ready" connect_ms (channel
        // opened, before any output has necessarily arrived).
        tracing::debug!(
            ttfr_ms = start.elapsed().as_secs_f64() * 1000.0,
            "terminal: shell ready"
        );
        *logged_nonempty = true;
    }
    if !snapshot_tx.send_snapshot(snapshot) {
        return false;
    }
    *dirty_snapshot = false;
    *last_snapshot_at = Some(Instant::now());
    true
}

/// Engine-owner loop: construct the engine, report readiness, then process
/// control messages until `Shutdown` / channel close. Identical for every
/// transport; the `transport` parameter is the only variation point.
// Keep the caller-owned staging ledger and native owner ports explicit; do not
// hide the budget in a default or couple unrelated ports into a parameter bag.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_engine_owner<T: Transport, S: SnapshotSink, C: ControlSource>(
    size: TerminalSize,
    options: TerminalOptions,
    mut transport: T,
    control_rx: &C,
    snapshot_tx: &S,
    ready_tx: &Sender<Result<(), EngineError>>,
    start: Instant,
    terminal_staging: &StreamStagingBudget,
) {
    let mut engine = match LibghosttyEngine::new(size, options) {
        Ok(engine) => {
            let _ = ready_tx.send(Ok(()));
            engine
        }
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    timing(start, "owner: engine ready");
    let mut logged_feed = false;
    let mut logged_nonempty = false;
    // scroll position lives here (not on the engine — see `ScrollState`'s
    // doc comment / the port memo) because this loop is the only place that
    // cheaply knows `scrollback_len` at the moment new bytes are fed.
    let mut scroll = ScrollState::Tail;
    let mut terminal_search = TerminalSearchState::default();
    let mut terminal_buffer_export: Option<TerminalBufferExportJob> = None;
    let mut dirty_snapshot = false;
    let mut last_snapshot_at: Option<Instant> = None;

    macro_rules! publish_snapshot {
        ($offset:expr) => {
            if !publish_snapshot(
                &engine,
                $offset,
                terminal_staging,
                &mut transport,
                snapshot_tx,
                start,
                &mut logged_nonempty,
                &mut dirty_snapshot,
                &mut last_snapshot_at,
            ) {
                break;
            }
        };
    }

    loop {
        terminal_search.expire_due(Instant::now());
        let export_progress = terminal_buffer_export
            .as_mut()
            .map(|job| advance_buffer_export(&engine, job));
        match export_progress {
            Some(ExportProgress::Pending) | None => {}
            Some(ExportProgress::Complete) => {
                if let Some(job) = terminal_buffer_export.take() {
                    job.complete();
                }
            }
            Some(ExportProgress::Stale(current_revision)) => {
                if let Some(job) = terminal_buffer_export.take() {
                    job.finish(cm_core::TerminalBufferExportReply::StaleSurface {
                        current_revision,
                    });
                }
            }
            Some(ExportProgress::ResourceLimit) => {
                if let Some(job) = terminal_buffer_export.take() {
                    job.finish(cm_core::TerminalBufferExportReply::ResourceLimit);
                }
            }
        }
        if dirty_snapshot
            && !control_rx.is_cancelled()
            && last_snapshot_at.is_none_or(|t| t.elapsed() >= SNAPSHOT_COALESCE_WINDOW)
        {
            publish_snapshot!(scroll.effective_offset(engine.scrollback_len()));
        }
        let msg = match control_rx.recv_msg_timeout(owner_wait_timeout(
            &terminal_search,
            terminal_buffer_export.as_ref(),
            dirty_snapshot,
            last_snapshot_at,
        )) {
            Ok(Some(message)) => message,
            Ok(None) => {
                terminal_search.expire_due(Instant::now());
                continue;
            }
            Err(()) => {
                if dirty_snapshot && control_rx.should_flush_on_close() {
                    publish_snapshot!(scroll.effective_offset(engine.scrollback_len()));
                }
                break;
            }
        };
        terminal_search.expire_due(Instant::now());
        match msg {
            Msg::Bytes(first) => {
                let mut fed_in_burst = 0usize;
                let mut chunk = first;
                let mut failed = false;
                for chunk_index in 0..BURST_DRAIN_MAX_CHUNKS {
                    if !logged_feed {
                        timing(start, &format!("owner: first feed ({} bytes)", chunk.len()));
                        logged_feed = true;
                    }
                    if engine.feed(&chunk).is_err() {
                        transport.resource_limit_exceeded();
                        failed = true;
                        break;
                    }
                    // Forward any replies the engine produced to host queries (e.g. the
                    // DSR cursor-position report). ConPTY blocks ~3 s at startup waiting
                    // for these (B7); remote shells benefit from the same prompt reply.
                    // Flushed per chunk so the engine's bounded response buffer can
                    // never overflow across a 64 KiB burst.
                    let responses = engine.take_responses();
                    if engine.take_response_overflowed() {
                        transport.resource_limit_exceeded();
                        failed = true;
                        break;
                    }
                    transport.write(&responses);
                    fed_in_burst = fed_in_burst.saturating_add(chunk.len());
                    if fed_in_burst >= BURST_DRAIN_MAX_BYTES
                        || chunk_index + 1 == BURST_DRAIN_MAX_CHUNKS
                    {
                        break;
                    }
                    let Some(next) = control_rx.try_recv_bytes() else {
                        break;
                    };
                    chunk = next;
                }
                if failed {
                    break;
                }
                if !control_rx.is_cancelled()
                    && !dirty_snapshot
                    && last_snapshot_at.is_none_or(|t| t.elapsed() >= SNAPSHOT_COALESCE_WINDOW)
                {
                    publish_snapshot!(scroll.effective_offset(engine.scrollback_len()));
                } else {
                    dirty_snapshot = true;
                }
            }
            #[cfg(test)]
            Msg::Key(ev) => {
                let encoded = engine.encode_key(&ev);
                // Reveal the live cursor even when the host does not echo input.
                if !encoded.is_empty() && scroll != ScrollState::Tail {
                    scroll = ScrollState::Tail;
                    publish_snapshot!(0);
                }
                // Modified Enter may have a transport-specific escape sequence;
                // replace bytes with TELNET's newline only for the canonical CR.
                let newline_intent = matches!(ev.key, Key::Enter) && encoded == b"\r";
                transport.write_key(&encoded, newline_intent);
            }
            #[cfg(test)]
            Msg::Paste(bytes) => {
                if !bytes.is_empty() && scroll != ScrollState::Tail {
                    scroll = ScrollState::Tail;
                    publish_snapshot!(0);
                }
                let wrapped = wrap_paste(&bytes, engine.bracketed_paste_enabled());
                transport.write(&wrapped);
            }
            #[cfg(test)]
            Msg::Resize(new_size) => {
                transport.resize(new_size);
                if engine.resize(new_size).is_err() {
                    transport.resource_limit_exceeded();
                    break;
                }
                // A pinned pre-resize scroll position has no well-defined
                // meaning against a reflowed grid (same rationale cm-ui uses
                // to clear a selection on resize) — snap back to the tail.
                scroll = ScrollState::Tail;
                publish_snapshot!(0);
            }
            #[cfg(test)]
            Msg::SetScroll(requested) => {
                scroll = ScrollState::set(engine.scrollback_len(), requested);
                let offset = scroll.effective_offset(engine.scrollback_len());
                publish_snapshot!(offset);
            }
            Msg::SearchTerminal { operation, reply } => {
                let response = terminal_search.process(&engine, operation);
                let _ = reply.send(response);
            }
            Msg::ExportTerminalBuffer { reply } => {
                if let Some(previous) = terminal_buffer_export.take() {
                    previous.finish(cm_core::TerminalBufferExportReply::ResourceLimit);
                }
                match engine.retained_buffer_info() {
                    Ok(info) => {
                        terminal_buffer_export =
                            Some(TerminalBufferExportJob::new(reply, info.content_revision));
                    }
                    Err(_) => {
                        let _ = reply.send(cm_core::TerminalBufferExportReply::ResourceLimit);
                    }
                }
            }
            Msg::Shutdown => break,
            Msg::Admitted(admitted) => {
                let _sequence = admitted.sequence;
                match admitted.command.as_ref().expect("command is present") {
                    cm_core::session::SessionCommand::Input(
                        cm_core::session::SessionInput::Key(ev),
                    ) => {
                        let encoded = engine.encode_key(ev);
                        if !encoded.is_empty() && scroll != ScrollState::Tail {
                            scroll = ScrollState::Tail;
                            publish_snapshot!(0);
                        }
                        let newline_intent = matches!(ev.key, Key::Enter) && encoded == b"\r";
                        transport.write_key(&encoded, newline_intent);
                    }
                    cm_core::session::SessionCommand::Input(
                        cm_core::session::SessionInput::Mouse(ev),
                    ) => transport.write(&engine.encode_mouse(ev)),
                    cm_core::session::SessionCommand::Input(
                        cm_core::session::SessionInput::Paste(bytes),
                    ) => {
                        if !bytes.is_empty() && scroll != ScrollState::Tail {
                            scroll = ScrollState::Tail;
                            publish_snapshot!(0);
                        }
                        write_paste(&mut transport, bytes, engine.bracketed_paste_enabled());
                    }
                    cm_core::session::SessionCommand::Input(
                        cm_core::session::SessionInput::Scroll(offset),
                    ) => {
                        scroll = ScrollState::set(engine.scrollback_len(), *offset);
                        publish_snapshot!(scroll.effective_offset(engine.scrollback_len()));
                    }
                    cm_core::session::SessionCommand::ResizeCells { cols, rows } => {
                        let new_size = TerminalSize {
                            cols: *cols,
                            rows: *rows,
                        };
                        transport.resize(new_size);
                        if engine.resize(new_size).is_err() {
                            transport.resource_limit_exceeded();
                            break;
                        }
                        scroll = ScrollState::Tail;
                        publish_snapshot!(0);
                    }
                    cm_core::session::SessionCommand::ResizePixels { width, height } => {
                        let new_size = TerminalSize {
                            cols: u16::try_from(width / 8).unwrap_or(u16::MAX).max(2),
                            rows: u16::try_from(height / 16).unwrap_or(u16::MAX).max(1),
                        };
                        transport.resize(new_size);
                        if engine.resize(new_size).is_err() {
                            transport.resource_limit_exceeded();
                            break;
                        }
                        scroll = ScrollState::Tail;
                        publish_snapshot!(0);
                    }
                    cm_core::session::SessionCommand::RefreshSurface => {
                        publish_snapshot!(scroll.effective_offset(engine.scrollback_len()));
                    }
                    _ => unreachable!("backend validates command kind before admission"),
                }
                drop(admitted);
            }
        }
    }
    // engine + transport dropped here.
}

/// Emit a B7 startup-timing marker at `trace` level (replaces the
/// ad-hoc `CONMAN_TIMING` env-var gate — enable with `CONMAN_LOG=trace` or
/// `CONMAN_LOG=cm_session=trace`; no cost when the level is filtered out).
pub(crate) fn timing(start: Instant, stage: &str) {
    tracing::trace!(elapsed_ms = start.elapsed().as_secs_f64() * 1000.0, stage);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::latest::latest_channel;
    use cm_core::terminal::{Cell, CellAttrs, Color, CursorShape, CursorState};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, PartialEq, Eq)]
    struct SnapshotBuffers {
        cells_ptr: usize,
        cells_len: usize,
        cells_capacity: usize,
        grapheme_ptr: usize,
        grapheme_len: usize,
        grapheme_capacity: usize,
    }

    fn snapshot_buffers(snapshot: &GridSnapshot) -> SnapshotBuffers {
        let cell = &snapshot.cells[0];
        SnapshotBuffers {
            cells_ptr: snapshot.cells.as_ptr() as usize,
            cells_len: snapshot.cells.len(),
            cells_capacity: snapshot.cells.capacity(),
            grapheme_ptr: cell.grapheme.as_ptr() as usize,
            grapheme_len: cell.grapheme.len(),
            grapheme_capacity: cell.grapheme.capacity(),
        }
    }

    fn snapshot(text: &str, cell_capacity: usize, text_capacity: usize) -> GridSnapshot {
        let mut grapheme = String::with_capacity(text_capacity);
        grapheme.push_str(text);
        let cell = Cell {
            grapheme,
            fg: Color::Default,
            bg: Color::Default,
            attrs: CellAttrs::empty(),
            width: 1,
        };
        let mut cells = Vec::with_capacity(cell_capacity);
        cells.push(cell);
        GridSnapshot {
            owner_content_revision: TerminalContentRevision::new(std::num::NonZeroU64::MIN),
            size: TerminalSize { rows: 1, cols: 1 },
            cells,
            cursor: CursorState {
                row: 0,
                col: 0,
                visible: true,
                shape: CursorShape::Block,
            },
            scrollback_len: 0,
            scroll_offset: 0,
            mouse_tracking: false,
        }
    }

    fn stage(snapshot: GridSnapshot, budget: &StreamStagingBudget) -> StagedArc<GridSnapshot> {
        let bytes = snapshot_owned_capacity(&snapshot).unwrap();
        let credit = budget.try_reserve(bytes).unwrap().commit();
        StagedArc::new(snapshot, credit)
    }

    #[test]
    fn latest_grid_snapshot_moves_spare_buffers_and_preserves_held_consumer_value() {
        let (tx, rx) = latest_channel::<StagedArc<GridSnapshot>>();
        let budget = StreamStagingBudget::with_limit(1024 * 1024);
        let first = snapshot("first", 4, 24);
        let first_producer = snapshot_buffers(&first);
        assert!(first_producer.cells_capacity > first_producer.cells_len);
        assert!(first_producer.grapheme_capacity > first_producer.grapheme_len);
        assert!(tx.send_snapshot(stage(first, &budget)));
        // This slot profile is captured on dequeue. Matching both pointers
        // and capacities to the pre-publish profile proves those allocations
        // remained the channel's pending value rather than being cloned.
        let first_slot = rx.try_recv_latest().unwrap().unwrap();
        let first_slot_buffers = snapshot_buffers(&first_slot);
        assert_eq!(first_slot_buffers, first_producer);
        let consumer_held = first_slot;
        let first_consumer_buffers = snapshot_buffers(&consumer_held);
        assert_eq!(first_consumer_buffers, first_producer);

        // Both later publications occur while the consumer owns the first
        // value. The unread slot replaces the middle snapshot with the newest.
        let middle = snapshot("middle", 5, 32);
        let middle_producer = snapshot_buffers(&middle);
        assert!(tx.send_snapshot(stage(middle, &budget)));
        let newest = snapshot("newest", 6, 40);
        let newest_producer = snapshot_buffers(&newest);
        assert!(tx.send_snapshot(stage(newest, &budget)));
        assert_eq!(consumer_held.cells[0].grapheme, "first");
        assert_eq!(snapshot_buffers(&consumer_held), first_consumer_buffers);

        let newest_slot = rx.try_recv_latest().unwrap().unwrap();
        let newest_slot_buffers = snapshot_buffers(&newest_slot);
        assert_eq!(newest_slot.cells[0].grapheme, "newest");
        assert_eq!(newest_slot_buffers, newest_producer);
        assert_ne!(newest_slot_buffers, middle_producer);
    }

    // ── wrap_paste (pure) ────────────────────────────────────────────────

    #[test]
    fn wrap_paste_raw_when_not_bracketed() {
        assert_eq!(wrap_paste(b"hello", false), b"hello".to_vec());
    }

    #[test]
    fn wrap_paste_adds_markers_when_bracketed() {
        assert_eq!(
            wrap_paste(b"hello", true),
            b"\x1b[200~hello\x1b[201~".to_vec()
        );
    }

    #[test]
    fn wrap_paste_bracketed_empty_input_still_wraps() {
        assert_eq!(wrap_paste(b"", true), b"\x1b[200~\x1b[201~".to_vec());
    }

    #[test]
    fn wrap_paste_never_wraps_when_not_bracketed_even_with_tilde_bytes() {
        // Raw passthrough must not be confused by content that happens to
        // look like the markers - "raw otherwise" means byte-for-byte.
        let input = b"\x1b[200~not a real wrap\x1b[201~";
        assert_eq!(wrap_paste(input, false), input.to_vec());
    }

    #[test]
    fn production_paste_writer_streams_bounded_slices_from_the_source() {
        struct Profiles(Vec<(usize, usize, bool)>);
        impl Transport for Profiles {
            fn write(&mut self, bytes: &[u8]) {
                self.write_chunk(bytes, true);
            }
            fn write_chunk(&mut self, bytes: &[u8], flush_after: bool) {
                self.0
                    .push((bytes.as_ptr() as usize, bytes.len(), flush_after));
            }
            fn resize(&mut self, _size: TerminalSize) {}
        }

        let mut source = Vec::with_capacity(1024 * 1024);
        source.resize(1024 * 1024, b'z');
        let source_start = source.as_ptr() as usize;
        let mut transport = Profiles(Vec::new());
        write_paste(&mut transport, &source, true);

        assert_eq!(transport.0.first().unwrap().1, BRACKETED_PASTE_START.len());
        assert!(!transport.0.first().unwrap().2);
        assert_eq!(transport.0.last().unwrap().1, BRACKETED_PASTE_END.len());
        assert!(transport.0.last().unwrap().2);
        let body = &transport.0[1..transport.0.len() - 1];
        assert_eq!(
            body.iter().map(|(_, len, _)| len).sum::<usize>(),
            source.len()
        );
        let mut offset = 0;
        for (ptr, len, flush_after) in body {
            assert!(*len <= OUTPUT_CHUNK_BYTES);
            assert_eq!(*ptr, source_start + offset);
            assert!(!*flush_after);
            offset += *len;
        }
    }

    // ── run_engine_owner: Msg::Paste end-to-end via a fake Transport ───────

    /// Records every byte sequence written to it; ignores resizes (not
    /// exercised by this test).
    #[derive(Clone)]
    struct RecordingTransport {
        written: Arc<Mutex<Vec<u8>>>,
        write_signal: Option<std::sync::mpsc::Sender<()>>,
        resource_failure: Option<Arc<AtomicBool>>,
        cancel_on_write: Option<Arc<AtomicBool>>,
    }

    impl Default for RecordingTransport {
        fn default() -> Self {
            Self {
                written: Arc::new(Mutex::new(Vec::new())),
                write_signal: None,
                resource_failure: None,
                cancel_on_write: None,
            }
        }
    }

    impl Transport for RecordingTransport {
        fn write(&mut self, bytes: &[u8]) {
            if !bytes.is_empty() {
                if let Some(cancel) = &self.cancel_on_write {
                    cancel.store(true, Ordering::Release);
                }
                self.written.lock().unwrap().extend_from_slice(bytes);
                if let Some(signal) = &self.write_signal {
                    let _ = signal.send(());
                }
            }
        }
        fn resize(&mut self, _size: TerminalSize) {}
        fn resource_limit_exceeded(&mut self) {
            if let Some(failed) = &self.resource_failure {
                failed.store(true, Ordering::Release);
            }
        }
    }

    #[test]
    fn admitted_input_reaches_engine_owner_and_runs_in_ordered_lane() {
        let (admission, consumer) = crate::admission::channel();
        assert_eq!(
            admission.try_admit(
                cm_core::SessionCommand::Input(cm_core::SessionInput::Paste(b"admitted".to_vec())),
                cm_core::SessionKind::Terminal,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 1 },
        );
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, _snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (write_tx, write_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport {
            written: Arc::new(Mutex::new(Vec::new())),
            write_signal: Some(write_tx),
            resource_failure: None,
            cancel_on_write: None,
        };
        let written = transport.written.clone();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                transport,
                &controls,
                &snapshot_tx,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        drop(remote_tx);
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");
        write_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("owner wrote admitted paste");
        assert_eq!(*written.lock().unwrap(), b"admitted");
        control_tx.send(Msg::Shutdown).unwrap();
        worker.join().unwrap();
        admission.close();
    }

    #[test]
    fn exhausted_snapshot_budget_signals_resource_failure_without_publishing() {
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let resource_failure = Arc::new(AtomicBool::new(false));
        let transport = RecordingTransport {
            resource_failure: Some(Arc::clone(&resource_failure)),
            ..RecordingTransport::default()
        };
        let staging = Arc::new(StreamStagingBudget::with_limit(1));
        let worker_staging = Arc::clone(&staging);
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                transport,
                &control_rx,
                &snapshot_tx,
                &ready_tx,
                start,
                &worker_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");
        control_tx
            .send(Msg::Bytes(b"resource-limit".to_vec()))
            .unwrap();
        worker.join().unwrap();

        assert!(resource_failure.load(Ordering::Acquire));
        assert_eq!(
            staging.used_bytes(),
            0,
            "failed reservation retains no credit"
        );
        assert!(matches!(
            snapshot_rx.try_recv_latest(),
            Err(cm_core::latest::SurfaceClosed)
        ));
    }

    fn wait_snapshot_matching(
        receiver: &cm_core::latest::LatestReceiver<StagedArc<GridSnapshot>>,
        timeout: std::time::Duration,
        mut predicate: impl FnMut(&GridSnapshot) -> bool,
    ) -> GridSnapshot {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(snapshot) = receiver.try_recv_latest().unwrap()
                && predicate(&snapshot)
            {
                return (*snapshot).clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("engine owner did not publish the expected snapshot before timeout");
    }

    #[test]
    fn admitted_surface_refresh_publishes_on_idle_without_changing_viewport() {
        let (admission, consumer) = crate::admission::channel();
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 4, cols: 10 },
                TerminalOptions::default(),
                RecordingTransport::default(),
                &controls,
                &snapshot_tx,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        let lines = (0..10)
            .map(|line| format!("L{line}\r\n"))
            .collect::<String>();
        control_tx.send(Msg::Bytes(lines.into_bytes())).unwrap();
        let initial =
            wait_snapshot_matching(&snapshot_rx, std::time::Duration::from_secs(2), |_| true);
        assert!(initial.scrollback_len > 0);

        assert_eq!(
            admission.try_admit(
                cm_core::SessionCommand::Input(cm_core::SessionInput::Scroll(2)),
                cm_core::SessionKind::Terminal,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 1 },
        );
        let scrolled = wait_snapshot_matching(
            &snapshot_rx,
            std::time::Duration::from_secs(2),
            |snapshot| snapshot.scroll_offset == 2,
        );
        assert_eq!(scrolled.scroll_offset, 2);

        assert_eq!(
            admission.try_admit(
                cm_core::SessionCommand::RefreshSurface,
                cm_core::SessionKind::Terminal,
            ),
            cm_core::AdmissionResult::Accepted { sequence: 2 },
        );
        let refreshed = wait_snapshot_matching(
            &snapshot_rx,
            std::time::Duration::from_secs(2),
            |snapshot| snapshot.scroll_offset == 2,
        );
        assert_eq!(refreshed.scroll_offset, 2);
        assert_eq!(refreshed.cells, scrolled.cells);

        control_tx.send(Msg::Shutdown).unwrap();
        drop(remote_tx);
        worker.join().unwrap();
        admission.close();
    }

    /// Drives `run_engine_owner` synchronously (on the test thread) with a
    /// scripted message sequence, returning everything the fake transport
    /// received. Used to prove `Msg::Paste` wraps (or doesn't) depending on
    /// whether the engine has DECSET 2004 enabled - exercising the exact
    /// code path the real byte-pump uses, without any PTY/echo involved.
    fn drive(messages: Vec<Msg>) -> Vec<u8> {
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (snapshot_tx, _snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport::default();
        let written = transport.written.clone();

        for m in messages {
            control_tx.send(m).unwrap();
        }
        drop(control_tx);

        run_engine_owner(
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            transport,
            &control_rx,
            &snapshot_tx,
            &ready_tx,
            Instant::now(),
            &terminal_staging,
        );
        ready_rx.try_recv().unwrap().expect("engine init");
        written.lock().unwrap().clone()
    }

    #[test]
    fn paste_is_raw_by_default() {
        let out = drive(vec![Msg::Paste(b"echo hi".to_vec())]);
        assert_eq!(out, b"echo hi".to_vec());
    }

    #[test]
    fn paste_is_bracketed_after_decset_2004_enabled() {
        // Feed the DECSET 2004 enable sequence as if the shell/application
        // announced bracketed-paste support, exactly like the existing
        // `encode_mouse_sgr` engine test enables ?1000/?1006.
        let out = drive(vec![
            Msg::Bytes(b"\x1b[?2004h".to_vec()),
            Msg::Paste(b"echo hi".to_vec()),
        ]);
        assert_eq!(out, b"\x1b[200~echo hi\x1b[201~".to_vec());
    }

    #[test]
    fn paste_reverts_to_raw_after_decset_2004_disabled() {
        let out = drive(vec![
            Msg::Bytes(b"\x1b[?2004h".to_vec()),
            Msg::Paste(b"one".to_vec()),
            Msg::Bytes(b"\x1b[?2004l".to_vec()),
            Msg::Paste(b"two".to_vec()),
        ]);
        assert_eq!(out, b"\x1b[200~one\x1b[201~two".to_vec());
    }

    #[test]
    fn transport_default_preserves_enter_bytes() {
        let out = drive(vec![Msg::Key(KeyEvent {
            key: Key::Enter,
            mods: Default::default(),
        })]);
        assert_eq!(out, b"\r");
    }

    fn search_result(reply: TerminalSearchReply) -> (TerminalSearchId, Vec<TerminalSearchMatch>) {
        match reply {
            TerminalSearchReply::Result {
                search_id,
                outcome: TerminalSearchOutcome::Page { matches, .. },
                ..
            } => (search_id, matches),
            other => panic!("expected a search page, got {other:?}"),
        }
    }

    #[test]
    fn search_matches_overlap_and_backward_results_follow_candidate_order() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 4, cols: 10 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine.feed(b"banana").expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;

        let id = TerminalSearchId([3; 16]);
        let mut forward = TerminalSearchState::default();
        let (_, matches) = search_result(forward.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: id,
                query: "ana".to_owned(),
                direction: TerminalSearchDirection::Forward,
                from: TerminalSearchCursor {
                    absolute_line: 0,
                    column: 0,
                    owner_content_revision: revision,
                },
            },
        ));
        assert_eq!(
            matches
                .iter()
                .map(|matched| (matched.start_column, matched.end_column))
                .collect::<Vec<_>>(),
            [(1, 3), (3, 5)]
        );

        let mut backward = TerminalSearchState::default();
        let (_, matches) = search_result(backward.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: TerminalSearchId([4; 16]),
                query: "a".to_owned(),
                direction: TerminalSearchDirection::Backward,
                from: TerminalSearchCursor {
                    absolute_line: 0,
                    column: 5,
                    owner_content_revision: revision,
                },
            },
        ));
        assert_eq!(
            matches
                .iter()
                .map(|matched| matched.start_column)
                .collect::<Vec<_>>(),
            [5, 3, 1]
        );
    }

    #[test]
    fn search_skips_blank_rows_in_both_directions() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 3, cols: 12 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine.feed(b"\r\nneedle").expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;

        let mut forward = TerminalSearchState::default();
        let (_, matches) = search_result(forward.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: TerminalSearchId([6; 16]),
                query: "needle".to_owned(),
                direction: TerminalSearchDirection::Forward,
                from: TerminalSearchCursor {
                    absolute_line: 0,
                    column: 0,
                    owner_content_revision: revision,
                },
            },
        ));
        assert_eq!(
            matches
                .iter()
                .map(|matched| (matched.absolute_line, matched.start_column))
                .collect::<Vec<_>>(),
            [(1, 0)]
        );

        let mut backward = TerminalSearchState::default();
        let (_, matches) = search_result(backward.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: TerminalSearchId([7; 16]),
                query: "missing".to_owned(),
                direction: TerminalSearchDirection::Backward,
                from: TerminalSearchCursor {
                    absolute_line: 1,
                    column: 11,
                    owner_content_revision: revision,
                },
            },
        ));
        assert!(matches.is_empty());
    }

    #[test]
    fn search_skips_wide_spacer_without_losing_display_columns() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 1, cols: 8 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine.feed("中x".as_bytes()).expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let cursor = |column| TerminalSearchCursor {
            absolute_line: 0,
            column,
            owner_content_revision: revision,
        };

        let mut combined = TerminalSearchState::default();
        let (_, matches) = search_result(combined.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: TerminalSearchId([8; 16]),
                query: "中x".to_owned(),
                direction: TerminalSearchDirection::Forward,
                from: cursor(0),
            },
        ));
        assert_eq!(
            matches
                .iter()
                .map(|matched| (matched.start_column, matched.end_column))
                .collect::<Vec<_>>(),
            [(0, 2)]
        );

        let mut following_narrow = TerminalSearchState::default();
        let (_, matches) = search_result(following_narrow.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id: TerminalSearchId([9; 16]),
                query: "x".to_owned(),
                direction: TerminalSearchDirection::Forward,
                from: cursor(0),
            },
        ));
        assert_eq!(
            matches
                .iter()
                .map(|matched| (matched.start_column, matched.end_column))
                .collect::<Vec<_>>(),
            [(2, 2)]
        );
    }

    #[test]
    fn search_continuation_rejects_changed_content_revision() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 1, cols: 400 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine.feed(&vec![b'a'; 300]).expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let search_id = TerminalSearchId([5; 16]);
        let cursor = TerminalSearchCursor {
            absolute_line: 0,
            column: 0,
            owner_content_revision: revision,
        };
        let mut state = TerminalSearchState::default();
        let (actual_id, page) = search_result(state.process(
            &engine,
            TerminalSearchOperation::Start {
                search_id,
                query: "a".to_owned(),
                direction: TerminalSearchDirection::Forward,
                from: cursor,
            },
        ));
        assert_eq!(actual_id, search_id);
        assert_eq!(page.len(), SEARCH_PAGE_MATCHES);
        let next_cursor = match state.slot.as_ref() {
            Some(SearchSlot::Active(context)) => context.candidate,
            _ => panic!("expected active continuation state"),
        };

        engine.feed(b"x").expect("revision has room");
        let current_revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let reply = state.process(
            &engine,
            TerminalSearchOperation::Continue {
                search_id,
                from: next_cursor,
            },
        );
        assert!(matches!(
            reply,
            TerminalSearchReply::Result {
                search_id: id,
                outcome: TerminalSearchOutcome::StaleSurface {
                    current_owner_content_revision,
                },
                ..
            } if id == search_id && current_owner_content_revision == current_revision
        ));
    }

    #[test]
    fn retained_text_export_trims_row_suffix_and_skips_wide_spacers() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 4, cols: 10 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine
            .feed("one  \r\n中".as_bytes())
            .expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let mut job = TerminalBufferExportJob::new(reply_tx, revision);
        let progress = advance_buffer_export(&engine, &mut job);
        assert!(matches!(progress, ExportProgress::Complete));
        job.complete();
        assert_eq!(
            reply_rx.try_recv().expect("export reply"),
            cm_core::TerminalBufferExportReply::Complete {
                owner_content_revision: revision,
                text: "one\n中".to_owned(),
            }
        );
    }

    #[test]
    fn retained_text_export_returns_stale_without_partial_text() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 4, cols: 10 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let mut job = TerminalBufferExportJob::new(reply_tx, revision);
        job.text = "partial text must never be returned".to_owned();
        engine.feed(b"changed").expect("revision has room");
        let current_revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        assert!(matches!(
            advance_buffer_export(&engine, &mut job),
            ExportProgress::Stale(found) if found == current_revision
        ));
        job.finish(cm_core::TerminalBufferExportReply::StaleSurface { current_revision });
        assert_eq!(
            reply_rx.try_recv().expect("stale reply"),
            cm_core::TerminalBufferExportReply::StaleSurface { current_revision }
        );
    }

    #[test]
    fn retained_text_export_checks_utf8_limit_before_appending() {
        let (reply_tx, _reply_rx) = std::sync::mpsc::channel();
        let revision = TerminalContentRevision::new(std::num::NonZeroU64::MIN);
        let mut job = TerminalBufferExportJob::new(reply_tx, revision);
        assert!(job.append_text(&"x".repeat(EXPORT_MAX_BYTES)));
        assert!(!job.append_text("y"));
        assert_eq!(job.text.len(), EXPORT_MAX_BYTES);
    }

    #[test]
    fn retained_text_export_advances_across_bounded_slices() {
        let mut engine = LibghosttyEngine::new(
            TerminalSize { rows: 1, cols: 10 },
            TerminalOptions::default(),
        )
        .expect("engine init");
        engine.feed(b"abcdefghij").expect("revision has room");
        let revision = engine
            .retained_buffer_info()
            .expect("retained window")
            .content_revision;
        let (reply_tx, _reply_rx) = std::sync::mpsc::channel();
        let mut job = TerminalBufferExportJob::new(reply_tx, revision);
        let limits = SliceLimits {
            rows: 1,
            cells: 2,
            bytes: 1024,
            time: std::time::Duration::from_secs(1),
        };

        assert!(matches!(
            advance_buffer_export_with_limits(&engine, &mut job, limits),
            ExportProgress::Pending
        ));
        let mut progress = ExportProgress::Pending;
        for _ in 0..8 {
            progress = advance_buffer_export_with_limits(&engine, &mut job, limits);
            if matches!(progress, ExportProgress::Complete) {
                break;
            }
            assert!(matches!(progress, ExportProgress::Pending));
        }
        assert!(matches!(progress, ExportProgress::Complete));
        assert_eq!(job.text, "abcdefghij");
    }

    #[test]
    fn export_wait_timeout_is_bounded_and_reaches_hard_deadline() {
        let search = TerminalSearchState::default();
        let (reply_tx, _reply_rx) = std::sync::mpsc::channel();
        let revision = TerminalContentRevision::new(std::num::NonZeroU64::MIN);
        let job = TerminalBufferExportJob::new(reply_tx, revision);
        let timeout = owner_wait_timeout(&search, Some(&job), false, None);
        assert!(!timeout.is_zero());
        assert!(timeout <= OWNER_IDLE_POLL);

        let dirty_timeout = owner_wait_timeout(&search, Some(&job), true, Some(Instant::now()));
        assert!(dirty_timeout <= SNAPSHOT_COALESCE_WINDOW);

        let mut expired = job;
        expired.started = Instant::now() - SEARCH_STREAM_TTL;
        assert!(owner_wait_timeout(&search, Some(&expired), false, None).is_zero());
    }

    // ──: Msg::SetScroll and bounded search via a fresh engine-owner ────

    /// Like `drive`, but on a caller-chosen `rows x cols` grid (small, so
    /// scrollback fills quickly) and returns the final pending snapshot.
    fn drive_snapshots(rows: u16, cols: u16, messages: Vec<Msg>) -> Vec<GridSnapshot> {
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport::default();

        for m in messages {
            control_tx.send(m).unwrap();
        }
        drop(control_tx);

        run_engine_owner(
            TerminalSize { rows, cols },
            TerminalOptions::default(),
            transport,
            &control_rx,
            &snapshot_tx,
            &ready_tx,
            Instant::now(),
            &terminal_staging,
        );
        ready_rx.try_recv().unwrap().expect("engine init");
        snapshot_rx
            .try_recv_latest()
            .unwrap()
            .into_iter()
            .map(|snapshot| (*snapshot).clone())
            .collect()
    }

    /// `Msg::Bytes` for 10 numbered lines ("L0".."L9"), each on its own row —
    /// enough to scroll a 4-row grid.
    fn ten_numbered_lines() -> Vec<Msg> {
        (0..10)
            .map(|i| Msg::Bytes(format!("L{i}\r\n").into_bytes()))
            .collect()
    }

    #[test]
    fn typing_returns_to_tail_without_echo() {
        for key in [Key::Char('x'), Key::Enter, Key::Left, Key::Backspace] {
            let mut msgs = ten_numbered_lines();
            msgs.push(Msg::SetScroll(3));
            msgs.push(Msg::Key(KeyEvent {
                key,
                mods: Default::default(),
            }));
            let snaps = drive_snapshots(4, 10, msgs);
            assert_eq!(snaps.last().unwrap().scroll_offset, 0, "{key:?}");
        }
    }

    #[test]
    fn paste_returns_to_tail_without_echo() {
        for bracketed in [false, true] {
            let mut msgs = ten_numbered_lines();
            if bracketed {
                msgs.push(Msg::Bytes(b"\x1b[?2004h".to_vec()));
            }
            msgs.push(Msg::SetScroll(3));
            msgs.push(Msg::Paste(b"hello".to_vec()));
            let snaps = drive_snapshots(4, 10, msgs);
            assert_eq!(snaps.last().unwrap().scroll_offset, 0);
        }
    }

    #[test]
    fn empty_paste_preserves_scroll_position() {
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(3));
        msgs.push(Msg::Paste(Vec::new()));
        let snaps = drive_snapshots(4, 10, msgs);
        assert_eq!(snaps.last().unwrap().scroll_offset, 3);
    }

    #[test]
    fn typing_resumes_following_subsequent_output() {
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(3));
        msgs.push(Msg::Key(KeyEvent {
            key: Key::Enter,
            mods: Default::default(),
        }));
        msgs.push(Msg::Bytes(b"tail\r\n".to_vec()));
        let snaps = drive_snapshots(4, 10, msgs);
        assert_eq!(snaps.last().unwrap().scroll_offset, 0);
    }

    #[test]
    fn set_scroll_pushes_a_snapshot_immediately_at_the_requested_offset() {
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(3));
        let snaps = drive_snapshots(4, 10, msgs);
        assert_eq!(snaps.last().unwrap().scroll_offset, 3);
    }

    #[test]
    fn set_scroll_zero_resumes_tail_follow() {
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(3));
        msgs.push(Msg::Bytes(b"more\r\n".to_vec()));
        msgs.push(Msg::SetScroll(0));
        msgs.push(Msg::Bytes(b"tail\r\n".to_vec()));
        let snaps = drive_snapshots(4, 10, msgs);
        assert_eq!(snaps.last().unwrap().scroll_offset, 0);
    }

    #[test]
    fn frozen_scroll_does_not_drift_when_new_output_arrives() {
        // Scroll back (clamped to the max available), then feed one more
        // line: the pinned offset must grow by exactly the scrollback growth
        // so the same absolute content stays on screen (follow-tail semantics
        // are the caller's problem only at offset 0 — see `ScrollState`).
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(9_999)); // clamps to whatever is available
        let before = drive_snapshots(4, 10, msgs);
        let before_last = before.last().unwrap();

        let mut msgs2 = ten_numbered_lines();
        msgs2.push(Msg::SetScroll(9_999));
        msgs2.push(Msg::Bytes(b"L10\r\n".to_vec()));
        let after = drive_snapshots(4, 10, msgs2);
        let after_last = after.last().unwrap();

        assert_eq!(after_last.scrollback_len, before_last.scrollback_len + 1);
        assert_eq!(
            after_last.scroll_offset,
            before_last.scroll_offset + 1,
            "the pinned view should track buffer growth 1:1, not reset or drift with the tail"
        );
    }

    #[test]
    fn resize_resets_scroll_to_tail() {
        let mut msgs = ten_numbered_lines();
        msgs.push(Msg::SetScroll(3));
        msgs.push(Msg::Resize(TerminalSize { rows: 4, cols: 10 }));
        let snaps = drive_snapshots(4, 10, msgs);
        assert_eq!(snaps.last().unwrap().scroll_offset, 0);
    }

    // ── P14.15a: burst-drain, leading/trailing coalescing, EOF flush ───────

    struct CountingSnapshotSink {
        inner: LatestSender<StagedArc<GridSnapshot>>,
        published: Arc<std::sync::atomic::AtomicUsize>,
        notify: Option<Sender<usize>>,
    }

    impl SnapshotSink for CountingSnapshotSink {
        fn send_snapshot(&self, snapshot: StagedArc<GridSnapshot>) -> bool {
            if !self.inner.send_snapshot(snapshot) {
                return false;
            }
            let count = self.published.fetch_add(1, Ordering::AcqRel) + 1;
            if let Some(notify) = &self.notify {
                let _ = notify.send(count);
            }
            true
        }
    }

    fn snapshot_text(snapshot: &GridSnapshot) -> String {
        snapshot
            .cells
            .chunks(usize::from(snapshot.size.cols))
            .map(|row| {
                row.iter()
                    .map(|cell| {
                        if cell.grapheme.is_empty() {
                            " "
                        } else {
                            cell.grapheme.as_str()
                        }
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn leading_edge_publishes_immediately_and_trailing_burst_coalesces() {
        let (admission, consumer) = crate::admission::channel();
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (pub_tx, pub_rx) = std::sync::mpsc::channel();
        let sink = CountingSnapshotSink {
            inner: snapshot_tx,
            published: Arc::clone(&published),
            notify: Some(pub_tx),
        };
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                RecordingTransport::default(),
                &controls,
                &sink,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        // Leading-edge: chunk 1 on an idle owner publishes immediately (0 ms coalesce wait).
        remote_tx.send(b"CHUNK-1\r\n".to_vec()).unwrap();
        let first_count = pub_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("leading-edge snapshot");
        assert_eq!(first_count, 1);
        let first = snapshot_rx
            .try_recv_latest()
            .unwrap()
            .expect("leading snapshot present");
        assert!(snapshot_text(&first).contains("CHUNK-1"));

        // Trailing-edge: chunks 2..=6 fed immediately within < 8 ms coalesce
        // into a single merged snapshot once SNAPSHOT_COALESCE_WINDOW elapses.
        let burst_started = Instant::now();
        for idx in 2..=6 {
            remote_tx
                .send(format!("CHUNK-{idx}\r\n").into_bytes())
                .unwrap();
        }
        let burst_send_elapsed = burst_started.elapsed();

        let second_count = pub_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("trailing coalesced snapshot");
        // Allow time for any stray duplicate publication to settle if broken.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let final_count = published.load(Ordering::Acquire);
        let merged = snapshot_rx
            .try_recv_latest()
            .unwrap()
            .expect("merged trailing snapshot present");
        let text = snapshot_text(&merged);
        for idx in 1..=6 {
            assert!(
                text.contains(&format!("CHUNK-{idx}")),
                "missing CHUNK-{idx} in merged snapshot:\n{text}"
            );
        }
        if burst_send_elapsed < SNAPSHOT_COALESCE_WINDOW / 2 {
            assert_eq!(
                second_count, 2,
                "chunks 2..=6 sent within {burst_send_elapsed:?} should coalesce into snapshot #2"
            );
            assert_eq!(
                final_count, 2,
                "no extra intermediate snapshots should be published for a coalesced burst"
            );
        } else {
            assert!(
                final_count < 6,
                "expected coalescing (< 6 snapshots), got {final_count}"
            );
        }

        control_tx.send(Msg::Shutdown).unwrap();
        worker.join().unwrap();
        admission.close();
    }

    #[test]
    fn fast_eof_flushes_dirty_snapshot_before_exit_and_cancel_does_not() {
        // Part A: clean EOF via remote.finish() < 8 ms after leading snapshot
        // MUST flush the final dirty snapshot before run_engine_owner exits.
        let (admission, consumer) = crate::admission::channel();
        let (_control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (pub_tx, pub_rx) = std::sync::mpsc::channel();
        let sink = CountingSnapshotSink {
            inner: snapshot_tx,
            published: Arc::clone(&published),
            notify: Some(pub_tx),
        };
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                RecordingTransport::default(),
                &controls,
                &sink,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        remote_tx.send(b"LEADING-LINE\r\n".to_vec()).unwrap();
        assert_eq!(
            pub_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .expect("leading snapshot"),
            1
        );
        let _ = snapshot_rx.try_recv_latest().unwrap();

        // Feed a second chunk within < 8 ms and immediately signal clean EOF.
        remote_tx.send(b"TAIL-EOF-MARKER\r\n".to_vec()).unwrap();
        remote_tx.finish();
        worker.join().unwrap();
        admission.close();

        let final_snap = snapshot_rx
            .try_recv_latest()
            .expect("snapshot channel should still deliver final frame before close")
            .expect("final dirty snapshot must be flushed on clean EOF");
        let text = snapshot_text(&final_snap);
        assert!(
            text.contains("TAIL-EOF-MARKER"),
            "final EOF snapshot missed tail output:\n{text}"
        );
        assert_eq!(published.load(Ordering::Acquire), 2);

        // Part B: explicit cancel (shutdown flag / remote.close()) does NOT
        // publish an extra snapshot on exit even when a second chunk has
        // already been ingested and marked `dirty_snapshot = true`.
        let (admission, consumer) = crate::admission::channel();
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (pub_tx, pub_rx) = std::sync::mpsc::channel();
        let sink = CountingSnapshotSink {
            inner: snapshot_tx,
            published: Arc::clone(&published),
            notify: Some(pub_tx),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let (dsr_tx, dsr_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport {
            write_signal: Some(dsr_tx),
            cancel_on_write: Some(Arc::clone(&shutdown)),
            ..RecordingTransport::default()
        };
        let transport_written = Arc::clone(&transport.written);
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(
                &control_rx,
                &consumer,
                &remote_rx,
                Some(&worker_shutdown),
            );
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                transport,
                &controls,
                &sink,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        remote_tx.send(b"BEFORE-CANCEL\r\n".to_vec()).unwrap();
        assert_eq!(
            pub_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .expect("leading snapshot"),
            1
        );
        let first_snap = snapshot_rx
            .try_recv_latest()
            .unwrap()
            .expect("leading snapshot present");

        // Feed a second chunk within < 8 ms containing a DSR query (\x1b[6n]).
        // The transport marks the explicit shutdown flag synchronously while
        // handling the DSR response and signals `dsr_rx`, so cancellation is
        // ordered strictly after chunk 2 ingestion without racing `Msg::Shutdown`
        // ahead of `remote_rx` in `AdmissionControlSource::recv_msg_timeout`.
        remote_tx
            .send(b"DROPPED-ON-CANCEL\x1b[6n".to_vec())
            .unwrap();
        dsr_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("DSR reply proves chunk 2 was ingested before shutdown");
        let _ = control_tx.send(Msg::Shutdown);
        worker.join().unwrap();
        remote_tx.close();
        admission.close();

        assert!(
            transport_written.lock().unwrap().ends_with(b"R"),
            "DSR cursor-position reply proves chunk 2 was ingested before cancel"
        );
        assert_eq!(
            published.load(Ordering::Acquire),
            1,
            "explicit cancel must not publish a redundant trailing snapshot"
        );
        assert!(
            snapshot_rx.try_recv_latest().is_err(),
            "no trailing snapshot may be queued after explicit cancel"
        );
        let first_text = snapshot_text(&first_snap);
        assert!(first_text.contains("BEFORE-CANCEL"));
        assert!(
            !first_text.contains("DROPPED-ON-CANCEL"),
            "final published snapshot must exclude cancelled chunk 2:\n{first_text}"
        );
    }

    #[test]
    fn burst_drain_preempts_for_admitted_input_and_preserves_control_messages() {
        /// Wraps `AdmissionControlSource` to record bytes drained per burst and
        /// optionally inject admitted input + control messages mid-burst.
        struct BurstSpyControlSource<'a, F: Fn(usize)> {
            inner: AdmissionControlSource<'a>,
            burst_sizes: RefCell<Vec<usize>>,
            current_burst_bytes: RefCell<usize>,
            try_recv_calls: RefCell<usize>,
            on_try_recv: F,
        }

        impl<F: Fn(usize)> ControlSource for BurstSpyControlSource<'_, F> {
            fn recv_msg_timeout(&self, timeout: std::time::Duration) -> Result<Option<Msg>, ()> {
                let prev = self.current_burst_bytes.replace(0);
                if prev > 0 {
                    self.burst_sizes.borrow_mut().push(prev);
                }
                let result = self.inner.recv_msg_timeout(timeout);
                if let Ok(Some(Msg::Bytes(ref bytes))) = result {
                    *self.current_burst_bytes.borrow_mut() = bytes.len();
                }
                result
            }

            fn try_recv_bytes(&self) -> Option<Vec<u8>> {
                let call_idx = {
                    let mut calls = self.try_recv_calls.borrow_mut();
                    *calls += 1;
                    *calls
                };
                (self.on_try_recv)(call_idx);
                let next = self.inner.try_recv_bytes();
                if let Some(ref bytes) = next {
                    *self.current_burst_bytes.borrow_mut() += bytes.len();
                }
                next
            }

            fn should_flush_on_close(&self) -> bool {
                self.inner.should_flush_on_close()
            }
        }

        // Phase 1: 16 full 8 KiB chunks (128 KiB) with mid-burst Ctrl+C
        // (admitted) + Msg::SearchTerminal (controls) injection.
        let (admission, consumer) = crate::admission::channel();
        let (control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        for idx in 0..crate::remote::REMOTE_QUEUE_ITEMS as u8 {
            let mut buf = Vec::with_capacity(crate::remote::REMOTE_CHUNK_BYTES);
            buf.resize(crate::remote::REMOTE_CHUNK_BYTES, b'A' + (idx % 26));
            remote_tx.send(buf).unwrap();
        }
        remote_tx.finish();

        let (search_reply_tx, search_reply_rx) = std::sync::mpsc::channel();
        let search_id = TerminalSearchId([0x42; 16]);
        let search_op = TerminalSearchOperation::Cancel { search_id };

        let (snapshot_tx, _snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport::default();
        let written = transport.written.clone();

        let inject_admission = admission.clone();
        let inject_control = control_tx.clone();
        let search_reply_cell = RefCell::new(Some((search_op, search_reply_tx)));

        // Inject Ctrl+C on the 2nd try_recv_bytes call (mid-burst #1) and
        // inject SearchTerminal on the 4th try_recv_bytes call (mid-burst #2,
        // exercising the pending_control lookahead slot without admission).
        let spy = BurstSpyControlSource {
            inner: AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None),
            burst_sizes: RefCell::new(Vec::new()),
            current_burst_bytes: RefCell::new(0),
            try_recv_calls: RefCell::new(0),
            on_try_recv: move |call_idx| {
                if call_idx == 2 {
                    assert!(matches!(
                        inject_admission.try_admit(
                            cm_core::SessionCommand::Input(cm_core::SessionInput::Key(KeyEvent {
                                key: Key::Char('c'),
                                mods: cm_core::terminal::KeyModifiers {
                                    ctrl: true,
                                    ..Default::default()
                                },
                            })),
                            cm_core::SessionKind::Terminal,
                        ),
                        cm_core::AdmissionResult::Accepted { .. }
                    ));
                } else if call_idx == 4
                    && let Some((operation, reply)) = search_reply_cell.borrow_mut().take()
                {
                    inject_control
                        .send(Msg::SearchTerminal { operation, reply })
                        .unwrap();
                }
            },
        };

        run_engine_owner(
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            transport,
            &spy,
            &snapshot_tx,
            &ready_tx,
            Instant::now(),
            &terminal_staging,
        );
        ready_rx.try_recv().unwrap().expect("engine init");
        admission.close();

        // Every burst must respect <= BURST_DRAIN_MAX_BYTES, and the first
        // burst must have been preempted early (at 2 chunks = 16 KiB) by Ctrl+C.
        let bursts = spy.burst_sizes.borrow();
        assert!(!bursts.is_empty());
        assert!(
            bursts.iter().all(|&b| b <= BURST_DRAIN_MAX_BYTES),
            "a burst exceeded BURST_DRAIN_MAX_BYTES: {bursts:?}"
        );
        assert_eq!(
            bursts[0],
            2 * crate::remote::REMOTE_CHUNK_BYTES,
            "first burst should yield immediately on admitted Ctrl+C: {bursts:?}"
        );
        assert_eq!(
            bursts.iter().sum::<usize>(),
            crate::remote::REMOTE_QUEUE_ITEMS * crate::remote::REMOTE_CHUNK_BYTES,
            "all 128 KiB must be drained without dropping bytes"
        );
        assert_eq!(
            *written.lock().unwrap(),
            b"\x03",
            "admitted Ctrl+C must be delivered to transport"
        );
        assert_eq!(
            search_reply_rx
                .try_recv()
                .expect("SearchTerminal stashed in pending_control must never be dropped"),
            TerminalSearchReply::Cancelled { search_id }
        );

        // Phase 2: 16 full 8 KiB chunks with NO interruptions must still split
        // cleanly into bursts of <= BURST_DRAIN_MAX_BYTES (two 64 KiB bursts).
        let (admission, consumer) = crate::admission::channel();
        let (_control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        for _ in 0..crate::remote::REMOTE_QUEUE_ITEMS {
            let mut buf = Vec::with_capacity(crate::remote::REMOTE_CHUNK_BYTES);
            buf.resize(crate::remote::REMOTE_CHUNK_BYTES, b'X');
            remote_tx.send(buf).unwrap();
        }
        remote_tx.finish();
        let (snapshot_tx, _snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let spy = BurstSpyControlSource {
            inner: AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None),
            burst_sizes: RefCell::new(Vec::new()),
            current_burst_bytes: RefCell::new(0),
            try_recv_calls: RefCell::new(0),
            on_try_recv: |_| {},
        };
        run_engine_owner(
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            RecordingTransport::default(),
            &spy,
            &snapshot_tx,
            &ready_tx,
            Instant::now(),
            &terminal_staging,
        );
        ready_rx.try_recv().unwrap().expect("engine init");
        admission.close();
        assert_eq!(
            *spy.burst_sizes.borrow(),
            vec![BURST_DRAIN_MAX_BYTES; crate::remote::REMOTE_QUEUE_BYTES / BURST_DRAIN_MAX_BYTES]
        );
    }

    #[test]
    fn burst_drain_flushes_dsr_responses_per_chunk_without_overflowing() {
        // Each 8 KiB chunk contains 2,048 DSR queries (b"\x1b[6n"), producing
        // 12,288 bytes of replies (< 64 KiB cap per chunk). Across 6 chunks in
        // one 48 KiB burst, total replies are 73,728 bytes (> 64 KiB cap),
        // proving responses are flushed after every chunk inside the burst.
        const QUERIES_PER_CHUNK: usize = crate::remote::REMOTE_CHUNK_BYTES / 4;
        const CHUNK_COUNT: usize = 6;
        let query_chunk: Vec<u8> = b"\x1b[6n".repeat(QUERIES_PER_CHUNK);
        assert_eq!(query_chunk.len(), crate::remote::REMOTE_CHUNK_BYTES);

        let (admission, consumer) = crate::admission::channel();
        let (_control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        for _ in 0..CHUNK_COUNT {
            remote_tx.send(query_chunk.clone()).unwrap();
        }
        remote_tx.finish();

        let (snapshot_tx, _snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let resource_failure = Arc::new(AtomicBool::new(false));
        let transport = RecordingTransport {
            written: Arc::new(Mutex::new(Vec::new())),
            write_signal: None,
            resource_failure: Some(Arc::clone(&resource_failure)),
            cancel_on_write: None,
        };
        let written = transport.written.clone();

        let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
        run_engine_owner(
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            transport,
            &controls,
            &snapshot_tx,
            &ready_tx,
            Instant::now(),
            &terminal_staging,
        );
        ready_rx.try_recv().unwrap().expect("engine init");
        admission.close();

        assert!(
            !resource_failure.load(Ordering::Acquire),
            "per-chunk response flush must prevent engine response buffer overflow"
        );
        let expected_response_bytes = CHUNK_COUNT * QUERIES_PER_CHUNK * b"\x1b[1;1R".len();
        assert!(expected_response_bytes > crate::libghostty::MAX_TERMINAL_RESPONSE_BYTES);
        assert_eq!(written.lock().unwrap().len(), expected_response_bytes);
    }

    #[test]
    fn ansi_flood_100k_lines_coalesces_snapshots_and_preserves_final_output() {
        const TOTAL_LINES: usize = 100_000;
        let mut payload = Vec::with_capacity(TOTAL_LINES * 128);
        for i in 0..TOTAL_LINES {
            use std::io::Write as _;
            write!(
                payload,
                "\x1b[32mLINE {i:06}\x1b[0m: \x1b[36mconman-vt-byte-pump-benchmark-payload-0123456789abcdef\x1b[0m \x1b[33m[col=ansi-flood-12mib-stress-test]\x1b[0m\r\n"
            )
            .unwrap();
        }
        let total_bytes = payload.len();
        let total_chunks = total_bytes.div_ceil(crate::remote::REMOTE_CHUNK_BYTES);

        let (admission, consumer) = crate::admission::channel();
        let (_control_tx, control_rx) = std::sync::mpsc::channel();
        let (remote_tx, remote_rx) = crate::remote::channel();
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = CountingSnapshotSink {
            inner: snapshot_tx,
            published: Arc::clone(&published),
            notify: None,
        };
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();

        let owner = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                RecordingTransport::default(),
                &controls,
                &sink,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        let flood_started = Instant::now();
        for part in payload.chunks(crate::remote::REMOTE_CHUNK_BYTES) {
            let mut chunk = Vec::with_capacity(part.len());
            chunk.extend_from_slice(part);
            remote_tx.send(chunk).unwrap();
        }
        remote_tx.finish();
        owner.join().unwrap();
        let elapsed = flood_started.elapsed();
        admission.close();

        let snapshot_count = published.load(Ordering::Acquire);
        let lines_per_sec = TOTAL_LINES as f64 / elapsed.as_secs_f64().max(1e-6);
        let mib_per_sec =
            (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-6);
        eprintln!(
            "[P14.15a 100k-ANSI-flood] bytes={total_bytes} ({:.2} MiB) chunks={total_chunks} snapshots={snapshot_count} reduction={:.1}% elapsed={:.2}ms throughput={:.0} lines/s ({:.2} MiB/s)",
            total_bytes as f64 / (1024.0 * 1024.0),
            (1.0 - snapshot_count as f64 / total_chunks as f64) * 100.0,
            elapsed.as_secs_f64() * 1000.0,
            lines_per_sec,
            mib_per_sec,
        );

        assert!(snapshot_count > 0);
        assert!(
            snapshot_count * 5 < total_chunks,
            "expected substantial snapshot reduction during 100k-line flood: snapshots={snapshot_count}, chunks={total_chunks}"
        );
        let final_snap = snapshot_rx
            .try_recv_latest()
            .expect("final snapshot available")
            .expect("final snapshot present");
        let text = snapshot_text(&final_snap);
        assert!(
            text.contains("LINE 099999"),
            "final snapshot missed last line of 100k flood:\n{text}"
        );
    }

    #[test]
    fn unified_wake_unblocks_owner_promptly_on_remote_admission_and_finish() {
        let wake = Arc::new(OwnerWake::new());
        let (admission, consumer) = crate::admission::channel_with_wake(Arc::clone(&wake));
        let (_control_tx, control_rx) = std::sync::mpsc::channel::<Msg>();
        let (remote_tx, remote_rx) = crate::remote::channel_with_wake(Arc::clone(&wake));

        // 1. Remote send_slice wakes recv_msg_timeout(2s) well before timeout.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let producer_remote = remote_tx.clone();
        let producer = std::thread::spawn(move || {
            started_rx.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            producer_remote.send_slice(b"WAKE_REMOTE").unwrap();
        });
        let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
        started_tx.send(()).unwrap();
        let t0 = Instant::now();
        let msg = controls
            .recv_msg_timeout(std::time::Duration::from_secs(2))
            .expect("should receive remote bytes");
        let wake_elapsed = t0.elapsed();
        producer.join().unwrap();
        assert!(
            matches!(msg, Some(Msg::Bytes(ref b)) if b == b"WAKE_REMOTE"),
            "unexpected message on remote wake"
        );
        assert!(
            wake_elapsed < std::time::Duration::from_millis(200),
            "remote wake took too long: {wake_elapsed:?}"
        );

        // 2. Admission try_admit wakes recv_msg_timeout(2s) well before timeout.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let producer_admission = admission.clone();
        let producer = std::thread::spawn(move || {
            started_rx.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            let _ = producer_admission.try_admit(
                cm_core::SessionCommand::RefreshSurface,
                cm_core::SessionKind::Terminal,
            );
        });
        started_tx.send(()).unwrap();
        let t0 = Instant::now();
        let msg = controls
            .recv_msg_timeout(std::time::Duration::from_secs(2))
            .expect("should receive admitted command");
        let wake_elapsed = t0.elapsed();
        producer.join().unwrap();
        assert!(matches!(msg, Some(Msg::Admitted(_))));
        assert!(
            wake_elapsed < std::time::Duration::from_millis(200),
            "admission wake took too long: {wake_elapsed:?}"
        );

        // 3. Remote finish() wakes recv_msg_timeout(2s) promptly with clean EOF.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let producer_remote = remote_tx.clone();
        let producer = std::thread::spawn(move || {
            started_rx.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            producer_remote.finish();
        });
        started_tx.send(()).unwrap();
        let t0 = Instant::now();
        let res = controls.recv_msg_timeout(std::time::Duration::from_secs(2));
        let wake_elapsed = t0.elapsed();
        producer.join().unwrap();
        assert!(res.is_err());
        assert!(controls.should_flush_on_close());
        assert!(
            wake_elapsed < std::time::Duration::from_millis(200),
            "finish wake took too long: {wake_elapsed:?}"
        );
        admission.close();
    }

    #[test]
    fn admitted_key_input_is_not_starved_during_sustained_small_chunk_flood() {
        let wake = Arc::new(OwnerWake::new());
        let (admission, consumer) = crate::admission::channel_with_wake(Arc::clone(&wake));
        let (_control_tx, control_rx) = std::sync::mpsc::channel::<Msg>();
        let (remote_tx, remote_rx) = crate::remote::channel_with_wake(Arc::clone(&wake));
        let (snapshot_tx, snapshot_rx) =
            cm_core::latest::latest_channel::<StagedArc<GridSnapshot>>();
        let (write_tx, write_rx) = std::sync::mpsc::channel();
        let transport = RecordingTransport {
            write_signal: Some(write_tx),
            ..RecordingTransport::default()
        };
        let written = Arc::clone(&transport.written);
        let terminal_staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let start = Instant::now();

        let owner = std::thread::spawn(move || {
            let controls = AdmissionControlSource::new(&control_rx, &consumer, &remote_rx, None);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                transport,
                &controls,
                &snapshot_tx,
                &ready_tx,
                start,
                &terminal_staging,
            );
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .expect("engine init");

        // Flood 8,000 small 128-byte ANSI lines (similar to ConPTY's per-line writes)
        // on a producer thread while admitting Ctrl+C mid-flood.
        let (flood_started_tx, flood_started_rx) = std::sync::mpsc::channel();
        let flood_tx = remote_tx.clone();
        let flooder = std::thread::spawn(move || {
            let line = b"\x1b[32m[FLOOD]\x1b[0m conman-nonstarve-payload-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n";
            for idx in 0..8_000usize {
                if idx == 50 {
                    let _ = flood_started_tx.send(());
                }
                if flood_tx.send_slice(line).is_err() {
                    break;
                }
            }
            let _ = flood_tx.send_slice(b"FLOOD_END_MARKER\r\n");
            flood_tx.finish();
        });

        flood_started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("flood started");

        let key_sent = Instant::now();
        assert!(matches!(
            admission.try_admit(
                cm_core::SessionCommand::Input(cm_core::SessionInput::Key(KeyEvent {
                    key: Key::Char('c'),
                    mods: cm_core::terminal::KeyModifiers {
                        ctrl: true,
                        ..Default::default()
                    },
                })),
                cm_core::SessionKind::Terminal,
            ),
            cm_core::AdmissionResult::Accepted { .. }
        ));
        write_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("Ctrl+C must reach transport promptly during flood");
        let key_latency = key_sent.elapsed();
        assert!(
            key_latency < std::time::Duration::from_millis(250),
            "admitted Ctrl+C starved during flood: latency={key_latency:?}"
        );
        assert_eq!(*written.lock().unwrap(), b"\x03");

        flooder.join().unwrap();
        owner.join().unwrap();
        admission.close();

        let final_snap = snapshot_rx
            .try_recv_latest()
            .expect("final snapshot available")
            .expect("final snapshot present");
        assert!(
            snapshot_text(&final_snap).contains("FLOOD_END_MARKER"),
            "flood tail missing after clean EOF"
        );
    }
}
