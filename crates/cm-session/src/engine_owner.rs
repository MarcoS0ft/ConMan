//! Shared byte-pump engine-owner thread.
//!
//! Both the local PTY session and the SSH session drive the **same** `!Send`
//! [`LibghosttyEngine`] from a single owner thread: only raw bytes and owned
//! [`GridSnapshot`]s cross the channel — the engine never moves. The only
//! difference between transports is *where* encoded input/response bytes go and
//! how a resize is applied to the transport; that is captured by [`Transport`].

use cm_core::latest::LatestSender;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

#[cfg(test)]
use cm_core::terminal::KeyEvent;
use cm_core::terminal::{GridSnapshot, Key, TerminalEngine, TerminalSize};
use cm_core::{StagedArc, StreamStagingBudget, TerminalOptions};

use crate::admission::{AdmissionConsumer, AdmittedCommand};
use crate::libghostty::{EngineError, LibghosttyEngine};
use crate::output::OUTPUT_CHUNK_BYTES;
use crate::remote::RemoteReceiver;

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
    /// Request the full retained buffer as plain-text lines (search).
    /// The owner loop replies on `reply` rather than blocking the sender —
    /// see `TerminalEngine::buffer_text`'s "can be expensive" note.
    QueryBuffer(Sender<Vec<String>>),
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
    fn recv_msg(&self) -> Result<Msg, ()>;
}

impl ControlSource for Receiver<Msg> {
    fn recv_msg(&self) -> Result<Msg, ()> {
        self.recv().map_err(|_| ())
    }
}

pub(crate) struct AdmissionControlSource<'a> {
    pub controls: &'a Receiver<Msg>,
    pub admission: &'a AdmissionConsumer,
    pub remote: &'a RemoteReceiver,
    pub shutdown: Option<&'a AtomicBool>,
}

impl ControlSource for AdmissionControlSource<'_> {
    fn recv_msg(&self) -> Result<Msg, ()> {
        loop {
            if self
                .shutdown
                .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                return Err(());
            }
            if let Some(command) = self.admission.recv_timeout(std::time::Duration::ZERO) {
                return Ok(Msg::Admitted(command));
            }
            let mut deferred_control = None;
            match self.controls.try_recv() {
                Ok(Msg::Shutdown) => return Ok(Msg::Shutdown),
                Ok(message) => deferred_control = Some(message),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(()),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            if let Some(bytes) = self.remote.try_recv() {
                return Ok(Msg::Bytes(bytes));
            }
            if self.remote.is_finished() {
                return Err(());
            }
            if let Some(message) = deferred_control {
                return Ok(message);
            }
            if let Some(command) = self
                .admission
                .recv_timeout(std::time::Duration::from_millis(1))
            {
                return Ok(Msg::Admitted(command));
            }
            if let Some(bytes) = self
                .remote
                .recv_timeout(std::time::Duration::from_millis(1))
            {
                return Ok(Msg::Bytes(bytes));
            }
        }
    }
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

    macro_rules! publish_snapshot {
        ($offset:expr) => {{
            let Some(snapshot) = staged_snapshot(&engine, $offset, terminal_staging) else {
                transport.resource_limit_exceeded();
                break;
            };
            if !snapshot_tx.send_snapshot(snapshot) {
                break;
            }
        }};
    }

    while let Ok(msg) = control_rx.recv_msg() {
        match msg {
            Msg::Bytes(bytes) => {
                if !logged_feed {
                    timing(start, &format!("owner: first feed ({} bytes)", bytes.len()));
                    logged_feed = true;
                }
                engine.feed(&bytes);
                // Forward any replies the engine produced to host queries (e.g. the
                // DSR cursor-position report). ConPTY blocks ~3 s at startup waiting
                // for these (B7); remote shells benefit from the same prompt reply.
                let responses = engine.take_responses();
                if engine.take_response_overflowed() {
                    transport.resource_limit_exceeded();
                    break;
                }
                transport.write(&responses);
                let offset = scroll.effective_offset(engine.scrollback_len());
                let Some(snap) = staged_snapshot(&engine, offset, terminal_staging) else {
                    transport.resource_limit_exceeded();
                    break;
                };
                if !logged_nonempty && snap.cells.iter().any(|c| !c.grapheme.is_empty()) {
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
                    logged_nonempty = true;
                }
                if !snapshot_tx.send_snapshot(snap) {
                    break; // consumer gone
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
                engine.resize(new_size);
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
            Msg::QueryBuffer(reply) => {
                let _ = reply.send(engine.buffer_text());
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
                        engine.resize(new_size);
                        scroll = ScrollState::Tail;
                        publish_snapshot!(0);
                    }
                    cm_core::session::SessionCommand::ResizePixels { width, height } => {
                        let new_size = TerminalSize {
                            cols: u16::try_from(width / 8).unwrap_or(u16::MAX).max(2),
                            rows: u16::try_from(height / 16).unwrap_or(u16::MAX).max(1),
                        };
                        transport.resize(new_size);
                        engine.resize(new_size);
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
    }

    impl Default for RecordingTransport {
        fn default() -> Self {
            Self {
                written: Arc::new(Mutex::new(Vec::new())),
                write_signal: None,
                resource_failure: None,
            }
        }
    }

    impl Transport for RecordingTransport {
        fn write(&mut self, bytes: &[u8]) {
            if !bytes.is_empty() {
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
        };
        let written = transport.written.clone();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let controls = AdmissionControlSource {
                controls: &control_rx,
                admission: &consumer,
                remote: &remote_rx,
                shutdown: None,
            };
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
            let controls = AdmissionControlSource {
                controls: &control_rx,
                admission: &consumer,
                remote: &remote_rx,
                shutdown: None,
            };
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
        control_tx.send(Msg::Shutdown).unwrap();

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

    // ──: Msg::SetScroll / Msg::QueryBuffer via a fresh engine-owner ────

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
        control_tx.send(Msg::Shutdown).unwrap();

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

    #[test]
    fn query_buffer_replies_with_the_full_text_oldest_first() {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let mut msgs: Vec<Msg> = (0..5)
            .map(|i| Msg::Bytes(format!("L{i}\r\n").into_bytes()))
            .collect();
        msgs.push(Msg::QueryBuffer(reply_tx));
        let _ = drive_snapshots(4, 10, msgs);
        let lines = reply_rx.try_recv().expect("buffer reply");
        assert_eq!(lines[0], "L0");
        assert!(lines.iter().any(|l| l == "L4"));
    }

    #[test]
    fn query_buffer_on_empty_terminal_replies_without_blocking() {
        // Empty-input edge case: no bytes fed at all.
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let _ = drive_snapshots(4, 10, vec![Msg::QueryBuffer(reply_tx)]);
        let lines = reply_rx.try_recv().expect("buffer reply");
        assert_eq!(lines.len(), 4);
    }
}
