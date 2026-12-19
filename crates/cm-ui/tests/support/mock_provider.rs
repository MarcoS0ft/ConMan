//! A `SessionProvider` double for the element-test harness.
//!
//! No real PTY or remote transport, no threads, no sleeping -- every
//! session this hands out is a [`ScriptedSession`] whose entire lifecycle is
//! a shared `SessionStatus` cell the *test* mutates directly. This is what
//! makes `suite_overlays.rs`'s "connecting overlay holds indefinitely" and
//! "then resolves to failure" scenarios deterministic and instant: nothing
//! ever actually connects, so there is nothing to race or wait on.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::{collections::VecDeque, sync::atomic::AtomicBool};

use cm_core::latest::{LatestSender, latest_channel};
use cm_core::rdp::{CertVerifier, RdpAuthInput};
use cm_core::ssh::{HostKeyVerifier, SshAuthInput};
use cm_core::{
    AdmissionResult, FrameUpdate, GridSnapshot, LocalSettings, MouseEvent, RdpCursor,
    RdpInputEvent, RdpSettings, Session, SessionCommand, SessionInput, SessionProvider,
    SessionSetupError, SessionStatus, SshSettings, StagedArc, StreamStagingBudget, Surface,
    TelnetSettings, TerminalSize,
};

type SharedCursor = Arc<Mutex<(RdpCursor, bool)>>;

/// A [`Session`] whose lifecycle is entirely driven by a shared status cell
/// the test holds a clone of. The provider retains the unique surface sender
/// so tests can publish explicitly; until then, its slot remains empty and
/// the UI retains its current visible value. Dropping the provider closes
/// the surface after any final pending value is consumed.
pub(crate) struct ScriptedSession {
    status: Arc<Mutex<SessionStatus>>,
    surface: Surface,
    cursor: Option<SharedCursor>,
    shared: ScriptedSessionShared,
    session_id: usize,
    cancellation: cm_core::SessionCancelHandle,
}

#[derive(Clone)]
struct ScriptedSessionShared {
    inputs: Arc<Mutex<Vec<SessionInput>>>,
    tagged_inputs: Arc<Mutex<Vec<(usize, SessionInput)>>>,
    tagged_resize_cells: Arc<Mutex<Vec<(usize, TerminalSize)>>>,
    tagged_resize_pixels: Arc<Mutex<Vec<(usize, u32, u32)>>>,
    terminal_search_operations: Arc<AtomicUsize>,
    tagged_search_operations: Arc<Mutex<Vec<(usize, cm_core::TerminalSearchOperation)>>>,
    terminal_search_matches: Arc<Mutex<Option<Vec<cm_core::TerminalSearchMatch>>>>,
    terminal_buffer_export_requests: Arc<AtomicUsize>,
    terminal_buffer_export_sessions: Arc<Mutex<Vec<usize>>>,
    next_terminal_buffer_export_reply: Arc<Mutex<Option<cm_core::TerminalBufferExportReply>>>,
    defer_next_terminal_buffer_export_reply: Arc<AtomicBool>,
    pending_terminal_buffer_export_replies:
        Arc<Mutex<VecDeque<Sender<cm_core::TerminalBufferExportReply>>>>,
    shutdowns: Arc<AtomicUsize>,
}

impl ScriptedSession {
    fn new(
        status: Arc<Mutex<SessionStatus>>,
        terminal_outputs: Arc<Mutex<Vec<LatestSender<StagedArc<GridSnapshot>>>>>,
        session_id: usize,
        shared: ScriptedSessionShared,
    ) -> Self {
        let (tx, rx) = latest_channel::<StagedArc<GridSnapshot>>();
        terminal_outputs
            .lock()
            .expect("ScriptedSession terminal output mutex poisoned")
            .push(tx);
        Self {
            status,
            surface: Surface::TerminalGrid(rx),
            cursor: None,
            session_id,
            shared,
            cancellation: cm_core::SessionCancelHandle::new(|| {}),
        }
    }

    fn new_rdp(
        status: Arc<Mutex<SessionStatus>>,
        rdp_outputs: Arc<Mutex<Vec<LatestSender<StagedArc<FrameUpdate>>>>>,
        cursors: &Mutex<Vec<SharedCursor>>,
        session_id: usize,
        shared: ScriptedSessionShared,
    ) -> Self {
        let cursor = Arc::new(Mutex::new((RdpCursor::Default, false)));
        cursors.lock().unwrap().push(cursor.clone());
        let (tx, rx) = latest_channel::<StagedArc<FrameUpdate>>();
        rdp_outputs
            .lock()
            .expect("ScriptedSession RDP output mutex poisoned")
            .push(tx);
        Self {
            status,
            surface: Surface::Framebuffer(rx),
            cursor: Some(cursor),
            session_id,
            shared,
            cancellation: cm_core::SessionCancelHandle::new(|| {}),
        }
    }
}

impl Session for ScriptedSession {
    fn cancel_handle(&self) -> &cm_core::SessionCancelHandle {
        &self.cancellation
    }

    fn rdp_cursor(&self) -> Option<RdpCursor> {
        self.cursor.as_ref().map(|c| c.lock().unwrap().0.clone())
    }

    fn rdp_resize_ready(&self) -> bool {
        false
    }

    fn take_rdp_resize_ready_event(&self) -> bool {
        false
    }

    fn take_rdp_cursor_update(&self) -> Option<RdpCursor> {
        let mut state = self.cursor.as_ref()?.lock().unwrap();
        std::mem::take(&mut state.1).then(|| state.0.clone())
    }

    fn surface(&self) -> &Surface {
        &self.surface
    }

    fn status(&self) -> SessionStatus {
        self.status
            .lock()
            .expect("ScriptedSession status mutex poisoned")
            .clone()
    }

    fn shutdown(&self) {
        self.shared.shutdowns.fetch_add(1, Ordering::SeqCst);
    }
    fn try_admit(&self, command: SessionCommand) -> AdmissionResult {
        match command {
            SessionCommand::Input(input) => {
                self.shared
                    .tagged_inputs
                    .lock()
                    .expect("ScriptedSession tagged inputs mutex poisoned")
                    .push((self.session_id, input.clone()));
                self.shared
                    .inputs
                    .lock()
                    .expect("ScriptedSession inputs mutex poisoned")
                    .push(input);
            }
            SessionCommand::ResizeCells { cols, rows } => {
                self.shared
                    .tagged_resize_cells
                    .lock()
                    .expect("ScriptedSession tagged resize cells mutex poisoned")
                    .push((self.session_id, TerminalSize { cols, rows }));
            }
            SessionCommand::ResizePixels { width, height } => {
                self.shared
                    .tagged_resize_pixels
                    .lock()
                    .expect("ScriptedSession tagged resize pixels mutex poisoned")
                    .push((self.session_id, width, height));
            }
            _ => {}
        }
        AdmissionResult::Accepted { sequence: 1 }
    }

    fn search_terminal(
        &self,
        operation: cm_core::TerminalSearchOperation,
        reply: Sender<cm_core::TerminalSearchReply>,
    ) {
        self.shared
            .terminal_search_operations
            .fetch_add(1, Ordering::SeqCst);
        self.shared
            .tagged_search_operations
            .lock()
            .expect("ScriptedSession tagged search operations mutex poisoned")
            .push((self.session_id, operation.clone()));
        let scripted_matches = self
            .shared
            .terminal_search_matches
            .lock()
            .expect("ScriptedSession scripted search matches mutex poisoned")
            .clone();
        let result = match (operation, scripted_matches) {
            (
                cm_core::TerminalSearchOperation::Start {
                    search_id, from, ..
                }
                | cm_core::TerminalSearchOperation::Continue { search_id, from },
                Some(matches),
            ) => cm_core::TerminalSearchReply::Result {
                search_id,
                owner_content_revision: from.owner_content_revision,
                outcome: cm_core::TerminalSearchOutcome::Page {
                    matches,
                    next_cursor: None,
                    truncated: false,
                },
            },
            (cm_core::TerminalSearchOperation::Cancel { search_id }, Some(_)) => {
                cm_core::TerminalSearchReply::Cancelled { search_id }
            }
            (cm_core::TerminalSearchOperation::Cancel { search_id }, None) => {
                cm_core::TerminalSearchReply::Rejected {
                    search_id,
                    outcome: cm_core::TerminalSearchOutcome::NotTerminal,
                }
            }
            (operation, None) => {
                operation.rejection_reply(cm_core::TerminalSearchOutcome::NotTerminal)
            }
        };
        let _ = reply.send(result);
    }

    fn request_terminal_buffer_export(&self, reply: Sender<cm_core::TerminalBufferExportReply>) {
        self.shared
            .terminal_buffer_export_requests
            .fetch_add(1, Ordering::SeqCst);
        self.shared
            .terminal_buffer_export_sessions
            .lock()
            .expect("ScriptedSession export sessions mutex poisoned")
            .push(self.session_id);
        if self
            .shared
            .defer_next_terminal_buffer_export_reply
            .swap(false, Ordering::SeqCst)
        {
            self.shared
                .pending_terminal_buffer_export_replies
                .lock()
                .expect("ScriptedSession pending export reply mutex poisoned")
                .push_back(reply);
            return;
        }
        let result = self
            .shared
            .next_terminal_buffer_export_reply
            .lock()
            .expect("ScriptedSession export reply mutex poisoned")
            .take()
            .unwrap_or(cm_core::TerminalBufferExportReply::NotTerminal);
        let _ = reply.send(result);
    }
}

/// Hermetic `SessionProvider`:
///
/// - `spawn_local` always returns an immediately-`Connected` [`ScriptedSession`]
///   (own private status cell, never shared) -- satisfies the startup local
///   shell / Launchpad-fronted empty tab without any real PTY.
/// - remote connect methods hand out a [`ScriptedSession`] sharing
///   whatever cell [`Self::script_next_remote`] last installed (defaulting to
///   an already-`Connected` cell if a test never calls it) -- install a fresh
///   `Arc<Mutex<SessionStatus::Connecting>>` before driving Connect through
///   the UI to script a specific overlay scenario, then mutate that same
///   `Arc` from the test to move the session through its lifecycle.
pub(crate) struct MockSessionProvider {
    next_local_status: Mutex<Option<Arc<Mutex<SessionStatus>>>>,
    next_remote_status: Mutex<Arc<Mutex<SessionStatus>>>,
    // The execute-gate tests need to prove a
    // *blocked* reconnect/connect-in-split never dials the provider at all --
    // not just that the resulting tab looks failed (which a normal connect
    // error would also produce). A plain call count is enough; nothing needs
    // the individual call's arguments.
    local_spawn_calls: AtomicUsize,
    ssh_connect_calls: AtomicUsize,
    rdp_connect_calls: AtomicUsize,
    telnet_connect_calls: AtomicUsize,
    inputs: Arc<Mutex<Vec<SessionInput>>>,
    shutdowns: Arc<AtomicUsize>,
    terminal_outputs: Arc<Mutex<Vec<LatestSender<StagedArc<GridSnapshot>>>>>,
    terminal_staging: StreamStagingBudget,
    rdp_outputs: Arc<Mutex<Vec<LatestSender<StagedArc<FrameUpdate>>>>>,
    cursors: Mutex<Vec<SharedCursor>>,
    next_session_id: AtomicUsize,
    tagged_inputs: Arc<Mutex<Vec<(usize, SessionInput)>>>,
    tagged_resize_cells: Arc<Mutex<Vec<(usize, TerminalSize)>>>,
    tagged_resize_pixels: Arc<Mutex<Vec<(usize, u32, u32)>>>,
    local_spawn_sizes: Mutex<Vec<TerminalSize>>,
    terminal_search_operations: Arc<AtomicUsize>,
    tagged_search_operations: Arc<Mutex<Vec<(usize, cm_core::TerminalSearchOperation)>>>,
    terminal_search_matches: Arc<Mutex<Option<Vec<cm_core::TerminalSearchMatch>>>>,
    terminal_buffer_export_requests: Arc<AtomicUsize>,
    terminal_buffer_export_sessions: Arc<Mutex<Vec<usize>>>,
    next_terminal_buffer_export_reply: Arc<Mutex<Option<cm_core::TerminalBufferExportReply>>>,
    defer_next_terminal_buffer_export_reply: Arc<AtomicBool>,
    pending_terminal_buffer_export_replies:
        Arc<Mutex<VecDeque<Sender<cm_core::TerminalBufferExportReply>>>>,
    ssh_verifiers: Mutex<Vec<Arc<dyn HostKeyVerifier>>>,
    rdp_verifiers: Mutex<Vec<Arc<dyn CertVerifier>>>,
    fail_ssh_hosts: Mutex<std::collections::HashMap<String, String>>,
    fail_local_spawn: Mutex<Option<String>>,
    ssh_connect_sizes: Mutex<Vec<TerminalSize>>,
    rdp_connect_resolutions: Mutex<Vec<(u16, u16)>>,
}

impl MockSessionProvider {
    fn scripted_shared(&self) -> ScriptedSessionShared {
        ScriptedSessionShared {
            inputs: self.inputs.clone(),
            tagged_inputs: self.tagged_inputs.clone(),
            tagged_resize_cells: self.tagged_resize_cells.clone(),
            tagged_resize_pixels: self.tagged_resize_pixels.clone(),
            terminal_search_operations: self.terminal_search_operations.clone(),
            tagged_search_operations: self.tagged_search_operations.clone(),
            terminal_search_matches: self.terminal_search_matches.clone(),
            terminal_buffer_export_requests: self.terminal_buffer_export_requests.clone(),
            terminal_buffer_export_sessions: self.terminal_buffer_export_sessions.clone(),
            next_terminal_buffer_export_reply: self.next_terminal_buffer_export_reply.clone(),
            defer_next_terminal_buffer_export_reply: self
                .defer_next_terminal_buffer_export_reply
                .clone(),
            pending_terminal_buffer_export_replies: self
                .pending_terminal_buffer_export_replies
                .clone(),
            shutdowns: self.shutdowns.clone(),
        }
    }

    pub(crate) fn new(terminal_staging: StreamStagingBudget) -> Arc<Self> {
        Arc::new(Self {
            next_local_status: Mutex::new(None),
            next_remote_status: Mutex::new(Arc::new(Mutex::new(SessionStatus::Connected))),
            local_spawn_calls: AtomicUsize::new(0),
            ssh_connect_calls: AtomicUsize::new(0),
            rdp_connect_calls: AtomicUsize::new(0),
            telnet_connect_calls: AtomicUsize::new(0),
            inputs: Arc::new(Mutex::new(Vec::new())),
            shutdowns: Arc::new(AtomicUsize::new(0)),
            terminal_outputs: Arc::new(Mutex::new(Vec::new())),
            terminal_staging,
            rdp_outputs: Arc::new(Mutex::new(Vec::new())),
            cursors: Mutex::new(Vec::new()),
            next_session_id: AtomicUsize::new(0),
            tagged_inputs: Arc::new(Mutex::new(Vec::new())),
            tagged_resize_cells: Arc::new(Mutex::new(Vec::new())),
            tagged_resize_pixels: Arc::new(Mutex::new(Vec::new())),
            local_spawn_sizes: Mutex::new(Vec::new()),
            terminal_search_operations: Arc::new(AtomicUsize::new(0)),
            tagged_search_operations: Arc::new(Mutex::new(Vec::new())),
            terminal_search_matches: Arc::new(Mutex::new(None)),
            terminal_buffer_export_requests: Arc::new(AtomicUsize::new(0)),
            terminal_buffer_export_sessions: Arc::new(Mutex::new(Vec::new())),
            next_terminal_buffer_export_reply: Arc::new(Mutex::new(None)),
            defer_next_terminal_buffer_export_reply: Arc::new(AtomicBool::new(false)),
            pending_terminal_buffer_export_replies: Arc::new(Mutex::new(VecDeque::new())),
            ssh_verifiers: Mutex::new(Vec::new()),
            rdp_verifiers: Mutex::new(Vec::new()),
            fail_ssh_hosts: Mutex::new(std::collections::HashMap::new()),
            fail_local_spawn: Mutex::new(None),
            ssh_connect_sizes: Mutex::new(Vec::new()),
            rdp_connect_resolutions: Mutex::new(Vec::new()),
        })
    }

    /// Configures `connect_ssh` to return a synchronous `SessionSetupError`
    /// whenever `settings.host == host`.
    pub(crate) fn script_fail_ssh_host(&self, host: impl Into<String>, reason: impl Into<String>) {
        self.fail_ssh_hosts
            .lock()
            .expect("MockSessionProvider fail_ssh_hosts poisoned")
            .insert(host.into(), reason.into());
    }

    /// Configures `spawn_local` to fail synchronously with `reason` (or `None` to clear).
    pub(crate) fn script_fail_local_spawn(&self, reason: Option<String>) {
        *self
            .fail_local_spawn
            .lock()
            .expect("MockSessionProvider fail_local_spawn poisoned") = reason;
    }

    pub(crate) fn ssh_connect_sizes(&self) -> Vec<TerminalSize> {
        self.ssh_connect_sizes
            .lock()
            .expect("MockSessionProvider ssh_connect_sizes poisoned")
            .clone()
    }

    pub(crate) fn rdp_connect_resolutions(&self) -> Vec<(u16, u16)> {
        self.rdp_connect_resolutions
            .lock()
            .expect("MockSessionProvider rdp_connect_resolutions poisoned")
            .clone()
    }

    /// Installs a one-shot status cell for the very next `spawn_local` call
    /// so tests can drive `SessionStatus::Exited` on a specific local shell
    /// without affecting subsequent local spawns.
    pub(crate) fn script_next_local(&self, cell: Arc<Mutex<SessionStatus>>) {
        *self
            .next_local_status
            .lock()
            .expect("MockSessionProvider.next_local_status poisoned") = Some(cell);
    }

    /// Installs the status cell every subsequent `connect_ssh`/`connect_rdp`
    /// call hands out, until replaced by another call. The test keeps its own
    /// clone of `cell` to mutate the session's status afterward.
    pub(crate) fn script_next_remote(&self, cell: Arc<Mutex<SessionStatus>>) {
        *self
            .next_remote_status
            .lock()
            .expect("MockSessionProvider.next_remote_status poisoned") = cell;
    }

    /// Total `spawn_local` calls handled so far.
    pub(crate) fn local_spawn_count(&self) -> usize {
        self.local_spawn_calls.load(Ordering::SeqCst)
    }

    /// Total `connect_ssh` calls handled so far -- the execute-gate tests'
    /// proof that a blocked reconnect/connect-in-split never reached the
    /// provider.
    pub(crate) fn ssh_connect_count(&self) -> usize {
        self.ssh_connect_calls.load(Ordering::SeqCst)
    }

    /// RDP counterpart to [`Self::ssh_connect_count`].
    pub(crate) fn rdp_connect_count(&self) -> usize {
        self.rdp_connect_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn telnet_connect_count(&self) -> usize {
        self.telnet_connect_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn latest_ssh_verifier(&self) -> Arc<dyn HostKeyVerifier> {
        self.ssh_verifiers
            .lock()
            .expect("MockSessionProvider SSH verifiers poisoned")
            .last()
            .expect("an SSH connection must have supplied a verifier")
            .clone()
    }

    pub(crate) fn latest_rdp_verifier(&self) -> Arc<dyn CertVerifier> {
        self.rdp_verifiers
            .lock()
            .expect("MockSessionProvider RDP verifiers poisoned")
            .last()
            .expect("an RDP connection must have supplied a verifier")
            .clone()
    }

    pub(crate) fn shutdown_count(&self) -> usize {
        self.shutdowns.load(Ordering::SeqCst)
    }

    pub(crate) fn terminal_search_operation_count(&self) -> usize {
        self.terminal_search_operations.load(Ordering::SeqCst)
    }

    pub(crate) fn terminal_buffer_export_request_count(&self) -> usize {
        self.terminal_buffer_export_requests.load(Ordering::SeqCst)
    }

    pub(crate) fn terminal_buffer_export_sessions(&self) -> Vec<usize> {
        self.terminal_buffer_export_sessions
            .lock()
            .expect("MockSessionProvider export sessions mutex poisoned")
            .clone()
    }

    pub(crate) fn reply_to_next_terminal_buffer_export(
        &self,
        reply: cm_core::TerminalBufferExportReply,
    ) {
        *self
            .next_terminal_buffer_export_reply
            .lock()
            .expect("MockSessionProvider export reply mutex poisoned") = Some(reply);
    }

    pub(crate) fn defer_next_terminal_buffer_export_reply(&self) {
        self.defer_next_terminal_buffer_export_reply
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn complete_pending_terminal_buffer_export(
        &self,
        reply: cm_core::TerminalBufferExportReply,
    ) {
        let sender = self
            .pending_terminal_buffer_export_replies
            .lock()
            .expect("MockSessionProvider pending export reply mutex poisoned")
            .pop_front()
            .expect("a deferred terminal export reply must be pending");
        let _ = sender.send(reply);
    }

    /// Terminal mouse inputs delivered through the real controller wiring.
    pub(crate) fn terminal_mouse_events(&self) -> Vec<MouseEvent> {
        self.inputs
            .lock()
            .expect("MockSessionProvider inputs mutex poisoned")
            .iter()
            .filter_map(|input| match input {
                SessionInput::Mouse(event) => Some(*event),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn terminal_key_input_count(&self) -> usize {
        self.inputs
            .lock()
            .expect("MockSessionProvider inputs mutex poisoned")
            .iter()
            .filter(|input| matches!(input, SessionInput::Key(_)))
            .count()
    }

    pub(crate) fn terminal_scroll_offsets_for(&self, session_id: usize) -> Vec<u32> {
        self.tagged_inputs
            .lock()
            .expect("MockSessionProvider tagged inputs mutex poisoned")
            .iter()
            .filter_map(|(id, input)| match input {
                SessionInput::Scroll(offset) if *id == session_id => Some(*offset),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn terminal_key_events_for(&self, session_id: usize) -> Vec<cm_core::KeyEvent> {
        self.tagged_inputs
            .lock()
            .expect("MockSessionProvider tagged inputs mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .filter_map(|(_, input)| match input {
                SessionInput::Key(event) => Some(*event),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn terminal_mouse_events_for(&self, session_id: usize) -> Vec<MouseEvent> {
        self.tagged_inputs
            .lock()
            .expect("MockSessionProvider tagged inputs mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .filter_map(|(_, input)| match input {
                SessionInput::Mouse(event) => Some(*event),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn resize_cells_for(&self, session_id: usize) -> Vec<TerminalSize> {
        self.tagged_resize_cells
            .lock()
            .expect("MockSessionProvider tagged resize cells mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .map(|(_, size)| *size)
            .collect()
    }

    pub(crate) fn resize_pixels_for(&self, session_id: usize) -> Vec<(u32, u32)> {
        self.tagged_resize_pixels
            .lock()
            .expect("MockSessionProvider tagged resize pixels mutex poisoned")
            .iter()
            .filter(|(id, _, _)| *id == session_id)
            .map(|(_, w, h)| (*w, *h))
            .collect()
    }

    pub(crate) fn script_terminal_search_matches(
        &self,
        matches: Option<Vec<cm_core::TerminalSearchMatch>>,
    ) {
        *self
            .terminal_search_matches
            .lock()
            .expect("MockSessionProvider scripted search matches mutex poisoned") = matches;
    }

    pub(crate) fn terminal_search_operations_for(
        &self,
        session_id: usize,
    ) -> Vec<cm_core::TerminalSearchOperation> {
        self.tagged_search_operations
            .lock()
            .expect("MockSessionProvider tagged search operations mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .map(|(_, op)| op.clone())
            .collect()
    }

    pub(crate) fn local_spawn_sizes(&self) -> Vec<TerminalSize> {
        self.local_spawn_sizes
            .lock()
            .expect("MockSessionProvider local spawn sizes mutex poisoned")
            .clone()
    }

    /// Publish a terminal grid to the selected scripted session. Sessions
    /// are indexed in provider creation order; the startup local tab is 0.
    pub(crate) fn publish_terminal_grid(&self, session_index: usize, snapshot: GridSnapshot) {
        let bytes = fixture_snapshot_capacity(&snapshot);
        let credit = self
            .terminal_staging
            .try_reserve(bytes)
            .expect("terminal fixture snapshot must fit the explicit test budget")
            .commit();
        self.terminal_outputs
            .lock()
            .expect("MockSessionProvider terminal output mutex poisoned")
            .get(session_index)
            .expect("scripted terminal session index")
            .publish(StagedArc::new(snapshot, credit))
            .expect("scripted terminal receiver must remain live");
    }

    pub(crate) fn publish_rdp_cursor(&self, rdp_index: usize, cursor: RdpCursor) {
        *self.cursors.lock().unwrap()[rdp_index].lock().unwrap() = (cursor, true);
    }

    pub(crate) fn publish_rdp_frame(&self, rdp_index: usize, width: u16, height: u16) {
        let frame = FrameUpdate {
            width,
            height,
            rgba: vec![0; usize::from(width) * usize::from(height) * 4],
        };
        let credit = self
            .terminal_staging
            .try_reserve(frame.rgba.len())
            .expect("RDP fixture frame must fit the explicit test budget")
            .commit();
        self.rdp_outputs
            .lock()
            .expect("MockSessionProvider RDP output mutex poisoned")
            .get(rdp_index)
            .expect("scripted RDP session index")
            .publish(StagedArc::new(frame, credit))
            .expect("scripted RDP receiver must remain live");
    }

    pub(crate) fn rdp_keyboard_events(&self) -> Vec<RdpInputEvent> {
        self.inputs
            .lock()
            .expect("MockSessionProvider inputs mutex poisoned")
            .iter()
            .filter_map(|input| match input {
                SessionInput::Rdp(events) => Some(events.as_slice()),
                _ => None,
            })
            .flatten()
            .filter(|event| {
                matches!(
                    event,
                    RdpInputEvent::KeyDown { .. } | RdpInputEvent::KeyUp { .. }
                )
            })
            .cloned()
            .collect()
    }

    pub(crate) fn rdp_keyboard_events_for(&self, session_id: usize) -> Vec<RdpInputEvent> {
        self.tagged_inputs
            .lock()
            .expect("MockSessionProvider tagged inputs mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .filter_map(|(_, input)| match input {
                SessionInput::Rdp(events) => Some(events.as_slice()),
                _ => None,
            })
            .flatten()
            .filter(|event| {
                matches!(
                    event,
                    RdpInputEvent::KeyDown { .. } | RdpInputEvent::KeyUp { .. }
                )
            })
            .cloned()
            .collect()
    }

    pub(crate) fn rdp_pointer_events_for(&self, session_id: usize) -> Vec<RdpInputEvent> {
        self.tagged_inputs
            .lock()
            .expect("MockSessionProvider tagged inputs mutex poisoned")
            .iter()
            .filter(|(id, _)| *id == session_id)
            .filter_map(|(_, input)| match input {
                SessionInput::Rdp(events) => Some(events.as_slice()),
                _ => None,
            })
            .flatten()
            .filter(|event| {
                matches!(
                    event,
                    RdpInputEvent::MouseMove { .. }
                        | RdpInputEvent::MouseDown { .. }
                        | RdpInputEvent::MouseUp { .. }
                        | RdpInputEvent::Scroll { .. }
                )
            })
            .cloned()
            .collect()
    }
}

/// Capacity charged for a fixture snapshot using the same owned-allocation
/// formula as the native snapshot staging path.
fn fixture_snapshot_capacity(snapshot: &GridSnapshot) -> usize {
    let mut bytes = std::mem::size_of::<GridSnapshot>()
        .checked_add(2 * std::mem::size_of::<usize>())
        .and_then(|bytes| {
            snapshot
                .cells
                .capacity()
                .checked_mul(std::mem::size_of::<cm_core::terminal::Cell>())
                .and_then(|cells| bytes.checked_add(cells))
        })
        .expect("fixture snapshot allocation size overflow");
    for cell in &snapshot.cells {
        bytes = bytes
            .checked_add(cell.grapheme.capacity())
            .expect("fixture snapshot grapheme allocation size overflow");
    }
    bytes
}

impl SessionProvider for MockSessionProvider {
    fn spawn_local(
        &self,
        _settings: &LocalSettings,
        size: TerminalSize,
        _options: cm_core::TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        self.local_spawn_calls.fetch_add(1, Ordering::SeqCst);
        self.local_spawn_sizes
            .lock()
            .expect("MockSessionProvider local spawn sizes mutex poisoned")
            .push(size);
        if let Some(reason) = self
            .fail_local_spawn
            .lock()
            .expect("MockSessionProvider fail_local_spawn poisoned")
            .clone()
        {
            return Err(SessionSetupError::new(reason));
        }
        let status = self
            .next_local_status
            .lock()
            .expect("MockSessionProvider.next_local_status poisoned")
            .take()
            .unwrap_or_else(|| Arc::new(Mutex::new(SessionStatus::Connected)));
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ScriptedSession::new(
            status,
            self.terminal_outputs.clone(),
            session_id,
            self.scripted_shared(),
        )))
    }

    fn connect_ssh(
        &self,
        settings: &SshSettings,
        _target: cm_core::SessionNetworkTarget,
        _auth: SshAuthInput,
        verifier: Arc<dyn HostKeyVerifier>,
        size: TerminalSize,
        _options: cm_core::TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        self.ssh_connect_calls.fetch_add(1, Ordering::SeqCst);
        self.ssh_connect_sizes
            .lock()
            .expect("MockSessionProvider ssh_connect_sizes poisoned")
            .push(size);
        if let Some(reason) = self
            .fail_ssh_hosts
            .lock()
            .expect("MockSessionProvider fail_ssh_hosts poisoned")
            .get(&settings.host)
            .cloned()
        {
            return Err(SessionSetupError::new(reason));
        }
        self.ssh_verifiers
            .lock()
            .expect("MockSessionProvider SSH verifiers poisoned")
            .push(verifier);
        let cell = self
            .next_remote_status
            .lock()
            .expect("MockSessionProvider.next_remote_status poisoned")
            .clone();
        self.local_spawn_calls.fetch_add(1, Ordering::SeqCst);
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ScriptedSession::new(
            cell,
            self.terminal_outputs.clone(),
            session_id,
            self.scripted_shared(),
        )))
    }

    fn connect_telnet(
        &self,
        _settings: &TelnetSettings,
        _target: cm_core::SessionNetworkTarget,
        _size: TerminalSize,
        _options: cm_core::TerminalOptions,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        self.telnet_connect_calls.fetch_add(1, Ordering::SeqCst);
        let cell = self
            .next_remote_status
            .lock()
            .expect("MockSessionProvider.next_remote_status poisoned")
            .clone();
        self.local_spawn_calls.fetch_add(1, Ordering::SeqCst);
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ScriptedSession::new(
            cell,
            self.terminal_outputs.clone(),
            session_id,
            self.scripted_shared(),
        )))
    }

    fn connect_rdp(
        &self,
        settings: &RdpSettings,
        _target: cm_core::SessionNetworkTarget,
        _auth: RdpAuthInput,
        verifier: Arc<dyn CertVerifier>,
        _endpoint_id: cm_core::SessionEndpointId,
    ) -> Result<Box<dyn Session>, SessionSetupError> {
        self.rdp_connect_calls.fetch_add(1, Ordering::SeqCst);
        self.rdp_connect_resolutions
            .lock()
            .expect("MockSessionProvider rdp_connect_resolutions poisoned")
            .push((settings.width, settings.height));
        self.rdp_verifiers
            .lock()
            .expect("MockSessionProvider RDP verifiers poisoned")
            .push(verifier);
        let cell = self
            .next_remote_status
            .lock()
            .expect("MockSessionProvider.next_remote_status poisoned")
            .clone();
        self.local_spawn_calls.fetch_add(1, Ordering::SeqCst);
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ScriptedSession::new_rdp(
            cell,
            self.rdp_outputs.clone(),
            &self.cursors,
            session_id,
            self.scripted_shared(),
        )))
    }
}
