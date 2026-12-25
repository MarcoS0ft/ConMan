//! Local shell terminal session: a PTY-backed [`cm_core::TerminalEngine`]
//! driver realizing the byte pump on dedicated OS threads.
//!
//! Two threads back each session:
//! - **PTY reader** — blocking-reads the PTY master and forwards `Vec<u8>`
//!   chunks to the owner thread; exits on EOF (child exit) or error.
//! - **engine owner** — the shared [`run_engine_owner`] loop owning the `!Send`
//!   [`LibghosttyEngine`]; here the [`Transport`] is the PTY writer + master.
//!
//! Only **bytes** and the owned **`GridSnapshot`** cross thread boundaries —
//! the engine itself never moves. Local PTY I/O is blocking, so plain OS
//! threads are used (tokio is reserved for the network transports in /).

use std::io::{Read, Write};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use cm_core::TerminalOptions;
use cm_core::latest::latest_channel;
#[cfg(all(test, unix))]
use cm_core::terminal::KeyEvent;
use cm_core::terminal::{GridSnapshot, TerminalSize};
use cm_core::{LocalSettings, SessionCancelHandle, StreamStagingBudget};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::admission::{self, AdmissionProducer};
use crate::engine_owner::{AdmissionControlSource, Msg, Transport, run_engine_owner, timing};
use crate::libghostty::EngineError;
use crate::output::OUTPUT_CHUNK_BYTES;
use crate::remote::{self, RemoteSender};
use crate::session::{ExitStatus, Session, SessionStatus, Surface, TerminalSession};
use crate::wake::OwnerWake;

#[cfg(test)]
fn recv_latest_timeout<T>(
    receiver: &cm_core::latest::LatestReceiver<T>,
    timeout: std::time::Duration,
) -> Option<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match receiver.try_recv_latest() {
            Ok(Some(value)) => return Some(value),
            Err(_) => return None,
            Ok(None) if std::time::Instant::now() >= deadline => return None,
            Ok(None) => thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
}

/// Read buffer size for the PTY reader thread.
const READ_BUF_LEN: usize = 32 * 1024;

/// Errors spawning or driving a [`LocalTerminalSession`].
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The PTY could not be opened or its reader/writer could not be obtained.
    #[error("failed to open pty: {0}")]
    OpenPty(String),
    /// The shell process could not be spawned.
    #[error("failed to spawn shell: {0}")]
    Spawn(String),
    /// An OS thread could not be started.
    #[error("failed to start session thread: {0}")]
    Thread(#[source] std::io::Error),
    /// The terminal engine failed to initialize on its owner thread.
    #[error("terminal engine init failed: {0}")]
    Engine(#[source] EngineError),
    /// The engine-owner thread terminated before reporting readiness.
    #[error("engine owner thread failed to start")]
    EngineStartup,
}

/// PTY-backed [`Transport`]: encoded input/responses go to the master writer; a
/// resize calls the PTY `set_size`.
struct PtyTransport {
    writer: Box<dyn Write + Send>,
    master: Box<dyn MasterPty + Send>,
    resource_limit: Arc<std::sync::atomic::AtomicBool>,
}

impl Transport for PtyTransport {
    fn write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        for chunk in bytes.chunks(OUTPUT_CHUNK_BYTES) {
            if self.writer.write_all(chunk).is_err() {
                break;
            }
        }
        let _ = self.writer.flush();
    }

    fn resize(&mut self, size: TerminalSize) {
        let _ = self.master.resize(to_pty_size(size));
    }

    fn resource_limit_exceeded(&mut self) {
        self.resource_limit
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// A live local shell session: a spawned PTY child plus its byte-pump threads.
///
/// `Send` (it holds only channels, join handles, and the child); the `!Send`
/// engine stays confined to the owner thread.
///
/// Implements both [`TerminalSession`] and [`Session`] (unified trait).
#[derive(Debug)]
pub struct LocalTerminalSession {
    control_tx: Sender<Msg>,
    owner_wake: Arc<OwnerWake>,
    admission: AdmissionProducer,
    resource_limit: Arc<std::sync::atomic::AtomicBool>,
    cancellation: SessionCancelHandle,
    /// Unified surface — always `Surface::TerminalGrid(_)` for this type.
    surface: Surface,
    owner_handle: Mutex<Option<JoinHandle<()>>>,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    /// D5 fire-once guard: `status` is polled repeatedly (every UI
    /// tick) once the shell exits, but the "shell exited" line must log
    /// exactly once, not on every poll.
    exit_logged: std::sync::atomic::AtomicBool,
}

impl LocalTerminalSession {
    /// Spawn the shell described by `cfg` (a `None` program means the OS default
    /// shell) at the given initial grid size and terminal options, wiring up
    /// the byte-pump threads. Options are captured for this session's lifetime.
    ///
    /// # Errors
    /// Returns a [`SessionError`] if the PTY cannot be opened, the shell cannot
    /// be spawned, a thread cannot start, or the engine fails to initialize.
    pub fn spawn(
        cfg: &LocalSettings,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
    ) -> Result<Self, SessionError> {
        // D1: shell path/argv0 only - never cfg.env (may carry secrets
        // via an inherited/overridden variable) or cfg.args (may carry a
        // password on the command line for some tools).
        tracing::info!(
            program = cfg.program.as_deref().unwrap_or("<default shell>"),
            cols = size.cols,
            rows = size.rows,
            "local: spawning shell"
        );

        let pty_system = native_pty_system();
        let pair = pty_system.openpty(to_pty_size(size)).map_err(|e| {
            tracing::warn!(error = %e, "local: pty open failed");
            SessionError::OpenPty(e.to_string())
        })?;

        let child = pair.slave.spawn_command(build_command(cfg)).map_err(|e| {
            tracing::warn!(error = %e, "local: shell spawn failed");
            SessionError::Spawn(e.to_string())
        })?;
        // Drop our slave handle so the child is the sole slave owner; the master
        // then sees EOF when the child exits.
        drop(pair.slave);
        let child = Arc::new(Mutex::new(child));

        let reader = pair.master.try_clone_reader().map_err(|e| {
            tracing::warn!(error = %e, "local: pty open failed");
            SessionError::OpenPty(e.to_string())
        })?;
        let writer = pair.master.take_writer().map_err(|e| {
            tracing::warn!(error = %e, "local: pty open failed");
            SessionError::OpenPty(e.to_string())
        })?;
        let resource_limit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = PtyTransport {
            writer,
            master: pair.master,
            resource_limit: Arc::clone(&resource_limit),
        };

        let (control_tx, control_rx) = mpsc::channel::<Msg>();
        let owner_wake = Arc::new(OwnerWake::new());
        let (admission, admission_rx) = admission::channel_with_wake(Arc::clone(&owner_wake));
        let (remote, remote_rx) = remote::channel_with_wake(Arc::clone(&owner_wake));
        let (snapshot_tx, snapshot_rx) = latest_channel::<cm_core::StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), EngineError>>();

        // B7 startup-latency instrumentation (trace-level; see engine_owner::timing).
        let start = std::time::Instant::now();

        let reader_admission = admission.clone();
        let reader_remote = remote.clone();
        let reader_handle = thread::Builder::new()
            .name("pty-reader".to_owned())
            .spawn(move || {
                reader_loop(reader, &reader_remote, start);
                reader_admission.close();
                reader_remote.finish();
            })
            .map_err(SessionError::Thread)?;

        let owner_handle = thread::Builder::new()
            .name("vt-engine-owner".to_owned())
            .spawn(move || {
                let controls =
                    AdmissionControlSource::new(&control_rx, &admission_rx, &remote_rx, None);
                run_engine_owner(
                    size,
                    options,
                    transport,
                    &controls,
                    &snapshot_tx,
                    &ready_tx,
                    start,
                    &terminal_staging,
                );
            })
            .map_err(SessionError::Thread)?;

        // Wait for the owner thread to construct the engine (or report failure).
        let cancel_admission = admission.clone();
        let cancel_remote = remote.clone();
        let cancel_control = control_tx.clone();
        let cancel_wake = Arc::clone(&owner_wake);
        let cancellation = SessionCancelHandle::new(move || {
            cancel_admission.close();
            cancel_remote.close();
            let _ = cancel_control.send(Msg::Shutdown);
            cancel_wake.notify();
        });

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                control_tx,
                owner_wake,
                admission,
                resource_limit,
                cancellation,
                surface: Surface::TerminalGrid(snapshot_rx),
                owner_handle: Mutex::new(Some(owner_handle)),
                reader_handle: Mutex::new(Some(reader_handle)),
                child: Arc::clone(&child),
                exit_logged: std::sync::atomic::AtomicBool::new(false),
            }),
            Ok(Err(engine_err)) => {
                kill_child(&child);
                let _ = reader_handle.join();
                let _ = owner_handle.join();
                wait_child(&child);
                Err(SessionError::Engine(engine_err))
            }
            Err(_) => {
                kill_child(&child);
                let _ = reader_handle.join();
                let _ = owner_handle.join();
                wait_child(&child);
                Err(SessionError::EngineStartup)
            }
        }
    }

    /// The shell's exit status, or `None` while it is still running.
    #[must_use]
    pub fn exit_status(&self) -> Option<ExitStatus> {
        let mut child = self.child.lock().ok()?;
        match child.try_wait() {
            Ok(Some(status)) => Some(ExitStatus {
                success: status.success(),
                code: status.exit_code(),
            }),
            _ => None,
        }
    }
}

impl TerminalSession for LocalTerminalSession {
    fn snapshots(&self) -> &cm_core::latest::LatestReceiver<cm_core::StagedArc<GridSnapshot>> {
        match &self.surface {
            Surface::TerminalGrid(rx) => rx,
            _ => unreachable!("LocalTerminalSession always has TerminalGrid surface"),
        }
    }
}

impl Drop for LocalTerminalSession {
    fn drop(&mut self) {
        // Best-effort cleanup for a session dropped without `shutdown`: kill
        // the child and signal the owner so the threads terminate. Threads are
        // detached (not joined) to avoid blocking in `drop`.
        let already_done = self
            .owner_handle
            .lock()
            .map(|g| g.is_none())
            .unwrap_or(true);
        if already_done {
            return;
        }
        kill_child(&self.child);
        self.cancellation.cancel();
    }
}

/// Unified [`Session`] implementation for [`LocalTerminalSession`].
///
/// `surface` returns `Surface::TerminalGrid`; `status` and `shutdown`
/// delegate to the `TerminalSession` impl. Pixel resize commands are
/// converted to cell dimensions using an approximate 8×16 font size; the UI
/// should submit cell dimensions when it has precise font metrics.
impl Session for LocalTerminalSession {
    fn rdp_resize_ready(&self) -> bool {
        false
    }

    fn take_rdp_resize_ready_event(&self) -> bool {
        false
    }

    fn surface(&self) -> &Surface {
        &self.surface
    }

    fn status(&self) -> SessionStatus {
        if self
            .resource_limit
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return SessionStatus::ResourceLimit;
        }
        match self.exit_status() {
            Some(status) => {
                if !self
                    .exit_logged
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    tracing::info!(
                        code = status.code,
                        success = status.success,
                        "local: shell exited"
                    );
                }
                SessionStatus::Exited(status)
            }
            None => SessionStatus::Connected,
        }
    }

    fn shutdown(&self) {
        kill_child(&self.child);
        self.cancellation.cancel();
        if let Some(h) = self.owner_handle.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
        if let Some(h) = self.reader_handle.lock().ok().and_then(|mut g| g.take()) {
            let _ = h.join();
        }
        wait_child(&self.child);
    }

    fn cancel_handle(&self) -> &SessionCancelHandle {
        &self.cancellation
    }

    fn try_admit(&self, command: cm_core::SessionCommand) -> cm_core::AdmissionResult {
        self.admission
            .try_admit(command, cm_core::SessionKind::Terminal)
    }

    fn search_terminal(
        &self,
        operation: cm_core::TerminalSearchOperation,
        reply: Sender<cm_core::TerminalSearchReply>,
    ) {
        let fallback = operation.rejection_reply(cm_core::TerminalSearchOutcome::ResourceLimit);
        match self
            .control_tx
            .send(Msg::SearchTerminal { operation, reply })
        {
            Ok(()) => self.owner_wake.notify(),
            Err(error) => {
                if let Msg::SearchTerminal { reply, .. } = error.0 {
                    let _ = reply.send(fallback);
                }
            }
        }
    }

    fn request_terminal_buffer_export(&self, reply: Sender<cm_core::TerminalBufferExportReply>) {
        let fallback_sender = reply.clone();
        match self.control_tx.send(Msg::ExportTerminalBuffer { reply }) {
            Ok(()) => self.owner_wake.notify(),
            Err(error) => {
                if let Msg::ExportTerminalBuffer { reply } = error.0 {
                    let _ = reply.send(cm_core::TerminalBufferExportReply::ResourceLimit);
                } else {
                    let _ = fallback_sender.send(cm_core::TerminalBufferExportReply::ResourceLimit);
                }
            }
        }
    }
}

fn kill_child(child: &Arc<Mutex<Box<dyn Child + Send + Sync>>>) {
    if let Ok(mut child) = child.lock() {
        let _ = child.kill();
    }
}

fn wait_child(child: &Arc<Mutex<Box<dyn Child + Send + Sync>>>) {
    if let Ok(mut child) = child.lock() {
        let _ = child.wait();
    }
}

fn to_pty_size(size: TerminalSize) -> PtySize {
    PtySize {
        rows: size.rows,
        cols: size.cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn build_command(cfg: &LocalSettings) -> CommandBuilder {
    let mut cmd = match &cfg.program {
        Some(program) => CommandBuilder::new(program),
        None => CommandBuilder::new_default_prog(),
    };
    cmd.args(&cfg.args);
    if let Some(dir) = &cfg.working_dir {
        cmd.cwd(dir);
    }
    for (key, value) in &cfg.env {
        cmd.env(key, value);
    }
    cmd
}

/// PTY reader thread: forward output chunks until EOF or error.
fn reader_loop(mut reader: Box<dyn Read + Send>, remote: &RemoteSender, start: std::time::Instant) {
    let mut buf = [0u8; READ_BUF_LEN];
    let mut first = true;
    let dump_raw = std::env::var_os("CONMAN_TIMING_RAW").is_some();
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break, // EOF: child exited / PTY closed
            Ok(n) => {
                if first {
                    timing(start, &format!("reader: first PTY read ({n} bytes)"));
                    first = false;
                }
                if dump_raw {
                    let hex: String = buf[..n.min(64)]
                        .iter()
                        .map(|b| format!("{b:02x} "))
                        .collect();
                    timing(start, &format!("reader chunk ({n} bytes): {hex}"));
                }
                if remote.send_slice(&buf[..n]).is_err() {
                    break; // owner gone
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break, // PTY closed or read error
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use cm_core::terminal::Key;
    use std::time::{Duration, Instant};

    fn sh(args: &[&str]) -> LocalSettings {
        LocalSettings {
            program: Some("sh".to_owned()),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            working_dir: None,
            env: Vec::new(),
        }
    }

    fn test_staging() -> cm_core::StreamStagingBudget {
        cm_core::StreamStagingBudget::with_limit(64 * 1024 * 1024)
    }

    fn row_text(snap: &GridSnapshot, row: u16) -> String {
        let cols = usize::from(snap.size.cols);
        let start = usize::from(row) * cols;
        snap.cells[start..start + cols]
            .iter()
            .map(|c| {
                if c.grapheme.is_empty() {
                    " "
                } else {
                    &c.grapheme
                }
            })
            .collect::<String>()
    }

    fn snapshot_contains(snap: &GridSnapshot, needle: &str) -> bool {
        (0..snap.size.rows).any(|r| row_text(snap, r).contains(needle))
    }

    /// Drain snapshots until one contains `needle` or the timeout elapses.
    fn wait_for_text(session: &LocalTerminalSession, needle: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match recv_latest_timeout(session.snapshots(), remaining) {
                Some(snap) => {
                    if snapshot_contains(&snap, needle) {
                        return true;
                    }
                }
                None => return false,
            }
        }
    }

    #[test]
    fn spawn_and_capture_output() {
        let session = LocalTerminalSession::spawn(
            &sh(&["-c", "printf 'HELLO_PTY\\n'"]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");
        assert!(
            wait_for_text(&session, "HELLO_PTY", Duration::from_secs(5)),
            "expected shell output in the grid"
        );
        Session::shutdown(&session);
    }

    #[test]
    fn cancellation_handle_does_not_wait_for_local_child_lock_and_shutdown_reaps() {
        let session = LocalTerminalSession::spawn(
            &sh(&["-c", "sleep 30"]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");
        let child_guard = session.child.lock().expect("child lock");
        let cancellation = session.cancel_handle().clone();
        let (returned_tx, returned_rx) = mpsc::channel();
        let cancel_thread = thread::spawn(move || {
            cancellation.cancel();
            let _ = returned_tx.send(());
        });

        let returned_without_child_lock =
            returned_rx.recv_timeout(Duration::from_millis(250)).is_ok();
        drop(child_guard);
        if !returned_without_child_lock {
            returned_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("cancel callback should complete after child lock release");
        }
        cancel_thread.join().expect("cancel thread");
        session.shutdown();
        assert!(
            returned_without_child_lock,
            "cancel handle locked the child"
        );
        assert!(session.exit_status().is_some(), "shutdown reaps the child");
    }

    #[test]
    fn key_enter_round_trips_to_shell() {
        let session = LocalTerminalSession::spawn(
            &sh(&[]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");
        // Type a command whose OUTPUT differs from the echoed input, so a match
        // proves Enter reached the shell and it executed.
        assert!(matches!(
            session.try_admit(cm_core::SessionCommand::Input(
                cm_core::SessionInput::Paste(b"echo MARK$((6*7))".to_vec())
            )),
            cm_core::AdmissionResult::Accepted { .. }
        ));
        assert!(matches!(
            session.try_admit(cm_core::SessionCommand::Input(cm_core::SessionInput::Key(
                KeyEvent {
                    key: Key::Enter,
                    mods: cm_core::terminal::KeyModifiers::default(),
                }
            ))),
            cm_core::AdmissionResult::Accepted { .. }
        ));
        assert!(
            wait_for_text(&session, "MARK42", Duration::from_secs(5)),
            "expected the shell to execute the typed command"
        );
        Session::shutdown(&session);
    }

    #[test]
    fn input_reveals_live_prompt_in_a_no_echo_pty() {
        let session = LocalTerminalSession::spawn(
            &sh(&[
                "-c",
                "stty -echo; i=0; while [ $i -lt 20 ]; do printf 'history %s\\r\\n' $i; i=$((i+1)); done; printf 'PASSWORD_PROMPT'; read answer",
            ]),
            TerminalSize { rows: 4, cols: 40 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");
        assert!(wait_for_text(
            &session,
            "PASSWORD_PROMPT",
            Duration::from_secs(5)
        ));
        // Neither input completes read, so the child emits no response.
        for paste in [false, true] {
            assert!(matches!(
                session.try_admit(cm_core::SessionCommand::Input(
                    cm_core::SessionInput::Scroll(5)
                )),
                cm_core::AdmissionResult::Accepted { .. }
            ));
            let frozen = recv_latest_timeout(session.snapshots(), Duration::from_secs(5))
                .expect("scroll snapshot");
            assert_eq!(frozen.scroll_offset, 5);
            assert!(!snapshot_contains(&frozen, "PASSWORD_PROMPT"));
            if paste {
                assert!(matches!(
                    session.try_admit(cm_core::SessionCommand::Input(
                        cm_core::SessionInput::Paste(b"secret".to_vec())
                    )),
                    cm_core::AdmissionResult::Accepted { .. }
                ));
            } else {
                assert!(matches!(
                    session.try_admit(cm_core::SessionCommand::Input(cm_core::SessionInput::Key(
                        KeyEvent {
                            key: Key::Char('x'),
                            mods: Default::default(),
                        }
                    ))),
                    cm_core::AdmissionResult::Accepted { .. }
                ));
            }
            let live = recv_latest_timeout(session.snapshots(), Duration::from_secs(5))
                .expect("input must publish without echo");
            assert_eq!(live.scroll_offset, 0);
            assert!(snapshot_contains(&live, "PASSWORD_PROMPT"));
            assert!(!snapshot_contains(&live, "secret"));
        }
        Session::shutdown(&session);
    }

    #[test]
    fn resize_changes_snapshot_dimensions() {
        let session = LocalTerminalSession::spawn(
            &sh(&[]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");
        assert!(matches!(
            session.try_admit(cm_core::SessionCommand::Input(
                cm_core::SessionInput::Paste(b"printf 'READY\\n'\n".to_vec())
            )),
            cm_core::AdmissionResult::Accepted { .. }
        ));
        assert!(wait_for_text(&session, "READY", Duration::from_secs(5)));

        let new_size = TerminalSize {
            rows: 30,
            cols: 100,
        };
        assert!(matches!(
            session.try_admit(cm_core::SessionCommand::ResizeCells {
                cols: new_size.cols,
                rows: new_size.rows
            }),
            cm_core::AdmissionResult::Accepted { .. }
        ));

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut seen = None;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match recv_latest_timeout(session.snapshots(), remaining) {
                Some(snap) if snap.size == new_size => {
                    seen = Some(snap.size);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        assert_eq!(seen, Some(new_size), "snapshot should reflect the new size");
        Session::shutdown(&session);
    }

    #[test]
    fn exit_status_reports_after_child_exits() {
        let session = LocalTerminalSession::spawn(
            &sh(&["-c", "exit 0"]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut status = None;
        while Instant::now() < deadline {
            if let Some(s) = session.exit_status() {
                status = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            status,
            Some(ExitStatus {
                success: true,
                code: 0
            })
        );
        Session::shutdown(&session);
    }

    #[test]
    fn shutdown_does_not_hang() {
        let session = LocalTerminalSession::spawn(
            &sh(&[]),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            test_staging(),
        )
        .expect("spawn");

        let (done_tx, done_rx) = mpsc::channel::<()>();
        thread::spawn(move || {
            Session::shutdown(&session);
            let _ = done_tx.send(());
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "shutdown() hung"
        );
    }
}

#[cfg(all(test, unix))]
mod resize_storm_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn sh() -> LocalSettings {
        LocalSettings {
            program: Some("sh".to_owned()),
            args: Vec::new(),
            working_dir: None,
            env: Vec::new(),
        }
    }

    /// Accepted resizes execute in sequence order; explicit Full is not replayed.
    #[test]
    fn last_resize_in_a_storm_wins() {
        let s = LocalTerminalSession::spawn(
            &sh(),
            TerminalSize { rows: 24, cols: 80 },
            TerminalOptions::default(),
            cm_core::StreamStagingBudget::with_limit(64 * 1024 * 1024),
        )
        .unwrap();
        let mut final_size = TerminalSize { rows: 24, cols: 80 };
        for (rows, cols) in [(10, 40), (40, 120), (12, 50), (30, 100)] {
            match s.try_admit(cm_core::SessionCommand::ResizeCells { cols, rows }) {
                cm_core::AdmissionResult::Accepted { .. } => {
                    final_size = TerminalSize { rows, cols }
                }
                cm_core::AdmissionResult::Full => {}
                outcome => panic!("unexpected admission result: {outcome:?}"),
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut last = None;
        while Instant::now() < deadline {
            match recv_latest_timeout(s.snapshots(), Duration::from_millis(200)) {
                Some(snap) => last = Some(snap.size),
                None => break,
            }
        }
        assert_eq!(
            last,
            Some(final_size),
            "engine grid must settle at the last resize"
        );
        Session::shutdown(&s);
    }
}

/// B7 startup-latency profiling (cross-platform; uses the OS default shell). Run with
/// `--ignored - nocapture` (optionally `CONMAN_LOG=trace` to also see the
/// `engine_owner::timing` markers). Measures spawn → first non-empty snapshot,
/// isolating the session/PTY layer from the GUI/render path.
#[cfg(test)]
mod startup_timing {
    use super::*;
    use std::time::{Duration, Instant};

    fn probe_settings() -> LocalSettings {
        match std::env::var("CONMAN_PROBE_PROG") {
            Ok(prog) if !prog.is_empty() => LocalSettings {
                program: Some(prog),
                args: std::env::var("CONMAN_PROBE_ARGS")
                    .ok()
                    .map(|a| {
                        a.split(';')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                working_dir: None,
                env: Vec::new(),
            },
            _ => LocalSettings::default(),
        }
    }

    fn measure_first_nonempty(
        size: TerminalSize,
    ) -> (Duration, Option<Duration>, LocalTerminalSession) {
        let t0 = Instant::now();
        let s = LocalTerminalSession::spawn(
            &probe_settings(),
            size,
            TerminalOptions::default(),
            cm_core::StreamStagingBudget::with_limit(64 * 1024 * 1024),
        )
        .expect("spawn");
        let spawned = t0.elapsed();
        if std::env::var_os("CONMAN_PROBE_POKE").is_some() {
            assert!(matches!(
                s.try_admit(cm_core::SessionCommand::Input(
                    cm_core::SessionInput::Paste(b"\r".to_vec())
                )),
                cm_core::AdmissionResult::Accepted { .. }
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut first_nonempty = None;
        while Instant::now() < deadline {
            if let Some(snap) = recv_latest_timeout(s.snapshots(), Duration::from_millis(250))
                && snap.cells.iter().any(|c| !c.grapheme.is_empty())
            {
                first_nonempty = Some(t0.elapsed());
                break;
            }
        }
        (spawned, first_nonempty, s)
    }

    fn fmt_ms(d: Option<Duration>) -> String {
        d.map(|d| format!("{:.1} ms", d.as_secs_f64() * 1000.0))
            .unwrap_or_else(|| "NEVER (timed out)".to_string())
    }

    #[test]
    #[ignore = "B7 profiling aid; run with --ignored --nocapture (optionally CONMAN_LOG=trace)"]
    fn time_to_first_nonempty_snapshot() {
        let size = TerminalSize {
            rows: 30,
            cols: 100,
        };
        let (spawned, first_nonempty, s) = measure_first_nonempty(size);
        eprintln!(
            "[B7] spawn() returned at {:.1} ms; first NON-EMPTY snapshot at {}",
            spawned.as_secs_f64() * 1000.0,
            fmt_ms(first_nonempty)
        );
        assert!(first_nonempty.is_some(), "no shell output within 15s");
        Session::shutdown(&s);
    }

    #[test]
    #[ignore = "B7 cold-start probe; run with --ignored --nocapture (optionally CONMAN_LOG=trace)"]
    fn back_to_back_spawns_cold_start_vs_per_spawn() {
        let size = TerminalSize {
            rows: 30,
            cols: 100,
        };
        const N: usize = 5;
        let mut sessions = Vec::with_capacity(N);
        let mut firsts = Vec::with_capacity(N);
        for i in 0..N {
            let (spawned, first_nonempty, s) = measure_first_nonempty(size);
            eprintln!(
                "[B7] spawn #{i}: spawn() returned at {:.1} ms; first NON-EMPTY snapshot at {}",
                spawned.as_secs_f64() * 1000.0,
                fmt_ms(first_nonempty)
            );
            firsts.push(first_nonempty);
            sessions.push(s);
        }
        let verdict = match (firsts.first().copied().flatten(), firsts.get(1..)) {
            (Some(first), Some(rest)) if !rest.is_empty() => {
                let rest_max = rest
                    .iter()
                    .filter_map(|d| *d)
                    .fold(Duration::ZERO, Duration::max);
                if first.as_secs_f64() > 0.5 && rest_max.as_secs_f64() * 2.0 < first.as_secs_f64() {
                    "COLD-START (one-time; pre-warmable)"
                } else {
                    "PER-SPAWN (each spawn pays the cost)"
                }
            }
            _ => "INCONCLUSIVE",
        };
        eprintln!("[B7] verdict: {verdict}");
        for s in sessions {
            Session::shutdown(&s);
        }
        assert!(
            firsts.iter().all(Option::is_some),
            "some spawn produced no shell output within 15s"
        );
    }
}
