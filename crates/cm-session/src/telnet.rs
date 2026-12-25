//! Interactive TELNET terminal session over a Tokio TCP stream.
//!
//! A dedicated current-thread Tokio runtime owns the socket and the stateful
//! TELNET codec. Only decoded application bytes cross to the libghostty owner
//! thread; negotiation commands and subnegotiations never reach the terminal
//! engine.

mod codec;

use std::cell::RefCell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use cm_core::SessionNetworkTarget;
use cm_core::TelnetSettings;
use cm_core::TerminalOptions;
use cm_core::latest::{LatestReceiver, latest_channel};
use cm_core::terminal::{GridSnapshot, TerminalSize};
use cm_core::{SessionCancelHandle, StreamStagingBudget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver as TokioReceiver, Sender as TokioSender};
use tokio::sync::watch;

use self::codec::TelnetCodec;
use crate::admission::{self, AdmissionConsumer, AdmissionProducer};
use crate::engine_owner::{ControlSource, Msg, Transport, run_engine_owner};
use crate::libghostty::EngineError;
use crate::output::{OUTPUT_CHUNK_BYTES, OUTPUT_QUEUE_ITEMS, OutputChunk, OutputCredits};
use crate::remote::{self, REMOTE_CHUNK_BYTES, RemoteReceiver, RemoteSender};
use crate::session::{Session, SessionStatus, Surface, TerminalSession};
use crate::wake::OwnerWake;

/// Maximum time allowed for opening the TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds user/UI events waiting for the engine owner. Saturation fails and
/// cancels the session explicitly; input is never silently dropped and callers
/// are never blocked indefinitely.
const CONTROL_QUEUE_CAPACITY: usize = 256;
const CONTROL_OVERLOAD_REASON: &str = "TELNET UI control queue overloaded";
/// Tokio may not be able to cancel an OS resolver's blocking worker. Explicit
/// runtime shutdown bounds the driver join even when such work remains stuck.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

/// Typed TELNET session errors. Variants never carry terminal payload.
#[derive(Debug, thiserror::Error)]
pub enum TelnetError {
    /// The TCP connection could not be established before the deadline.
    #[error("connect timed out")]
    ConnectTimeout,
    /// The TCP connection could not be established.
    #[error("connect failed: {0}")]
    Connect(String),
    /// Socket I/O failed after connection.
    #[error("I/O failed: {0}")]
    Io(String),
    /// The peer sent an invalid or oversized TELNET protocol frame.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// An OS thread could not be started.
    #[error("failed to start session thread: {0}")]
    Thread(#[source] std::io::Error),
    /// The terminal engine failed to initialize.
    #[error("terminal engine init failed: {0}")]
    Engine(#[source] EngineError),
}

/// Outbound work for the socket driver.
enum Outbound {
    Data {
        chunk: OutputChunk,
        flush_after: bool,
    },
    Newline,
    Resize(TerminalSize),
}

/// TELNET-backed engine transport. Encoding remains in the socket driver so
/// one task owns all parser, negotiation, NVT, and resize state.
struct TelnetTransport {
    out_tx: TokioSender<Outbound>,
    out_credits: OutputCredits,
    resource_limit: Arc<AtomicBool>,
}

/// TELNET's prioritized engine input: UI controls are always checked before
/// decoded remote bytes. Both queues are bounded; the session shutdown flag
/// interrupts the blocking receive without adding a dispatcher thread.
struct TelnetControlSource {
    ui_rx: Receiver<Msg>,
    remote_rx: RemoteReceiver,
    admission: AdmissionConsumer,
    shutdown: Arc<AtomicBool>,
    wake: Arc<OwnerWake>,
    pending_control: RefCell<Option<Msg>>,
}

impl TelnetControlSource {
    fn new(
        ui_rx: Receiver<Msg>,
        remote_rx: RemoteReceiver,
        admission: AdmissionConsumer,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let wake = admission.get_or_install_wake(|| {
            remote_rx
                .wake()
                .cloned()
                .unwrap_or_else(|| Arc::new(OwnerWake::new()))
        });
        let remote_wake = remote_rx.install_wake(Arc::clone(&wake));
        debug_assert!(
            Arc::ptr_eq(&wake, &remote_wake),
            "telnet admission and remote channels must share one OwnerWake"
        );
        Self {
            ui_rx,
            remote_rx,
            admission,
            shutdown,
            wake,
            pending_control: RefCell::new(None),
        }
    }
}

impl ControlSource for TelnetControlSource {
    fn recv_msg_timeout(&self, timeout: Duration) -> Result<Option<Msg>, ()> {
        let deadline = Instant::now() + timeout;
        loop {
            let observed_gen = self.wake.generation();
            if self.shutdown.load(Ordering::Acquire) {
                return Err(());
            }
            if let Some(message) = self.pending_control.borrow_mut().take() {
                return Ok(Some(message));
            }
            if let Some(command) = self.admission.try_recv() {
                return Ok(Some(Msg::Admitted(command)));
            }
            match self.ui_rx.try_recv() {
                Ok(message) => return Ok(Some(message)),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
            }
            if let Some(bytes) = self.remote_rx.try_recv() {
                return Ok(Some(Msg::Bytes(bytes)));
            }
            if self.remote_rx.is_finished() {
                return Err(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            self.wake.wait_timeout_if_unchanged(observed_gen, remaining);
        }
    }

    fn try_recv_bytes(&self) -> Option<Vec<u8>> {
        if self.shutdown.load(Ordering::Acquire) {
            return None;
        }
        if self.admission.has_pending() {
            return None;
        }
        if self.pending_control.borrow().is_some() {
            return None;
        }
        match self.ui_rx.try_recv() {
            Ok(message) => {
                *self.pending_control.borrow_mut() = Some(message);
                return None;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return None,
        }
        self.remote_rx.try_recv()
    }

    fn should_flush_on_close(&self) -> bool {
        self.remote_rx.is_finished()
            && !self.remote_rx.is_cancelled()
            && !self.shutdown.load(Ordering::Acquire)
    }
}

impl Transport for TelnetTransport {
    fn write(&mut self, bytes: &[u8]) {
        self.write_chunk(bytes, true);
    }

    fn write_chunk(&mut self, bytes: &[u8], flush_after: bool) {
        if !bytes.is_empty() {
            let _ = self
                .out_credits
                .send(&self.out_tx, bytes, |chunk, last| Outbound::Data {
                    chunk,
                    flush_after: flush_after && last,
                });
        }
    }

    fn write_key(&mut self, bytes: &[u8], newline_intent: bool) {
        if newline_intent {
            let _ = self.out_tx.blocking_send(Outbound::Newline);
        } else {
            self.write(bytes);
        }
    }

    fn resize(&mut self, size: TerminalSize) {
        let _ = self.out_tx.blocking_send(Outbound::Resize(size));
    }

    fn resource_limit_exceeded(&mut self) {
        self.resource_limit.store(true, Ordering::Release);
    }
}

/// A live interactive TELNET terminal session.
#[derive(Debug)]
pub struct TelnetTerminalSession {
    control_tx: SyncSender<Msg>,
    owner_wake: Arc<OwnerWake>,
    admission: AdmissionProducer,
    surface: Surface,
    status: Arc<Mutex<SessionStatus>>,
    resource_limit: Arc<AtomicBool>,
    cancellation: SessionCancelHandle,
    owner_handle: Mutex<Option<JoinHandle<()>>>,
    driver_handle: Mutex<Option<JoinHandle<()>>>,
}

impl TelnetTerminalSession {
    /// Begin connecting and return immediately in [`SessionStatus::Connecting`].
    /// Network and protocol failures are reported asynchronously through
    /// [`TerminalSession::status`].
    ///
    /// # Errors
    /// Returns an error only when synchronous engine or thread setup fails.
    /// Terminal options are captured for this session's lifetime.
    pub fn connect(
        cfg: &TelnetSettings,
        target: SessionNetworkTarget,
        size: TerminalSize,
        options: TerminalOptions,
        terminal_staging: StreamStagingBudget,
    ) -> Result<Self, TelnetError> {
        target
            .validate_for_port(cfg.port)
            .map_err(|error| TelnetError::Connect(error.to_string()))?;
        let (control_tx, control_rx) = mpsc::sync_channel::<Msg>(CONTROL_QUEUE_CAPACITY);
        let owner_wake = Arc::new(OwnerWake::new());
        let (admission, admission_rx) = admission::channel_with_wake(Arc::clone(&owner_wake));
        let (remote, remote_rx) = remote::channel_with_wake(Arc::clone(&owner_wake));
        let (snapshot_tx, snapshot_rx) = latest_channel::<cm_core::StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), EngineError>>();
        let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Outbound>(OUTPUT_QUEUE_ITEMS);
        let out_credits = OutputCredits::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let cancel_admission = admission.clone();
        let cancel_remote = remote.clone();
        let cancel_shutdown = shutdown_tx.clone();
        let cancel_flag = Arc::clone(&shutdown_flag);
        let cancel_control = control_tx.clone();
        let cancel_wake = Arc::clone(&owner_wake);
        let cancellation = SessionCancelHandle::new(move || {
            cancel_admission.close();
            cancel_remote.close();
            cancel_flag.store(true, Ordering::Release);
            let _ = cancel_shutdown.send(true);
            let _ = cancel_control.try_send(Msg::Shutdown);
            cancel_wake.notify();
        });
        let owner_remote = remote.clone();
        let status = Arc::new(Mutex::new(SessionStatus::Connecting));
        let resource_limit = Arc::new(AtomicBool::new(false));
        let start = Instant::now();

        let owner_handle = thread::Builder::new()
            .name("vt-engine-owner".to_owned())
            .spawn({
                let transport = TelnetTransport {
                    out_tx,
                    out_credits,
                    resource_limit: Arc::clone(&resource_limit),
                };
                let control = TelnetControlSource::new(
                    control_rx,
                    remote_rx,
                    admission_rx,
                    Arc::clone(&shutdown_flag),
                );
                let snapshots = snapshot_tx;
                move || {
                    run_engine_owner(
                        size,
                        options,
                        transport,
                        &control,
                        &snapshots,
                        &ready_tx,
                        start,
                        &terminal_staging,
                    );
                    owner_remote.close();
                }
            })
            .map_err(TelnetError::Thread)?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = owner_handle.join();
                return Err(TelnetError::Engine(error));
            }
            Err(_) => {
                let _ = owner_handle.join();
                return Err(TelnetError::Engine(EngineError::Init(
                    "engine owner thread exited".to_owned(),
                )));
            }
        }

        let driver_cfg = cfg.clone();
        let driver_target = target;
        let driver_status = Arc::clone(&status);
        let driver_admission = admission.clone();
        let driver_shutdown_tx = shutdown_tx.clone();
        let driver_remote = remote.clone();
        let driver_shutdown_flag = Arc::clone(&shutdown_flag);
        let driver_handle = thread::Builder::new()
            .name("telnet-driver".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        set_status(
                            &driver_status,
                            SessionStatus::Failed(format!("runtime: {error}")),
                        );
                        driver_admission.close();
                        driver_remote.close();
                        driver_shutdown_flag.store(true, Ordering::Release);
                        let _ = driver_shutdown_tx.send(true);
                        return;
                    }
                };
                runtime.block_on(drive(
                    driver_cfg,
                    driver_target,
                    size,
                    &driver_remote,
                    out_rx,
                    shutdown_rx,
                    &driver_status,
                    start,
                ));
                driver_admission.close();
                driver_remote.finish();
                let _ = driver_shutdown_tx.send(true);
                shutdown_runtime(runtime);
            })
            .map_err(TelnetError::Thread)?;

        Ok(Self {
            control_tx,
            owner_wake,
            admission,
            surface: Surface::TerminalGrid(snapshot_rx),
            status,
            resource_limit,
            cancellation,
            owner_handle: Mutex::new(Some(owner_handle)),
            driver_handle: Mutex::new(Some(driver_handle)),
        })
    }
}

impl TerminalSession for TelnetTerminalSession {
    fn snapshots(&self) -> &LatestReceiver<cm_core::StagedArc<GridSnapshot>> {
        match &self.surface {
            Surface::TerminalGrid(receiver) => receiver,
            _ => unreachable!("TelnetTerminalSession always has TerminalGrid surface"),
        }
    }
}

impl TelnetTerminalSession {
    /// Queue one UI action without blocking the caller. Exhausting the bounded
    /// queue is a terminal fail-closed condition: continuing after losing a
    /// key or paste would silently corrupt the interactive byte stream.
    fn enqueue_control(&self, message: Msg) -> bool {
        match self.control_tx.try_send(message) {
            Ok(()) => {
                self.owner_wake.notify();
                true
            }
            Err(TrySendError::Full(_)) => {
                set_status(
                    &self.status,
                    SessionStatus::Failed(CONTROL_OVERLOAD_REASON.to_owned()),
                );
                self.cancellation.cancel();
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }
}

impl Drop for TelnetTerminalSession {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

impl Session for TelnetTerminalSession {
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
        if self.resource_limit.load(Ordering::Acquire) {
            return SessionStatus::ResourceLimit;
        }
        self.status
            .lock()
            .map_or(SessionStatus::Disconnected, |status| status.clone())
    }

    fn shutdown(&self) {
        self.cancellation.cancel();
        if let Some(handle) = self
            .driver_handle
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
        {
            let _ = handle.join();
        }
        if let Some(handle) = self
            .owner_handle
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
        {
            let _ = handle.join();
        }
        if let Ok(mut status) = self.status.lock()
            && !matches!(
                *status,
                SessionStatus::Failed(_) | SessionStatus::ResourceLimit
            )
        {
            *status = SessionStatus::Disconnected;
        }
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
        let fallback_sender = reply.clone();
        if !self.enqueue_control(Msg::SearchTerminal { operation, reply }) {
            let _ = fallback_sender.send(fallback);
        }
    }

    fn request_terminal_buffer_export(&self, reply: Sender<cm_core::TerminalBufferExportReply>) {
        let fallback_sender = reply.clone();
        if !self.enqueue_control(Msg::ExportTerminalBuffer { reply }) {
            let _ = fallback_sender.send(cm_core::TerminalBufferExportReply::ResourceLimit);
        }
    }
}

fn set_status(status: &Arc<Mutex<SessionStatus>>, new_status: SessionStatus) {
    if let Ok(mut status) = status.lock() {
        *status = new_status;
    }
}

fn shutdown_runtime(runtime: tokio::runtime::Runtime) {
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    cfg: TelnetSettings,
    target: SessionNetworkTarget,
    size: TerminalSize,
    remote_tx: &RemoteSender,
    out_rx: TokioReceiver<Outbound>,
    shutdown_rx: watch::Receiver<bool>,
    status: &Arc<Mutex<SessionStatus>>,
    start: Instant,
) {
    match drive_inner(
        &cfg,
        &target,
        size,
        remote_tx,
        out_rx,
        shutdown_rx,
        status,
        start,
    )
    .await
    {
        Ok(()) => {}
        Err(error) => {
            tracing::warn!(
                host = %cfg.host,
                port = cfg.port,
                error = %error,
                "telnet: session failed"
            );
            set_status(status, SessionStatus::Failed(error.to_string()));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_inner(
    cfg: &TelnetSettings,
    target: &SessionNetworkTarget,
    size: TerminalSize,
    remote_tx: &RemoteSender,
    mut out_rx: TokioReceiver<Outbound>,
    mut shutdown_rx: watch::Receiver<bool>,
    status: &Arc<Mutex<SessionStatus>>,
    start: Instant,
) -> Result<(), TelnetError> {
    tracing::info!(host = %cfg.host, port = cfg.port, "telnet: connecting");

    let connect = async {
        match target {
            SessionNetworkTarget::NativeResolution => {
                TcpStream::connect((cfg.host.as_str(), cfg.port)).await
            }
            SessionNetworkTarget::ApprovedAddresses(addresses) => {
                let mut last_error = None;
                for address in addresses.iter().copied() {
                    match TcpStream::connect(address).await {
                        Ok(stream) => return Ok(stream),
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(last_error.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "approved address list is empty",
                    )
                }))
            }
        }
    };
    let stream = match connect_or_shutdown(connect, &mut shutdown_rx).await? {
        Some(stream) => stream,
        None => {
            set_status(status, SessionStatus::Disconnected);
            return Ok(());
        }
    };
    stream
        .set_nodelay(true)
        .map_err(|error| TelnetError::Io(error.to_string()))?;

    let (mut reader, mut writer) = stream.into_split();
    let mut codec = TelnetCodec::new(size.cols, size.rows);
    let startup = codec.start_negotiation();
    if !write_all_or_shutdown(&mut writer, &startup, &mut shutdown_rx).await? {
        set_status(status, SessionStatus::Disconnected);
        return Ok(());
    }

    set_status(status, SessionStatus::Connected);
    tracing::info!(
        host = %cfg.host,
        port = cfg.port,
        connect_ms = start.elapsed().as_millis(),
        "telnet: connected"
    );

    let result = pump(
        &mut reader,
        &mut writer,
        &mut codec,
        remote_tx,
        &mut out_rx,
        &mut shutdown_rx,
        &cfg.host,
        cfg.port,
    )
    .await;

    match result {
        Ok(()) => {
            if !matches!(
                status.lock().ok().as_deref(),
                Some(SessionStatus::Failed(_))
            ) {
                set_status(status, SessionStatus::Disconnected);
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Apply the bounded connect deadline while allowing the session handle to
/// cancel an in-flight OS connection attempt immediately.
async fn connect_or_shutdown<F>(
    connect: F,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<TcpStream>, TelnetError>
where
    F: Future<Output = std::io::Result<TcpStream>>,
{
    if *shutdown_rx.borrow() {
        return Ok(None);
    }
    tokio::select! {
        result = tokio::time::timeout(CONNECT_TIMEOUT, connect) => match result {
            Ok(Ok(stream)) => Ok(Some(stream)),
            Ok(Err(error)) => Err(TelnetError::Connect(error.to_string())),
            Err(_) => Err(TelnetError::ConnectTimeout),
        },
        changed = shutdown_rx.changed() => {
            let _ = changed;
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    codec: &mut TelnetCodec,
    remote_tx: &RemoteSender,
    out_rx: &mut TokioReceiver<Outbound>,
    shutdown_rx: &mut watch::Receiver<bool>,
    host: &str,
    port: u16,
) -> Result<(), TelnetError> {
    let mut buffer = [0_u8; 8192];
    let mut peer_eof = false;
    loop {
        if peer_eof {
            tracing::info!(host, port, "telnet: peer closed session");
            return Ok(());
        }
        tokio::select! {
            read = reader.read(&mut buffer), if !peer_eof => {
                let count = read.map_err(|error| TelnetError::Io(error.to_string()))?;
                if count == 0 {
                    let finished = codec.finish();
                    peer_eof = true;
                    if !finished.application_data.is_empty() {
                        for part in finished.application_data.chunks(REMOTE_CHUNK_BYTES) {
                            if !remote_tx.send_async(part.to_vec(), shutdown_rx).await { return Ok(()); }
                        }
                    }
                    continue;
                }
                let output = codec
                    .receive(&buffer[..count])
                    .map_err(|error| TelnetError::Protocol(error.to_string()))?;
                if output.warn_remote_echo_unavailable {
                    tracing::warn!(
                        host,
                        port,
                        "telnet: remote ECHO unavailable; typed characters may not be visible"
                    );
                }
                if !output.socket_bytes.is_empty()
                    && !write_all_or_shutdown(writer, &output.socket_bytes, shutdown_rx).await?
                {
                    return Ok(());
                }
                if !output.application_data.is_empty() {
                    for part in output.application_data.chunks(REMOTE_CHUNK_BYTES) {
                        if !remote_tx.send_async(part.to_vec(), shutdown_rx).await { return Ok(()); }
                    }
                }
            }
            outbound = out_rx.recv() => match outbound {
                Some(Outbound::Data {
                    chunk,
                    flush_after,
                }) => {
                    let chunks = chunk.as_bytes().chunks(OUTPUT_CHUNK_BYTES);
                    let count = chunks.len();
                    for (index, part) in chunks.enumerate() {
                        let mut encoded = codec
                            .encode_application(part)
                            .expect("driver splits TELNET application data into bounded chunks");
                        if flush_after && index + 1 == count {
                            encoded.extend_from_slice(&codec.flush_outbound());
                        }
                        if !encoded.is_empty()
                            && !write_all_or_shutdown(writer, &encoded, shutdown_rx).await?
                        {
                            return Ok(());
                        }
                    }
                }
                Some(Outbound::Newline) => {
                    let encoded = codec.encode_newline();
                    if !write_all_or_shutdown(writer, &encoded, shutdown_rx).await? {
                        return Ok(());
                    }
                }
                Some(Outbound::Resize(size)) => {
                    let encoded = codec.resize(size.cols, size.rows);
                    if !encoded.is_empty()
                        && !write_all_or_shutdown(writer, &encoded, shutdown_rx).await?
                    {
                        return Ok(());
                    }
                }
                None => return Ok(()),
            },
            changed = shutdown_rx.changed() => {
                let _ = changed;
                tracing::info!(host, port, "telnet: session shut down");
                return Ok(());
            }
        }
    }
}

/// Write one complete TELNET record while keeping session shutdown
/// responsive even when a peer stops reading and the TCP send buffer fills.
async fn write_all_or_shutdown(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    bytes: &[u8],
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool, TelnetError> {
    if *shutdown_rx.borrow() {
        return Ok(false);
    }
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            let _ = changed;
            Ok(false)
        }
        result = writer.write_all(bytes) => {
            result
                .map(|()| true)
                .map_err(|error| TelnetError::Io(error.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_interrupts_pending_connect() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let sender = tokio::spawn(async move {
            tokio::task::yield_now().await;
            shutdown_tx.send(true).expect("signal shutdown");
        });
        let pending = std::future::pending::<std::io::Result<TcpStream>>();
        let started = Instant::now();
        let result = connect_or_shutdown(pending, &mut shutdown_rx)
            .await
            .expect("shutdown is not a connect error");

        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
        sender.await.expect("shutdown sender task");
    }

    #[test]
    fn ui_control_overload_fails_closed_without_blocking() {
        let (control_tx, control_rx) = mpsc::sync_channel(1);
        control_tx
            .send(Msg::SetScroll(1))
            .expect("fill UI control queue");
        let (snapshot_tx, snapshot_rx) = latest_channel();
        drop(snapshot_tx);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (admission, _admission_rx) = admission::channel();
        let (remote, _remote_rx) = remote::channel();
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let cancel_admission = admission.clone();
        let cancel_remote = remote.clone();
        let cancel_shutdown = shutdown_tx.clone();
        let cancel_flag = Arc::clone(&shutdown_flag);
        let cancel_control = control_tx.clone();
        let cancellation = SessionCancelHandle::new(move || {
            cancel_admission.close();
            cancel_remote.close();
            cancel_flag.store(true, Ordering::Release);
            let _ = cancel_shutdown.send(true);
            let _ = cancel_control.try_send(Msg::Shutdown);
        });
        let session = TelnetTerminalSession {
            control_tx,
            owner_wake: Arc::new(OwnerWake::new()),
            admission,
            surface: Surface::TerminalGrid(snapshot_rx),
            status: Arc::new(Mutex::new(SessionStatus::Connected)),
            resource_limit: Arc::new(AtomicBool::new(false)),
            cancellation,
            owner_handle: Mutex::new(None),
            driver_handle: Mutex::new(None),
        };

        let started = Instant::now();
        let (reply_tx, reply_rx) = mpsc::channel();
        let search_id = cm_core::TerminalSearchId([7; 16]);
        let revision = cm_core::TerminalContentRevision::new(std::num::NonZeroU64::MIN);
        <TelnetTerminalSession as Session>::search_terminal(
            &session,
            cm_core::TerminalSearchOperation::Start {
                search_id,
                query: "x".to_owned(),
                direction: cm_core::TerminalSearchDirection::Forward,
                from: cm_core::TerminalSearchCursor {
                    absolute_line: 0,
                    column: 0,
                    owner_content_revision: revision,
                },
            },
            reply_tx,
        );
        assert!(matches!(
            reply_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("overloaded search fallback"),
            cm_core::TerminalSearchReply::Result {
                search_id: id,
                owner_content_revision,
                outcome: cm_core::TerminalSearchOutcome::ResourceLimit,
            } if id == search_id && owner_content_revision == revision
        ));
        session.enqueue_control(Msg::Paste(b"must-not-disappear".to_vec()));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            <TelnetTerminalSession as Session>::status(&session),
            SessionStatus::Failed(CONTROL_OVERLOAD_REASON.to_owned())
        );
        assert!(*shutdown_rx.borrow());
        assert!(session.cancel_handle().is_cancelled());
        assert!(matches!(control_rx.try_recv(), Ok(Msg::SetScroll(1))));
    }

    #[test]
    fn telnet_control_source_prioritizes_ui_over_remote_output() {
        let (ui_tx, ui_rx) = mpsc::sync_channel(2);
        let (remote_tx, remote_rx) = remote::channel();
        let (_admission_tx, admission) = admission::channel();
        let source = TelnetControlSource::new(
            ui_rx,
            remote_rx,
            admission,
            Arc::new(AtomicBool::new(false)),
        );
        remote_tx.send(b"remote".to_vec()).expect("queue remote");
        ui_tx.send(Msg::Paste(b"ui".to_vec())).expect("queue UI");

        assert!(matches!(
            source.recv_msg_timeout(Duration::from_millis(10)),
            Ok(Some(Msg::Paste(bytes))) if bytes == b"ui"
        ));
        assert!(matches!(
            source.recv_msg_timeout(Duration::from_millis(10)),
            Ok(Some(Msg::Bytes(bytes))) if bytes == b"remote"
        ));
    }

    #[test]
    fn telnet_control_source_try_recv_bytes_yields_to_admission_and_preserves_ui_control() {
        let (ui_tx, ui_rx) = mpsc::sync_channel(4);
        let (remote_tx, remote_rx) = remote::channel();
        let (admission_tx, admission) = admission::channel();
        let source = TelnetControlSource::new(
            ui_rx,
            remote_rx,
            admission,
            Arc::new(AtomicBool::new(false)),
        );

        remote_tx.send(b"chunk-1".to_vec()).expect("queue remote 1");
        remote_tx.send(b"chunk-2".to_vec()).expect("queue remote 2");

        // Admitted input preempts burst draining without dropping remote bytes.
        assert!(matches!(
            admission_tx.try_admit(
                cm_core::SessionCommand::RefreshSurface,
                cm_core::SessionKind::Terminal
            ),
            cm_core::AdmissionResult::Accepted { .. }
        ));
        assert!(source.try_recv_bytes().is_none());
        assert!(matches!(
            source.recv_msg_timeout(Duration::from_millis(10)),
            Ok(Some(Msg::Admitted(_)))
        ));

        // A pending UI control message stops try_recv_bytes and is preserved
        // lossless in pending_control for the next recv_msg_timeout call.
        ui_tx
            .send(Msg::Paste(b"keep-me".to_vec()))
            .expect("queue UI");
        assert!(source.try_recv_bytes().is_none());
        assert!(matches!(
            source.recv_msg_timeout(Duration::from_millis(10)),
            Ok(Some(Msg::Paste(bytes))) if bytes == b"keep-me"
        ));

        // Remaining remote chunks drain cleanly (packed into one bounded tail
        // chunk), and clean EOF allows flush.
        assert_eq!(
            source.try_recv_bytes().as_deref(),
            Some(b"chunk-1chunk-2".as_slice())
        );
        assert!(source.try_recv_bytes().is_none());
        remote_tx.finish();
        assert!(source.should_flush_on_close());
        // Clean EOF terminates recv_msg_timeout even while ui_tx is still alive.
        assert!(source.recv_msg_timeout(Duration::from_millis(10)).is_err());
        source.shutdown.store(true, Ordering::Release);
        assert!(!source.should_flush_on_close());
        source.shutdown.store(false, Ordering::Release);
        remote_tx.close();
        assert!(!source.should_flush_on_close());
    }

    #[test]
    fn telnet_control_source_fast_eof_drains_and_flushes_both_bursts() {
        struct NullTransport;
        impl Transport for NullTransport {
            fn write(&mut self, _bytes: &[u8]) {}
            fn resize(&mut self, _size: TerminalSize) {}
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

        let (_ui_tx, ui_rx) = mpsc::sync_channel::<Msg>(4);
        let (remote_tx, remote_rx) = remote::channel();
        let (admission_tx, admission_rx) = admission::channel();
        let (snapshot_tx, snapshot_rx) = latest_channel::<cm_core::StagedArc<GridSnapshot>>();
        let (ready_tx, ready_rx) = mpsc::channel();
        let shutdown = Arc::new(AtomicBool::new(false));
        let owner_shutdown = Arc::clone(&shutdown);
        let staging = StreamStagingBudget::with_limit(64 * 1024 * 1024);
        let start = Instant::now();
        let owner = thread::spawn(move || {
            let control = TelnetControlSource::new(ui_rx, remote_rx, admission_rx, owner_shutdown);
            run_engine_owner(
                TerminalSize { rows: 24, cols: 80 },
                TerminalOptions::default(),
                NullTransport,
                &control,
                &snapshot_tx,
                &ready_tx,
                start,
                &staging,
            );
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("owner ready channel")
            .expect("engine init");

        // Burst 1 triggers the leading-edge snapshot immediately.
        remote_tx
            .send(b"TELNET_UNIT_BURST_1\r\n".to_vec())
            .expect("send burst 1");
        let deadline = Instant::now() + Duration::from_secs(1);
        let first = loop {
            if let Ok(Some(snap)) = snapshot_rx.try_recv_latest() {
                break snap;
            }
            assert!(Instant::now() < deadline, "leading snapshot timed out");
            thread::yield_now();
        };
        assert!(snapshot_text(&first).contains("TELNET_UNIT_BURST_1"));

        // Burst 2 arrives < 8 ms later and the peer closes cleanly while _ui_tx
        // remains alive and shutdown_flag stays false.
        remote_tx
            .send(b"TELNET_UNIT_BURST_2_TAIL\r\n".to_vec())
            .expect("send burst 2");
        admission_tx.close();
        remote_tx.finish();

        owner.join().expect("owner exits cleanly on remote EOF");

        let final_snap = snapshot_rx
            .try_recv_latest()
            .expect("final snapshot available before channel close")
            .expect("dirty snapshot flushed on Telnet clean EOF");
        let text = snapshot_text(&final_snap);
        assert!(
            text.contains("TELNET_UNIT_BURST_1") && text.contains("TELNET_UNIT_BURST_2_TAIL"),
            "expected both bursts in final snapshot:\n{text}"
        );
    }

    #[test]
    fn snapshots_replace_pending_value_without_blocking() {
        let (sender, receiver) = latest_channel();
        assert_eq!(sender.publish(1), Ok(false));
        assert_eq!(sender.publish(2), Ok(true));
        assert_eq!(receiver.try_recv_latest().unwrap(), Some(2));
        assert_eq!(receiver.try_recv_latest().unwrap(), None);
    }

    #[test]
    fn outbound_queue_backpressures_and_receiver_drop_cancels_sender() {
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(OUTPUT_QUEUE_ITEMS);
        let out_credits = OutputCredits::new();
        let (progress_tx, progress_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut transport = TelnetTransport {
                out_tx,
                out_credits,
                resource_limit: Arc::new(AtomicBool::new(false)),
            };
            for _ in 0..OUTPUT_QUEUE_ITEMS + 1 {
                transport.write(b"x");
                progress_tx.send(()).expect("record completed send");
            }
        });

        for _ in 0..OUTPUT_QUEUE_ITEMS {
            progress_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("queue capacity should be available");
        }
        assert!(
            progress_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "the send beyond capacity must backpressure"
        );
        drop(out_rx);
        progress_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("receiver drop must release the blocked sender");
        worker.join().expect("outbound producer thread");
    }

    #[test]
    fn runtime_shutdown_is_bounded_with_stuck_blocking_work() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        runtime.spawn_blocking(move || {
            started_tx.send(()).expect("announce blocking task");
            let _ = release_rx.recv();
        });
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("blocking task started");

        let started = Instant::now();
        shutdown_runtime(runtime);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "runtime shutdown exceeded its explicit bound: {:?}",
            started.elapsed()
        );
        release_tx.send(()).expect("release detached blocking task");
    }
}
